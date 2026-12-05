"""Main Proximity Lock daemon orchestrating BLE scanning, GATT auth, and logind."""

from __future__ import annotations

import json
import logging
import os
import signal
import threading
import time
from pathlib import Path

from .ble_scanner import BleAdvertisement, BlueZScanner
from .config import Config
from .gatt_auth import run_gatt_auth_subprocess
from .protocol import SERVICE_UUID_STR, BeaconAuthenticator
from .session import DryRunSessionController, SessionController, is_usb_device_present
from .signal_filter import Action, ProximityFilter, ProximityStateMachine

log = logging.getLogger(__name__)


def default_status_path() -> Path:
    if os.geteuid() == 0:
        return Path("/run/proximity-lock/status.json")
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        return Path(runtime) / "proximity-lock-status.json"
    return Path("/tmp/proximity-lock-status.json")


class ProximityDaemon:
    """Event-driven, low-battery proximity lock daemon."""

    def __init__(
        self,
        config: Config,
        dry_run: bool = False,
        status_path: Path | None = None,
    ) -> None:
        config.validate()
        self.config = config
        self.dry_run = dry_run
        self.status_path = status_path or default_status_path()

        self._auth = (
            BeaconAuthenticator(config.shared_secret)
            if config.mode == "beacon"
            else None
        )
        self._filter = ProximityFilter(
            ema_alpha=config.ema_alpha,
            median_window=config.median_window,
            rssi_at_1ft=config.rssi_at_1ft,
            path_loss_n=config.path_loss_n,
        )
        self._sm = ProximityStateMachine(
            unlock_rssi=config.unlock_rssi,
            lock_rssi=config.lock_rssi,
            unlock_confirm_seconds=config.unlock_confirm_seconds,
            min_unlock_samples=config.min_unlock_samples,
            lock_grace_seconds=config.lock_grace_seconds,
            absence_timeout_seconds=config.absence_timeout_seconds,
            manual_lock_respect=config.manual_lock_respect,
        )
        self._session = None
        self._scanner: BlueZScanner | None = None
        self._loop = None

        self._auth_in_progress = False
        self._auth_lock = threading.Lock()
        self._last_auth_fail_ts: float = 0.0
        self._last_auth_status: str = "idle"
        self._last_device_path: str | None = None
        self._last_mac: str | None = None
        self._last_tx_power: int | None = None
        self._last_seen_wall: float | None = None
        self._last_refresh_ts: float = 0.0
        self._usb_connected: bool = False
        self._suspended: bool = False

    def _matches_advertisement(self, adv: BleAdvertisement) -> bool:
        if self.config.mode == "mac":
            return adv.mac.upper() == self.config.mac_address.strip().upper()

        payload = adv.service_data.get(SERVICE_UUID_STR)
        if not payload or not self._auth:
            return False
        res = self._auth.match_advertisement(payload)
        return res.matched

    def _handle_advertisement(self, adv: BleAdvertisement) -> None:
        if self._suspended:
            return
        if not self._matches_advertisement(adv):
            return

        now = time.monotonic()
        # Reset stale filter history if the beacon was absent for > 5s so old far-away
        # RSSI samples don't delay unlock when you walk back up to the laptop.
        if self._sm.last_seen_ts is not None and (now - self._sm.last_seen_ts) > 5.0:
            self._filter.reset()

        self._last_device_path = adv.device_path
        self._last_mac = adv.mac
        self._last_tx_power = adv.tx_power
        self._last_seen_wall = time.time()

        smoothed = self._filter.update(adv.rssi)
        locked = self._session.is_locked()
        decision = self._sm.on_sample(smoothed, now, locked)

        log.debug(
            "Beacon mac=%s raw=%d smoothed=%.1f dist=%.2fft state=%s locked=%s action=%s (%s)",
            adv.mac,
            adv.rssi,
            smoothed,
            self._filter.estimate_feet() or -1.0,
            decision.state.value,
            locked,
            decision.action.value,
            decision.reason,
        )

        self._execute_decision(decision.action, adv.device_path, reason=decision.reason)
        self._write_status()

    def _execute_decision(self, action: Action, device_path: str | None, reason: str = "") -> None:
        if action == Action.LOCK:
            log.info("Triggering LOCK (%s)", reason)
            self._session.lock()
        elif action == Action.UNLOCK:
            if (
                self.config.mode == "beacon"
                and self.config.require_gatt_auth_on_unlock
                and not self._usb_connected
                and device_path
            ):
                self._trigger_gatt_unlock(device_path)
            else:
                log.info("Triggering UNLOCK (%s)", reason)
                if self._session.unlock():
                    self._sm.mark_unlock_succeeded()

    def _trigger_gatt_unlock(self, device_path: str) -> None:
        now = time.monotonic()
        with self._auth_lock:
            if self._auth_in_progress:
                return
            if now - self._last_auth_fail_ts < self.config.gatt_retry_cooldown_seconds:
                return
            self._auth_in_progress = True

        # Pause BLE discovery on the main thread before connecting GATT (MediaTek HCI
        # controllers stall LE Connect while active discovery is running).
        if self._scanner:
            self._scanner.pause()

        def worker() -> None:
            from gi.repository import GLib

            try:
                # Give the HCI controller 250ms to finish stopping LE scan before Connect()
                time.sleep(0.25)
                log.info("Running on-demand GATT HMAC challenge-response on %s", device_path)
                ok, detail = run_gatt_auth_subprocess(
                    device_path=device_path,
                    secret_hex=self.config.shared_secret,
                    timeout_seconds=self.config.gatt_timeout_seconds,
                    allow_bonded_irk_auth=self.config.allow_bonded_irk_auth,
                )
                self._last_auth_status = f"{'ok' if ok else 'fail'}:{detail}"
                if ok:
                    log.info("GATT HMAC verified (%s)! Unlocking session.", detail)
                    GLib.idle_add(self._complete_unlock)
                else:
                    log.warning("GATT HMAC challenge-response failed: %s", detail)
                    self._last_auth_fail_ts = time.monotonic()
                    GLib.idle_add(self._resume_after_auth)
            finally:
                with self._auth_lock:
                    self._auth_in_progress = False

        threading.Thread(target=worker, name="gatt-auth", daemon=True).start()

    def _resume_after_auth(self) -> bool:
        if self._scanner and not self._suspended:
            self._scanner.resume()
        self._write_status()
        return False

    def _complete_unlock(self) -> bool:
        if self._session.unlock():
            self._sm.mark_unlock_succeeded()
        if self._scanner and not self._suspended:
            self._scanner.resume()
        self._write_status()
        return False

    def _on_tick(self) -> bool:
        if self._suspended:
            return True

        now = time.monotonic()
        locked = self._session.is_locked()

        # Zero-BLE shortcut if Moto G is directly connected via USB
        if self.config.usb_presence_shortcut and self.config.moto_usb_serial:
            self._usb_connected = is_usb_device_present(self.config.moto_usb_serial)
        else:
            self._usb_connected = False

        if self._usb_connected:
            self._last_seen_wall = time.time()
            decision = self._sm.on_usb_present(now, locked)
            self._execute_decision(decision.action, None, reason=decision.reason)
        else:
            # BlueZ suppresses PropertiesChanged when a stationary phone keeps the
            # exact same RSSI. Periodically refresh discovery if quiet for >= 8s so
            # a motionless phone on the desk never hits absence_timeout.
            if (
                not self._auth_in_progress
                and self._scanner is not None
                and self._sm.last_seen_ts is not None
                and (now - self._sm.last_seen_ts) >= 12.0
                and (now - self._last_refresh_ts) >= 12.0
            ):
                self._last_refresh_ts = now
                log.debug("Refreshing BlueZ LE discovery to check stationary beacon")
                self._scanner.refresh(forget_unbonded_path=self._last_device_path)

            decision = self._sm.on_tick(now, locked)
            self._execute_decision(decision.action, self._last_device_path, reason=decision.reason)

        self._write_status()
        return True

    def _on_prepare_for_sleep(self, starting: bool) -> None:
        if starting:
            log.info("System suspending — pausing BLE discovery")
            self._suspended = True
            if self._scanner:
                self._scanner.pause()
        else:
            log.info("System resumed — restarting BLE discovery")
            self._suspended = False
            self._filter.reset()
            if self._scanner:
                self._scanner.resume()

    def _write_status(self) -> None:
        try:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "timestamp": time.time(),
                "mode": self.config.mode,
                "dry_run": self.dry_run,
                "state": self._sm.state.value,
                "session_locked": self._session.is_locked() if self._session else None,
                "usb_connected": self._usb_connected,
                "last_mac": self._last_mac,
                "raw_rssi": self._filter.last_raw,
                "smoothed_rssi": round(self._filter.smoothed, 2) if self._filter.smoothed is not None else None,
                "estimated_feet": self._filter.estimate_feet(),
                "tx_power": self._last_tx_power,
                "unlock_rssi": self.config.unlock_rssi,
                "lock_rssi": self.config.lock_rssi,
                "last_seen": self._last_seen_wall,
                "last_gatt_auth": self._last_auth_status,
                "device_id": self._auth.device_id_hex if self._auth else None,
            }
            tmp = self.status_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.status_path)
        except Exception as exc:
            log.debug("Could not write status file: %s", exc)

    def run(self) -> None:
        import dbus
        import dbus.mainloop.glib
        from gi.repository import GLib

        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        bus = dbus.SystemBus()

        self._session = (
            DryRunSessionController()
            if self.dry_run
            else SessionController(self.config.target_user, system_bus=bus)
        )
        self._session.subscribe_sleep(self._on_prepare_for_sleep)

        # Note: Do not set BlueZ UUIDs discovery filter here because BlueZ drops
        # 16-bit ServiceData updates for already-bonded dual-mode Android devices.
        # Filtering on SERVICE_UUID_STR in _matches_advertisement is O(1) and reliable.
        self._scanner = BlueZScanner(
            adapter=self.config.adapter,
            filter_uuid=None,
            on_advertisement=self._handle_advertisement,
            system_bus=bus,
        )

        self._loop = GLib.MainLoop()

        def handle_stop(signum, _frame):
            log.info("Received signal %s, shutting down cleanly...", signum)
            if self._loop and self._loop.is_running():
                GLib.idle_add(self._loop.quit)

        signal.signal(signal.SIGINT, handle_stop)
        signal.signal(signal.SIGTERM, handle_stop)

        self._scanner.start()
        GLib.timeout_add(500, self._on_tick)
        self._write_status()

        log.info(
            "Proximity Lock daemon running (mode=%s, unlock>=%.1f dBm, lock<=%.1f dBm, gatt_auth=%s, dry_run=%s)",
            self.config.mode,
            self.config.unlock_rssi,
            self.config.lock_rssi,
            self.config.require_gatt_auth_on_unlock,
            self.dry_run,
        )
        try:
            self._loop.run()
        finally:
            if self._scanner:
                self._scanner.stop()
            log.info("Proximity Lock daemon stopped.")
