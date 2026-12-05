"""systemd-logind session lock/unlock controller + USB presence helper."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)


def is_usb_device_present(serial: str) -> bool:
    """Check sysfs for a directly connected USB device with the given serial number."""
    if not serial:
        return False
    usb_root = Path("/sys/bus/usb/devices")
    if not usb_root.exists():
        return False
    target = serial.strip()
    for serial_file in usb_root.glob("*/serial"):
        try:
            if serial_file.read_text(encoding="utf-8", errors="ignore").strip() == target:
                return True
        except OSError:
            continue
    return False


class SessionController:
    """Controls lock/unlock of the target user's active graphical session via logind D-Bus."""

    def __init__(self, target_user: str, system_bus=None) -> None:
        import dbus

        self.target_user = target_user
        self._bus = system_bus or dbus.SystemBus()
        self._manager = dbus.Interface(
            self._bus.get_object("org.freedesktop.login1", "/org/freedesktop/login1"),
            "org.freedesktop.login1.Manager",
        )
        # COSMIC's cosmic-greeter responds to logind Lock/Unlock signals but does not
        # always update logind's LockedHint property, so we track lock state via signals
        # and our own Lock/Unlock calls as well.
        self._tracked_locked: bool = False
        self._last_hint: bool = False
        self._subscribe_session_signals()

    def _subscribe_session_signals(self) -> None:
        self._bus.add_signal_receiver(
            self._on_lock_signal,
            dbus_interface="org.freedesktop.login1.Session",
            signal_name="Lock",
            path_keyword="path",
        )
        self._bus.add_signal_receiver(
            self._on_unlock_signal,
            dbus_interface="org.freedesktop.login1.Session",
            signal_name="Unlock",
            path_keyword="path",
        )

    def _is_target_session_path(self, path: str | None) -> bool:
        if not path:
            return False
        found = self.find_active_session()
        return bool(found and str(path) == found[1])

    def _on_lock_signal(self, path=None) -> None:
        if self._is_target_session_path(path):
            log.debug("Observed logind Lock signal on %s", path)
            self._tracked_locked = True

    def _on_unlock_signal(self, path=None) -> None:
        if self._is_target_session_path(path):
            log.debug("Observed logind Unlock signal on %s", path)
            self._tracked_locked = False

    def find_active_session(self) -> tuple[str, str] | None:
        """Return (session_id, object_path) for the active graphical session of target_user."""
        import dbus

        sessions = self._manager.ListSessions()
        fallback: tuple[str, str] | None = None

        for sess_id, _uid, user_name, seat, obj_path in sessions:
            if str(user_name) != self.target_user:
                continue
            try:
                props = dbus.Interface(
                    self._bus.get_object("org.freedesktop.login1", obj_path),
                    "org.freedesktop.DBus.Properties",
                )
                sess_class = str(props.Get("org.freedesktop.login1.Session", "Class"))
                sess_type = str(props.Get("org.freedesktop.login1.Session", "Type"))
                active = bool(props.Get("org.freedesktop.login1.Session", "Active"))
                if sess_class != "user":
                    continue
                if sess_type in ("wayland", "x11"):
                    if active:
                        return str(sess_id), str(obj_path)
                    fallback = (str(sess_id), str(obj_path))
            except Exception as exc:
                log.debug("Skipping session %s: %s", sess_id, exc)
        return fallback

    def is_locked(self) -> bool:
        import dbus

        found = self.find_active_session()
        if not found:
            return self._tracked_locked
        _, obj_path = found
        props = dbus.Interface(
            self._bus.get_object("org.freedesktop.login1", obj_path),
            "org.freedesktop.DBus.Properties",
        )
        hint = bool(props.Get("org.freedesktop.login1.Session", "LockedHint"))
        if self._last_hint and not hint:
            # Desktop explicitly cleared LockedHint (manual unlock)
            self._tracked_locked = False
        self._last_hint = hint
        return hint or self._tracked_locked

    def lock(self) -> bool:
        found = self.find_active_session()
        if not found:
            log.warning("No active graphical session found for user %s to lock", self.target_user)
            return False
        sess_id, _ = found
        try:
            self._manager.LockSession(sess_id)
            self._tracked_locked = True
            log.info("Locked session %s for user %s", sess_id, self.target_user)
            return True
        except Exception as exc:
            log.error("Failed to lock session %s: %s", sess_id, exc)
            return False

    def unlock(self) -> bool:
        found = self.find_active_session()
        if not found:
            log.warning("No active graphical session found for user %s to unlock", self.target_user)
            return False
        sess_id, _ = found
        try:
            self._manager.UnlockSession(sess_id)
            self._tracked_locked = False
            log.info("Unlocked session %s for user %s", sess_id, self.target_user)
            return True
        except Exception as exc:
            log.error("Failed to unlock session %s: %s", sess_id, exc)
            return False

    def subscribe_sleep(self, callback: Callable[[bool], None]) -> None:
        """Subscribe to PrepareForSleep(starting: bool) so BLE scanning pauses during suspend."""
        self._bus.add_signal_receiver(
            lambda starting: callback(bool(starting)),
            dbus_interface="org.freedesktop.login1.Manager",
            signal_name="PrepareForSleep",
            path="/org/freedesktop/login1",
        )


class DryRunSessionController:
    """Simulated session controller for testing/monitoring without locking the desktop."""

    def __init__(self, initial_locked: bool = False) -> None:
        self._locked = initial_locked

    def is_locked(self) -> bool:
        return self._locked

    def lock(self) -> bool:
        self._locked = True
        log.info("[DRY-RUN] Would LOCK session")
        return True

    def unlock(self) -> bool:
        self._locked = False
        log.info("[DRY-RUN] Would UNLOCK session")
        return True

    def subscribe_sleep(self, callback: Callable[[bool], None]) -> None:
        pass
