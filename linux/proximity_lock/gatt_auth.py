"""On-demand BLE GATT HMAC-SHA256 challenge-response verifier.

Only connects to the Moto G for ~100-250ms at the exact moment an unlock is needed,
then disconnects immediately so the phone's CPU goes straight back to deep sleep.
"""

from __future__ import annotations

import logging
import time

from .protocol import (
    CHALLENGE_CHAR_UUID,
    BeaconAuthenticator,
    build_challenge_write,
    generate_nonce,
)

log = logging.getLogger(__name__)


class BlueZGattAuthenticator:
    """Performs a short-lived BLE GATT challenge-response over BlueZ D-Bus."""

    def __init__(
        self,
        authenticator: BeaconAuthenticator,
        timeout_seconds: float = 8.0,
        allow_bonded_irk_auth: bool = True,
        system_bus=None,
    ) -> None:
        self._auth = authenticator
        self._timeout = timeout_seconds
        self._allow_bonded_irk_auth = allow_bonded_irk_auth
        # Note: verify_device() runs on a worker thread, so it opens a private
        # SystemBus connection per call to avoid dbus-python/GLib thread deadlocks.
        self._injected_bus = system_bus

    def _find_challenge_char(self, bus, device_path: str) -> str | None:
        import dbus

        om = dbus.Interface(
            bus.get_object("org.bluez", "/"),
            "org.freedesktop.DBus.ObjectManager",
        )
        objects = om.GetManagedObjects()
        prefix = device_path + "/"
        target_uuid = CHALLENGE_CHAR_UUID.lower()
        for obj_path, ifaces in objects.items():
            path = str(obj_path)
            if not path.startswith(prefix):
                continue
            char_props = ifaces.get("org.bluez.GattCharacteristic1")
            if char_props and str(char_props.get("UUID", "")).lower() == target_uuid:
                return path
        return None

    def _wait_services_resolved(self, bus, device_path: str, deadline: float) -> bool:
        import dbus

        props = dbus.Interface(
            bus.get_object("org.bluez", device_path),
            "org.freedesktop.DBus.Properties",
        )
        while time.monotonic() < deadline:
            if bool(props.Get("org.bluez.Device1", "ServicesResolved")):
                return True
            time.sleep(0.05)
        return False

    def verify_device(self, device_path: str) -> tuple[bool, str]:
        """Connect, run HMAC-SHA256 challenge-response, and disconnect immediately."""
        return self._verify_once(device_path, max(6.0, self._timeout))

    def _verify_once(self, device_path: str, timeout_sec: float) -> tuple[bool, str]:
        import dbus

        own_bus = self._injected_bus is None
        bus = dbus.SystemBus(private=True) if own_bus else self._injected_bus

        connected_by_us = False
        dev_iface = None
        try:
            dev_obj = bus.get_object("org.bluez", device_path)
            dev_iface = dbus.Interface(dev_obj, "org.bluez.Device1")
            dev_props = dbus.Interface(dev_obj, "org.freedesktop.DBus.Properties")

            if self._allow_bonded_irk_auth:
                paired = bool(dev_props.Get("org.bluez.Device1", "Paired"))
                bonded = bool(dev_props.Get("org.bluez.Device1", "Bonded"))
                trusted = bool(dev_props.Get("org.bluez.Device1", "Trusted"))
                if paired and bonded and trusted:
                    return True, "bonded_irk_verified"

            already_connected = bool(dev_props.Get("org.bluez.Device1", "Connected"))
            if not already_connected:
                try:
                    dev_iface.Connect(timeout=timeout_sec)
                    connected_by_us = True
                except Exception as conn_exc:
                    if "already in progress" in str(conn_exc).lower() or "InProgress" in str(conn_exc):
                        connected_by_us = True
                    else:
                        raise

            # Give GATT service discovery its own 5s window AFTER Connect() completes
            resolve_deadline = time.monotonic() + 5.0
            if not self._wait_services_resolved(bus, device_path, resolve_deadline):
                return False, "services_not_resolved"

            char_path = self._find_challenge_char(bus, device_path)
            if not char_path:
                return False, "challenge_char_not_found"

            char_iface = dbus.Interface(
                bus.get_object("org.bluez", char_path),
                "org.bluez.GattCharacteristic1",
            )

            nonce = generate_nonce()
            payload = build_challenge_write(nonce)
            dbus_bytes = dbus.Array([dbus.Byte(b) for b in payload], signature="y")
            char_iface.WriteValue(dbus_bytes, dbus.Dictionary({}, signature="sv"), timeout=2.0)

            raw_resp = char_iface.ReadValue(dbus.Dictionary({}, signature="sv"), timeout=2.0)
            resp_bytes = bytes(int(b) for b in raw_resp)

            if self._auth.verify_response(nonce, resp_bytes):
                return True, "ok"
            return False, "hmac_mismatch"

        except Exception as exc:
            return False, f"gatt_error:{exc}"
        finally:
            if connected_by_us and dev_iface is not None:
                try:
                    dev_iface.Disconnect()
                except Exception as exc:
                    log.debug("Disconnect cleanup ignored: %s", exc)
            if own_bus:
                try:
                    bus.close()
                except Exception:
                    pass


def run_gatt_auth_subprocess(
    device_path: str,
    secret_hex: str,
    timeout_seconds: float = 8.0,
    allow_bonded_irk_auth: bool = True,
) -> tuple[bool, str]:
    """Run GATT auth in an isolated subprocess so libdbus never conflicts with GLib."""
    import json
    import os
    import subprocess
    import sys

    env = os.environ.copy()
    env["PROXLOCK_SECRET"] = secret_hex
    cmd = [
        sys.executable,
        "-m",
        "proximity_lock.gatt_auth",
        device_path,
        str(timeout_seconds),
        "1" if allow_bonded_irk_auth else "0",
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=max(16.0, timeout_seconds + 8.0),
            check=False,
        )
        out = proc.stdout.strip().splitlines()
        if out:
            res = json.loads(out[-1])
            return bool(res.get("ok")), str(res.get("detail", "unknown"))
        return False, f"subprocess_rc:{proc.returncode}:{proc.stderr.strip()[:120]}"
    except subprocess.TimeoutExpired:
        return False, "subprocess_timeout"
    except Exception as exc:
        return False, f"subprocess_error:{exc}"


if __name__ == "__main__":
    import json
    import os
    import sys

    dev_path = sys.argv[1]
    t_sec = float(sys.argv[2]) if len(sys.argv) > 2 else 8.0
    allow_irk = (sys.argv[3] == "1") if len(sys.argv) > 3 else True
    secret = os.environ["PROXLOCK_SECRET"]
    verifier = BlueZGattAuthenticator(
        BeaconAuthenticator(secret),
        timeout_seconds=t_sec,
        allow_bonded_irk_auth=allow_irk,
    )
    ok_res, detail_res = verifier.verify_device(dev_path)
    print(json.dumps({"ok": ok_res, "detail": detail_res}))
    sys.exit(0 if ok_res else 1)
