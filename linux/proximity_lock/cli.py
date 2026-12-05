"""Command-line interface for Proximity Lock."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .config import (
    SYSTEM_CONFIG_PATH,
    USER_CONFIG_PATH,
    create_default_config,
    load_config,
    resolve_config_path,
    save_config,
)
from .daemon import ProximityDaemon, default_status_path
from .protocol import SERVICE_UUID_STR, BeaconAuthenticator
from .signal_filter import ProximityFilter

ANDROID_PKG = "com.proximitylock.key"
PROVISION_ACTION = "com.proximitylock.key.ACTION_PROVISION"
DEFAULT_APK_PATH = (
    Path(__file__).resolve().parents[2]
    / "android"
    / "app"
    / "build"
    / "outputs"
    / "apk"
    / "debug"
    / "app-debug.apk"
)


def _find_adb() -> str | None:
    found = shutil.which("adb")
    if found:
        return found
    candidate = Path.home() / "Android" / "Sdk" / "platform-tools" / "adb"
    if candidate.exists():
        return str(candidate)
    return None


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.config).expanduser() if args.config else USER_CONFIG_PATH
    if target.exists() and not args.force:
        print(f"Config already exists at {target}. Use --force to overwrite.")
        return 1
    cfg = create_default_config(target_user=args.user)
    if args.serial:
        cfg.moto_usb_serial = args.serial
    save_config(cfg, target)
    auth = BeaconAuthenticator(cfg.shared_secret)
    print(f"Created config at {target}")
    print(f"  Target user : {cfg.target_user}")
    print(f"  Device ID   : {auth.device_id_hex}")
    print(f"  Key FP      : {auth.secret_fingerprint}")
    print(f"  Thresholds  : unlock >= {cfg.unlock_rssi} dBm, lock <= {cfg.lock_rssi} dBm")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    logging.info("Loaded config from %s", cfg_path)
    daemon = ProximityDaemon(cfg, dry_run=args.dry_run)
    daemon.run()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    paths = [
        Path("/run/proximity-lock/status.json"),
        default_status_path(),
    ]
    status_file = next((p for p in paths if p.exists()), None)
    if not status_file:
        print("Proximity Lock daemon status: NOT RUNNING (no status file found)")
        return 1

    data = json.loads(status_file.read_text(encoding="utf-8"))
    age = time.time() - float(data.get("timestamp", 0))
    last_seen = data.get("last_seen")
    seen_str = f"{time.time() - last_seen:.1f}s ago" if last_seen else "never"

    print(f"Status file    : {status_file} (updated {age:.1f}s ago)")
    print(f"Mode           : {data.get('mode')} (dry_run={data.get('dry_run')})")
    print(f"Proximity state: {data.get('state')}")
    print(f"Session locked : {data.get('session_locked')}")
    print(f"USB connected  : {data.get('usb_connected')}")
    print(f"Last MAC       : {data.get('last_mac')}")
    print(f"RSSI (raw/ema) : {data.get('raw_rssi')} / {data.get('smoothed_rssi')} dBm")
    print(f"Est. distance  : {data.get('estimated_feet')} ft")
    print(f"Thresholds     : unlock >= {data.get('unlock_rssi')} dBm | lock <= {data.get('lock_rssi')} dBm")
    print(f"Last beacon    : {seen_str}")
    print(f"Last GATT auth : {data.get('last_gatt_auth')}")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    import dbus
    import dbus.mainloop.glib
    from gi.repository import GLib

    from .ble_scanner import BleAdvertisement, BlueZScanner

    cfg, cfg_path = load_config(args.config)
    cfg.validate()
    auth = BeaconAuthenticator(cfg.shared_secret) if cfg.mode == "beacon" else None
    filt = ProximityFilter(
        ema_alpha=cfg.ema_alpha,
        median_window=cfg.median_window,
        rssi_at_1ft=cfg.rssi_at_1ft,
        path_loss_n=cfg.path_loss_n,
    )

    print(f"Monitoring Moto G proximity (config: {cfg_path}, Ctrl+C to stop)...")
    if auth:
        print(f"Expected Device ID: {auth.device_id_hex} (key fp: {auth.secret_fingerprint})")
    print(f"Unlock >= {cfg.unlock_rssi:.1f} dBm | Lock <= {cfg.lock_rssi:.1f} dBm\n")

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    loop = GLib.MainLoop()

    def on_adv(adv: BleAdvertisement) -> None:
        if cfg.mode == "mac":
            if adv.mac.upper() != cfg.mac_address.strip().upper():
                return
        else:
            payload = adv.service_data.get(SERVICE_UUID_STR)
            if not payload or not auth or not auth.match_advertisement(payload).matched:
                return
        ema = filt.update(adv.rssi)
        feet = filt.estimate_feet()
        zone = "NEAR (<=1ft)" if ema >= cfg.unlock_rssi else ("FAR" if ema <= cfg.lock_rssi else "HYSTERESIS")
        print(
            f"[{time.strftime('%H:%M:%S')}] mac={adv.mac} raw={adv.rssi:4d} dBm "
            f"ema={ema:6.1f} dBm  ~{feet:4.2f} ft  [{zone}]",
            flush=True,
        )

    scanner = BlueZScanner(
        adapter=cfg.adapter,
        filter_uuid=None,
        on_advertisement=on_adv,
    )
    scanner.start()
    try:
        loop.run()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        scanner.stop()
    return 0


def _collect_rssi_samples(cfg, duration_sec: float = 8.0) -> list[int]:
    import dbus
    import dbus.mainloop.glib
    from gi.repository import GLib

    from .ble_scanner import BleAdvertisement, BlueZScanner

    auth = BeaconAuthenticator(cfg.shared_secret) if cfg.mode == "beacon" else None
    samples: list[int] = []

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    loop = GLib.MainLoop()

    def on_adv(adv: BleAdvertisement) -> None:
        if cfg.mode == "mac":
            if adv.mac.upper() != cfg.mac_address.strip().upper():
                return
        else:
            payload = adv.service_data.get(SERVICE_UUID_STR)
            if not payload or not auth or not auth.match_advertisement(payload).matched:
                return
        samples.append(adv.rssi)
        print(f"  sample #{len(samples)}: {adv.rssi} dBm", flush=True)

    scanner = BlueZScanner(
        adapter=cfg.adapter,
        filter_uuid=None,
        on_advertisement=on_adv,
    )
    scanner.start()
    GLib.timeout_add(int(duration_sec * 1000), loop.quit)
    try:
        loop.run()
    finally:
        scanner.stop()
    return samples


def cmd_calibrate(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    cfg.validate()
    dur = args.seconds

    print("=== Proximity Lock 1-Foot Calibration ===")
    print("Make sure ProximityKey is running on your Moto G.\n")

    input(f"Step 1/2: Hold your Moto G ~1 foot (30 cm) from the laptop, then press Enter...")
    print(f"Sampling for {dur:.0f}s...")
    near_samples = _collect_rssi_samples(cfg, duration_sec=dur)
    if len(near_samples) < 3:
        print(f"Only got {len(near_samples)} samples. Ensure Bluetooth is on and ProximityKey is active.")
        return 1

    near_med = statistics.median(near_samples)
    print(f"-> 1-foot median RSSI: {near_med:.1f} dBm (min={min(near_samples)}, max={max(near_samples)})\n")

    input(f"Step 2/2: Move your Moto G ~3 feet (1 m) away from the laptop, then press Enter...")
    print(f"Sampling for {dur:.0f}s...")
    far_samples = _collect_rssi_samples(cfg, duration_sec=dur)
    if len(far_samples) < 3:
        print(f"Only got {len(far_samples)} samples at 3 ft; using default 8 dBm hysteresis below 1-ft median.")
        unlock_rssi = round(near_med - 2.0, 1)
        lock_rssi = round(near_med - 10.0, 1)
    else:
        far_med = statistics.median(far_samples)
        print(f"-> 3-foot median RSSI: {far_med:.1f} dBm (min={min(far_samples)}, max={max(far_samples)})\n")
        gap = near_med - far_med
        if gap < 4.0:
            print("Warning: signal difference between 1 ft and 3 ft was small; using conservative 8 dBm hysteresis.")
            unlock_rssi = round(near_med - 2.0, 1)
            lock_rssi = round(near_med - 10.0, 1)
        else:
            unlock_rssi = round(near_med - max(2.0, gap * 0.25), 1)
            lock_rssi = round(far_med + max(1.0, gap * 0.20), 1)
            if lock_rssi >= unlock_rssi - 3.0:
                lock_rssi = round(unlock_rssi - 6.0, 1)

    cfg.rssi_at_1ft = round(near_med, 1)
    cfg.unlock_rssi = unlock_rssi
    cfg.lock_rssi = lock_rssi
    save_config(cfg, cfg_path)

    print(f"Saved calibrated thresholds to {cfg_path}:")
    print(f"  rssi_at_1ft = {cfg.rssi_at_1ft} dBm")
    print(f"  unlock_rssi = {cfg.unlock_rssi} dBm")
    print(f"  lock_rssi   = {cfg.lock_rssi} dBm")
    if cfg_path == USER_CONFIG_PATH and SYSTEM_CONFIG_PATH.exists():
        print(f"\nNote: System service uses {SYSTEM_CONFIG_PATH}. Copy updated config with:")
        print(f"  sudo cp {cfg_path} {SYSTEM_CONFIG_PATH} && sudo systemctl restart proximity-lock")
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    adb = _find_adb()
    if not adb:
        print("Error: adb not found in PATH or ~/Android/Sdk/platform-tools/adb")
        return 1

    cfg_path = resolve_config_path(args.config)
    if not cfg_path.exists():
        cfg = create_default_config()
        save_config(cfg, cfg_path)
        print(f"Generated new config with shared secret at {cfg_path}")
    else:
        cfg, cfg_path = load_config(cfg_path)

    apk_path = Path(args.apk).expanduser() if args.apk else DEFAULT_APK_PATH
    if not apk_path.exists():
        print(f"Error: APK not found at {apk_path}. Build it first with ./scripts/build-apk.sh")
        return 1

    # Check connected ADB devices
    res = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, check=False)
    lines = [ln for ln in res.stdout.splitlines()[1:] if ln.strip() and "device" in ln and "unauthorized" not in ln]
    if not lines:
        print("No authorized Android device detected over ADB.")
        print("Output of `adb devices -l`:")
        print(res.stdout.strip())
        print("\nPlease plug in the Moto G with a data cable and enable USB Debugging, then re-run:")
        print("  proximity-lock provision")
        return 1

    serial = args.serial
    if not serial:
        serial = lines[0].split()[0]
    print(f"Provisioning Moto G ({serial}) using {apk_path.name}...")

    def run_adb(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
        full = [adb, "-s", serial, *cmd]
        return subprocess.run(full, check=check, capture_output=True, text=True)

    # 1. Install APK
    inst = run_adb("install", "-r", str(apk_path), check=False)
    if inst.returncode != 0:
        print(f"ADB install failed:\n{inst.stdout}\n{inst.stderr}")
        return 1
    print("  [1/4] Installed ProximityKey APK")

    # 2. Grant runtime permissions (Android 12+ BLE + Android 13+ notifications)
    for perm in (
        "android.permission.BLUETOOTH_ADVERTISE",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.POST_NOTIFICATIONS",
    ):
        run_adb("shell", "pm", "grant", ANDROID_PKG, perm, check=False)
    print("  [2/4] Granted BLE & notification permissions")

    # 3. Allow unrestricted background battery (so Android doesn't kill the GATT server)
    run_adb("shell", "dumpsys", "deviceidle", "whitelist", f"+{ANDROID_PKG}", check=False)

    # 4. Provision the 256-bit shared secret and start the hardware-offloaded beacon
    run_adb(
        "shell",
        "am",
        "broadcast",
        "-a",
        PROVISION_ACTION,
        "-n",
        f"{ANDROID_PKG}/.ProvisionReceiver",
        "--es",
        "secret",
        cfg.shared_secret,
        "--ez",
        "autostart",
        "true",
    )
    print("  [3/4] Provisioned 256-bit shared secret & started low-power BLE beacon")

    # Save detected serial to config
    cfg.moto_usb_serial = serial
    save_config(cfg, cfg_path)
    auth = BeaconAuthenticator(cfg.shared_secret)
    print(f"  [4/4] Updated config ({cfg_path}) with USB serial {serial}")
    print(f"\nMoto G provisioned! Device ID: {auth.device_id_hex} | Key FP: {auth.secret_fingerprint}")
    print("Next step: run `proximity-lock calibrate` to tune the 1-foot threshold.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="proximity-lock",
        description="Ultra-low-battery 1-foot BLE proximity lock for Pop!_OS COSMIC + Moto G",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a new config with a fresh 256-bit shared secret")
    p_init.add_argument("--config", help="Path to write config.json")
    p_init.add_argument("--user", help="Target Linux username")
    p_init.add_argument("--serial", help="Moto G USB serial number")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config")
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run", help="Run the proximity lock daemon")
    p_run.add_argument("--config", help="Path to config.json")
    p_run.add_argument("--dry-run", action="store_true", help="Log lock/unlock decisions without locking")
    p_run.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="Show live daemon status and RSSI")
    p_status.set_defaults(func=cmd_status)

    p_mon = sub.add_parser("monitor", help="Stream live RSSI and 1-foot distance readings")
    p_mon.add_argument("--config", help="Path to config.json")
    p_mon.set_defaults(func=cmd_monitor)

    p_cal = sub.add_parser("calibrate", help="Interactive 1-foot / 3-foot RSSI calibration")
    p_cal.add_argument("--config", help="Path to config.json")
    p_cal.add_argument("--seconds", type=float, default=8.0, help="Sampling duration per step (default: 8s)")
    p_cal.set_defaults(func=cmd_calibrate)

    p_prov = sub.add_parser("provision", help="Install APK & sync 256-bit secret to Moto G via USB ADB")
    p_prov.add_argument("--config", help="Path to config.json")
    p_prov.add_argument("--apk", help="Path to ProximityKey APK")
    p_prov.add_argument("--serial", help="Specific ADB device serial")
    p_prov.set_defaults(func=cmd_provision)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
