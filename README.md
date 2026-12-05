# Proximity Lock (Linux COSMIC + Android)

https://github.com/user-attachments/assets/c75bcc36-e71f-4c17-a896-b9f2546a9760

An ultra-low-battery BLE proximity lock that automatically locks your Linux desktop when you walk away with your Android phone and unlocks it automatically when you return to your desk.

## Built & Tested Hardware

| Component | Details |
|---|---|
| **Laptop** | Lenovo Legion 5 15IRX10 (`83LY`), Intel Core i7-14700HX (`x86_64`) |
| **Bluetooth Controller** | MediaTek / Foxconn Wireless_Device (`0489:e111`), BlueZ `5.72` |
| **OS & Kernel** | Pop!_OS 24.04 LTS, Linux `7.2.15-76070215-generic` |
| **Desktop Environment** | COSMIC Desktop (Wayland, `cosmic-comp` 0.1, `cosmic-greeter` 1.12.0) |
| **Phone** | Motorola Moto G Power (2025) (`vegas`), Android 15 (API 35) |

Should work on any Linux desktop using `systemd-logind` + BlueZ 5 and any Android 8.0+ (API 26+) phone with BLE advertising support.

## Battery & Signal Design

1. **Hardware-Offloaded BLE Advertising on Android (`< 1%` battery/day):**
   - **Zero WakeLocks, zero periodic CPU wake timers.** Android's Bluetooth controller broadcasts a static 5-byte Service Data beacon (`0xF7B0`, derived via SHA-256 from a 256-bit shared secret) autonomously while the phone CPU sleeps in deep Doze.
   - Includes `Ultra-Saver (~1 Hz)`, `Balanced (~4 Hz, default)`, and `Fast (~10 Hz)` profiles plus a **Laptop Lock** Quick Settings tile and auto-start on boot.
2. **Fast, Reliable Lock & Unlock:**
   - **Median + EMA Filter & Hysteresis:** 3-sample median + 0.65 EMA filter with hysteresis (`unlock >= -68 dBm`, `lock <= -74 dBm`) so holding the phone in your hand at the desk doesn't false-lock, while walking away locks in ~2s.
   - **Stationary BlueZ Refresh:** Automatically refreshes BlueZ LE discovery every 4s during quiet periods so a motionless phone on the desk never hits absence timeout.
   - **Suspend-Aware:** Hooks `systemd-logind`'s `PrepareForSleep` signal to pause BLE scanning on suspend and resume cleanly on wake.
   - **USB Presence Shortcut:** When the phone is plugged directly into USB, treats it as present with zero BLE overhead.
   - **Manual Lock Respect:** Locking manually (`Super+L`) holds until you walk away and return.
   - **Optional GATT HMAC-SHA256 Mode:** `require_gatt_auth_on_unlock: true` enables an isolated-subprocess on-demand BLE GATT `HMAC-SHA256` challenge-response (with automatic 0 ms bonded-IRK fast-path for paired phones).

## Project Layout

```
proximity-lock/
├── linux/
│   ├── proximity_lock/
│   │   ├── protocol.py       # PROXLOCK-CR-v2 crypto & wire format
│   │   ├── config.py         # Config schema, validation, 0600 saving
│   │   ├── signal_filter.py  # Median+EMA filter, feet estimator, hysteresis state machine
│   │   ├── ble_scanner.py    # BlueZ D-Bus LE scanner with stationary refresh
│   │   ├── gatt_auth.py      # Isolated-subprocess BLE GATT HMAC challenge-response
│   │   ├── session.py        # systemd-logind lock/unlock, sleep hook, USB shortcut
│   │   ├── daemon.py         # Event-driven GLib daemon + live status JSON
│   │   └── cli.py            # `proximity-lock` CLI
│   └── tests/                # Python unit tests + cross-platform golden vectors
├── android/                  # Kotlin Android app (ProximityKey, minSdk 26 / targetSdk 35)
├── systemd/
│   └── proximity-lock.service
└── scripts/
    ├── build-apk.sh          # Run Kotlin unit tests + build APK
    ├── install.sh            # Install root systemd service & /etc/proximity-lock/config.json
    └── test-all.sh           # Run both Python and Kotlin test suites
```

## Quick Start

### Prerequisites
- **Linux:** Python 3.10+, `python3-dbus`, `python3-gi`, BlueZ (`bluetoothd`), `systemd-logind`, and `adb` (for USB provisioning).
- **Android build (optional if using prebuilt APK):** JDK 17 + Android SDK (API 35).

### 1. Build the Android companion app
```bash
./scripts/build-apk.sh
```

### 2. Provision your phone over USB (with USB Debugging enabled)
```bash
PYTHONPATH=./linux python3 -m proximity_lock.cli init
PYTHONPATH=./linux python3 -m proximity_lock.cli provision
```
This installs `ProximityKey`, grants BLE/notification permissions, whitelists it from Doze, injects the 256-bit shared secret (protected by `android.permission.DUMP`), and starts the hardware-offloaded beacon.

### 3. Calibrate for your desk
```bash
PYTHONPATH=./linux python3 -m proximity_lock.cli calibrate
```

### 4. Install & enable the systemd service
```bash
./scripts/install.sh
```
This installs `/usr/local/bin/proximity-lock`, copies your config to `/etc/proximity-lock/config.json` (`0600`, root-only), and enables `proximity-lock.service` across reboots.

## Everyday Commands

| Command | Description |
|---|---|
| `proximity-lock status` | Show live RSSI, estimated distance, lock state, and beacon freshness |
| `proximity-lock monitor` | Stream real-time RSSI and distance readings in the terminal |
| `proximity-lock calibrate` | Re-calibrate 1-foot / 3-foot RSSI thresholds |
| `proximity-lock provision` | Re-install APK or re-sync shared secret over USB ADB |
| `journalctl -u proximity-lock -f` | Follow live daemon logs |

## License

MIT — see [LICENSE](LICENSE).
