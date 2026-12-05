"""Configuration loading, saving, and defaults for Proximity Lock."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from .protocol import generate_secret

SYSTEM_CONFIG_PATH = Path("/etc/proximity-lock/config.json")
USER_CONFIG_PATH = Path.home() / ".config" / "proximity-lock" / "config.json"


@dataclass
class Config:
    # Operation mode:
    #   "beacon" (recommended: Moto G hardware-offloaded BLE + GATT HMAC challenge-response)
    #   "mac"    (fallback: track a specific BLE MAC address by RSSI)
    mode: str = "beacon"
    # 64-char hex 256-bit shared secret for "beacon" mode
    shared_secret: str = ""
    # Fallback BLE MAC address (only used when mode == "mac")
    mac_address: str = ""
    # Target Linux user whose graphical session will be locked/unlocked
    target_user: str = ""
    # BlueZ adapter name (e.g. "hci0")
    adapter: str = "hci0"

    # Proximity thresholds (dBm) tuned for desk use (flat on desk or held in hand).
    # Run `proximity-lock calibrate` to re-measure for your laptop + phone.
    unlock_rssi: float = -68.0
    lock_rssi: float = -74.0
    # Reference RSSI at 1 foot (0.3048 m) and path-loss exponent for distance readout
    rssi_at_1ft: float = -59.0
    path_loss_n: float = 2.2

    # Signal smoothing (snappy 3-sample median + 0.65 EMA)
    ema_alpha: float = 0.65
    median_window: int = 3

    # Timing / hysteresis (seconds)
    unlock_confirm_seconds: float = 0.0
    min_unlock_samples: int = 1
    lock_grace_seconds: float = 2.0
    # Walking away locks in ~2s via lock_rssi; absence_timeout is only the fallback
    # for sudden radio disappearance and safely spans MediaTek duplicate-filter cycles
    # and Android's 15-min RPA MAC rotation.
    absence_timeout_seconds: float = 45.0

    # On-demand GATT challenge-response settings (disabled by default for instant,
    # zero-flake connectionless unlock on MediaTek BLE + Android 15 RPA).
    require_gatt_auth_on_unlock: bool = False
    # If the phone is already Bluetooth-bonded (Paired+Bonded+Trusted), BlueZ resolves
    # its BLE RPA using the 128-bit IRK in kernel space — zero GATT connection & zero
    # phone CPU wakeup, and avoids dual-mode Classic BT audio conflicts.
    allow_bonded_irk_auth: bool = True
    gatt_timeout_seconds: float = 8.0
    gatt_retry_cooldown_seconds: float = 3.0

    # Battery & UX options
    manual_lock_respect: bool = True
    # If the Moto G is plugged into USB directly, treat it as present (0 ft) with zero BLE overhead
    usb_presence_shortcut: bool = True
    # Expected phone USB serial (populated automatically by `proximity-lock provision`)
    moto_usb_serial: str = ""

    def validate(self) -> None:
        if self.mode not in ("beacon", "mac"):
            raise ValueError(f"Invalid mode: {self.mode!r} (must be 'beacon' or 'mac')")
        if self.mode == "beacon" and len(self.shared_secret.strip()) != 64:
            raise ValueError("beacon mode requires a 64-character hex shared_secret")
        if self.mode == "mac" and not self.mac_address.strip():
            raise ValueError("mac mode requires mac_address")
        if self.lock_rssi >= self.unlock_rssi:
            raise ValueError(
                f"lock_rssi ({self.lock_rssi}) must be strictly lower than unlock_rssi ({self.unlock_rssi})"
            )
        if not (0.05 <= self.ema_alpha <= 1.0):
            raise ValueError(f"ema_alpha must be in [0.05, 1.0], got {self.ema_alpha}")
        if self.median_window < 1:
            raise ValueError("median_window must be >= 1")


def resolve_config_path(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    try:
        if SYSTEM_CONFIG_PATH.exists() and os.access(SYSTEM_CONFIG_PATH, os.R_OK):
            return SYSTEM_CONFIG_PATH
    except PermissionError:
        pass
    return USER_CONFIG_PATH


def load_config(path: str | Path | None = None) -> tuple[Config, Path]:
    cfg_path = resolve_config_path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(
            f"Config not found at {cfg_path}. Run 'proximity-lock init' first."
        )
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    valid_fields = {f for f in Config.__dataclass_fields__}
    filtered = {k: v for k, v in data.items() if k in valid_fields}
    cfg = Config(**filtered)
    return cfg, cfg_path


def save_config(cfg: Config, path: str | Path) -> Path:
    cfg_path = Path(path).expanduser()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cfg_path.with_suffix(".json.tmp")
    content = json.dumps(asdict(cfg), indent=2) + "\n"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp_path, cfg_path)
    return cfg_path


def create_default_config(target_user: str | None = None) -> Config:
    import getpass

    user = target_user or os.environ.get("SUDO_USER") or os.environ.get("USER") or getpass.getuser()
    return Config(
        shared_secret=generate_secret(),
        target_user=user,
    )
