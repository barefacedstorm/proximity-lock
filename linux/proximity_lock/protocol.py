"""Ultra-low-battery cryptographic BLE protocol (PROXLOCK-CR-v2).

Design:
1. Hardware-offloaded BLE advertising on the Moto G (zero CPU wakeups, no wake locks):
   - 16-bit Service UUID: 0xF7B0 (0000f7b0-0000-1000-8000-00805f9b34fb)
   - Service Data (5 bytes):
       Byte 0    : Protocol version (0x02)
       Bytes 1..4: Device ID = SHA-256(b"PROXLOCK-ID:" + secret_bytes)[:4]
   Because this payload is static, Android's Bluetooth controller broadcasts it
   autonomously in hardware while the phone's main CPU sleeps in deep Doze.

2. On-demand BLE GATT Challenge-Response (only when unlocking the locked laptop):
   - Service UUID        : 0000f7b0-0000-1000-8000-00805f9b34fb
   - Characteristic UUID : f7b00001-7072-6f78-6c6f-636b00000001
   - Laptop writes: b"\\x02" + nonce_16bytes (17 bytes)
   - Phone computes: HMAC-SHA256(secret_bytes, b"PROXLOCK-CR-v2:" + nonce_16bytes) (32 bytes)
   - Laptop reads 32-byte response, verifies in constant time, disconnects immediately.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

SERVICE_UUID_16 = 0xF7B0
SERVICE_UUID_STR = "0000f7b0-0000-1000-8000-00805f9b34fb"
CHALLENGE_CHAR_UUID = "f7b00001-7072-6f78-6c6f-636b00000001"

PROTOCOL_VERSION = 0x02
DEVICE_ID_LENGTH = 4
ADV_PAYLOAD_LENGTH = 1 + DEVICE_ID_LENGTH  # 5 bytes
NONCE_LENGTH = 16
CHALLENGE_WRITE_LENGTH = 1 + NONCE_LENGTH  # 17 bytes
RESPONSE_LENGTH = 32

ID_DOMAIN_PREFIX = b"PROXLOCK-ID:"
CR_DOMAIN_PREFIX = b"PROXLOCK-CR-v2:"


def generate_secret() -> str:
    """Generate a cryptographically secure 256-bit shared secret as 64 lowercase hex chars."""
    return secrets.token_hex(32)


def parse_secret(secret_hex: str) -> bytes:
    """Validate and decode a hex-encoded 256-bit shared secret."""
    cleaned = secret_hex.strip().lower()
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"Shared secret must be 32 bytes (64 hex chars), got {len(raw)} bytes")
    return raw


def derive_device_id(secret_bytes: bytes) -> bytes:
    """Derive the 4-byte non-secret beacon identifier from the shared secret."""
    return hashlib.sha256(ID_DOMAIN_PREFIX + secret_bytes).digest()[:DEVICE_ID_LENGTH]


def build_adv_payload(secret_hex: str) -> bytes:
    """Build the 5-byte hardware-offloaded BLE Service Data payload."""
    secret_bytes = parse_secret(secret_hex)
    return bytes([PROTOCOL_VERSION]) + derive_device_id(secret_bytes)


def generate_nonce() -> bytes:
    """Generate a fresh 16-byte random challenge nonce."""
    return secrets.token_bytes(NONCE_LENGTH)


def build_challenge_write(nonce: bytes) -> bytes:
    """Build the 17-byte GATT write payload (version + 16-byte nonce)."""
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"Nonce must be {NONCE_LENGTH} bytes, got {len(nonce)}")
    return bytes([PROTOCOL_VERSION]) + nonce


def compute_challenge_response(secret_bytes: bytes, nonce: bytes) -> bytes:
    """Compute the 32-byte HMAC-SHA256 challenge response."""
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"Nonce must be {NONCE_LENGTH} bytes, got {len(nonce)}")
    return hmac.new(secret_bytes, CR_DOMAIN_PREFIX + nonce, hashlib.sha256).digest()


@dataclass(frozen=True)
class AdvMatchResult:
    matched: bool
    reason: str = ""


class BeaconAuthenticator:
    """Matches hardware-offloaded beacons and verifies GATT HMAC challenge-responses."""

    def __init__(self, secret_hex: str) -> None:
        self._secret = parse_secret(secret_hex)
        self._device_id = derive_device_id(self._secret)

    @property
    def device_id_hex(self) -> str:
        return self._device_id.hex().upper()

    @property
    def secret_fingerprint(self) -> str:
        return hashlib.sha256(self._secret).hexdigest()[:8].upper()

    def match_advertisement(self, payload: bytes) -> AdvMatchResult:
        if len(payload) != ADV_PAYLOAD_LENGTH:
            return AdvMatchResult(False, f"bad_length:{len(payload)}")
        if payload[0] != PROTOCOL_VERSION:
            return AdvMatchResult(False, f"bad_version:{payload[0]}")
        if not hmac.compare_digest(payload[1:], self._device_id):
            return AdvMatchResult(False, "device_id_mismatch")
        return AdvMatchResult(True, "ok")

    def verify_response(self, nonce: bytes, response: bytes) -> bool:
        if len(nonce) != NONCE_LENGTH or len(response) != RESPONSE_LENGTH:
            return False
        expected = compute_challenge_response(self._secret, nonce)
        return hmac.compare_digest(expected, response)
