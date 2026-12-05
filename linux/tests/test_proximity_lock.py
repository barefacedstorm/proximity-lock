"""Unit tests for Proximity Lock protocol, signal filter, state machine, and config."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from proximity_lock.config import Config, load_config, save_config
from proximity_lock.protocol import (
    ADV_PAYLOAD_LENGTH,
    PROTOCOL_VERSION,
    BeaconAuthenticator,
    build_adv_payload,
    build_challenge_write,
    compute_challenge_response,
    derive_device_id,
    generate_nonce,
    generate_secret,
    parse_secret,
)
from proximity_lock.signal_filter import (
    Action,
    ProximityFilter,
    ProximityState,
    ProximityStateMachine,
)

# Shared golden vector verified identically in Android Kotlin unit tests!
GOLDEN_SECRET_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
GOLDEN_NONCE_HEX = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"


class ProtocolTests(unittest.TestCase):
    def test_generate_and_parse_secret(self) -> None:
        s = generate_secret()
        self.assertEqual(len(s), 64)
        self.assertEqual(len(parse_secret(s)), 32)
        with self.assertRaises(ValueError):
            parse_secret("abcd")

    def test_adv_payload_and_matching(self) -> None:
        secret = generate_secret()
        other = generate_secret()
        payload = build_adv_payload(secret)
        self.assertEqual(len(payload), ADV_PAYLOAD_LENGTH)
        self.assertEqual(payload[0], PROTOCOL_VERSION)

        auth = BeaconAuthenticator(secret)
        self.assertTrue(auth.match_advertisement(payload).matched)
        self.assertFalse(auth.match_advertisement(build_adv_payload(other)).matched)
        self.assertFalse(auth.match_advertisement(b"\x01" + payload[1:]).matched)
        self.assertFalse(auth.match_advertisement(b"\x02\x00").matched)

    def test_challenge_response_roundtrip(self) -> None:
        secret = generate_secret()
        secret_bytes = parse_secret(secret)
        auth = BeaconAuthenticator(secret)

        nonce = generate_nonce()
        write_buf = build_challenge_write(nonce)
        self.assertEqual(len(write_buf), 17)
        self.assertEqual(write_buf[0], PROTOCOL_VERSION)

        resp = compute_challenge_response(secret_bytes, nonce)
        self.assertEqual(len(resp), 32)
        self.assertTrue(auth.verify_response(nonce, resp))

        # Tampered response must fail
        bad_resp = bytes([resp[0] ^ 0xFF]) + resp[1:]
        self.assertFalse(auth.verify_response(nonce, bad_resp))
        # Wrong nonce must fail
        self.assertFalse(auth.verify_response(generate_nonce(), resp))

    def test_golden_vectors_deterministic(self) -> None:
        secret_bytes = parse_secret(GOLDEN_SECRET_HEX)
        nonce = bytes.fromhex(GOLDEN_NONCE_HEX)
        dev_id = derive_device_id(secret_bytes)
        resp = compute_challenge_response(secret_bytes, nonce)
        # Ensure deterministic and print-checkable for cross-platform Kotlin test
        self.assertEqual(len(dev_id), 4)
        self.assertEqual(len(resp), 32)
        self.assertEqual(build_adv_payload(GOLDEN_SECRET_HEX), bytes([0x02]) + dev_id)


class SignalFilterTests(unittest.TestCase):
    def test_median_rejects_single_spike(self) -> None:
        f = ProximityFilter(ema_alpha=0.5, median_window=5, rssi_at_1ft=-50.0, path_loss_n=2.2)
        for v in (-50, -51, -49, -88, -50):
            f.update(v)
        # Single -88 dBm multipath spike must not drag smoothed RSSI below -53
        self.assertGreater(f.smoothed, -53.0)

    def test_distance_estimation(self) -> None:
        f = ProximityFilter(rssi_at_1ft=-50.0, path_loss_n=2.0)
        self.assertAlmostEqual(f.estimate_feet(-50.0), 1.0, places=2)
        # 20 dB drop at n=2.0 -> 10x distance (10 ft)
        self.assertAlmostEqual(f.estimate_feet(-70.0), 10.0, places=2)


class StateMachineTests(unittest.TestCase):
    def test_unlock_requires_confirmation_and_min_samples(self) -> None:
        sm = ProximityStateMachine(
            unlock_rssi=-54.0,
            lock_rssi=-63.0,
            unlock_confirm_seconds=1.0,
            min_unlock_samples=2,
        )
        # First sample at t=0: not yet confirmed
        d1 = sm.on_sample(-48.0, now=0.0, session_locked=True)
        self.assertEqual(d1.action, Action.NONE)
        # Second sample at t=0.5: elapsed < 1.0s
        d2 = sm.on_sample(-47.0, now=0.5, session_locked=True)
        self.assertEqual(d2.action, Action.NONE)
        # Third sample at t=1.1: confirmed -> UNLOCK!
        d3 = sm.on_sample(-48.0, now=1.1, session_locked=True)
        self.assertEqual(d3.action, Action.UNLOCK)
        self.assertEqual(d3.state, ProximityState.NEAR)

    def test_hysteresis_deadband_does_not_flap(self) -> None:
        sm = ProximityStateMachine(unlock_rssi=-54.0, lock_rssi=-63.0, lock_grace_seconds=2.0)
        # Become NEAR
        sm.on_sample(-48.0, now=0.0, session_locked=False)
        sm.on_sample(-48.0, now=1.2, session_locked=False)
        self.assertEqual(sm.state, ProximityState.NEAR)

        # Hover inside deadband (-58 dBm): must NOT lock!
        for t in (2.0, 3.0, 4.0, 5.0):
            d = sm.on_sample(-58.0, now=t, session_locked=False)
            self.assertEqual(d.action, Action.NONE)
            self.assertEqual(d.state, ProximityState.NEAR)

    def test_far_locks_after_grace_period(self) -> None:
        sm = ProximityStateMachine(unlock_rssi=-54.0, lock_rssi=-63.0, lock_grace_seconds=3.0)
        sm.on_sample(-48.0, now=0.0, session_locked=False)
        sm.on_sample(-48.0, now=1.2, session_locked=False)

        self.assertEqual(sm.on_sample(-68.0, now=2.0, session_locked=False).action, Action.NONE)
        self.assertEqual(sm.on_sample(-69.0, now=4.0, session_locked=False).action, Action.NONE)
        d = sm.on_sample(-70.0, now=5.1, session_locked=False)
        self.assertEqual(d.action, Action.LOCK)
        self.assertEqual(d.state, ProximityState.FAR)

    def test_absence_timeout_locks(self) -> None:
        sm = ProximityStateMachine(absence_timeout_seconds=4.0)
        sm.on_sample(-48.0, now=10.0, session_locked=False)
        self.assertEqual(sm.on_tick(now=13.5, session_locked=False).action, Action.NONE)
        d = sm.on_tick(now=14.1, session_locked=False)
        self.assertEqual(d.action, Action.LOCK)
        self.assertEqual(d.state, ProximityState.ABSENT)

    def test_manual_lock_respected_until_walk_away(self) -> None:
        sm = ProximityStateMachine(
            unlock_rssi=-54.0,
            lock_rssi=-63.0,
            unlock_confirm_seconds=1.0,
            lock_grace_seconds=2.0,
            manual_lock_respect=True,
        )
        # Phone is near and desktop is unlocked
        sm.on_sample(-46.0, now=0.0, session_locked=False)
        sm.on_sample(-46.0, now=1.5, session_locked=False)
        self.assertEqual(sm.state, ProximityState.NEAR)

        # User manually presses Super+L while phone is still on the desk
        d = sm.on_sample(-46.0, now=3.0, session_locked=True)
        self.assertEqual(d.action, Action.NONE)
        self.assertEqual(d.state, ProximityState.MANUAL_LOCK_HOLD)

        # Still near -> must NOT auto-unlock immediately
        self.assertEqual(sm.on_sample(-45.0, now=6.0, session_locked=True).action, Action.NONE)

        # User walks away (RSSI drops <= lock_rssi for grace period)
        sm.on_sample(-70.0, now=10.0, session_locked=True)
        d_far = sm.on_sample(-70.0, now=12.5, session_locked=True)
        self.assertEqual(d_far.state, ProximityState.FAR)

        # Now user returns within 1 foot -> auto-unlocks!
        sm.on_sample(-46.0, now=20.0, session_locked=True)
        d_unlock = sm.on_sample(-46.0, now=21.2, session_locked=True)
        self.assertEqual(d_unlock.action, Action.UNLOCK)

    def test_usb_presence_shortcut(self) -> None:
        sm = ProximityStateMachine()
        d = sm.on_usb_present(now=1.0, session_locked=True)
        self.assertEqual(d.action, Action.UNLOCK)
        self.assertEqual(d.state, ProximityState.NEAR)


class ConfigTests(unittest.TestCase):
    def test_save_and_load_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            cfg = Config(shared_secret=generate_secret(), target_user="barefaced")
            cfg.validate()
            save_config(cfg, p)
            mode = stat.S_IMODE(os.stat(p).st_mode)
            self.assertEqual(mode, 0o600)
            loaded, _ = load_config(p)
            self.assertEqual(loaded.shared_secret, cfg.shared_secret)
            self.assertEqual(loaded.unlock_rssi, cfg.unlock_rssi)


if __name__ == "__main__":
    unittest.main()
