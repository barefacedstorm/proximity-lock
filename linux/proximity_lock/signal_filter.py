"""RSSI signal filtering, distance estimation, and hysteresis lock/unlock state machine."""

from __future__ import annotations

import statistics
from collections import deque
from dataclasses import dataclass
from enum import Enum


class ProximityState(str, Enum):
    UNKNOWN = "unknown"
    NEAR = "near"
    FAR = "far"
    ABSENT = "absent"
    MANUAL_LOCK_HOLD = "manual_lock_hold"


class Action(str, Enum):
    NONE = "none"
    LOCK = "lock"
    UNLOCK = "unlock"


class ProximityFilter:
    """Sliding-window median pre-filter + Exponential Moving Average (EMA)."""

    def __init__(
        self,
        ema_alpha: float = 0.35,
        median_window: int = 5,
        rssi_at_1ft: float = -54.0,
        path_loss_n: float = 2.2,
    ) -> None:
        self.ema_alpha = ema_alpha
        self.median_window = max(1, median_window)
        self.rssi_at_1ft = rssi_at_1ft
        self.path_loss_n = max(1.0, path_loss_n)
        self._window: deque[float] = deque(maxlen=self.median_window)
        self._ema: float | None = None
        self._last_raw: float | None = None

    def reset(self) -> None:
        self._window.clear()
        self._ema = None
        self._last_raw = None

    def update(self, rssi: float) -> float:
        self._last_raw = float(rssi)
        self._window.append(self._last_raw)
        med = statistics.median(self._window)
        if self._ema is None:
            self._ema = med
        else:
            self._ema = self.ema_alpha * med + (1.0 - self.ema_alpha) * self._ema
        return self._ema

    @property
    def smoothed(self) -> float | None:
        return self._ema

    @property
    def last_raw(self) -> float | None:
        return self._last_raw

    def estimate_feet(self, rssi: float | None = None) -> float | None:
        val = self._ema if rssi is None else rssi
        if val is None:
            return None
        # Log-distance path-loss model anchored at 1.0 foot:
        #   RSSI(d_ft) = rssi_at_1ft - 10 * n * log10(d_ft)
        #   d_ft = 10 ** ((rssi_at_1ft - RSSI) / (10 * n))
        exponent = (self.rssi_at_1ft - val) / (10.0 * self.path_loss_n)
        exponent = max(-2.0, min(3.0, exponent))
        return round(10.0 ** exponent, 2)


@dataclass
class TickDecision:
    action: Action
    state: ProximityState
    reason: str = ""


class ProximityStateMachine:
    """Hysteresis state machine preventing lock/unlock flapping at the 1-foot boundary."""

    def __init__(
        self,
        unlock_rssi: float = -54.0,
        lock_rssi: float = -63.0,
        unlock_confirm_seconds: float = 1.0,
        min_unlock_samples: int = 2,
        lock_grace_seconds: float = 3.5,
        absence_timeout_seconds: float = 5.0,
        manual_lock_respect: bool = True,
    ) -> None:
        self.unlock_rssi = unlock_rssi
        self.lock_rssi = lock_rssi
        self.unlock_confirm_seconds = unlock_confirm_seconds
        self.min_unlock_samples = min_unlock_samples
        self.lock_grace_seconds = lock_grace_seconds
        self.absence_timeout_seconds = absence_timeout_seconds
        self.manual_lock_respect = manual_lock_respect

        self.state: ProximityState = ProximityState.UNKNOWN
        self.last_seen_ts: float | None = None
        self._near_since_ts: float | None = None
        self._near_samples: int = 0
        self._far_since_ts: float | None = None
        self._daemon_initiated_lock: bool = False
        self._last_known_locked: bool | None = None

    def _sync_manual_lock(self, session_locked: bool) -> None:
        """Detect if the user manually locked the laptop while the phone was already near."""
        if (
            self.manual_lock_respect
            and self._last_known_locked is False
            and session_locked is True
            and not self._daemon_initiated_lock
            and self.state == ProximityState.NEAR
        ):
            self.state = ProximityState.MANUAL_LOCK_HOLD
            self._near_since_ts = None
            self._near_samples = 0

        if not session_locked:
            self._daemon_initiated_lock = False
            if self.state == ProximityState.MANUAL_LOCK_HOLD:
                self.state = ProximityState.NEAR

        self._last_known_locked = session_locked

    def on_sample(
        self,
        smoothed_rssi: float,
        now: float,
        session_locked: bool,
    ) -> TickDecision:
        """Process a newly received & filtered RSSI sample."""
        self.last_seen_ts = now
        self._sync_manual_lock(session_locked)

        # In MANUAL_LOCK_HOLD, wait until the user walks away (RSSI <= lock_rssi) before
        # re-arming auto-unlock.
        if self.state == ProximityState.MANUAL_LOCK_HOLD:
            if smoothed_rssi <= self.lock_rssi:
                if self._far_since_ts is None:
                    self._far_since_ts = now
                elif now - self._far_since_ts >= self.lock_grace_seconds:
                    self.state = ProximityState.FAR
                    self._daemon_initiated_lock = True
                    return TickDecision(Action.NONE, self.state, "manual_hold_cleared_far")
            else:
                self._far_since_ts = None
            return TickDecision(Action.NONE, self.state, "manual_lock_hold")

        # Check NEAR zone (within ~1 foot)
        if smoothed_rssi >= self.unlock_rssi:
            self._far_since_ts = None
            if self._near_since_ts is None:
                self._near_since_ts = now
                self._near_samples = 1
            else:
                self._near_samples += 1

            elapsed = now - self._near_since_ts
            if elapsed >= self.unlock_confirm_seconds and self._near_samples >= self.min_unlock_samples:
                self.state = ProximityState.NEAR
                if session_locked:
                    return TickDecision(Action.UNLOCK, self.state, f"near_rssi:{smoothed_rssi:.1f}")
                return TickDecision(Action.NONE, self.state, "near_already_unlocked")
            return TickDecision(Action.NONE, self.state, "confirming_near")

        # Check FAR zone (outside hysteresis band)
        if smoothed_rssi <= self.lock_rssi:
            self._near_since_ts = None
            self._near_samples = 0
            if self._far_since_ts is None:
                self._far_since_ts = now
            elapsed = now - self._far_since_ts
            if elapsed >= self.lock_grace_seconds:
                prev_state = self.state
                self.state = ProximityState.FAR
                if not session_locked or prev_state in (ProximityState.NEAR, ProximityState.UNKNOWN):
                    self._daemon_initiated_lock = True
                    return TickDecision(Action.LOCK, self.state, f"far_rssi:{smoothed_rssi:.1f}")
                return TickDecision(Action.NONE, self.state, "far_already_locked")
            return TickDecision(Action.NONE, self.state, "confirming_far")

        # Inside hysteresis deadband (lock_rssi < smoothed_rssi < unlock_rssi):
        # Hold current state without flipping!
        self._near_since_ts = None
        self._near_samples = 0
        self._far_since_ts = None
        return TickDecision(Action.NONE, self.state, "hysteresis_band")

    def on_usb_present(self, now: float, session_locked: bool) -> TickDecision:
        """Called when the Moto G is directly plugged into USB (zero-BLE shortcut)."""
        self.last_seen_ts = now
        self._sync_manual_lock(session_locked)
        self._far_since_ts = None

        if self.state == ProximityState.MANUAL_LOCK_HOLD:
            return TickDecision(Action.NONE, self.state, "manual_lock_hold_usb")

        self.state = ProximityState.NEAR
        if session_locked:
            return TickDecision(Action.UNLOCK, self.state, "usb_present")
        return TickDecision(Action.NONE, self.state, "usb_present_unlocked")

    def on_tick(self, now: float, session_locked: bool) -> TickDecision:
        """Periodic timer check to handle beacon disappearance (walked out of range)."""
        self._sync_manual_lock(session_locked)

        if self.last_seen_ts is None:
            return TickDecision(Action.NONE, self.state, "never_seen")

        silence = now - self.last_seen_ts
        if silence >= self.absence_timeout_seconds:
            self._near_since_ts = None
            self._near_samples = 0
            self._far_since_ts = None

            if self.state == ProximityState.MANUAL_LOCK_HOLD:
                self.state = ProximityState.ABSENT
                self._daemon_initiated_lock = True
                return TickDecision(Action.NONE, self.state, "manual_hold_cleared_absent")

            prev_state = self.state
            self.state = ProximityState.ABSENT
            if not session_locked or prev_state in (ProximityState.NEAR, ProximityState.UNKNOWN):
                self._daemon_initiated_lock = True
                return TickDecision(Action.LOCK, self.state, f"absent:{silence:.1f}s")
            return TickDecision(Action.NONE, self.state, "absent_already_locked")

        return TickDecision(Action.NONE, self.state, "tick_ok")

    def mark_unlock_succeeded(self) -> None:
        self._daemon_initiated_lock = False
        self._last_known_locked = False
        self.state = ProximityState.NEAR
