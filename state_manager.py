# state_manager.py
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

class AppState:
    def __init__(self):
        self.current_working_sni: bytes = b""
        self.current_working_ip: str = ""
        self._route_selected_at: float = 0.0
        self.interface_ipv4: str = "1.1.1.1"
        self.interface_bind_warnings_seen: Set[str] = set()
        self.is_scanner_running: bool = False
        self.config_lock = threading.Lock()
        self.scanner_retry_task = None
        self.fake_injective_connections = {}
        self.consecutive_failure_count: int = 0
        self.failure_wave_count: int = 0
        self.success_streak_count: int = 0
        self.failure_lock = threading.Lock()
        self._failure_route_key: Optional[Tuple[bytes, str]] = None
        self._last_failure_wave_at: float = 0.0
        self._last_success_at: float = 0.0
        self._last_health_success_event_at: float = 0.0
        self._health_window_route_key: Optional[Tuple[bytes, str]] = None
        self._health_window_events: List[Tuple[float, bool]] = []
        self._last_health_snapshot: Dict[str, float] = {
            "failures": 0,
            "successes": 0,
            "total": 0,
            "success_ratio": 0.0,
        }
        self._last_force_rescan_reason: str = ""
        self._client_activity_lock = threading.Lock()
        self._last_client_activity_at: float = 0.0
        self._last_client_route_key: Optional[Tuple[bytes, str]] = None
        self._client_activity_events: List[Tuple[Tuple[bytes, str], float]] = []
        self._auto_rescan_pause_reasons: Set[str] = set()
        self._auto_rescan_pause_lock = threading.Lock()

    def update_working_config(self, sni: bytes, ip: str):
        with self.config_lock:
            self.current_working_sni = sni
            self.current_working_ip = ip
            self._route_selected_at = time.monotonic()
        with self._client_activity_lock:
            self._last_client_activity_at = 0.0
            self._last_client_route_key = None
            self._client_activity_events = []
        self.reset_failure_tracking()

    def clear_working_config(self):
        with self.config_lock:
            self.current_working_sni = b""
            self.current_working_ip = ""
            self._route_selected_at = 0.0
        with self._client_activity_lock:
            self._last_client_activity_at = 0.0
            self._last_client_route_key = None
            self._client_activity_events = []

    def get_working_route_key(self) -> Optional[Tuple[bytes, str]]:
        """Return the active working route, if one is currently selected."""
        with self.config_lock:
            if not self.current_working_sni or not self.current_working_ip:
                return None
            return self.current_working_sni, self.current_working_ip

    def get_route_age_seconds(self, route_key: Optional[Tuple[bytes, str]]) -> float:
        """Return the age of the currently selected route when it matches the supplied key."""
        if not route_key:
            return 0.0
        with self.config_lock:
            if (self.current_working_sni, self.current_working_ip) != route_key:
                return 0.0
            if self._route_selected_at <= 0:
                return 0.0
            return max(0.0, time.monotonic() - self._route_selected_at)

    def note_client_activity(self, route_key: Optional[Tuple[bytes, str]]):
        """Record that real relayed traffic proved the current route is usable."""
        if not route_key:
            return
        with self._client_activity_lock:
            now = time.monotonic()
            self._last_client_route_key = route_key
            self._last_client_activity_at = now
            self._client_activity_events.append((route_key, now))
            if len(self._client_activity_events) > 32:
                self._client_activity_events = self._client_activity_events[-32:]

    def has_client_activity_since(
        self,
        route_key: Optional[Tuple[bytes, str]],
        started_at: float,
        min_events: int = 1,
        min_confirmation_age_seconds: float = 0.0,
    ) -> bool:
        """Return True when real relayed client traffic already proved this route works."""
        if not route_key:
            return False
        with self._client_activity_lock:
            if self._last_client_route_key != route_key:
                return False

            matching_events = [
                event_at
                for event_route_key, event_at in self._client_activity_events
                if event_route_key == route_key and event_at >= started_at
            ]
            if len(matching_events) < max(1, int(min_events)):
                return False

            minimum_confirmation_time = started_at + max(0.0, float(min_confirmation_age_seconds))
            return matching_events[-1] >= minimum_confirmation_time

    def has_recent_client_activity(
        self,
        route_key: Optional[Tuple[bytes, str]],
        within_seconds: float,
        min_events: int = 1,
    ) -> bool:
        """Return True when the route saw enough recent client activity within the given window."""
        if not route_key:
            return False
        normalized_window_seconds = max(0.0, float(within_seconds))
        normalized_min_events = max(1, int(min_events))
        with self._client_activity_lock:
            now = time.monotonic()
            matching_events = [
                event_at
                for event_route_key, event_at in self._client_activity_events
                if event_route_key == route_key and (now - event_at) <= normalized_window_seconds
            ]
            return len(matching_events) >= normalized_min_events

    def reset_failure_tracking(self):
        """Reset failure counters once a new working route is selected."""
        with self.failure_lock:
            self.consecutive_failure_count = 0
            self.failure_wave_count = 0
            self.success_streak_count = 0
            self._failure_route_key = None
            self._last_failure_wave_at = 0.0
            self._last_success_at = 0.0
            self._last_health_success_event_at = 0.0
            self._health_window_route_key = None
            self._health_window_events = []
            self._last_health_snapshot = {
                "failures": 0,
                "successes": 0,
                "total": 0,
                "success_ratio": 0.0,
            }
            self._last_force_rescan_reason = ""

    def _reset_health_window_locked(self, route_key: Tuple[bytes, str]):
        self._health_window_route_key = route_key
        self._health_window_events = []
        self._last_health_success_event_at = 0.0
        self._last_health_snapshot = {
            "failures": 0,
            "successes": 0,
            "total": 0,
            "success_ratio": 0.0,
        }
        self._last_force_rescan_reason = ""

    def _record_health_event_locked(
        self,
        route_key: Tuple[bytes, str],
        was_success: bool,
        now: float,
        window_seconds: float,
    ) -> Dict[str, float]:
        if route_key != self._health_window_route_key:
            self._reset_health_window_locked(route_key)

        self._health_window_events.append((now, was_success))
        if window_seconds > 0:
            cutoff = now - window_seconds
            self._health_window_events = [
                event for event in self._health_window_events if event[0] >= cutoff
            ]

        successes = sum(1 for _timestamp, event_success in self._health_window_events if event_success)
        total = len(self._health_window_events)
        failures = total - successes
        success_ratio = (successes / total) if total else 0.0
        snapshot = {
            "failures": failures,
            "successes": successes,
            "total": total,
            "success_ratio": success_ratio,
        }
        self._last_health_snapshot = snapshot
        return snapshot

    def get_recent_route_health_snapshot(self) -> Dict[str, float]:
        with self.failure_lock:
            return dict(self._last_health_snapshot)

    def get_last_force_rescan_reason(self) -> str:
        with self.failure_lock:
            return self._last_force_rescan_reason

    def note_successful_connect(
        self,
        route_key: Tuple[bytes, str],
        success_reset_threshold: int = 3,
        stability_window_seconds: int = 30,
        health_window_seconds: int = 45,
        min_success_event_interval_seconds: float = 0.0,
    ) -> bool:
        """Decay failure waves only after repeated success or a sustained stable period."""
        with self.failure_lock:
            now = time.monotonic()
            normalized_success_reset_threshold = max(1, int(success_reset_threshold))
            normalized_stability_window_seconds = max(0, int(stability_window_seconds))
            normalized_health_window_seconds = max(1, int(health_window_seconds))
            normalized_min_success_event_interval_seconds = max(
                0.0, float(min_success_event_interval_seconds)
            )

            if route_key != self._failure_route_key:
                self._failure_route_key = route_key
                self.consecutive_failure_count = 0
                self.failure_wave_count = 0
                self.success_streak_count = 0
                self._last_failure_wave_at = 0.0
                self._reset_health_window_locked(route_key)

            self._failure_route_key = route_key
            self.consecutive_failure_count = 0
            self._last_force_rescan_reason = ""

            should_record_success_event = (
                normalized_min_success_event_interval_seconds == 0.0
                or self._last_health_success_event_at == 0.0
                or (now - self._last_health_success_event_at) >= normalized_min_success_event_interval_seconds
            )
            if should_record_success_event:
                self.success_streak_count += 1
                self._last_success_at = now
                self._last_health_success_event_at = now
                self._record_health_event_locked(
                    route_key,
                    True,
                    now,
                    normalized_health_window_seconds,
                )

            if self.failure_wave_count == 0:
                return False

            stable_long_enough = (
                self._last_failure_wave_at > 0
                and (now - self._last_failure_wave_at) >= normalized_stability_window_seconds
            )
            if self.success_streak_count < normalized_success_reset_threshold and not stable_long_enough:
                return False

            self.failure_wave_count = 0
            self.success_streak_count = 0
            self._last_failure_wave_at = 0.0
            return True

    def record_connect_failure(
        self,
        route_key: Tuple[bytes, str],
        threshold: int = 3,
        max_recovery_waves: int = 3,
        wave_cooldown_seconds: int = 15,
        health_window_seconds: int = 45,
        unhealthy_failure_budget: int = 12,
        min_success_ratio: float = 0.2,
        min_observations: int = 12,
        allow_adaptive_rescan: bool = True,
    ) -> Tuple[int, bool, bool, int]:
        """Track clustered failures and delay full re-scan until several waves fail."""
        with self.failure_lock:
            now = time.monotonic()
            if route_key != self._failure_route_key:
                self._failure_route_key = route_key
                self.consecutive_failure_count = 0
                self.failure_wave_count = 0
                self.success_streak_count = 0
                self._last_failure_wave_at = 0.0
                self._last_success_at = 0.0
                self._reset_health_window_locked(route_key)

            self.consecutive_failure_count += 1
            self.success_streak_count = 0
            failure_count = self.consecutive_failure_count

            normalized_threshold = max(1, int(threshold))
            normalized_max_recovery_waves = max(1, int(max_recovery_waves))
            normalized_wave_cooldown_seconds = max(0, int(wave_cooldown_seconds))
            normalized_health_window_seconds = max(1, int(health_window_seconds))
            normalized_unhealthy_failure_budget = max(1, int(unhealthy_failure_budget))
            normalized_min_success_ratio = min(max(0.0, float(min_success_ratio)), 1.0)
            normalized_min_observations = max(1, int(min_observations))

            snapshot = self._record_health_event_locked(
                route_key,
                False,
                now,
                normalized_health_window_seconds,
            )
            adaptive_force_rescan = (
                bool(allow_adaptive_rescan)
                and
                snapshot["total"] >= normalized_min_observations
                and snapshot["failures"] >= normalized_unhealthy_failure_budget
                and snapshot["success_ratio"] < normalized_min_success_ratio
            )
            self._last_force_rescan_reason = "health_budget" if adaptive_force_rescan else ""

            if failure_count < normalized_threshold and not adaptive_force_rescan:
                return failure_count, False, False, self.failure_wave_count

            within_existing_wave = (
                self._last_failure_wave_at > 0
                and (now - self._last_failure_wave_at) < normalized_wave_cooldown_seconds
            )
            if within_existing_wave:
                should_force_rescan = adaptive_force_rescan
                should_hold_route = not should_force_rescan
                return failure_count, should_hold_route, should_force_rescan, self.failure_wave_count

            self.failure_wave_count += 1
            self._last_failure_wave_at = now
            self.consecutive_failure_count = 0

            should_force_rescan = (
                adaptive_force_rescan
                or self.failure_wave_count >= normalized_max_recovery_waves
            )
            if should_force_rescan and not adaptive_force_rescan:
                self._last_force_rescan_reason = "failure_waves"
            should_hold_route = not should_force_rescan

            return failure_count, should_hold_route, should_force_rescan, self.failure_wave_count

    def clear_working_config_if_matches(self, route_key: Optional[Tuple[bytes, str]]) -> bool:
        """Clear the active route only when it still matches the failing route."""
        if not route_key:
            return False

        with self.config_lock:
            if (self.current_working_sni, self.current_working_ip) != route_key:
                return False
            self.current_working_sni = b""
            self.current_working_ip = ""
            self._route_selected_at = 0.0

        with self._client_activity_lock:
            self._last_client_activity_at = 0.0
            self._last_client_route_key = None
            self._client_activity_events = []
        return True

    def pause_auto_rescan(self, reason: str):
        """Suspend failure-triggered re-scan flows for the given logical reason."""
        normalized_reason = (reason or "").strip()
        if not normalized_reason:
            return
        with self._auto_rescan_pause_lock:
            self._auto_rescan_pause_reasons.add(normalized_reason)

    def resume_auto_rescan(self, reason: str):
        """Release a previously registered re-scan suspension reason."""
        normalized_reason = (reason or "").strip()
        if not normalized_reason:
            return
        with self._auto_rescan_pause_lock:
            self._auto_rescan_pause_reasons.discard(normalized_reason)

    def is_auto_rescan_paused(self) -> bool:
        """Return True while internal validation is preventing auto re-scan churn."""
        with self._auto_rescan_pause_lock:
            return bool(self._auto_rescan_pause_reasons)

# Singleton instance
state = AppState()
