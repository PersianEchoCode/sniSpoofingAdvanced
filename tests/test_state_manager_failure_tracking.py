import pathlib
import sys
import unittest
from unittest.mock import patch


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from state_manager import state


class FailureTrackingStateTests(unittest.TestCase):
    def setUp(self):
        state.clear_working_config()
        state.reset_failure_tracking()

    def tearDown(self):
        state.clear_working_config()
        state.reset_failure_tracking()

    def test_same_route_holds_route_before_force_rescan_after_multiple_waves(self):
        route_key = (b"challenge-tasks.hcaptcha.com", "104.19.229.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 30.0, 50.0]):
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (1, False, False, 0),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (2, False, False, 0),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, True, False, 1),
            )

            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (1, False, False, 1),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (2, False, False, 1),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, True, False, 2),
            )

            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (1, False, False, 2),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (2, False, False, 2),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, False, True, 3),
            )

    def test_updating_working_route_resets_failure_wave(self):
        first_route = (b"imgs3.hcaptcha.com", "104.19.230.21")
        second_route = (b"three-cust.hcaptcha.com", "104.19.229.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 30.0]):
            state.record_connect_failure(first_route, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15)
            state.record_connect_failure(first_route, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15)
            self.assertEqual(
                state.record_connect_failure(first_route, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, True, False, 1),
            )

        state.update_working_config(*second_route)

        self.assertEqual(
            state.record_connect_failure(second_route, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
            (1, False, False, 0),
        )
        self.assertEqual(
            state.record_connect_failure(second_route, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
            (2, False, False, 0),
        )

    def test_successful_connect_requires_multiple_successes_to_clear_failure_waves(self):
        route_key = (b"imgs.hcaptcha.com", "104.19.230.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 11.0, 12.0, 13.0, 14.0, 15.0]):
            state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15)
            state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15)
            state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15)

            self.assertFalse(
                state.note_successful_connect(route_key, success_reset_threshold=3, stability_window_seconds=30)
            )
            self.assertEqual(state.failure_wave_count, 1)
            self.assertFalse(
                state.note_successful_connect(route_key, success_reset_threshold=3, stability_window_seconds=30)
            )
            self.assertEqual(state.failure_wave_count, 1)
            self.assertTrue(
                state.note_successful_connect(route_key, success_reset_threshold=3, stability_window_seconds=30)
            )

        self.assertEqual(state.failure_wave_count, 0)
        self.assertEqual(
            state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
            (1, False, False, 0),
        )

    def test_stability_window_also_clears_failure_wave(self):
        route_key = (b"billing.hcaptcha.com", "104.19.229.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 45.0]):
            state.record_connect_failure(route_key, threshold=1, max_recovery_waves=3, wave_cooldown_seconds=15)
            self.assertTrue(
                state.note_successful_connect(route_key, success_reset_threshold=3, stability_window_seconds=30)
            )

        self.assertEqual(state.failure_wave_count, 0)

    def test_same_wave_does_not_count_multiple_times_within_cooldown(self):
        route_key = (b"tg.hcaptcha.com", "104.19.230.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 12.0]):
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (1, False, False, 0),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (2, False, False, 0),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, True, False, 1),
            )

            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (1, False, False, 1),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (2, False, False, 1),
            )
            self.assertEqual(
                state.record_connect_failure(route_key, threshold=3, max_recovery_waves=3, wave_cooldown_seconds=15),
                (3, False, False, 1),
            )

    def test_health_budget_forces_rescan_before_wave_limit(self):
        route_key = (b"stats.hcaptcha.com", "104.19.229.21")

        with patch(
            "state_manager.time.monotonic",
            side_effect=[float(value) for value in range(10, 22)],
        ):
            for expected_failure_count in range(1, 12):
                self.assertEqual(
                    state.record_connect_failure(
                        route_key,
                        threshold=100,
                        max_recovery_waves=3,
                        wave_cooldown_seconds=15,
                        health_window_seconds=45,
                        unhealthy_failure_budget=12,
                        min_success_ratio=0.2,
                        min_observations=12,
                    ),
                    (expected_failure_count, False, False, 0),
                )

            self.assertEqual(
                state.record_connect_failure(
                    route_key,
                    threshold=100,
                    max_recovery_waves=3,
                    wave_cooldown_seconds=15,
                    health_window_seconds=45,
                    unhealthy_failure_budget=12,
                    min_success_ratio=0.2,
                    min_observations=12,
                ),
                (12, False, True, 1),
            )

        self.assertEqual(state.get_last_force_rescan_reason(), "health_budget")
        self.assertEqual(
            state.get_recent_route_health_snapshot(),
            {
                "failures": 12,
                "successes": 0,
                "total": 12,
                "success_ratio": 0.0,
            },
        )

    def test_success_events_are_throttled_in_health_window(self):
        route_key = (b"serverless.hcaptcha.com", "104.19.230.21")

        with patch("state_manager.time.monotonic", side_effect=[10.0, 11.0, 11.5, 14.0]):
            state.record_connect_failure(route_key, threshold=1, max_recovery_waves=3, wave_cooldown_seconds=15)
            self.assertFalse(
                state.note_successful_connect(
                    route_key,
                    success_reset_threshold=3,
                    stability_window_seconds=30,
                    health_window_seconds=45,
                    min_success_event_interval_seconds=2.0,
                )
            )
            self.assertFalse(
                state.note_successful_connect(
                    route_key,
                    success_reset_threshold=3,
                    stability_window_seconds=30,
                    health_window_seconds=45,
                    min_success_event_interval_seconds=2.0,
                )
            )
            self.assertFalse(
                state.note_successful_connect(
                    route_key,
                    success_reset_threshold=3,
                    stability_window_seconds=30,
                    health_window_seconds=45,
                    min_success_event_interval_seconds=2.0,
                )
            )

        self.assertEqual(state.success_streak_count, 2)
        self.assertEqual(
            state.get_recent_route_health_snapshot(),
            {
                "failures": 1,
                "successes": 2,
                "total": 3,
                "success_ratio": 2 / 3,
            },
        )

    def test_clear_working_config_if_matches_only_clears_current_route_once(self):
        route_key = (b"health-check.hcaptcha.com", "104.19.230.21")
        other_route = (b"stats.hcaptcha.com", "104.19.229.21")

        state.update_working_config(*route_key)

        self.assertTrue(state.clear_working_config_if_matches(route_key))
        self.assertFalse(state.clear_working_config_if_matches(route_key))

        state.update_working_config(*route_key)
        self.assertFalse(state.clear_working_config_if_matches(other_route))

    def test_health_budget_can_be_suppressed_while_route_is_still_in_grace_period(self):
        route_key = (b"cloudflare.com", "104.16.0.1")

        with patch(
            "state_manager.time.monotonic",
            side_effect=[10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0, 18.0],
        ):
            state.update_working_config(*route_key)
            for expected_failure_count in range(1, 9):
                self.assertEqual(
                    state.record_connect_failure(
                        route_key,
                        threshold=100,
                        max_recovery_waves=3,
                        wave_cooldown_seconds=15,
                        health_window_seconds=45,
                        unhealthy_failure_budget=8,
                        min_success_ratio=0.5,
                        min_observations=8,
                        allow_adaptive_rescan=False,
                    ),
                    (expected_failure_count, False, False, 0),
                )

        self.assertEqual(state.get_last_force_rescan_reason(), "")
        self.assertEqual(state.failure_wave_count, 0)

    def test_recent_client_activity_is_detected_within_a_time_window(self):
        route_key = (b"cloudflare.com", "104.16.0.1")

        with patch(
            "state_manager.time.monotonic",
            side_effect=[10.0, 12.0, 19.0, 19.0, 24.0, 24.0],
        ):
            state.update_working_config(*route_key)
            state.note_client_activity(route_key)
            state.note_client_activity(route_key)
            self.assertTrue(
                state.has_recent_client_activity(
                    route_key,
                    within_seconds=10.0,
                    min_events=2,
                )
            )
            self.assertFalse(
                state.has_recent_client_activity(
                    route_key,
                    within_seconds=4.0,
                    min_events=2,
                )
            )


if __name__ == "__main__":
    unittest.main()
