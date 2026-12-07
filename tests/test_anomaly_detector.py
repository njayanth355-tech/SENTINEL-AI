import os
import unittest
from unittest.mock import patch

from monitoring.anomaly_config import AnomalyConfig, RATE_FIELDS
from monitoring.anomaly_detector import AnomalyDetector


def build_sample(
    rates: dict[str, float] | None = None,
    elapsed_seconds: float = 2.0,
    missing: tuple[str, ...] = (),
    resets: tuple[str, ...] = (),
) -> dict[str, object]:
    rates = rates or {}
    delta = {
        metric: None if metric in missing or metric in resets
        else int(rates.get(metric, 1.0) * elapsed_seconds)
        for metric in RATE_FIELDS
    }
    return {
        "timestamp": "2026-12-07T10:00:00+00:00",
        "interfaces": ["test0"],
        "totals": {metric: 1000 for metric in RATE_FIELDS},
        "delta": delta,
        "counter_resets": list(resets),
        "errors": [],
    }


def build_detector() -> AnomalyDetector:
    return AnomalyDetector(
        AnomalyConfig(
            warmup_samples=3,
            baseline_window_samples=10,
            mad_multiplier=6.0,
            consecutive_breaches=3,
            consecutive_normal_samples=2,
            clear_threshold_ratio=0.8,
            high_severity_multiple=3.0,
            max_sample_gap_seconds=10.0,
            absolute_rate_floors={metric: 10.0 for metric in RATE_FIELDS},
        )
    )


class AnomalyDetectorTests(unittest.TestCase):
    def test_environment_overrides_anomaly_rate_floor_and_sample_gap(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SENTINEL_ANOMALY_FLOOR_BYTES_RECEIVED": "12345",
                "SENTINEL_ANOMALY_MAX_GAP_SECONDS": "15",
            },
        ):
            config = AnomalyConfig.from_environment()

        self.assertEqual(config.absolute_rate_floors["bytes_received"], 12345.0)
        self.assertEqual(config.max_sample_gap_seconds, 15.0)

    def test_warms_up_then_opens_one_sustained_high_rate_alert(self) -> None:
        detector = build_detector()

        for _ in range(3):
            self.assertEqual(detector.process_sample(build_sample(), 2.0), [])
        for _ in range(2):
            self.assertEqual(
                detector.process_sample(
                    build_sample({"bytes_received": 20.0}), 2.0
                ),
                [],
            )

        opened = detector.process_sample(
            build_sample({"bytes_received": 20.0}), 2.0
        )

        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].kind, "opened")
        self.assertEqual(opened[0].metric, "bytes_received")
        self.assertEqual(opened[0].rule_id, "local.network.bytes_received.high_traffic")
        self.assertEqual(opened[0].severity, "Medium")
        self.assertEqual(opened[0].evidence["unit"], "bytes/s")
        self.assertEqual(opened[0].evidence["threshold"], 10.0)

        updates = detector.process_sample(
            build_sample({"bytes_received": 20.0}), 2.0
        )
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0].kind, "updated")
        self.assertEqual(updates[0].anomaly_key, opened[0].anomaly_key)

    def test_missing_reading_and_reset_break_consecutive_breach_streak(self) -> None:
        detector = build_detector()
        for _ in range(3):
            detector.process_sample(build_sample(), 2.0)

        detector.process_sample(build_sample({"bytes_sent": 20.0}), 2.0)
        missing = detector.process_sample(
            build_sample(missing=("bytes_sent",)), 2.0
        )
        self.assertEqual(missing, [])
        detector.process_sample(build_sample({"bytes_sent": 20.0}), 2.0)
        detector.process_sample(build_sample({"bytes_sent": 20.0}), 2.0)
        self.assertEqual(
            detector.process_sample(build_sample({"bytes_sent": 20.0}), 2.0)[0].kind,
            "opened",
        )

        reset_detector = build_detector()
        for _ in range(3):
            reset_detector.process_sample(build_sample(), 2.0)
        reset = reset_detector.process_sample(
            build_sample({"bytes_received": 100.0}, resets=("bytes_received",)),
            2.0,
        )
        self.assertEqual(reset, [])

    def test_clears_after_recovery_and_can_open_a_later_occurrence(self) -> None:
        detector = build_detector()
        for _ in range(3):
            detector.process_sample(build_sample(), 2.0)
        for _ in range(3):
            transitions = detector.process_sample(
                build_sample({"packets_sent": 20.0}), 2.0
            )
        self.assertEqual(transitions[0].kind, "opened")

        detector.process_sample(build_sample(), 2.0)
        cleared = detector.process_sample(build_sample(), 2.0)
        self.assertEqual(cleared[0].kind, "cleared")

        for _ in range(3):
            transitions = detector.process_sample(
                build_sample({"packets_sent": 20.0}), 2.0
            )
        self.assertEqual(transitions[0].kind, "opened")

    def test_long_gap_resets_streak_and_state_can_be_restored(self) -> None:
        detector = build_detector()
        for _ in range(3):
            detector.process_sample(build_sample(), 2.0)
        detector.process_sample(build_sample({"bytes_received": 20.0}), 2.0)
        self.assertEqual(
            detector.process_sample(build_sample({"bytes_received": 20.0}), 20.0),
            [],
        )
        detector.process_sample(build_sample({"bytes_received": 20.0}), 2.0)
        detector.process_sample(build_sample({"bytes_received": 20.0}), 2.0)
        self.assertEqual(
            detector.process_sample(
                build_sample({"bytes_received": 20.0}), 2.0
            )[0].kind,
            "opened",
        )

        saved = detector.export_state()
        restored = build_detector()
        restored.restore_state(saved)
        self.assertEqual(restored.export_state(), saved)

    def test_configurable_rate_floor_controls_detection(self) -> None:
        detector = AnomalyDetector(
            AnomalyConfig(
                warmup_samples=2,
                baseline_window_samples=4,
                consecutive_breaches=1,
                absolute_rate_floors={
                    metric: 100.0 for metric in RATE_FIELDS
                },
            )
        )
        for _ in range(2):
            detector.process_sample(build_sample(), 2.0)

        self.assertEqual(
            detector.process_sample(
                build_sample({"bytes_received": 50.0}), 2.0
            ),
            [],
        )
        transitions = detector.process_sample(
            build_sample({"bytes_received": 300.0}), 2.0
        )
        self.assertEqual(transitions[0].severity, "High")


if __name__ == "__main__":
    unittest.main()
