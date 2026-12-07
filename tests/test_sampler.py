import unittest
from collections import deque

from monitoring.sampler import NetworkSampler


COUNTER_NAMES = (
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
)


def make_snapshot(
    values: tuple[int | None, int | None, int | None, int | None],
    errors: list[str] | None = None,
) -> dict[str, object]:
    return {
        "timestamp": "2026-12-07T10:00:00+00:00",
        "interfaces": ["test0"],
        "totals": dict(zip(COUNTER_NAMES, values)),
        "errors": errors or [],
    }


class NetworkSamplerTests(unittest.TestCase):
    def test_computes_deltas_and_keeps_api_response_shape(self) -> None:
        snapshots = deque(
            [
                make_snapshot((100, 200, 10, 20)),
                make_snapshot((120, 250, 15, 28)),
            ]
        )
        clock_values = iter((10.0, 12.0))
        sampler = NetworkSampler(
            snapshot_reader=snapshots.popleft,
            monotonic_clock=lambda: next(clock_values),
        )

        first = sampler.sample_once()
        second = sampler.sample_once()

        self.assertTrue(all(value is None for value in first["delta"].values()))
        self.assertEqual(
            second["delta"],
            {
                "bytes_sent": 20,
                "bytes_received": 50,
                "packets_sent": 5,
                "packets_received": 8,
            },
        )
        self.assertEqual(
            set(second),
            {
                "timestamp",
                "interfaces",
                "totals",
                "delta",
                "counter_resets",
                "errors",
            },
        )

    def test_reset_missing_sample_and_recovery_reestablish_baseline(self) -> None:
        snapshots = deque(
            [
                make_snapshot((100, 100, 10, 10)),
                make_snapshot((5, 120, 2, 12)),
                make_snapshot((8, 130, 4, 13)),
                make_snapshot((None, None, None, None), ["Counters unavailable."]),
                make_snapshot((20, 200, 20, 20)),
                make_snapshot((30, 220, 22, 23)),
            ]
        )
        clock_values = iter((0.0, 2.0, 4.0, 6.0, 8.0, 10.0))
        sampler = NetworkSampler(
            snapshot_reader=snapshots.popleft,
            monotonic_clock=lambda: next(clock_values),
        )

        sampler.sample_once()
        reset = sampler.sample_once()
        after_reset = sampler.sample_once()
        missing = sampler.sample_once()
        recovered_baseline = sampler.sample_once()
        recovered_delta = sampler.sample_once()

        self.assertEqual(reset["counter_resets"], ["bytes_sent", "packets_sent"])
        self.assertIsNone(reset["delta"]["bytes_sent"])
        self.assertEqual(after_reset["delta"]["bytes_sent"], 3)
        self.assertTrue(all(value is None for value in missing["delta"].values()))
        self.assertTrue(
            all(value is None for value in recovered_baseline["delta"].values())
        )
        self.assertEqual(recovered_delta["delta"]["bytes_sent"], 10)

    def test_long_sampling_gap_restarts_delta_baseline(self) -> None:
        snapshots = deque(
            [
                make_snapshot((100, 100, 10, 10)),
                make_snapshot((200, 200, 20, 20)),
                make_snapshot((210, 220, 22, 23)),
            ]
        )
        clock_values = iter((0.0, 11.0, 13.0))
        sampler = NetworkSampler(
            snapshot_reader=snapshots.popleft,
            monotonic_clock=lambda: next(clock_values),
            max_sample_gap_seconds=10.0,
        )

        sampler.sample_once()
        gap = sampler.sample_once()
        after_gap = sampler.sample_once()

        self.assertTrue(all(value is None for value in gap["delta"].values()))
        self.assertEqual(after_gap["delta"]["bytes_received"], 20)

    def test_start_is_idempotent_and_stop_joins_sampler_thread(self) -> None:
        calls = []
        sampler = NetworkSampler(
            snapshot_reader=lambda: calls.append(True)
            or make_snapshot((100, 100, 10, 10)),
            interval_seconds=60.0,
        )

        sampler.start()
        sampler.start()
        sampler.stop(timeout=1.0)

        self.assertEqual(len(calls), 1)
        self.assertIsNone(sampler._thread)


if __name__ == "__main__":
    unittest.main()
