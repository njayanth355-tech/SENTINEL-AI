import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

from monitoring import system_monitor


def counter_reading(
    bytes_sent: int,
    bytes_received: int,
    packets_sent: int,
    packets_received: int,
) -> SimpleNamespace:
    return SimpleNamespace(
        bytes_sent=bytes_sent,
        bytes_recv=bytes_received,
        packets_sent=packets_sent,
        packets_recv=packets_received,
    )


class SystemMonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.previous_totals = system_monitor._previous_totals
        system_monitor._previous_totals = None
        self.addCleanup(setattr, system_monitor, "_previous_totals", self.previous_totals)

    def test_collects_counters_and_consecutive_deltas(self) -> None:
        readings = iter(
            [
                counter_reading(100, 200, 10, 20),
                counter_reading(150, 275, 14, 29),
            ]
        )
        current_reading = None

        def read_counters(pernic: bool = True):
            nonlocal current_reading
            if not pernic:
                current_reading = next(readings)
                return current_reading
            return {"test0": current_reading}

        with patch.object(system_monitor.psutil, "net_io_counters", side_effect=read_counters):
            first = system_monitor.collect_system_network_data()
            second = system_monitor.collect_system_network_data()

        self.assertEqual(
            first["totals"],
            {
                "bytes_sent": 100,
                "bytes_received": 200,
                "packets_sent": 10,
                "packets_received": 20,
            },
        )
        self.assertEqual(first["interfaces"], ["test0"])
        self.assertTrue(datetime.fromisoformat(first["timestamp"]).tzinfo)
        self.assertTrue(all(value is None for value in first["delta"].values()))
        self.assertEqual(
            second["delta"],
            {
                "bytes_sent": 50,
                "bytes_received": 75,
                "packets_sent": 4,
                "packets_received": 9,
            },
        )

    def test_counter_decrease_is_reported_as_reset(self) -> None:
        readings = iter(
            [
                counter_reading(200, 200, 20, 20),
                counter_reading(10, 250, 2, 25),
            ]
        )
        current_reading = None

        def read_counters(pernic: bool = True):
            nonlocal current_reading
            if not pernic:
                current_reading = next(readings)
                return current_reading
            return {"test0": current_reading}

        with patch.object(system_monitor.psutil, "net_io_counters", side_effect=read_counters):
            system_monitor.collect_system_network_data()
            result = system_monitor.collect_system_network_data()

        self.assertEqual(result["counter_resets"], ["bytes_sent", "packets_sent"])
        self.assertIsNone(result["delta"]["bytes_sent"])
        self.assertIsNone(result["delta"]["packets_sent"])
        self.assertEqual(result["delta"]["bytes_received"], 50)

    def test_missing_counters_return_errors_without_fabricated_totals(self) -> None:
        with patch.object(system_monitor.psutil, "net_io_counters", return_value=None):
            result = system_monitor.collect_system_network_data()

        self.assertEqual(result["interfaces"], [])
        self.assertTrue(result["errors"])
        self.assertTrue(all(value is None for value in result["totals"].values()))
        self.assertTrue(all(value is None for value in result["delta"].values()))


if __name__ == "__main__":
    unittest.main()
