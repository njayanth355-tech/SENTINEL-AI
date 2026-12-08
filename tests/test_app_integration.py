import base64
import os
import tempfile
import unittest
from collections import deque
from pathlib import Path
from unittest.mock import patch

_test_root = tempfile.TemporaryDirectory()
os.environ["SENTINEL_AI_DATABASE"] = str(Path(_test_root.name) / "import.db")
os.environ["APP_ENV"] = "development"
os.environ.pop("SENTINEL_AUTH_USERNAME", None)
os.environ.pop("SENTINEL_AUTH_PASSWORD", None)

import app as app_module
from monitoring.anomaly_config import AnomalyConfig, RATE_FIELDS
from monitoring.anomaly_detector import AnomalyDetector, AnomalyTransition
from monitoring.event_store import persist_anomaly_transition
from monitoring.sampler import NetworkSampler


def make_snapshot(
    bytes_received: int,
    bytes_sent: int = 0,
    packets_received: int = 0,
    packets_sent: int = 0,
) -> dict[str, object]:
    return {
        "timestamp": "2026-12-07T10:00:00+00:00",
        "interfaces": ["test0"],
        "totals": {
            "bytes_received": bytes_received,
            "bytes_sent": bytes_sent,
            "packets_received": packets_received,
            "packets_sent": packets_sent,
        },
        "errors": [],
    }


def test_transition(kind: str = "opened") -> AnomalyTransition:
    return AnomalyTransition(
        kind=kind,
        anomaly_key="local-system:aggregate:bytes_received",
        rule_id="local.network.bytes_received.high_traffic",
        metric="bytes_received",
        severity="Medium",
        title="Unusually high inbound byte rate",
        timestamp="2026-12-07T10:10:00+00:00",
        observed_rate=125.0,
        baseline_median=10.0,
        threshold=100.0,
        evidence={
            "metric": "bytes_received",
            "observed_rate": 125.0,
            "unit": "bytes/s",
            "baseline_median": 10.0,
            "threshold": 100.0,
            "sample_timestamp": "2026-12-07T10:10:00+00:00",
        },
    )


class AppIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "sentinel.db"
        self.database_patch = patch.object(app_module, "DB_PATH", self.database_path)
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)
        app_module.init_db()

        config = AnomalyConfig(
            warmup_samples=2,
            baseline_window_samples=10,
            consecutive_breaches=2,
            consecutive_normal_samples=2,
            absolute_rate_floors={metric: 10.0 for metric in RATE_FIELDS},
        )
        self.detector_patch = patch.object(
            app_module, "anomaly_detector", AnomalyDetector(config)
        )
        self.detector_patch.start()
        self.addCleanup(self.detector_patch.stop)

        self.install_sampler(
            [make_snapshot(0)],
            [0.0],
        )
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()
        self.addCleanup(self.temporary_directory.cleanup)

    def install_sampler(
        self,
        snapshots: list[dict[str, object]],
        clock_values: list[float],
    ) -> None:
        readings = deque(snapshots)
        times = iter(clock_values)
        sampler = NetworkSampler(
            snapshot_reader=readings.popleft,
            monotonic_clock=lambda: next(times),
            sample_callback=app_module.process_system_sample,
        )
        sampler_patch = patch.object(app_module, "network_sampler", sampler)
        sampler_patch.start()
        self.addCleanup(sampler_patch.stop)

    def test_wsgi_requires_explicit_app_environment(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "explicitly set"):
            app_module._resolve_app_environment(None, running_as_main=False)
        with self.assertRaisesRegex(RuntimeError, "either 'development' or 'production'"):
            app_module._resolve_app_environment("staging", running_as_main=False)
        self.assertEqual(
            app_module._resolve_app_environment(None, running_as_main=True),
            "development",
        )

    def test_production_requires_non_empty_auth_credentials(self) -> None:
        invalid_credentials = (
            (None, None),
            ("analyst", None),
            (None, "password"),
            (" ", "password"),
            ("analyst", "  "),
        )
        for username, password in invalid_credentials:
            with self.subTest(username=username, password=password):
                with self.assertRaises(RuntimeError):
                    app_module._configure_auth("production", username, password)

        enabled, username, password = app_module._configure_auth(
            "production",
            " analyst ",
            "password",
        )
        self.assertTrue(enabled)
        self.assertEqual(username, "analyst")
        self.assertEqual(password, "password")

    def test_local_development_allows_missing_auth_credentials(self) -> None:
        self.assertEqual(
            app_module._resolve_app_environment(None, running_as_main=True),
            "development",
        )
        enabled, username, password = app_module._configure_auth(
            "development",
            None,
            None,
        )
        self.assertFalse(enabled)
        self.assertEqual(username, "")
        self.assertEqual(password, "")

    def test_basic_auth_protects_routes_when_enabled(self) -> None:
        auth_header = "Basic " + base64.b64encode(
            b"analyst:strong-test-password"
        ).decode("ascii")
        with (
            patch.object(app_module, "AUTH_ENABLED", True),
            patch.object(app_module, "AUTH_USERNAME", "analyst"),
            patch.object(app_module, "AUTH_PASSWORD", "strong-test-password"),
        ):
            unauthorized = self.client.patch(
                "/api/events/1",
                json={"status": "Resolved"},
            )
            self.assertEqual(unauthorized.status_code, 401)
            self.assertEqual(
                unauthorized.headers["WWW-Authenticate"],
                'Basic realm="SENTINEL AI"',
            )

            authorized = self.client.patch(
                "/api/events/1",
                json={"status": "Resolved"},
                headers={"Authorization": auth_header},
            )
            self.assertEqual(authorized.status_code, 200)
            self.assertEqual(authorized.get_json()["status"], "Resolved")

    def test_existing_pages_and_api_response_shapes_remain_available(self) -> None:
        for path in ("/", "/alerts", "/traffic", "/devices", "/reports"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 200)

        monitor = self.client.get("/api/monitoring/system")
        self.assertEqual(monitor.status_code, 200)
        self.assertEqual(
            set(monitor.get_json()),
            {
                "timestamp",
                "interfaces",
                "totals",
                "delta",
                "counter_resets",
                "errors",
            },
        )
        self.assertEqual(self.client.get("/api/reports.csv").status_code, 200)

    def test_generated_alert_is_persisted_and_exposed_through_existing_apis(self) -> None:
        readings = [
            make_snapshot(0, 0, 0, 0),
            make_snapshot(2, 2, 2, 2),
            make_snapshot(4, 4, 4, 4),
            make_snapshot(44, 6, 6, 6),
            make_snapshot(84, 8, 8, 8),
            make_snapshot(124, 10, 10, 10),
        ]
        self.install_sampler(readings, [0.0, 2.0, 4.0, 6.0, 8.0, 10.0])

        for _ in readings:
            app_module.network_sampler.sample_once()

        anomalies = self.client.get("/api/events?origin=anomaly").get_json()
        demos = self.client.get("/api/events?origin=demo").get_json()
        self.assertEqual(anomalies["total"], 1)
        self.assertEqual(demos["total"], 6)

        event = anomalies["events"][0]
        self.assertEqual(event["origin"], "anomaly")
        self.assertEqual(event["rule_id"], "local.network.bytes_received.high_traffic")
        self.assertEqual(event["source_ip"], None)
        self.assertEqual(event["source_label"], "Local system (aggregate counters)")
        self.assertTrue(event["condition_active"])
        self.assertIn("observed_rate", event["evidence"])

        detail = self.client.get(f"/api/events/{event['id']}").get_json()
        self.assertEqual(detail["event_code"], event["event_code"])
        self.assertEqual(detail["evidence"], event["evidence"])

        updated = self.client.patch(
            f"/api/events/{event['id']}",
            json={"status": "Investigating"},
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.get_json()["status"], "Investigating")
        self.assertTrue(updated.get_json()["condition_active"])

        csv_response = self.client.get("/api/reports.csv")
        self.assertIn(b"Origin", csv_response.data)
        self.assertIn(b"local.network.bytes_received.high_traffic", csv_response.data)

    def test_invalid_origin_filter_is_rejected(self) -> None:
        response = self.client.get("/api/events?origin=unknown")
        self.assertEqual(response.status_code, 400)

    def test_status_update_rejects_non_object_json(self) -> None:
        event = self.client.get("/api/events").get_json()["events"][0]
        event_url = f"/api/events/{event['id']}"

        for payload in ([], "Investigating", None):
            with self.subTest(payload_type=type(payload).__name__):
                response = self.client.patch(event_url, json=payload)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(
                    response.get_json(),
                    {"error": "A JSON object is required."},
                )

        malformed = self.client.patch(
            event_url,
            data="{",
            content_type="application/json",
        )
        self.assertEqual(malformed.status_code, 400)

    def test_transition_upserts_existing_active_anomaly(self) -> None:
        first_id = persist_anomaly_transition(
            self.database_path, test_transition("opened")
        )
        second_id = persist_anomaly_transition(
            self.database_path, test_transition("updated")
        )
        self.assertEqual(first_id, second_id)
        self.assertEqual(
            self.client.get("/api/events?origin=anomaly").get_json()["total"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
