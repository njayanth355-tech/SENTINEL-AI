import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from monitoring.anomaly_config import AnomalyConfig, RATE_FIELDS
from monitoring.anomaly_detector import AnomalyDetector, AnomalyTransition
from monitoring.event_store import (
    load_anomaly_state,
    migrate_database,
    persist_anomaly_transition,
    persist_detector_result,
    save_anomaly_state,
)


_LEGACY_FIELDS = (
    "id",
    "event_code",
    "title",
    "severity",
    "source_ip",
    "status",
    "description",
    "created_at",
    "updated_at",
)


def create_legacy_database(path: Path) -> list[tuple[object, ...]]:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """
            CREATE TABLE security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_code TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                description TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.executemany(
            """
            INSERT INTO security_events (
                event_code, title, severity, source_ip, status, description,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "ALT-1000",
                    "Demo event one",
                    "High",
                    "192.0.2.10",
                    "New",
                    "First preserved event.",
                    "2026-12-07T10:00:00",
                    "2026-12-07T10:00:00",
                ),
                (
                    "ALT-1001",
                    "Demo event two",
                    "Low",
                    "192.0.2.11",
                    "Resolved",
                    "Second preserved event.",
                    "2026-12-07T10:01:00",
                    "2026-12-07T10:02:00",
                ),
            ],
        )
        connection.commit()
        return connection.execute(
            "SELECT " + ", ".join(_LEGACY_FIELDS) + " FROM security_events ORDER BY id"
        ).fetchall()
    finally:
        connection.close()


def transition(kind: str, rate: float = 120.0) -> AnomalyTransition:
    return AnomalyTransition(
        kind=kind,
        anomaly_key="local-system:aggregate:bytes_received",
        rule_id="local.network.bytes_received.high_traffic",
        metric="bytes_received",
        severity="Medium",
        title="Unusually high inbound byte rate",
        timestamp="2026-12-07T10:10:00+00:00",
        observed_rate=rate,
        baseline_median=10.0,
        threshold=100.0,
        evidence={
            "metric": "bytes_received",
            "observed_rate": rate,
            "unit": "bytes/s",
            "baseline_median": 10.0,
            "threshold": 100.0,
            "sample_timestamp": "2026-12-07T10:10:00+00:00",
        },
    )


def detector_sample(rate: float) -> dict[str, object]:
    return {
        "timestamp": "2026-12-07T10:10:00+00:00",
        "interfaces": ["test0"],
        "totals": {metric: 1000 for metric in RATE_FIELDS},
        "delta": {metric: int(rate * 2.0) for metric in RATE_FIELDS},
        "counter_resets": [],
        "errors": [],
    }


class EventStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "sentinel.db"
        self.addCleanup(self.temporary_directory.cleanup)

    def test_migration_preserves_legacy_rows_and_is_idempotent(self) -> None:
        legacy_rows = create_legacy_database(self.database_path)

        migrate_database(self.database_path)
        migrate_database(self.database_path)

        connection = sqlite3.connect(self.database_path)
        try:
            migrated_rows = connection.execute(
                "SELECT " + ", ".join(_LEGACY_FIELDS)
                + " FROM security_events ORDER BY id"
            ).fetchall()
            metadata = connection.execute(
                "SELECT origin, source_label, rule_id, evidence_json, condition_active "
                "FROM security_events ORDER BY id"
            ).fetchall()
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            source_ip_not_null = next(
                row[3]
                for row in connection.execute("PRAGMA table_info(security_events)")
                if row[1] == "source_ip"
            )
        finally:
            connection.close()

        self.assertEqual(migrated_rows, legacy_rows)
        self.assertEqual(version, 1)
        self.assertEqual(source_ip_not_null, 0)
        self.assertEqual(
            metadata,
            [("demo", None, None, None, 0), ("demo", None, None, None, 0)],
        )

    def test_migration_failure_rolls_back_without_dropping_legacy_table(self) -> None:
        connection = sqlite3.connect(self.database_path)
        connection.execute("CREATE TABLE security_events (id INTEGER PRIMARY KEY)")
        connection.execute("INSERT INTO security_events(id) VALUES (17)")
        connection.commit()
        connection.close()

        with self.assertRaises(RuntimeError):
            migrate_database(self.database_path)

        connection = sqlite3.connect(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT id FROM security_events").fetchall(),
                [(17,)],
            )
            self.assertIsNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='security_events_new'"
                ).fetchone()
            )
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)
        finally:
            connection.close()

    def test_active_alerts_are_updated_deduplicated_and_rearmed_after_clear(self) -> None:
        migrate_database(self.database_path)

        first_id = persist_anomaly_transition(self.database_path, transition("opened"))
        update_id = persist_anomaly_transition(
            self.database_path, transition("updated", rate=150.0)
        )
        self.assertEqual(update_id, first_id)

        connection = sqlite3.connect(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0],
                1,
            )
            row = connection.execute(
                "SELECT event_code, origin, source_ip, source_label, rule_id, "
                "condition_active, evidence_json FROM security_events"
            ).fetchone()
            self.assertEqual(row[1:6], (
                "anomaly",
                None,
                "Local system (aggregate counters)",
                "local.network.bytes_received.high_traffic",
                1,
            ))
            self.assertEqual(json.loads(row[6])["observed_rate"], 150.0)
            self.assertTrue(row[0].startswith("ANOM-"))
        finally:
            connection.close()

        cleared_id = persist_anomaly_transition(
            self.database_path, transition("cleared", rate=5.0)
        )
        self.assertEqual(cleared_id, first_id)
        rearmed_id = persist_anomaly_transition(
            self.database_path, transition("opened", rate=140.0)
        )
        self.assertNotEqual(rearmed_id, first_id)

        connection = sqlite3.connect(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0],
                2,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT condition_active FROM security_events ORDER BY id"
                ).fetchall(),
                [(0,), (1,)],
            )
        finally:
            connection.close()

    def test_detector_state_round_trips_as_derived_state(self) -> None:
        migrate_database(self.database_path)
        state = {
            "version": 1,
            "metrics": {"bytes_received": {"rates": [1.0, 2.0]}},
        }

        save_anomaly_state(self.database_path, state)

        self.assertEqual(load_anomaly_state(self.database_path), state)

    def test_detector_restart_restores_baseline_and_active_alert_without_duplicate(self) -> None:
        migrate_database(self.database_path)
        config = AnomalyConfig(
            warmup_samples=2,
            baseline_window_samples=8,
            consecutive_breaches=2,
            consecutive_normal_samples=2,
            absolute_rate_floors={metric: 10.0 for metric in RATE_FIELDS},
        )
        detector = AnomalyDetector(config)

        for _ in range(2):
            transitions = detector.process_sample(detector_sample(1.0), 2.0)
            persist_detector_result(
                self.database_path, detector.export_state(), transitions
            )
        for _ in range(2):
            transitions = detector.process_sample(detector_sample(20.0), 2.0)
            event_ids = persist_detector_result(
                self.database_path, detector.export_state(), transitions
            )
        self.assertEqual(transitions[0].kind, "opened")
        self.assertEqual(len(event_ids), len(RATE_FIELDS))

        restarted_detector = AnomalyDetector(config)
        saved_state = load_anomaly_state(self.database_path)
        self.assertIsNotNone(saved_state)
        restarted_detector.restore_state(saved_state)

        updated = restarted_detector.process_sample(detector_sample(20.0), 2.0)
        updated_ids = persist_detector_result(
            self.database_path, restarted_detector.export_state(), updated
        )
        self.assertEqual(updated[0].kind, "updated")
        self.assertEqual(updated_ids, event_ids)

        restarted_detector.process_sample(detector_sample(1.0), 2.0)
        cleared = restarted_detector.process_sample(detector_sample(1.0), 2.0)
        persist_detector_result(
            self.database_path, restarted_detector.export_state(), cleared
        )
        self.assertEqual(cleared[0].kind, "cleared")

        connection = sqlite3.connect(self.database_path)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM security_events WHERE origin='anomaly'"
                ).fetchone()[0],
                len(RATE_FIELDS),
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM security_events "
                    "WHERE origin='anomaly' AND condition_active=0"
                ).fetchone()[0],
                len(RATE_FIELDS),
            )
        finally:
            connection.close()

    def test_detector_state_and_alert_transition_commit_atomically(self) -> None:
        migrate_database(self.database_path)
        invalid_transition = replace(transition("opened"), kind="invalid")

        with self.assertRaises(ValueError):
            persist_detector_result(
                self.database_path,
                {"version": 1, "metrics": {}},
                [invalid_transition],
            )

        self.assertIsNone(load_anomaly_state(self.database_path))
        connection = sqlite3.connect(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0],
                0,
            )
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
