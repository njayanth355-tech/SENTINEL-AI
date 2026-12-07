import json
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from monitoring.anomaly_detector import AnomalyTransition


_SCHEMA_VERSION = 1
_LEGACY_EVENT_FIELDS = (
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


def migrate_database(database_path: str | Path) -> None:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > _SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {version} is newer than supported version "
                f"{_SCHEMA_VERSION}."
            )
        if version < 1:
            _migrate_events_table(connection)
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS anomaly_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_events_origin_status
                ON security_events(origin, status)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_events_created_at
                ON security_events(created_at)
                """
            )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS
                    uq_security_events_active_anomaly
                ON security_events(anomaly_key)
                WHERE origin = 'anomaly'
                    AND condition_active = 1
                    AND anomaly_key IS NOT NULL
                """
            )
            connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        else:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS anomaly_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _migrate_events_table(connection: sqlite3.Connection) -> None:
    table_exists = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events'"
    ).fetchone()
    if table_exists is None:
        _create_events_table(connection, "security_events")
        return

    leftover = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events_new'"
    ).fetchone()
    if leftover is not None:
        raise RuntimeError("Incomplete prior security_events migration detected.")

    existing_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(security_events)")
    }
    if not set(_LEGACY_EVENT_FIELDS).issubset(existing_columns):
        raise RuntimeError("Existing security_events table has an unsupported schema.")

    legacy_rows = connection.execute(
        "SELECT " + ", ".join(_LEGACY_EVENT_FIELDS) + " FROM security_events ORDER BY id"
    ).fetchall()
    _create_events_table(connection, "security_events_new")
    connection.execute(
        """
        INSERT INTO security_events_new (
            id, event_code, title, severity, source_ip, status, description,
            created_at, updated_at, origin
        )
        SELECT
            id, event_code, title, severity, source_ip, status, description,
            created_at, updated_at, 'demo'
        FROM security_events
        ORDER BY id
        """
    )
    copied_rows = connection.execute(
        "SELECT " + ", ".join(_LEGACY_EVENT_FIELDS) + " "
        "FROM security_events_new ORDER BY id"
    ).fetchall()
    if copied_rows != legacy_rows:
        raise RuntimeError("Security event migration failed row-preservation check.")

    connection.execute("DROP TABLE security_events")
    connection.execute(
        "ALTER TABLE security_events_new RENAME TO security_events"
    )


def _create_events_table(connection: sqlite3.Connection, table_name: str) -> None:
    if table_name not in {"security_events", "security_events_new"}:
        raise ValueError("Invalid security event table name.")
    connection.execute(
        f"""
        CREATE TABLE {table_name} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_code TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT,
            status TEXT NOT NULL DEFAULT 'New',
            description TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            origin TEXT NOT NULL DEFAULT 'demo'
                CHECK (origin IN ('demo', 'anomaly')),
            source_label TEXT,
            rule_id TEXT,
            evidence_json TEXT,
            anomaly_key TEXT,
            condition_active INTEGER NOT NULL DEFAULT 0
                CHECK (condition_active IN (0, 1)),
            last_seen_at TEXT
        )
        """
    )


def load_anomaly_state(database_path: str | Path) -> dict[str, Any] | None:
    connection = _connect(database_path)
    try:
        row = connection.execute(
            "SELECT state_json FROM anomaly_state WHERE id = 1"
        ).fetchone()
        return json.loads(row[0]) if row is not None else None
    finally:
        connection.close()


def save_anomaly_state(database_path: str | Path, state: dict[str, Any]) -> None:
    serialized = json.dumps(state, separators=(",", ":"), allow_nan=False)
    updated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    connection = _connect(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            INSERT INTO anomaly_state(id, state_json, updated_at)
            VALUES (1, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                state_json = excluded.state_json,
                updated_at = excluded.updated_at
            """,
            (serialized, updated_at),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def persist_anomaly_transition(
    database_path: str | Path,
    transition: AnomalyTransition,
) -> int | None:
    connection = _connect(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        event_id = _persist_transition(connection, transition, now)
        connection.commit()
        return event_id
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def persist_detector_result(
    database_path: str | Path,
    state: dict[str, Any],
    transitions: list[AnomalyTransition],
) -> list[int | None]:
    serialized = json.dumps(state, separators=(",", ":"), allow_nan=False)
    updated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    connection = _connect(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            INSERT INTO anomaly_state(id, state_json, updated_at)
            VALUES (1, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                state_json = excluded.state_json,
                updated_at = excluded.updated_at
            """,
            (serialized, updated_at),
        )
        event_ids = [
            _persist_transition(connection, transition, updated_at)
            for transition in transitions
        ]
        connection.commit()
        return event_ids
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _persist_transition(
    connection: sqlite3.Connection,
    transition: AnomalyTransition,
    now: str,
) -> int | None:
    if transition.kind not in {"opened", "updated", "cleared"}:
        raise ValueError(f"Unsupported anomaly transition: {transition.kind}")

    if transition.kind == "cleared":
        connection.execute(
            """
            UPDATE security_events
            SET condition_active = 0, last_seen_at = ?, updated_at = ?
            WHERE origin = 'anomaly' AND anomaly_key = ?
                AND condition_active = 1
            """,
            (transition.timestamp, now, transition.anomaly_key),
        )
        row = connection.execute(
            """
            SELECT id FROM security_events
            WHERE origin = 'anomaly' AND anomaly_key = ?
            ORDER BY id DESC LIMIT 1
            """,
            (transition.anomaly_key,),
        ).fetchone()
        return int(row[0]) if row is not None else None

    evidence_json = json.dumps(
        transition.evidence, separators=(",", ":"), allow_nan=False
    )
    description = (
        f"{transition.title}: {transition.observed_rate:.3f} "
        f"{transition.evidence['unit']}; baseline "
        f"{transition.baseline_median:.3f}; threshold "
        f"{transition.threshold:.3f}."
    )
    row = connection.execute(
        """
        SELECT id FROM security_events
        WHERE origin = 'anomaly' AND anomaly_key = ? AND condition_active = 1
        """,
        (transition.anomaly_key,),
    ).fetchone()
    if row is not None:
        event_id = int(row[0])
        connection.execute(
            """
            UPDATE security_events
            SET severity = ?, description = ?, rule_id = ?, evidence_json = ?,
                source_label = ?, last_seen_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                transition.severity,
                description,
                transition.rule_id,
                evidence_json,
                "Local system (aggregate counters)",
                transition.timestamp,
                now,
                event_id,
            ),
        )
        return event_id

    event_code = f"ANOM-{uuid.uuid4().hex[:12].upper()}"
    cursor = connection.execute(
        """
        INSERT INTO security_events (
            event_code, title, severity, source_ip, status, description,
            created_at, updated_at, origin, source_label, rule_id,
            evidence_json, anomaly_key, condition_active, last_seen_at
        ) VALUES (?, ?, ?, NULL, 'New', ?, ?, ?, 'anomaly', ?, ?, ?, ?, 1, ?)
        """,
        (
            event_code,
            transition.title,
            transition.severity,
            description,
            now,
            now,
            "Local system (aggregate counters)",
            transition.rule_id,
            evidence_json,
            transition.anomaly_key,
            transition.timestamp,
        ),
    )
    return int(cursor.lastrowid)


def _connect(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection
