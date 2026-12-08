from datetime import datetime, timedelta
from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import random
import secrets
import sqlite3

from flask import Flask, Response, jsonify, render_template, request, abort

from monitoring.anomaly_config import AnomalyConfig
from monitoring.anomaly_detector import AnomalyDetector
from monitoring.event_store import (
    load_anomaly_state,
    migrate_database,
    persist_detector_result,
)
from monitoring.sampler import NetworkSampler
from monitoring.system_monitor import SystemNetworkData

app = Flask(__name__)


def _resolve_app_environment(
    app_environment: str | None,
    running_as_main: bool,
) -> str:
    if app_environment is None or not app_environment.strip():
        if running_as_main:
            return "development"
        raise RuntimeError(
            "APP_ENV must be explicitly set to 'production' for WSGI deployment."
        )

    app_environment = app_environment.strip().lower()
    if app_environment not in {"development", "production"}:
        raise RuntimeError("APP_ENV must be either 'development' or 'production'.")
    return app_environment


def _configure_auth(
    app_environment: str,
    username: str | None,
    password: str | None,
) -> tuple[bool, str, str]:
    auth_username = (username or "").strip()
    auth_password = password or ""
    has_auth_username = bool(auth_username)
    has_auth_password = bool(auth_password.strip())
    if has_auth_username != has_auth_password:
        raise RuntimeError(
            "SENTINEL_AUTH_USERNAME and SENTINEL_AUTH_PASSWORD must be set together."
        )
    if app_environment == "production" and not has_auth_username:
        raise RuntimeError(
            "SENTINEL_AUTH_USERNAME and SENTINEL_AUTH_PASSWORD must be set "
            "when APP_ENV=production."
        )
    return has_auth_username and has_auth_password, auth_username, auth_password


app_environment = _resolve_app_environment(
    os.environ.get("APP_ENV"),
    __name__ == "__main__",
)
is_local_development = app_environment == "development"
secret_key = os.environ.get("SECRET_KEY")
if not secret_key or not secret_key.strip():
    if not is_local_development:
        raise RuntimeError("SECRET_KEY must be set when APP_ENV=production.")
    secret_key = secrets.token_urlsafe(32)
app.config["SECRET_KEY"] = secret_key
AUTH_ENABLED, AUTH_USERNAME, AUTH_PASSWORD = _configure_auth(
    app_environment,
    os.environ.get("SENTINEL_AUTH_USERNAME"),
    os.environ.get("SENTINEL_AUTH_PASSWORD"),
)
BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DB_PATH = Path(
    os.environ.get("SENTINEL_AI_DATABASE", str(INSTANCE_DIR / "sentinel.db"))
).resolve()
VALID_STATUSES = {"New", "Investigating", "Resolved"}
VALID_EVENT_ORIGINS = {"demo", "anomaly"}
anomaly_detector = AnomalyDetector(AnomalyConfig.from_environment())


def process_system_sample(
    sample: SystemNetworkData,
    elapsed_seconds: float | None,
) -> None:
    transitions = anomaly_detector.process_sample(sample, elapsed_seconds)
    persist_detector_result(DB_PATH, anomaly_detector.export_state(), transitions)


network_sampler = NetworkSampler(
    max_sample_gap_seconds=anomaly_detector.config.max_sample_gap_seconds,
    sample_callback=process_system_sample,
    logger=app.logger,
)

DEMO_EVENTS = [
    ("Repeated connection attempts", "High", "192.0.2.73", "Multiple connection attempts were represented in the demo event stream."),
    ("Unexpected outbound activity", "Medium", "192.0.2.93", "An illustrative outbound-traffic pattern was added for interface testing."),
    ("Repeated connection attempts", "High", "192.0.2.173", "A second example event for testing alert review and status changes."),
    ("Unknown device observed", "Low", "192.0.2.222", "An example device observation. No real device was discovered."),
    ("Policy rule triggered", "High", "192.0.2.72", "A sample policy event for testing severity filters."),
    ("Unusual traffic spike", "Medium", "192.0.2.81", "A simulated traffic spike used to populate the dashboard."),
]

@contextmanager
def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    migrate_database(DB_PATH)
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        if count == 0:
            now = datetime.now()
            demo_statuses = ["Investigating", "New", "Investigating", "Resolved", "New", "Investigating"]
            for i, (title, severity, source, description) in enumerate(DEMO_EVENTS):
                created = now - timedelta(minutes=[48, 32, 22, 17, 12, 5][i])
                conn.execute("""
                    INSERT INTO security_events
                    (event_code, title, severity, source_ip, status, description, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"ALT-{1000+i}", title, severity, source, demo_statuses[i],
                    description, created.isoformat(timespec="seconds"), created.isoformat(timespec="seconds")
                ))

def serialize_event(row):
    created = datetime.fromisoformat(row["created_at"])
    updated = datetime.fromisoformat(row["updated_at"])
    if created.tzinfo is not None:
        created = created.astimezone()
    if updated.tzinfo is not None:
        updated = updated.astimezone()
    evidence = (
        json.loads(row["evidence_json"])
        if row["evidence_json"] is not None
        else None
    )
    last_seen = (
        datetime.fromisoformat(row["last_seen_at"])
        if row["last_seen_at"] is not None
        else None
    )
    if last_seen is not None and last_seen.tzinfo is not None:
        last_seen = last_seen.astimezone()
    return {
        "id": row["id"], "event_code": row["event_code"], "title": row["title"],
        "severity": row["severity"], "source_ip": row["source_ip"],
        "status": row["status"], "description": row["description"],
        "created_at": created.strftime("%d %b %Y, %I:%M:%S %p"),
        "time": created.strftime("%H:%M"),
        "updated_at": updated.strftime("%d %b %Y, %I:%M:%S %p"),
        "origin": row["origin"],
        "source_label": row["source_label"],
        "rule_id": row["rule_id"],
        "evidence": evidence,
        "condition_active": bool(row["condition_active"]),
        "last_seen_at": (
            last_seen.strftime("%d %b %Y, %I:%M:%S %p")
            if last_seen is not None
            else None
        ),
    }


def fetch_events(search="", severity="", status="", origin=""):
    query = "SELECT * FROM security_events WHERE 1=1"
    params = []
    if search:
        query += (
            " AND (event_code LIKE ? OR title LIKE ? "
            "OR COALESCE(source_ip, '') LIKE ? "
            "OR COALESCE(source_label, '') LIKE ? "
            "OR COALESCE(rule_id, '') LIKE ?)"
        )
        term = f"%{search}%"
        params.extend([term, term, term, term, term])
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if status:
        query += " AND status = ?"
        params.append(status)
    if origin:
        query += " AND origin = ?"
        params.append(origin)
    query += " ORDER BY created_at DESC"
    with get_db() as conn:
        rows = conn.execute(query, params).fetchall()
    return [serialize_event(row) for row in rows]


@app.before_request
def require_basic_authentication():
    if not AUTH_ENABLED:
        return None

    authorization = request.authorization
    if authorization is not None and authorization.type.lower() == "basic":
        username_matches = hmac.compare_digest(
            (authorization.username or "").encode("utf-8"),
            AUTH_USERNAME.encode("utf-8"),
        )
        password_matches = hmac.compare_digest(
            (authorization.password or "").encode("utf-8"),
            AUTH_PASSWORD.encode("utf-8"),
        )
        if username_matches and password_matches:
            return None

    return Response(
        "Authentication required.",
        status=401,
        headers={"WWW-Authenticate": 'Basic realm="SENTINEL AI"'},
    )


@app.before_request
def start_network_sampler():
    if not app.config.get("TESTING", False):
        network_sampler.start()


@app.route("/")
def index():
    return render_template("index.html")

@app.route("/alerts")
def alerts_page():
    return render_template("alerts.html")

@app.route("/api/dashboard")
def dashboard_api():
    now = datetime.now()
    traffic = [
        {"time": (now - timedelta(minutes=i * 5)).strftime("%H:%M"), "packets": random.randint(35, 115)}
        for i in range(11, -1, -1)
    ]
    events = fetch_events()
    open_alerts = sum(1 for event in events if event["status"] != "Resolved")
    return jsonify({
        "packets": sum(item["packets"] for item in traffic),
        "alerts": open_alerts,
        "devices": 21,
        "health": "Healthy" if open_alerts < 5 else "Attention",
        "traffic": traffic,
        "alerts_list": events[:6],
        "updated_at": now.strftime("%d %b %Y, %I:%M:%S %p")
    })

@app.route("/api/monitoring/system", methods=["GET"])
def system_monitor_api():
    try:
        data = network_sampler.get_latest_snapshot()
        if data is None:
            data = network_sampler.sample_once()
        return jsonify(data)
    except Exception:
        app.logger.exception("System network monitoring endpoint failed.")
        return jsonify({"error": "System network monitoring data is unavailable."}), 500

@app.route("/api/events")
def events_api():
    origin = request.args.get("origin", "").strip()
    if origin and origin not in VALID_EVENT_ORIGINS:
        return jsonify({"error": "Origin must be demo or anomaly."}), 400
    events = fetch_events(
        search=request.args.get("q", "").strip(),
        severity=request.args.get("severity", "").strip(),
        status=request.args.get("status", "").strip(),
        origin=origin,
    )
    return jsonify({"events": events, "total": len(events)})

@app.route("/api/events/<int:event_id>")
def event_detail_api(event_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM security_events WHERE id = ?", (event_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(serialize_event(row))

@app.route("/api/events/<int:event_id>", methods=["PATCH"])
def update_event_api(event_id):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    status = payload.get("status")
    if status not in VALID_STATUSES:
        return jsonify({"error": "Status must be New, Investigating, or Resolved."}), 400
    now = datetime.now().isoformat(timespec="seconds")
    with get_db() as conn:
        cursor = conn.execute(
            "UPDATE security_events SET status = ?, updated_at = ? WHERE id = ?",
            (status, now, event_id)
        )
        if cursor.rowcount == 0:
            return jsonify({"error": "Event not found."}), 404
        row = conn.execute("SELECT * FROM security_events WHERE id = ?", (event_id,)).fetchone()
    return jsonify(serialize_event(row))


@app.route("/traffic")
def traffic():
    return render_template("traffic.html")

@app.route("/devices")
def devices():
    return render_template("devices.html")

@app.route("/reports")
def reports():
    return render_template("reports.html")

@app.route("/api/traffic")
def traffic_api():
    now = datetime.now()
    samples = [
        {"time": (now - timedelta(minutes=i * 5)).strftime("%H:%M"), "packets": random.randint(35, 115), "inbound": random.randint(20, 75), "outbound": random.randint(10, 50)}
        for i in range(23, -1, -1)
    ]
    return jsonify({"samples": samples, "total": sum(x["packets"] for x in samples), "average": round(sum(x["packets"] for x in samples)/len(samples)), "source": "Simulated demo telemetry"})

@app.route("/api/devices")
def devices_api():
    # Reserved documentation IP ranges are used; these are illustrative records only.
    devices = [
        {"name":"Analyst Workstation","ip":"192.0.2.10","type":"Workstation","status":"Online","last_seen":"Just now"},
        {"name":"Development Server","ip":"192.0.2.20","type":"Server","status":"Online","last_seen":"1 min ago"},
        {"name":"Test Laptop","ip":"192.0.2.31","type":"Laptop","status":"Online","last_seen":"2 min ago"},
        {"name":"Demo IoT Sensor","ip":"192.0.2.45","type":"IoT device","status":"Idle","last_seen":"18 min ago"},
        {"name":"Network Printer","ip":"192.0.2.55","type":"Printer","status":"Online","last_seen":"4 min ago"},
        {"name":"Lab Virtual Machine","ip":"192.0.2.66","type":"Virtual machine","status":"Online","last_seen":"Just now"},
    ]
    return jsonify({"devices": devices, "total": len(devices), "online": sum(d["status"] == "Online" for d in devices), "source": "Illustrative demo inventory; no network scan is performed."})

@app.route("/api/reports.csv")
def reports_csv():
    import csv
    from io import StringIO
    from flask import Response
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Event ID", "Created", "Event", "Source IP (test)", "Severity", "Status",
        "Description", "Origin", "Source label", "Rule ID", "Condition active",
        "Last seen", "Evidence"
    ])
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT event_code, created_at, title, source_ip, severity, status,
                   description, origin, source_label, rule_id, condition_active,
                   last_seen_at, evidence_json
            FROM security_events ORDER BY created_at DESC
            """
        ).fetchall()
    for row in rows:
        writer.writerow(list(row))
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=sentinel-demo-report.csv"})

init_db()
saved_anomaly_state = load_anomaly_state(DB_PATH)
if saved_anomaly_state is not None:
    anomaly_detector.restore_state(saved_anomaly_state)

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=host, port=port, debug=False)
