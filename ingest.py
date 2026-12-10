"""Event ingestion, normalization, and detection pipeline for the Mini SIEM."""

import csv
import io
import json
from datetime import datetime, timezone

from database import get_db
from detector import analyze_event, correlate_event, should_alert

REQUIRED = {"timestamp", "source", "event_type"}


def normalize(item):
    """Validate and normalize a raw event dictionary."""
    if not isinstance(item, dict):
        raise ValueError("Each event must be a JSON object.")
    missing = REQUIRED - set(item.keys())
    if missing:
        raise ValueError("Missing required field(s): " + ", ".join(sorted(missing)))
    return {
        "timestamp": str(item.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        "source": str(item.get("source", "unknown"))[:200],
        "event_type": str(item.get("event_type", "unknown"))[:200],
        "username": str(item.get("username", ""))[:120],
        "source_ip": str(item.get("source_ip", ""))[:64],
        "details": str(item.get("details", ""))[:2000],
    }


def parse_upload(uploaded):
    """Parse an uploaded CSV, JSON, or NDJSON file into a list of normalized events."""
    name = (uploaded.filename or "").lower()
    raw = uploaded.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Could not read file. Check that it is valid UTF-8.") from exc

    if name.endswith(".json"):
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("events", [data])
        if not isinstance(data, list):
            raise ValueError("JSON must be a list of event objects or an object containing an events list.")
        return [normalize(x) for x in data]

    if name.endswith(".ndjson") or name.endswith(".jsonl"):
        events = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                events.append(normalize(json.loads(line)))
        return events

    if name.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        return [normalize(row) for row in reader]

    raise ValueError("Only .csv, .json, and .ndjson files are supported.")


def parse_json_payload(payload):
    """Parse a JSON API payload (dict or list) into a list of normalized events."""
    if isinstance(payload, dict):
        payload = payload.get("events", [payload])
    if not isinstance(payload, list):
        raise ValueError("Payload must be a list of event objects or an object containing an events list.")
    return [normalize(x) for x in payload]


def _is_duplicate(db, event):
    """Check whether an identical event already exists in the database."""
    row = db.execute(
        """SELECT 1 FROM events
           WHERE timestamp = ? AND source = ? AND event_type = ?
             AND source_ip = ? AND username = ? AND details = ?
           LIMIT 1""",
        (
            event["timestamp"],
            event["source"],
            event["event_type"],
            event["source_ip"],
            event["username"],
            event["details"],
        ),
    ).fetchone()
    return row is not None


def ingest_events_with_stats(items, deduplicate=False):
    """Ingest events, run detection + correlation + anomaly scoring, and return stats.

    Returns a tuple of (ingested_count, alerts_generated, skipped_duplicates).
    """
    db = get_db()
    count = 0
    alert_count = 0
    skipped = 0
    now = datetime.now(timezone.utc).isoformat()

    for raw in items:
        event = normalize(raw)
        if deduplicate and _is_duplicate(db, event):
            skipped += 1
            continue

        result = analyze_event(event)
        result = correlate_event(db, event, result)

        cur = db.execute(
            """INSERT INTO events
               (timestamp, source, event_type, username, source_ip, details,
                risk_score, anomaly_score)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event["timestamp"],
                event["source"],
                event["event_type"],
                event["username"],
                event["source_ip"],
                event["details"],
                result["risk_score"],
                result["anomaly_score"],
            ),
        )
        event_id = cur.lastrowid
        count += 1

        if should_alert(result):
            db.execute(
                """INSERT INTO alerts
                   (event_id, severity, reason, mitre_ids, remediation,
                    status, created_at)
                   VALUES (?, ?, ?, ?, ?, 'Open', ?)""",
                (
                    event_id,
                    result["severity"],
                    result["reason"],
                    ", ".join(result["mitre_ids"]),
                    result["remediation"],
                    now,
                ),
            )
            alert_count += 1

    db.commit()
    return count, alert_count, skipped
