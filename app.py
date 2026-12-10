"""Flask web application and JSON API for AI-Powered Mini SIEM."""

import csv
from datetime import datetime, timezone
import hmac
import io
import json
import os
import re
import secrets
from threading import Timer
import webbrowser
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db, init_app as init_db_app, init_db
from detector import MITRE_CATALOG, load_rules, save_rules
from ingest import ingest_events_with_stats, parse_json_payload, parse_upload

PAGE_SIZE = 25
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
VALID_ALERT_STATUSES = ("Open", "Acknowledged", "Resolved")


def _build_dashboard_data(db):
    total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    open_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE status = 'Open'").fetchone()[0]
    critical = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE severity = 'Critical' AND status = 'Open'"
    ).fetchone()[0]
    ml_anomalies = db.execute("SELECT COUNT(*) FROM events WHERE anomaly_score >= 45").fetchone()[0]
    recent = db.execute(
        """SELECT e.*, a.id AS alert_id, a.severity, a.reason, a.mitre_ids, a.status
           FROM events e LEFT JOIN alerts a ON a.event_id = e.id
           ORDER BY e.id DESC LIMIT 12"""
    ).fetchall()

    raw_sev = {
        row["severity"]: row["n"]
        for row in db.execute("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity").fetchall()
    }
    total_alerts = sum(raw_sev.values())
    by_severity = [
        {
            "severity": sev,
            "count": raw_sev.get(sev, 0),
            "pct": round((raw_sev.get(sev, 0) / total_alerts) * 100) if total_alerts else 0,
        }
        for sev in SEVERITY_ORDER
    ]

    top_ips = db.execute(
        """SELECT source_ip, COUNT(*) AS n, MAX(risk_score) AS max_risk
           FROM events
           WHERE source_ip != ''
           GROUP BY source_ip
           ORDER BY n DESC, max_risk DESC
           LIMIT 5"""
    ).fetchall()

    top_users = db.execute(
        """SELECT username, COUNT(*) AS n, MAX(risk_score) AS max_risk
           FROM events
           WHERE username != ''
           GROUP BY username
           ORDER BY n DESC, max_risk DESC
           LIMIT 5"""
    ).fetchall()

    timeline_rows = db.execute(
        """SELECT substr(timestamp, 1, 13) AS bucket,
                  COUNT(*) AS total_count,
                  SUM(CASE WHEN risk_score >= 35 THEN 1 ELSE 0 END) AS alert_count
           FROM events
           GROUP BY bucket
           ORDER BY bucket DESC
           LIMIT 10"""
    ).fetchall()
    max_bucket = max((row["total_count"] for row in timeline_rows), default=1)
    timeline = [
        {
            "bucket": row["bucket"].replace("T", " ") + ":00",
            "total": row["total_count"],
            "alerts": row["alert_count"],
            "pct": round((row["total_count"] / max_bucket) * 100) if max_bucket else 0,
        }
        for row in reversed(timeline_rows)
    ]

    return {
        "total": total,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "critical": critical,
        "ml_anomalies": ml_anomalies,
        "recent": recent,
        "by_severity": by_severity,
        "top_ips": top_ips,
        "top_users": top_users,
        "timeline": timeline,
    }


def _events_where_clause(q, min_risk):
    clauses = []
    params = []
    if q:
        like = f"%{q}%"
        clauses.append(
            "(source LIKE ? OR event_type LIKE ? OR username LIKE ? OR source_ip LIKE ? OR details LIKE ?)"
        )
        params.extend([like] * 5)
    if min_risk == "alerting":
        clauses.append("risk_score >= 35")
    elif min_risk == "anomaly":
        clauses.append("anomaly_score >= 45")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, tuple(params)


def _alerts_where_clause(status, severity, q):
    clauses = []
    params = []
    if status in VALID_ALERT_STATUSES:
        clauses.append("a.status = ?")
        params.append(status)
    if severity in SEVERITY_ORDER:
        clauses.append("a.severity = ?")
        params.append(severity)
    if q:
        like = f"%{q}%"
        clauses.append(
            "(a.reason LIKE ? OR a.mitre_ids LIKE ? OR a.remediation LIKE ? OR a.notes LIKE ? OR e.event_type LIKE ? OR e.source_ip LIKE ? OR e.username LIKE ?)"
        )
        params.extend([like] * 7)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, tuple(params)


def _csv_response(filename, headers, rows):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([row[col] for col in headers])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _json_export_response(filename, rows):
    payload = [dict(row) for row in rows]
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _extract_api_key():
    header_key = request.headers.get("X-API-Key", "").strip()
    if header_key:
        return header_key
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def create_app(test_config=None):
    """Create and configure the Flask SIEM application."""
    app = Flask(__name__)
    app.secret_key = os.environ.get("SECRET_KEY") or "local-development-only-change-before-deployment"
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit
    app.config["CSRF_ENABLED"] = True
    app.config["AUTH_ENABLED"] = os.environ.get("SIEM_AUTH_ENABLED", "1").lower() in ("1", "true", "yes")
    app.config["SIEM_USERNAME"] = os.environ.get("SIEM_USERNAME", "analyst")
    default_pw = os.environ.get("SIEM_PASSWORD", "siem-local-pass")
    app.config["SIEM_PASSWORD_HASH"] = generate_password_hash(default_pw)
    app.config["USING_DEFAULT_PASSWORD"] = "SIEM_PASSWORD" not in os.environ
    app.config["API_KEY"] = os.environ.get("SIEM_API_KEY", "")

    if test_config:
        app.config.update(test_config)
        if "SIEM_PASSWORD" in test_config:
            app.config["SIEM_PASSWORD_HASH"] = generate_password_hash(test_config["SIEM_PASSWORD"])
            app.config["USING_DEFAULT_PASSWORD"] = False

    init_db_app(app)
    init_db(app.config.get("DB_PATH"))

    def get_csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.context_processor
    def inject_helpers():
        return {
            "csrf_token": get_csrf_token,
            "mitre_catalog": MITRE_CATALOG,
            "auth_enabled": app.config.get("AUTH_ENABLED", True),
            "current_user": session.get("user"),
        }

    @app.before_request
    def enforce_auth_and_csrf():
        endpoint = request.endpoint or ""
        if endpoint in ("health", "static", "login"):
            pass
        elif request.path.startswith("/api/"):
            configured_key = app.config.get("API_KEY", "")
            provided_key = _extract_api_key()
            has_valid_key = bool(configured_key and provided_key and hmac.compare_digest(configured_key, provided_key))
            is_logged_in = bool(session.get("user"))

            if request.path == "/api/events":
                if configured_key and not (has_valid_key or is_logged_in):
                    return jsonify({"error": "Invalid or missing API key."}), 401
            elif app.config.get("AUTH_ENABLED", True) and not (is_logged_in or has_valid_key):
                return jsonify({"error": "Authentication required."}), 401
        elif app.config.get("AUTH_ENABLED", True) and not session.get("user"):
            return redirect(url_for("login", next=request.path))

        if not app.config.get("CSRF_ENABLED", True):
            return
        if request.method == "POST" and not request.path.startswith("/api/"):
            expected = session.get("csrf_token", "")
            provided = request.form.get("csrf_token", "")
            if not expected or not provided or not hmac.compare_digest(expected, provided):
                abort(400, description="Invalid or missing CSRF token.")

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Payload exceeds 5 MB upload limit."}), 413
        flash("File exceeds the 5 MB upload limit.", "error")
        return redirect(url_for("ingest"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not app.config.get("AUTH_ENABLED", True):
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            valid_user = hmac.compare_digest(username, app.config["SIEM_USERNAME"])
            valid_pass = check_password_hash(app.config["SIEM_PASSWORD_HASH"], password)
            if valid_user and valid_pass:
                session["user"] = username
                flash("Signed in successfully.", "success")
                next_url = request.args.get("next", "")
                if next_url.startswith("/") and not next_url.startswith("//"):
                    return redirect(next_url)
                return redirect(url_for("dashboard"))
            flash("Invalid username or password.", "error")
        return render_template(
            "login.html",
            show_default_hint=app.config.get("USING_DEFAULT_PASSWORD", False),
            default_username=app.config["SIEM_USERNAME"],
        )

    @app.post("/logout")
    def logout():
        session.pop("user", None)
        flash("Signed out.", "success")
        return redirect(url_for("login"))

    @app.route("/")
    def dashboard():
        db = get_db()
        data = _build_dashboard_data(db)
        return render_template("dashboard.html", **data)

    @app.route("/events")
    def events():
        db = get_db()
        q = request.args.get("q", "").strip()
        min_risk = request.args.get("risk", "")
        page = max(request.args.get("page", 1, type=int) or 1, 1)

        where, params = _events_where_clause(q, min_risk)
        total_count = db.execute(f"SELECT COUNT(*) FROM events {where}", params).fetchone()[0]
        total_pages = max((total_count + PAGE_SIZE - 1) // PAGE_SIZE, 1)
        page = min(page, total_pages)
        offset = (page - 1) * PAGE_SIZE

        rows = db.execute(
            f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + (PAGE_SIZE, offset),
        ).fetchall()
        return render_template(
            "events.html",
            events=rows,
            q=q,
            min_risk=min_risk,
            page=page,
            total_pages=total_pages,
            total_count=total_count,
        )

    @app.route("/events/export")
    def export_events():
        db = get_db()
        q = request.args.get("q", "").strip()
        min_risk = request.args.get("risk", "")
        fmt = request.args.get("format", "csv").lower()
        where, params = _events_where_clause(q, min_risk)
        rows = db.execute(f"SELECT * FROM events {where} ORDER BY id DESC", params).fetchall()
        if fmt == "json":
            return _json_export_response("siem_events.json", rows)
        headers = [
            "id",
            "timestamp",
            "source",
            "event_type",
            "username",
            "source_ip",
            "risk_score",
            "anomaly_score",
            "details",
        ]
        return _csv_response("siem_events.csv", headers, rows)

    @app.route("/alerts")
    def alerts():
        db = get_db()
        status = request.args.get("status", "")
        severity = request.args.get("severity", "")
        q = request.args.get("q", "").strip()
        page = max(request.args.get("page", 1, type=int) or 1, 1)

        where, params = _alerts_where_clause(status, severity, q)
        total_count = db.execute(
            f"SELECT COUNT(*) FROM alerts a JOIN events e ON e.id = a.event_id {where}",
            params,
        ).fetchone()[0]
        total_pages = max((total_count + PAGE_SIZE - 1) // PAGE_SIZE, 1)
        page = min(page, total_pages)
        offset = (page - 1) * PAGE_SIZE

        rows = db.execute(
            f"""SELECT a.*, e.timestamp, e.source, e.event_type, e.username, e.source_ip, e.risk_score, e.anomaly_score
                FROM alerts a JOIN events e ON e.id = a.event_id
                {where}
                ORDER BY a.id DESC LIMIT ? OFFSET ?""",
            params + (PAGE_SIZE, offset),
        ).fetchall()
        return render_template(
            "alerts.html",
            alerts=rows,
            status=status,
            severity=severity,
            q=q,
            page=page,
            total_pages=total_pages,
            total_count=total_count,
        )

    @app.route("/alerts/export")
    def export_alerts():
        db = get_db()
        status = request.args.get("status", "")
        severity = request.args.get("severity", "")
        q = request.args.get("q", "").strip()
        fmt = request.args.get("format", "csv").lower()
        where, params = _alerts_where_clause(status, severity, q)
        rows = db.execute(
            f"""SELECT a.id, a.created_at, a.severity, a.status, a.mitre_ids, a.reason,
                       a.remediation, a.acknowledged_at, a.notes, e.timestamp AS event_timestamp,
                       e.source, e.event_type, e.username, e.source_ip, e.risk_score, e.anomaly_score
                FROM alerts a JOIN events e ON e.id = a.event_id
                {where}
                ORDER BY a.id DESC""",
            params,
        ).fetchall()
        if fmt == "json":
            return _json_export_response("siem_alerts.json", rows)
        headers = [
            "id",
            "created_at",
            "severity",
            "status",
            "mitre_ids",
            "reason",
            "remediation",
            "event_timestamp",
            "source",
            "event_type",
            "username",
            "source_ip",
            "risk_score",
            "anomaly_score",
            "acknowledged_at",
            "notes",
        ]
        return _csv_response("siem_alerts.csv", headers, rows)

    @app.post("/alerts/<int:alert_id>/ack")
    def acknowledge(alert_id):
        db = get_db()
        now = datetime.now(timezone.utc).isoformat()
        db.execute(
            "UPDATE alerts SET status = 'Acknowledged', acknowledged_at = ? WHERE id = ?",
            (now, alert_id),
        )
        db.commit()
        flash("Alert acknowledged.", "success")
        return redirect(url_for("alerts"))

    @app.post("/alerts/<int:alert_id>/update")
    def update_alert(alert_id):
        db = get_db()
        new_status = request.form.get("status", "").strip()
        notes = request.form.get("notes", "").strip()[:500]
        if new_status not in VALID_ALERT_STATUSES:
            flash("Invalid alert status.", "error")
            return redirect(url_for("alerts"))

        ack_at = datetime.now(timezone.utc).isoformat() if new_status != "Open" else ""
        db.execute(
            "UPDATE alerts SET status = ?, notes = ?, acknowledged_at = ? WHERE id = ?",
            (new_status, notes, ack_at, alert_id),
        )
        db.commit()
        flash(f"Alert updated ({new_status}).", "success")
        return redirect(url_for("alerts"))

    @app.route("/rules", methods=["GET", "POST"])
    def rules():
        rules_path = app.config.get("RULES_PATH")
        current_rules = load_rules(rules_path)
        if request.method == "POST":
            name = request.form.get("name", "").strip()[:80]
            kw_raw = request.form.get("keywords", "")
            keywords = [kw.strip().lower() for kw in kw_raw.split(",") if kw.strip()]
            mitre_id = request.form.get("mitre_id", "").strip().upper()[:20]
            reason = request.form.get("reason", "").strip()[:200] or name
            try:
                points = max(1, min(100, int(request.form.get("points", 35))))
            except ValueError:
                flash("Points must be a number between 1 and 100.", "error")
                return redirect(url_for("rules"))
            if not name or not keywords:
                flash("Rule name and at least one keyword are required.", "error")
                return redirect(url_for("rules"))

            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "custom-rule"
            existing_ids = {r.get("id") for r in current_rules}
            rule_id = slug
            suffix = 2
            while rule_id in existing_ids:
                rule_id = f"{slug}-{suffix}"
                suffix += 1

            current_rules.append(
                {
                    "id": rule_id,
                    "name": name,
                    "keywords": keywords,
                    "points": points,
                    "reason": reason,
                    "mitre_id": mitre_id,
                    "enabled": True,
                }
            )
            save_rules(current_rules, rules_path)
            flash(f"Added detection rule '{name}'.", "success")
            return redirect(url_for("rules"))
        return render_template("rules.html", rules=current_rules)

    @app.post("/rules/<rule_id>/toggle")
    def toggle_rule(rule_id):
        rules_path = app.config.get("RULES_PATH")
        current_rules = load_rules(rules_path)
        for rule in current_rules:
            if rule.get("id") == rule_id:
                rule["enabled"] = not rule.get("enabled", True)
                save_rules(current_rules, rules_path)
                state = "enabled" if rule["enabled"] else "disabled"
                flash(f"Rule '{rule.get('name', rule_id)}' {state}.", "success")
                break
        return redirect(url_for("rules"))

    @app.post("/rules/<rule_id>/delete")
    def delete_rule(rule_id):
        rules_path = app.config.get("RULES_PATH")
        current_rules = load_rules(rules_path)
        updated = [r for r in current_rules if r.get("id") != rule_id]
        if len(updated) != len(current_rules):
            save_rules(updated, rules_path)
            flash("Detection rule deleted.", "success")
        return redirect(url_for("rules"))

    @app.route("/ingest", methods=["GET", "POST"])
    def ingest():
        if request.method == "POST":
            uploaded = request.files.get("file")
            if not uploaded or not uploaded.filename:
                flash("Choose a CSV, JSON, or NDJSON file first.", "error")
                return redirect(url_for("ingest"))
            deduplicate = request.form.get("deduplicate") == "1"
            try:
                events_list = parse_upload(uploaded)
                count, alert_count, skipped = ingest_events_with_stats(events_list, deduplicate=deduplicate)
                msg = f"Imported {count} events and generated {alert_count} alerts."
                if skipped:
                    msg += f" Skipped {skipped} duplicate event(s)."
                flash(msg, "success")
            except ValueError as exc:
                flash(str(exc), "error")
            return redirect(url_for("ingest"))
        return render_template("ingest.html")

    def _load_sample_file(filename, label):
        path = os.path.join(app.root_path, "data", filename)
        with open(path, encoding="utf-8") as f:
            items = json.load(f)
        count, alert_count, skipped = ingest_events_with_stats(items, deduplicate=True)
        if count == 0 and skipped:
            flash(f"{label} already loaded ({skipped} duplicates skipped).", "success")
        else:
            flash(f"Loaded {count} {label.lower()} and generated {alert_count} alerts.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/demo")
    def load_demo():
        return _load_sample_file("sample_events.json", "Demo events")

    @app.post("/demo/attack")
    def load_attack_demo():
        return _load_sample_file("sample_attack_burst.json", "Attack scenario events")

    @app.post("/reset")
    def reset_data():
        db = get_db()
        db.execute("DELETE FROM alerts")
        db.execute("DELETE FROM events")
        db.commit()
        flash("Cleared all events and alerts.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/api/events")
    def api_ingest_events():
        payload = request.get_json(silent=True)
        if payload is None:
            return jsonify({"error": "Request body must be valid JSON."}), 400
        deduplicate = request.args.get("deduplicate", "").lower() in ("1", "true", "yes")
        try:
            events_list = parse_json_payload(payload)
            count, alert_count, skipped = ingest_events_with_stats(events_list, deduplicate=deduplicate)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return (
            jsonify(
                {
                    "status": "ok",
                    "ingested": count,
                    "alerts_generated": alert_count,
                    "skipped_duplicates": skipped,
                }
            ),
            201,
        )

    @app.get("/api/stats")
    def api_stats():
        db = get_db()
        data = _build_dashboard_data(db)
        return jsonify(
            {
                "total_events": data["total"],
                "total_alerts": data["total_alerts"],
                "open_alerts": data["open_alerts"],
                "critical_open": data["critical"],
                "ml_anomalies": data["ml_anomalies"],
                "by_severity": data["by_severity"],
                "top_ips": [dict(row) for row in data["top_ips"]],
                "top_users": [dict(row) for row in data["top_users"]],
            }
        )

    @app.route("/health")
    def health():
        return {"status": "ok", "service": "AI-Powered Mini SIEM"}

    return app


app = create_app()

if __name__ == "__main__":
    # Keep the development server bound to localhost; debug mode is opt-in.
    debug_mode = os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    open_browser = os.environ.get("OPEN_BROWSER", "1").lower() in ("1", "true", "yes")
    url = "http://127.0.0.1:5000"
    if open_browser and (not debug_mode or os.environ.get("WERKZEUG_RUN_MAIN") == "true"):
        Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(debug=debug_mode, host="127.0.0.1", port=5000)
