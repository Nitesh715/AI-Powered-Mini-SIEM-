# AI-Powered Mini SIEM

A beginner-friendly Security Information and Event Management (SIEM) learning project. It ingests security events from CSV, JSON, or NDJSON, stores them in SQLite, scores them with explainable MITRE ATT&CK-mapped rules, adds pure-Python Isolation Forest anomaly detection, correlates multi-event attack patterns (brute force, port scans), and presents everything in an authenticated Flask dashboard.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![Web](https://img.shields.io/badge/Web-Flask-000000&logo=flask&logoColor=white) ![Storage](https://img.shields.io/badge/Storage-SQLite-003B57?logo=sqlite&logoColor=white) ![Detection](https://img.shields.io/badge/Detection-Rules%20%2B%20Isolation%20Forest-8957e5) ![Mapping](https://img.shields.io/badge/Mapping-MITRE%20ATT%26CK-cc383d)

> Educational prototype, not a production SIEM. The "AI" part is a transparent, pure-Python Isolation Forest you can read in one file — no black-box model, no native dependencies.

## Project status

Functional and locally verified. Running `python app.py` and loading the built-in **Attack scenario** dataset (`data/sample_attack_burst.json`) yields 13 ingested events, 12 open alerts (3 critical, 8 high, 1 medium), and 10 ML-flagged anomalies, all attributed to a single external source IP (`203.0.113.44`). The `/health` endpoint reports `{"service":"AI-Powered Mini SIEM","status":"ok"}`. Default credentials (`analyst` / `siem-local-pass`) or `SIEM_AUTH_ENABLED=0` get you into the console.

## Architecture overview

![AI-Powered Mini SIEM architecture](docs/architecture.svg)

## Dashboard preview

This is an illustrative UI mockup reflecting the current interface, not a capture from a running app. The displayed events and values are synthetic.

![Illustrative AI-Powered Mini SIEM dashboard mockup](screenshots/dashboard-mockup.svg)

## Features

**Monitoring**
- Dashboard: total events, open alerts, critical count, ML anomaly count, severity breakdown, top source IPs and users, recent activity
- Searchable, paginated event list with filters (alerting only / ML anomalies only)
- CSV and JSON export of filtered events and alerts

**Detection**
- Explainable keyword rules in `rules.json` with configurable points and MITRE ATT&CK IDs
- Time-window correlation: brute-force bursts (5 failed logins within 5 minutes) and persistent port scans (3 scans within 10 minutes)
- Pure-Python Isolation Forest anomaly detection over six behavioral features: hour of day, off-hours flag, public IP, IP rarity, user rarity, payload complexity
- Alerting threshold at risk score 35; severities Low / Medium / High / Critical

**Alert workflow**
- Every alert carries a reason, matched MITRE ATT&CK IDs, and remediation guidance
- Status workflow Open → Acknowledged → Resolved with analyst notes

**Rules management**
- Add, toggle, and delete detection rules from the UI (persisted to `rules.json`)

**Ingestion**
- CSV, JSON, and NDJSON uploads up to 5 MB with optional duplicate skipping
- REST ingestion at `POST /api/events`
- Built-in demo dataset and a 10-event attack-scenario dataset

**Security**
- Session-based login, CSRF protection on all forms, optional API-key auth for the REST API
- Input validation with length caps and a 5 MB upload limit

## Requirements
- Python 3.10 or newer
- Flask 3.x (see `requirements.txt`)

## Run on Windows (PowerShell)

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    python app.py

If PowerShell blocks activation, run this in the current terminal:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

## Run on Linux/macOS

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000 and sign in, then click **Load demo** or **Attack scenario**.

## Sign in

Default credentials: `analyst` / `siem-local-pass`. Change them with `SIEM_USERNAME` and `SIEM_PASSWORD`; the login screen hides the default-credentials hint once a custom password is set. Auth can be disabled entirely with `SIEM_AUTH_ENABLED=0` (for local demos only).

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `SIEM_USERNAME` | `analyst` | Login username |
| `SIEM_PASSWORD` | `siem-local-pass` | Login password |
| `SIEM_AUTH_ENABLED` | `1` | Set `0` to disable authentication |
| `SIEM_API_KEY` | *(empty)* | When set, API endpoints require it via `X-API-Key` or `Authorization: Bearer` |
| `SECRET_KEY` | dev value | Flask session secret — change for any real deployment |
| `FLASK_DEBUG` | `0` | Debug mode |
| `OPEN_BROWSER` | `1` | Open the dashboard in the browser on start |

## Import logs

Use the Ingest page to upload UTF-8 CSV, JSON, or NDJSON (max 5 MB). Required fields: `timestamp`, `source`, `event_type`. Optional fields: `username`, `source_ip`, `details`.

Or ingest via the REST API:

    curl -X POST http://127.0.0.1:5000/api/events \
      -H "Content-Type: application/json" \
      -d '{"events":[{"timestamp":"2026-11-07T08:00:00Z","source":"Linux auth.log","event_type":"Failed login","username":"admin","source_ip":"203.0.113.44","details":"Authentication failure"}]}'

    curl http://127.0.0.1:5000/api/stats

## REST API

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/events` | POST | Ingest events as JSON (optional `?deduplicate=1`) |
| `/api/stats` | GET | Dashboard counters, severity split, top IPs/users |
| `/health` | GET | Service health check |

## Project structure

- `app.py` — Flask app: routes, session auth, CSRF, exports, REST API
- `anomaly.py` — pure-Python Isolation Forest anomaly scoring
- `database.py` — SQLite schema, migrations, indexes
- `detector.py` — rules, MITRE catalog, correlation engine, remediation guide
- `ingest.py` — normalization, CSV/JSON/NDJSON parsing, ingestion pipeline
- `rules.json` — custom rules (created when rules are edited in the UI)
- `data/` — sample datasets (demo events + attack scenario)
- `templates/` — login, dashboard, events, alerts, rules, ingest pages
- `static/` — stylesheet

## Detection logic

1. `analyze_event` scores keyword rules from `rules.json` and maps matches to MITRE ATT&CK IDs
2. `correlate_event` adds time-window correlation: brute-force bursts and persistent port scans
3. `score_anomaly` runs the Isolation Forest over six behavioral features against a normal-behavior baseline
4. Risk >= 35 creates an alert with severity, reason, MITRE IDs, and remediation guidance

Rules are explainable so students can inspect and extend them. Private IP addresses are not treated as malicious by themselves.

## Safety and privacy

- Only ingest logs you are authorized to access.
- Do not upload logs containing passwords, tokens, or personal data.
- Run locally; do not expose the Flask development server to the public internet.
- Change the default `SECRET_KEY` and credentials, and use a production WSGI server, before any real deployment.

## Screenshots

The dashboard image above is an illustrative mockup. Genuine captures of the running app are welcome: add PNG captures from the locally running Flask dashboard (for example `screenshots/login.png`, `screenshots/dashboard.png`, `screenshots/alerts.png`) and reference them here. This README intentionally does not present fabricated images as application evidence.

## License

MIT — see [LICENSE](LICENSE).
