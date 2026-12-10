"""Transparent, explainable detection, ML anomaly scoring, and correlation rules."""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path

from anomaly import score_anomaly

RULES_PATH = Path(__file__).resolve().parent / "rules.json"

ALERT_THRESHOLD = 35
BRUTE_FORCE_WINDOW_MINUTES = 5
BRUTE_FORCE_PRIOR_THRESHOLD = 4  # 4 prior + current = 5 events
SCAN_WINDOW_MINUTES = 10
SCAN_PRIOR_THRESHOLD = 2  # 2 prior + current = 3 events

MITRE_CATALOG = {
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1046": "Network Service Discovery",
    "T1204": "Malicious Execution",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1059.001": "PowerShell",
}

REMEDIATION_GUIDE = {
    "T1110": "Verify account activity, enforce MFA, and monitor repeated failures.",
    "T1110.001": "Block offending source IP at the firewall and reset affected credentials.",
    "T1046": "Confirm whether the source is an authorized scanner; otherwise block the IP.",
    "T1204": "Isolate the endpoint, quarantine the flagged binary, and run a full scan.",
    "T1548": "Audit sudoers/admin group changes and revoke unauthorized privileges.",
    "T1059.001": "Decode the encoded command, inspect parent processes, and check persistence.",
    "ANOMALY": "Review off-hours or unfamiliar IP/user context to rule out unauthorized access.",
}

_DEFAULT_RULES = [
    {
        "id": "failed-auth",
        "name": "Failed Authentication",
        "keywords": ["failed login", "login failed", "authentication failure"],
        "points": 35,
        "reason": "Failed authentication activity",
        "mitre_id": "T1110",
        "enabled": True,
    },
    {
        "id": "port-scan",
        "name": "Port Scanning",
        "keywords": ["port scan", "nmap", "syn scan"],
        "points": 45,
        "reason": "Possible port scanning activity",
        "mitre_id": "T1046",
        "enabled": True,
    },
    {
        "id": "malware-indicator",
        "name": "Malware Indicator",
        "keywords": ["malware", "ransomware", "trojan"],
        "points": 60,
        "reason": "Malware-related indicator in event",
        "mitre_id": "T1204",
        "enabled": True,
    },
    {
        "id": "privilege-change",
        "name": "Privilege Escalation",
        "keywords": ["privilege escalation", "sudoers changed", "admin group"],
        "points": 50,
        "reason": "Possible privilege or account change",
        "mitre_id": "T1548",
        "enabled": True,
    },
    {
        "id": "suspicious-script",
        "name": "Suspicious Script Execution",
        "keywords": ["powershell encoded", "encoded command", "suspicious script"],
        "points": 50,
        "reason": "Potentially suspicious script execution",
        "mitre_id": "T1059.001",
        "enabled": True,
    },
]

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def load_rules(path=None):
    """Load detection rules from rules.json, falling back to built-in defaults."""
    target = Path(path) if path is not None else RULES_PATH
    if not target.exists():
        return [dict(rule) for rule in _DEFAULT_RULES]
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return [dict(rule) for rule in _DEFAULT_RULES]


def save_rules(rules, path=None):
    """Persist detection rules to rules.json."""
    target = Path(path) if path is not None else RULES_PATH
    target.write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")


def is_private_ip(value):
    """Return True when value is a valid RFC1918, loopback, link-local, or ULA IP address."""
    raw = str(value or "").strip()
    if not raw:
        return False
    try:
        ip_obj = ipaddress.ip_address(raw)
        return any(ip_obj.version == net.version and ip_obj in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return False


def parse_event_time(timestamp):
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime, or None if invalid."""
    raw = str(timestamp or "").strip()
    if not raw:
        return None
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def severity_for_score(score):
    """Map numeric risk score (0-100) to severity label."""
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def recommend_remediation(mitre_ids, is_anomaly=False):
    """Build deduplicated analyst remediation guidance from matched MITRE IDs and anomaly state."""
    tips = []
    for mid in mitre_ids:
        tip = REMEDIATION_GUIDE.get(mid)
        if tip and tip not in tips:
            tips.append(tip)
    if is_anomaly and REMEDIATION_GUIDE["ANOMALY"] not in tips:
        tips.append(REMEDIATION_GUIDE["ANOMALY"])
    return " ".join(tips)


def analyze_event(event, rules=None):
    """Score a single normalized event using configurable rules from rules.json."""
    active_rules = rules if rules is not None else load_rules()
    text = " ".join(str(event.get(k) or "") for k in ("event_type", "details")).lower()
    score = 0
    reasons = []
    mitre_ids = []

    for rule in active_rules:
        if not rule.get("enabled", True):
            continue
        keywords = [str(kw).lower() for kw in rule.get("keywords", []) if str(kw).strip()]
        if keywords and any(kw in text for kw in keywords):
            score += int(rule.get("points", 0))
            reasons.append(str(rule.get("reason") or rule.get("name") or "Rule matched"))
            mid = str(rule.get("mitre_id") or "").strip()
            if mid and mid not in mitre_ids:
                mitre_ids.append(mid)

    if is_private_ip(event.get("source_ip")):
        # Private addresses are not inherently malicious; no score is added.
        pass

    score = min(max(score, 0), 100)
    return {
        "risk_score": score,
        "severity": severity_for_score(score),
        "reason": "; ".join(reasons) if reasons else "No rule matched",
        "mitre_ids": mitre_ids,
        "anomaly_score": 0,
        "remediation": recommend_remediation(mitre_ids, is_anomaly=False),
    }


def _count_matching_prior_events(db, keywords, start_dt, end_dt, source_ip="", username=""):
    clauses = []
    params = []
    if source_ip:
        clauses.append("source_ip = ?")
        params.append(source_ip)
    if username:
        clauses.append("username = ?")
        params.append(username)
    if not clauses:
        return 0

    rows = db.execute(
        f"""SELECT timestamp, event_type, details FROM events
            WHERE ({' OR '.join(clauses)})""",
        tuple(params),
    ).fetchall()

    count = 0
    for row in rows:
        dt = parse_event_time(row["timestamp"])
        if dt is None or dt < start_dt or dt > end_dt:
            continue
        row_text = f"{row['event_type']} {row['details']}".lower()
        if any(kw in row_text for kw in keywords):
            count += 1
    return count


def correlate_event(db, event, result):
    """Apply multi-event time-window correlation and Isolation Forest anomaly scoring."""
    event_dt = parse_event_time(event.get("timestamp"))
    score = result["risk_score"]
    reasons = [] if result["reason"] == "No rule matched" else [result["reason"]]
    mitre_ids = list(result.get("mitre_ids", []))

    if event_dt is not None:
        if "T1110" in mitre_ids:
            window_start = event_dt - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
            prior_failures = _count_matching_prior_events(
                db,
                ("failed login", "login failed", "authentication failure"),
                window_start,
                event_dt,
                source_ip=event.get("source_ip", ""),
                username=event.get("username", ""),
            )
            if prior_failures >= BRUTE_FORCE_PRIOR_THRESHOLD:
                score += 40
                total_in_window = prior_failures + 1
                reasons.append(
                    f"Brute-force burst ({total_in_window} failed logins within {BRUTE_FORCE_WINDOW_MINUTES}m)"
                )
                if "T1110.001" not in mitre_ids:
                    mitre_ids.append("T1110.001")

        if "T1046" in mitre_ids and event.get("source_ip"):
            window_start = event_dt - timedelta(minutes=SCAN_WINDOW_MINUTES)
            prior_scans = _count_matching_prior_events(
                db,
                ("port scan", "nmap", "syn scan"),
                window_start,
                event_dt,
                source_ip=event.get("source_ip", ""),
            )
            if prior_scans >= SCAN_PRIOR_THRESHOLD:
                score += 35
                total_scans = prior_scans + 1
                reasons.append(
                    f"Persistent port scanning ({total_scans} scans within {SCAN_WINDOW_MINUTES}m)"
                )

    ml = score_anomaly(event, db=db)
    is_anomaly = ml["is_anomaly"]
    if is_anomaly:
        bonus = 35 if ml["anomaly_score"] >= 70 else 25
        score += bonus
        reasons.append(ml["anomaly_reason"])

    score = min(score, 100)
    return {
        "risk_score": score,
        "severity": severity_for_score(score),
        "reason": "; ".join(reasons) if reasons else "No rule matched",
        "mitre_ids": mitre_ids,
        "anomaly_score": ml["anomaly_score"],
        "remediation": recommend_remediation(mitre_ids, is_anomaly=is_anomaly),
    }


def should_alert(result):
    """Return True when an event meets the alerting risk threshold."""
    return result["risk_score"] >= ALERT_THRESHOLD
