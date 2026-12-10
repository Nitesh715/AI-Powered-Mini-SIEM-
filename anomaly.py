"""Pure-Python Isolation Forest behavioral anomaly detection for security events."""

from datetime import datetime, timezone
import ipaddress
import math
import random

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# Synthetic normal-behavior baseline: [hour, off_hours, public_ip, ip_rarity, user_rarity, complexity]
_BASELINE_NORMAL = [
    [9, 0.0, 0.0, 0.25, 0.25, 0.15],
    [10, 0.0, 0.0, 0.20, 0.20, 0.18],
    [11, 0.0, 0.0, 0.30, 0.25, 0.14],
    [12, 0.0, 0.0, 0.25, 0.30, 0.12],
    [13, 0.0, 0.0, 0.20, 0.20, 0.20],
    [14, 0.0, 0.0, 0.15, 0.25, 0.16],
    [15, 0.0, 0.0, 0.25, 0.20, 0.15],
    [16, 0.0, 0.0, 0.20, 0.30, 0.18],
    [17, 0.0, 0.0, 0.30, 0.25, 0.15],
    [8, 0.0, 0.0, 0.25, 0.20, 0.14],
    [10, 0.0, 0.0, 0.18, 0.18, 0.22],
    [11, 0.0, 0.0, 0.22, 0.22, 0.19],
    [14, 0.0, 0.0, 0.16, 0.16, 0.17],
    [15, 0.0, 0.0, 0.20, 0.25, 0.21],
    [16, 0.0, 0.0, 0.24, 0.20, 0.16],
    [9, 0.0, 0.0, 0.28, 0.28, 0.13],
    [13, 0.0, 0.0, 0.22, 0.24, 0.15],
    [17, 0.0, 0.0, 0.19, 0.21, 0.18],
    [12, 0.0, 1.0, 0.35, 0.25, 0.20],
    [18, 0.1, 0.0, 0.25, 0.25, 0.16],
]


def _c_factor(n):
    """Average path length of unsuccessful search in a Binary Search Tree."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class PureIsolationForest:
    """Lightweight Isolation Forest (Liu, Ting, & Zhou) with zero native DLL dependencies."""

    def __init__(self, n_estimators=60, max_samples=128, random_state=42):
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.random_state = random_state
        self.trees = []
        self.sample_size = 0

    def _build_tree(self, samples, depth, max_depth, rng):
        n = len(samples)
        if depth >= max_depth or n <= 1:
            return ("leaf", n)

        num_cols = len(samples[0])
        cols = list(range(num_cols))
        rng.shuffle(cols)
        for col in cols:
            values = [row[col] for row in samples]
            lo, hi = min(values), max(values)
            if lo < hi:
                split = rng.uniform(lo, hi)
                left = [row for row in samples if row[col] < split]
                right = [row for row in samples if row[col] >= split]
                if left and right:
                    return (
                        "node",
                        col,
                        split,
                        self._build_tree(left, depth + 1, max_depth, rng),
                        self._build_tree(right, depth + 1, max_depth, rng),
                    )
        return ("leaf", n)

    def fit(self, data):
        rng = random.Random(self.random_state)
        self.sample_size = min(len(data), self.max_samples)
        max_depth = max(1, int(math.ceil(math.log2(max(self.sample_size, 2)))))
        self.trees = []
        for _ in range(self.n_estimators):
            if len(data) > self.sample_size:
                subset = rng.sample(data, self.sample_size)
            else:
                subset = list(data)
            self.trees.append(self._build_tree(subset, 0, max_depth, rng))
        return self

    def _path_length(self, tree, point, depth=0):
        if tree[0] == "leaf":
            return depth + _c_factor(tree[1])
        _, col, split, left, right = tree
        if point[col] < split:
            return self._path_length(left, point, depth + 1)
        return self._path_length(right, point, depth + 1)

    def anomaly_index(self, point):
        """Return raw Isolation Forest score in (0, 1]; values > ~0.58 indicate anomalies."""
        c = _c_factor(self.sample_size)
        if c <= 0 or not self.trees:
            return 0.0
        avg_h = sum(self._path_length(tree, point) for tree in self.trees) / len(self.trees)
        return 2.0 ** (-avg_h / c)


def _is_private(ip_str):
    raw = str(ip_str or "").strip()
    if not raw:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
        return any(ip_obj.version == net.version and ip_obj in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _parse_hour(timestamp):
    raw = str(timestamp or "").strip()
    if not raw:
        return 12
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.hour
    except ValueError:
        return 12


def _text_complexity(details):
    text = str(details or "")
    if not text:
        return 0.0
    length_term = min(len(text) / 180.0, 2.0)
    special = sum(1 for ch in text if ch in "=;|/$`\\\"'")
    density_term = (special / len(text)) * 2.0
    return round(length_term + density_term, 4)


def extract_features(event, ip_counts=None, user_counts=None, cold_start=False):
    """Convert an event dictionary into a 6-dimensional numerical feature vector."""
    ip_counts = ip_counts or {}
    user_counts = user_counts or {}

    hour = _parse_hour(event.get("timestamp"))
    off_hours = 1.0 if (hour < 6 or hour >= 22) else 0.0

    source_ip = str(event.get("source_ip") or "").strip()
    is_priv = _is_private(source_ip)
    public_ip = 0.0 if is_priv else 1.0

    user = str(event.get("username") or "").strip()
    if cold_start:
        ip_rarity = 0.25 if is_priv else 0.90
        user_rarity = 0.25 if is_priv else 0.75
    else:
        ip_freq = ip_counts.get(source_ip, 0) if source_ip else 3
        user_freq = user_counts.get(user, 0) if user else 3
        ip_rarity = round(1.0 / (1.0 + ip_freq), 4)
        user_rarity = round(1.0 / (1.0 + user_freq), 4)

    complexity = _text_complexity(event.get("details"))

    return [float(hour), off_hours, public_ip, ip_rarity, user_rarity, complexity]


def _load_db_context(db):
    ip_counts = {}
    user_counts = {}
    baseline_vectors = list(_BASELINE_NORMAL)
    if db is None:
        return baseline_vectors, ip_counts, user_counts, True

    rows = db.execute(
        """SELECT timestamp, source_ip, username, details, risk_score
           FROM events ORDER BY id DESC LIMIT 200"""
    ).fetchall()
    cold_start = len(rows) < 5

    for row in rows:
        ip = (row["source_ip"] or "").strip()
        user = (row["username"] or "").strip()
        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        if user:
            user_counts[user] = user_counts.get(user, 0) + 1

    for row in rows:
        if row["risk_score"] < 35:
            baseline_vectors.append(
                extract_features(dict(row), ip_counts, user_counts, cold_start=cold_start)
            )

    return baseline_vectors, ip_counts, user_counts, cold_start


def score_anomaly(event, db=None):
    """Run Isolation Forest anomaly scoring on an event and return score + explanation."""
    baseline_vectors, ip_counts, user_counts, cold_start = _load_db_context(db)
    features = extract_features(event, ip_counts, user_counts, cold_start=cold_start)

    forest = PureIsolationForest(n_estimators=60, max_samples=128, random_state=42)
    forest.fit(baseline_vectors)

    raw_index = forest.anomaly_index(features)
    normalized = max(0, min(100, int(round((raw_index - 0.35) / 0.45 * 100))))
    is_anomaly = raw_index >= 0.56 and normalized >= 45

    factors = []
    if features[1] >= 1.0:
        factors.append(f"off-hours UTC ({int(features[0]):02d}:xx)")
    if features[2] >= 1.0:
        factors.append("external source IP")
    if features[3] >= 0.85 and event.get("source_ip"):
        factors.append("previously unseen IP")
    if features[4] >= 0.70 and event.get("username"):
        factors.append("previously unseen user")
    if features[5] >= 0.85:
        factors.append("high payload/command complexity")

    summary = (
        f"ML anomaly ({', '.join(factors) if factors else 'behavioral outlier'})"
        if is_anomaly
        else "Within normal behavioral baseline"
    )
    return {
        "anomaly_score": normalized,
        "is_anomaly": is_anomaly,
        "anomaly_reason": summary,
    }
