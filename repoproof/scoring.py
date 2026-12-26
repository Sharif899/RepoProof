"""Score aggregation, calibration, fingerprinting and redaction."""
from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
from collections import defaultdict

__all__ = [
    "canonical_json",
    "fingerprint",
    "redact",
    "redact_text",
    "aggregate_scores",
    "calibration",
    "pass_at_k",
    "percentile",
]


def canonical_json(value) -> str:
    """Serialise *value* deterministically for hashing and storage."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def fingerprint(value) -> str:
    """Return the sha256 hex digest of a value or text."""
    payload = value if isinstance(value, (str, bytes)) else canonical_json(value)
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


_SECRET_PATTERNS = [
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_\-]{8,}\b"), "[redacted key]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{10,}\b"), "[redacted key]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{10,}\b"), "[redacted key]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{10,}\b"), "[redacted key]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{10,}\b"), "[redacted key]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [redacted]"),
    (re.compile(r"(?i)\b(api[_ ]?key|access[_ ]?token|auth[_ ]?token|password|"
                r"passwd|secret|private[_ ]?key)\b\s*[:=]\s*\S+"),
     r"\1=[redacted]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.DOTALL), "[redacted private key]"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
     "[redacted email]"),
]
_SENSITIVE_KEYS = ("key", "token", "secret", "password", "passwd",
                   "credential", "authorization", "private", "cookie",
                   "session", "seed", "mnemonic")


def redact_text(text: str) -> str:
    """Remove common secret and email shapes from text."""
    result = str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact(value):
    """Return a deep copy of *value* with secrets redacted."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(marker in lowered for marker in _SENSITIVE_KEYS):
                out[key] = "[redacted]"
            else:
                out[key] = redact(item)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def percentile(values, pct: float) -> float:
    if not values:
        raise ValueError("percentile needs at least one value")
    if not 0 <= pct <= 100:
        raise ValueError("pct must be between 0 and 100")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100) * (len(ordered) - 1)
    low, high = math.floor(rank), math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def _score_of(record) -> float | None:
    if isinstance(record, (int, float)):
        return float(record)
    if isinstance(record, dict):
        for key in ("score", "overall", "value"):
            if isinstance(record.get(key), (int, float)):
                return float(record[key])
        if isinstance(record.get("resolved"), bool):
            return 1.0 if record["resolved"] else 0.0
        if isinstance(record.get("passed"), bool):
            return 1.0 if record["passed"] else 0.0
        if isinstance(record.get("match"), bool):
            return 1.0 if record["match"] else 0.0
    return None


def aggregate_scores(records, *, group_by: str | None = None,
                     pass_threshold: float = 1.0) -> dict:
    """Aggregate numeric scores, optionally grouped by a record field."""
    records = list(records)
    scores = [s for s in (_score_of(r) for r in records) if s is not None]
    summary: dict = {
        "count": len(records),
        "scored": len(scores),
        "mean": round(statistics.fmean(scores), 6) if scores else None,
        "median": round(statistics.median(scores), 6) if scores else None,
        "stdev": round(statistics.pstdev(scores), 6) if len(scores) > 1 else 0.0,
        "min": min(scores) if scores else None,
        "max": max(scores) if scores else None,
        "p90": round(percentile(scores, 90), 6) if scores else None,
        "pass_rate": (round(sum(1 for s in scores if s >= pass_threshold)
                            / len(scores), 6) if scores else None),
        "pass_threshold": pass_threshold,
    }
    if group_by:
        groups: dict[str, list] = defaultdict(list)
        for record in records:
            if isinstance(record, dict):
                groups[str(record.get(group_by, "unknown"))].append(record)
        summary["groups"] = {
            name: aggregate_scores(items, pass_threshold=pass_threshold)
            for name, items in sorted(groups.items())
        }
    return summary


def calibration(records, *, bins: int = 10) -> dict:
    """Expected calibration error and Brier score for confidence records.

    Each record needs a ``confidence`` in [0, 1] and a boolean outcome
    under ``correct``, ``resolved``, ``passed`` or ``match``.
    """
    if bins <= 0:
        raise ValueError("bins must be positive")
    points: list[tuple[float, float]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        confidence = record.get("confidence")
        outcome = None
        for key in ("correct", "resolved", "passed", "match"):
            if isinstance(record.get(key), bool):
                outcome = 1.0 if record[key] else 0.0
                break
        if isinstance(confidence, (int, float)) and outcome is not None:
            if not 0.0 <= float(confidence) <= 1.0:
                raise ValueError("confidence must be between 0 and 1")
            points.append((float(confidence), outcome))
    if not points:
        return {"count": 0, "ece": None, "brier": None, "bins": []}
    buckets: list[list[tuple[float, float]]] = [[] for _ in range(bins)]
    for confidence, outcome in points:
        index = min(int(confidence * bins), bins - 1)
        buckets[index].append((confidence, outcome))
    ece = 0.0
    bin_rows = []
    for index, bucket in enumerate(buckets):
        if not bucket:
            continue
        mean_conf = statistics.fmean(c for c, _ in bucket)
        accuracy = statistics.fmean(o for _, o in bucket)
        ece += len(bucket) / len(points) * abs(mean_conf - accuracy)
        bin_rows.append({
            "bin": index,
            "lower": round(index / bins, 4),
            "upper": round((index + 1) / bins, 4),
            "count": len(bucket),
            "mean_confidence": round(mean_conf, 6),
            "accuracy": round(accuracy, 6),
        })
    brier = statistics.fmean((c - o) ** 2 for c, o in points)
    return {"count": len(points), "ece": round(ece, 6),
            "brier": round(brier, 6), "bins": bin_rows}


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k estimate from n samples with c correct."""
    if not (0 <= c <= n) or k <= 0 or k > n:
        raise ValueError("need 0 <= c <= n and 1 <= k <= n")
    if n - c < k:
        return 1.0
    return 1.0 - math.comb(n - c, k) / math.comb(n, k)
