"""Shared data models and validation helpers for agentfacts_verifier."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
import re
from typing import Any
from urllib.parse import urlparse


class Severity(str, Enum):
    """Rule finding severity levels ordered by operational impact."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Bearer token literal", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}\b")),
)


@dataclass(frozen=True)
class Finding:
    """Single deterministic rule finding."""

    rule_id: str
    layer: str
    severity: Severity
    message: str
    path: str = "$"
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dict."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AuditReport:
    """Aggregated trust audit report for a bundle or single artifact."""

    bundle_name: str
    score: int
    grade: str
    passed: bool
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)

    def count_by_severity(self) -> dict[str, int]:
        """Return counts keyed by severity value."""
        counts = {sev.value: 0 for sev in Severity}
        for item in self.findings:
            counts[item.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report to JSON-compatible dictionary."""
        return {
            "bundle_name": self.bundle_name,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "summary": self.count_by_severity(),
            "metrics": self.metrics,
            "digests": self.digests,
            "findings": [f.to_dict() for f in self.findings],
        }


def is_valid_uri(value: Any, *, require_http_or_https: bool = False) -> bool:
    """Return True if value is a well-formed URI string."""
    if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value):
        return False
    parsed = urlparse(value)
    if not parsed.scheme:
        return False
    if require_http_or_https and parsed.scheme not in {"http", "https"}:
        return False
    if parsed.scheme in {"http", "https"} and not parsed.netloc:
        return False
    return True


def is_loopback_origin(url: str) -> bool:
    """Return True if URL targets localhost, 127.0.0.1, or [::1]."""
    host = (urlparse(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def extract_origin(url: str) -> str | None:
    """Extract normalized scheme://host[:port] origin from an HTTP(S) URL."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def parse_iso_datetime(value: Any) -> datetime | None:
    """Parse RFC 3339 / ISO-8601 datetime string, returning None when invalid."""
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        return None


def scan_for_secrets(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    """Recursively scan JSON-like data for credential patterns, returning (path, label)."""
    hits: list[tuple[str, str]] = []
    if isinstance(obj, str):
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(obj):
                hits.append((path, label))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(scan_for_secrets(item, f"{path}[{idx}]"))
    elif isinstance(obj, dict):
        for key, val in obj.items():
            hits.extend(scan_for_secrets(val, f"{path}.{key}"))
    return hits


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str, bool]:
    """Compute 0-100 score, letter grade, and pass flag from findings."""
    penalty = sum(SEVERITY_PENALTIES[f.severity] for f in findings)
    score = max(0, 100 - penalty)
    has_blocker = any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in findings)
    if score >= 90 and not has_blocker:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade, not has_blocker
