"""Risk scoring logic for security findings."""

from __future__ import annotations

from .models import SecurityIssue

SEVERITY_WEIGHTS = {
    "Low": 10,
    "Medium": 30,
    "High": 60,
}


def calculate_risk_score(issues: list[SecurityIssue]) -> int:
    """
    Convert issue severities into a bounded score from 0 to 100.

    The weighting model intentionally emphasizes high severity findings.
    """
    raw_score = sum(SEVERITY_WEIGHTS.get(issue.severity, 0) for issue in issues)
    return min(raw_score, 100)


def classify_risk_level(score: int) -> str:
    """Map numeric score to risk label."""
    if score >= 70:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"
