"""Shared data models for scanner output."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class SecurityIssue:
    """Represents a single security finding."""

    code: str
    title: str
    description: str
    severity: str

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding to dictionary."""
        return asdict(self)


@dataclass
class BucketScanResult:
    """Holds all scan data for a single bucket."""

    bucket_name: str
    issues: List[SecurityIssue] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low"
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize result to report-friendly dictionary."""
        return {
            "bucket_name": self.bucket_name,
            "issues": [issue.to_dict() for issue in self.issues],
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "recommendations": self.recommendations,
        }


@dataclass
class IAMScanResult:
    """Holds account-level IAM scan data."""

    account_scope: str = "account"
    issues: List[SecurityIssue] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low"
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize IAM result to report-friendly dictionary."""
        return {
            "account_scope": self.account_scope,
            "issues": [issue.to_dict() for issue in self.issues],
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "recommendations": self.recommendations,
        }
