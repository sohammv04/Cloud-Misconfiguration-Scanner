"""JSON report generation utilities."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import BucketScanResult, IAMScanResult


def build_report(results: list[BucketScanResult], iam_result: IAMScanResult) -> dict[str, Any]:
    """Build a complete report payload with S3 and IAM findings."""
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_buckets_scanned": len(results),
        "s3_results": [result.to_dict() for result in results],
        "iam_result": iam_result.to_dict(),
    }


def write_json_report(report_data: dict[str, Any], output_path: str) -> Path:
    """Write report payload to JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    return path
