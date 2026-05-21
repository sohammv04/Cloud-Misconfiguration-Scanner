"""CLI entrypoint for the cloud misconfiguration scanner."""

from __future__ import annotations

import argparse
import json
import sys

from botocore.exceptions import BotoCoreError, ClientError

from .models import BucketScanResult, IAMScanResult
from .recommendations import generate_recommendations
from .reporting import build_report, write_json_report
from .risk_scoring import calculate_risk_score, classify_risk_level
from .scanner import CloudScanner


def build_parser() -> argparse.ArgumentParser:
    """Create and return CLI parser."""
    parser = argparse.ArgumentParser(
        prog="cloud-misconfig-scanner",
        description="AI-powered AWS S3 misconfiguration scanner.",
    )
    parser.add_argument(
        "--bucket",
        help="Scan a single bucket instead of all accessible buckets.",
    )
    parser.add_argument(
        "--region",
        help="AWS region override for API client.",
    )
    parser.add_argument(
        "--profile",
        help="AWS shared credentials profile name.",
    )
    parser.add_argument(
        "--output",
        default="reports/scan_report.json",
        help="Path to write JSON report file.",
    )
    parser.add_argument(
        "--print-json",
        action="store_true",
        help="Print report JSON to stdout after scan.",
    )
    return parser


def run_scan(
    bucket: str | None, region: str | None, profile: str | None
) -> tuple[list[BucketScanResult], IAMScanResult]:
    """Run scans and return S3 plus IAM results."""
    scanner = CloudScanner(region_name=region, profile_name=profile)
    bucket_results, iam_result = scanner.scan(bucket_name=bucket)

    for result in bucket_results:
        result.risk_score = calculate_risk_score(result.issues)
        result.risk_level = classify_risk_level(result.risk_score)
        result.recommendations = generate_recommendations(result.issues)

    iam_result.risk_score = calculate_risk_score(iam_result.issues)
    iam_result.risk_level = classify_risk_level(iam_result.risk_score)
    iam_result.recommendations = generate_recommendations(iam_result.issues)

    return bucket_results, iam_result


def print_console_summary(bucket_results: list[BucketScanResult], iam_result: IAMScanResult) -> None:
    """Print concise human-readable findings to console."""
    if not bucket_results:
        print("No buckets were found with the provided AWS credentials.")

    for result in bucket_results:
        print(f"\nBucket: {result.bucket_name}")
        print(f"Risk: {result.risk_level} ({result.risk_score}/100)")
        if result.issues:
            print("Detected Issues:")
            for issue in result.issues:
                print(f"  - [{issue.severity}] {issue.title}")
        else:
            print("Detected Issues: None")

    print("\nIAM Account Findings:")
    print(f"Risk: {iam_result.risk_level} ({iam_result.risk_score}/100)")
    if iam_result.issues:
        print("Detected Issues:")
        for issue in iam_result.issues:
            print(f"  - [{issue.severity}] {issue.title}")
    else:
        print("Detected Issues: None")


def main() -> int:
    """CLI main function."""
    parser = build_parser()
    args = parser.parse_args()

    try:
        bucket_results, iam_result = run_scan(bucket=args.bucket, region=args.region, profile=args.profile)
        report_data = build_report(bucket_results, iam_result)
        output_file = write_json_report(report_data, args.output)

        print_console_summary(bucket_results, iam_result)
        print(f"\nJSON report written to: {output_file}")

        if args.print_json:
            print("\nFull JSON report:")
            print(json.dumps(report_data, indent=2))
        return 0
    except (ClientError, BotoCoreError) as exc:
        print(f"Scan failed due to AWS API error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive safety net
        print(f"Unexpected failure: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
