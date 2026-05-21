"""Flask web interface for the Cloud Misconfiguration Scanner."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, url_for

from cloud_misconfig_scanner.cli import run_scan
from cloud_misconfig_scanner.reporting import build_report, write_json_report

DEFAULT_REPORT_PATH = Path("reports/scan_report.json")

app = Flask(__name__)


def load_latest_report(report_path: Path = DEFAULT_REPORT_PATH) -> dict[str, Any] | None:
    """Load latest report from disk if available."""
    if not report_path.exists():
        return None

    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        # Keep UI stable even if report file is corrupted/unreadable.
        return None


def execute_scan(region: str | None, profile: str | None, report_path: Path = DEFAULT_REPORT_PATH) -> Path:
    """Run scanner via existing CLI logic and persist report."""
    bucket_results, iam_result = run_scan(bucket=None, region=region or None, profile=profile or None)
    report_data = build_report(bucket_results, iam_result)
    return write_json_report(report_data, str(report_path))


@app.get("/")
def home():
    """Render homepage with the latest available scan report."""
    report = load_latest_report()
    return render_template("index.html", report=report)


@app.post("/scan")
def trigger_scan():
    """Trigger a new scan and return JSON for async UI updates."""
    region = request.form.get("region", "").strip()
    profile = request.form.get("profile", "").strip()
    execute_scan(region=region, profile=profile)
    report = load_latest_report()

    # Preserve backward compatibility for regular form submissions.
    if request.headers.get("X-Requested-With") != "XMLHttpRequest":
        return redirect(url_for("home"))

    return jsonify({"status": "ok", "report": report})


@app.get("/report")
def latest_report():
    """Show the latest JSON report in a structured HTML view."""
    report = load_latest_report()
    return render_template("report.html", report=report)


@app.get("/api/report")
def latest_report_json():
    """Return latest report as JSON payload for dynamic frontend refresh."""
    report = load_latest_report()
    if report is None:
        return jsonify({"status": "not_found", "report": None}), 404
    return jsonify({"status": "ok", "report": report})


@app.get("/download/report")
def download_latest_report():
    """Download latest scan report as a JSON attachment."""
    if not DEFAULT_REPORT_PATH.exists():
        abort(404, description="No report file found. Run a scan first.")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"cloud_misconfig_report_{timestamp}.json"
    return send_file(
        DEFAULT_REPORT_PATH,
        as_attachment=True,
        download_name=filename,
        mimetype="application/json",
    )


if __name__ == "__main__":
    app.run(debug=True)
