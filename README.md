# AI-Powered Cloud Misconfiguration Scanner

Production-ready Python CLI tool that scans AWS S3 and IAM for common security misconfigurations:

- Public access exposure risks
- Disabled default encryption
- Missing/disabled versioning
- IAM users with admin privileges
- Overly permissive IAM policies

It calculates a risk score, classifies risk as Low/Medium/High, generates human-readable remediation recommendations, and exports a JSON report.
It also includes a Flask web app to run scans and view structured findings.

## Project Structure

`cloud_misconfig_scanner/`

- `scanner.py` - boto3-based S3 checks
- `scanner.py` - boto3-based S3 + IAM checks
- `risk_scoring.py` - score + risk level classification
- `recommendations.py` - remediation recommendation engine
- `reporting.py` - JSON report builder/writer
- `cli.py` - command line interface
- `models.py` - shared dataclasses

## Setup

1. Create and activate a virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Ensure AWS credentials are configured (environment variables, IAM role, or AWS profile).

## Usage

Scan all buckets:

```bash
python -m cloud_misconfig_scanner
```

Scan a specific bucket:

```bash
python -m cloud_misconfig_scanner --bucket my-bucket
```

Use a profile and custom output path:

```bash
python -m cloud_misconfig_scanner --profile dev --output reports/my_scan.json
```

Print JSON report to console:

```bash
python -m cloud_misconfig_scanner --print-json
```

## Web Application (Flask)

Run the web interface:

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000).

Web routes:

- `/` - homepage with latest summary and scan trigger form
- `/scan` - POST endpoint to trigger a new scan using existing scanner modules
- `/report` - structured HTML view of the latest report

## Output

A JSON report is written to `reports/scan_report.json` by default with:

- `s3_results` containing per-bucket findings (`bucket_name`, issues, risk score/level, recommendations)
- `iam_result` containing account-level IAM findings with risk score/level and recommendations
