"""AI-style remediation recommendation generator."""

from __future__ import annotations

from .models import SecurityIssue

REMEDIATION_MAP = {
    "S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE": (
        "Enable all four S3 Public Access Block settings (BlockPublicAcls, "
        "IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets) at the bucket level."
    ),
    "S3_PUBLIC_ACCESS_BLOCK_MISSING": (
        "Create a bucket-level public access block configuration and enforce account-level "
        "public access blocks to prevent accidental exposure."
    ),
    "S3_PUBLIC_ACCESS_CHECK_FAILED": (
        "Grant least-privilege read permissions for `s3:GetBucketPublicAccessBlock` "
        "to your scanner IAM role to allow complete validation."
    ),
    "S3_PUBLIC_ACCESS_CHECK_ERROR": (
        "Review CloudTrail and IAM/SCP policies for API failures; re-run the scan after "
        "resolving service-side or permission issues."
    ),
    "S3_ENCRYPTION_RULES_EMPTY": (
        "Define a default encryption rule using SSE-S3 or SSE-KMS, and validate policy "
        "controls so all newly uploaded objects are encrypted."
    ),
    "S3_ENCRYPTION_DISABLED": (
        "Enable default bucket encryption immediately. For sensitive data, prefer SSE-KMS "
        "with key policies and rotation enabled."
    ),
    "S3_ENCRYPTION_CHECK_FAILED": (
        "Grant the scanner role `s3:GetEncryptionConfiguration` permission and verify "
        "there are no blocking resource policies."
    ),
    "S3_ENCRYPTION_CHECK_ERROR": (
        "Investigate AWS API errors and bucket policy constraints, then retry encryption checks."
    ),
    "S3_VERSIONING_DISABLED": (
        "Enable bucket versioning to improve recovery from accidental overwrites/deletions "
        "and support stronger incident response."
    ),
    "S3_VERSIONING_CHECK_FAILED": (
        "Allow `s3:GetBucketVersioning` for the scanner role so versioning status can be audited."
    ),
    "S3_VERSIONING_CHECK_ERROR": (
        "Check for transient AWS errors or policy restrictions and re-run the scan."
    ),
    "IAM_USERS_WITH_ADMIN_PRIVILEGES": (
        "Replace long-lived IAM user admin access with least-privilege roles, and enforce MFA "
        "for any remaining privileged identities."
    ),
    "IAM_OVERLY_PERMISSIVE_POLICIES": (
        "Restrict wildcard permissions (`Action: *`, `Resource: *`) by scoping actions/resources "
        "to required services and specific ARNs."
    ),
    "IAM_ADMIN_CHECK_FAILED": (
        "Grant `iam:ListUsers`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, "
        "`iam:GetPolicy`, and `iam:GetPolicyVersion` read permissions to the scanner role."
    ),
    "IAM_POLICY_CHECK_FAILED": (
        "Grant least-privilege IAM read permissions required for policy inspection and re-run scans."
    ),
}


def generate_recommendations(issues: list[SecurityIssue]) -> list[str]:
    """Generate de-duplicated, human-readable remediation guidance."""
    if not issues:
        return ["No action required. Bucket passed configured security checks."]

    recommendations: list[str] = []
    for issue in issues:
        recommendation = REMEDIATION_MAP.get(
            issue.code,
            "Review this finding and apply least-privilege AWS security best practices.",
        )
        if recommendation not in recommendations:
            recommendations.append(recommendation)
    return recommendations
