"""AWS cloud misconfiguration scanning logic for S3 and IAM."""

from __future__ import annotations

from fnmatch import fnmatch

from botocore.exceptions import ClientError
import boto3

from .models import BucketScanResult, IAMScanResult, SecurityIssue


class S3Scanner:
    """Scans S3 buckets for common security misconfigurations."""

    def __init__(self, region_name: str | None = None, profile_name: str | None = None) -> None:
        session_args = {}
        if profile_name:
            session_args["profile_name"] = profile_name
        session = boto3.Session(**session_args)
        self.s3_client = session.client("s3", region_name=region_name)

    def list_buckets(self) -> list[str]:
        """Return all bucket names visible to the caller credentials."""
        response = self.s3_client.list_buckets()
        return [bucket["Name"] for bucket in response.get("Buckets", [])]

    def scan_bucket(self, bucket_name: str) -> BucketScanResult:
        """Scan one bucket and return all findings."""
        result = BucketScanResult(bucket_name=bucket_name)
        result.issues.extend(self._check_public_access(bucket_name))
        result.issues.extend(self._check_encryption(bucket_name))
        result.issues.extend(self._check_versioning(bucket_name))
        return result

    def scan_all_buckets(self) -> list[BucketScanResult]:
        """Scan all buckets available in the account."""
        bucket_names = self.list_buckets()
        return [self.scan_bucket(bucket_name) for bucket_name in bucket_names]

    def _check_public_access(self, bucket_name: str) -> list[SecurityIssue]:
        findings: list[SecurityIssue] = []
        try:
            public_access_block = self.s3_client.get_public_access_block(Bucket=bucket_name)
            config = public_access_block.get("PublicAccessBlockConfiguration", {})
            if not all(
                [
                    config.get("BlockPublicAcls", False),
                    config.get("IgnorePublicAcls", False),
                    config.get("BlockPublicPolicy", False),
                    config.get("RestrictPublicBuckets", False),
                ]
            ):
                findings.append(
                    SecurityIssue(
                        code="S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE",
                        title="Public access protections are not fully enabled",
                        description=(
                            "One or more public access block settings are disabled, "
                            "which can expose objects or bucket policies to the internet."
                        ),
                        severity="High",
                    )
                )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "NoSuchPublicAccessBlockConfiguration":
                findings.append(
                    SecurityIssue(
                        code="S3_PUBLIC_ACCESS_BLOCK_MISSING",
                        title="Public access block configuration is missing",
                        description=(
                            "This bucket has no public access block configuration, "
                            "increasing risk of unintended public exposure."
                        ),
                        severity="High",
                    )
                )
            elif error_code == "AccessDenied":
                findings.append(
                    SecurityIssue(
                        code="S3_PUBLIC_ACCESS_CHECK_FAILED",
                        title="Unable to verify public access settings",
                        description="Access denied while checking public access configuration.",
                        severity="Medium",
                    )
                )
            else:
                findings.append(
                    SecurityIssue(
                        code="S3_PUBLIC_ACCESS_CHECK_ERROR",
                        title="Error while checking public access settings",
                        description=f"Unexpected error while checking public access: {error_code}",
                        severity="Medium",
                    )
                )
        return findings

    def _check_encryption(self, bucket_name: str) -> list[SecurityIssue]:
        findings: list[SecurityIssue] = []
        try:
            encryption = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if not rules:
                findings.append(
                    SecurityIssue(
                        code="S3_ENCRYPTION_RULES_EMPTY",
                        title="Server-side encryption rules are empty",
                        description="Bucket encryption is configured but has no active rules.",
                        severity="Medium",
                    )
                )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(
                    SecurityIssue(
                        code="S3_ENCRYPTION_DISABLED",
                        title="Default encryption is disabled",
                        description=(
                            "Objects uploaded to this bucket are not guaranteed to be encrypted "
                            "at rest by default."
                        ),
                        severity="High",
                    )
                )
            elif error_code == "AccessDenied":
                findings.append(
                    SecurityIssue(
                        code="S3_ENCRYPTION_CHECK_FAILED",
                        title="Unable to verify encryption settings",
                        description="Access denied while checking bucket encryption.",
                        severity="Medium",
                    )
                )
            else:
                findings.append(
                    SecurityIssue(
                        code="S3_ENCRYPTION_CHECK_ERROR",
                        title="Error while checking encryption settings",
                        description=f"Unexpected error while checking encryption: {error_code}",
                        severity="Medium",
                    )
                )
        return findings

    def _check_versioning(self, bucket_name: str) -> list[SecurityIssue]:
        findings: list[SecurityIssue] = []
        try:
            versioning = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            status = versioning.get("Status")
            if status != "Enabled":
                findings.append(
                    SecurityIssue(
                        code="S3_VERSIONING_DISABLED",
                        title="Versioning is not enabled",
                        description=(
                            "Versioning is disabled or suspended, reducing resilience "
                            "against accidental deletion and ransomware impact."
                        ),
                        severity="Medium",
                    )
                )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "AccessDenied":
                findings.append(
                    SecurityIssue(
                        code="S3_VERSIONING_CHECK_FAILED",
                        title="Unable to verify versioning settings",
                        description="Access denied while checking bucket versioning.",
                        severity="Low",
                    )
                )
            else:
                findings.append(
                    SecurityIssue(
                        code="S3_VERSIONING_CHECK_ERROR",
                        title="Error while checking versioning settings",
                        description=f"Unexpected error while checking versioning: {error_code}",
                        severity="Low",
                    )
                )
        return findings


class IAMScanner:
    """Scans IAM entities for high-risk permission configurations."""

    def __init__(self, session: boto3.Session) -> None:
        self.iam_client = session.client("iam")

    def scan_account(self) -> IAMScanResult:
        """Run IAM checks for the current AWS account."""
        result = IAMScanResult()
        result.issues.extend(self._check_users_with_admin_privileges())
        result.issues.extend(self._check_overly_permissive_user_policies())
        return result

    def _check_users_with_admin_privileges(self) -> list[SecurityIssue]:
        findings: list[SecurityIssue] = []
        try:
            paginator = self.iam_client.get_paginator("list_users")
            admin_users: list[str] = []
            for page in paginator.paginate():
                for user in page.get("Users", []):
                    user_name = user["UserName"]
                    if self._user_has_admin_privileges(user_name):
                        admin_users.append(user_name)
            if admin_users:
                findings.append(
                    SecurityIssue(
                        code="IAM_USERS_WITH_ADMIN_PRIVILEGES",
                        title="IAM users with admin-level privileges detected",
                        description=(
                            "The following IAM users appear to have admin-level permissions: "
                            f"{', '.join(sorted(admin_users))}."
                        ),
                        severity="High",
                    )
                )
        except ClientError as exc:
            findings.append(
                SecurityIssue(
                    code="IAM_ADMIN_CHECK_FAILED",
                    title="Unable to verify IAM admin privileges",
                    description=(
                        "Access denied or API failure while checking IAM admin users: "
                        f"{exc.response.get('Error', {}).get('Code', 'Unknown')}."
                    ),
                    severity="Medium",
                )
            )
        return findings

    def _check_overly_permissive_user_policies(self) -> list[SecurityIssue]:
        findings: list[SecurityIssue] = []
        try:
            paginator = self.iam_client.get_paginator("list_users")
            permissive_users: list[str] = []
            for page in paginator.paginate():
                for user in page.get("Users", []):
                    user_name = user["UserName"]
                    if self._user_has_overly_permissive_policy(user_name):
                        permissive_users.append(user_name)
            if permissive_users:
                findings.append(
                    SecurityIssue(
                        code="IAM_OVERLY_PERMISSIVE_POLICIES",
                        title="IAM users with overly permissive policies detected",
                        description=(
                            "Policies allowing unrestricted access were found for users: "
                            f"{', '.join(sorted(permissive_users))}."
                        ),
                        severity="High",
                    )
                )
        except ClientError as exc:
            findings.append(
                SecurityIssue(
                    code="IAM_POLICY_CHECK_FAILED",
                    title="Unable to evaluate IAM policy permissiveness",
                    description=(
                        "Access denied or API failure while checking IAM user policies: "
                        f"{exc.response.get('Error', {}).get('Code', 'Unknown')}."
                    ),
                    severity="Medium",
                )
            )
        return findings

    def _user_has_admin_privileges(self, user_name: str) -> bool:
        return any(self._policy_document_grants_admin(policy_doc) for policy_doc in self._iter_user_policy_documents(user_name))

    def _user_has_overly_permissive_policy(self, user_name: str) -> bool:
        return any(
            self._policy_document_is_overly_permissive(policy_doc)
            for policy_doc in self._iter_user_policy_documents(user_name)
        )

    def _iter_user_policy_documents(self, user_name: str) -> list[dict]:
        """Collect user and group policy documents effective for the user."""
        policy_docs: list[dict] = []

        attached_user = self.iam_client.list_attached_user_policies(UserName=user_name).get(
            "AttachedPolicies", []
        )
        for policy in attached_user:
            policy_docs.append(self._get_default_managed_policy_document(policy["PolicyArn"]))

        inline_user = self.iam_client.list_user_policies(UserName=user_name).get("PolicyNames", [])
        for policy_name in inline_user:
            policy_docs.append(
                self.iam_client.get_user_policy(UserName=user_name, PolicyName=policy_name).get(
                    "PolicyDocument", {}
                )
            )

        groups = self.iam_client.list_groups_for_user(UserName=user_name).get("Groups", [])
        for group in groups:
            group_name = group["GroupName"]

            attached_group = self.iam_client.list_attached_group_policies(GroupName=group_name).get(
                "AttachedPolicies", []
            )
            for policy in attached_group:
                policy_docs.append(self._get_default_managed_policy_document(policy["PolicyArn"]))

            inline_group = self.iam_client.list_group_policies(GroupName=group_name).get("PolicyNames", [])
            for policy_name in inline_group:
                policy_docs.append(
                    self.iam_client.get_group_policy(GroupName=group_name, PolicyName=policy_name).get(
                        "PolicyDocument", {}
                    )
                )

        return [doc for doc in policy_docs if doc]

    def _managed_policy_is_admin(self, policy_arn: str) -> bool:
        policy_doc = self._get_default_managed_policy_document(policy_arn)
        return self._policy_document_grants_admin(policy_doc)

    def _managed_policy_is_overly_permissive(self, policy_arn: str) -> bool:
        policy_doc = self._get_default_managed_policy_document(policy_arn)
        return self._policy_document_is_overly_permissive(policy_doc)

    def _get_default_managed_policy_document(self, policy_arn: str) -> dict:
        policy = self.iam_client.get_policy(PolicyArn=policy_arn).get("Policy", {})
        default_version_id = policy.get("DefaultVersionId")
        if not default_version_id:
            return {}
        return self.iam_client.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        ).get("PolicyVersion", {}).get("Document", {})

    def _policy_document_grants_admin(self, policy_doc: dict) -> bool:
        return self._policy_has_allow_for_action_resource(policy_doc, action_pattern="*", resource_pattern="*")

    def _policy_document_is_overly_permissive(self, policy_doc: dict) -> bool:
        # Detect wildcard combinations that grant broad privileges.
        return self._policy_has_allow_for_action_resource(
            policy_doc, action_pattern="*", resource_pattern="*"
        ) or self._policy_has_allow_for_action_resource(
            policy_doc, action_pattern="iam:*", resource_pattern="*"
        )

    def _policy_has_allow_for_action_resource(
        self, policy_doc: dict, action_pattern: str, resource_pattern: str
    ) -> bool:
        statements = policy_doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue

            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]

            has_action = any(fnmatch(action.lower(), action_pattern.lower()) for action in actions)
            has_resource = any(fnmatch(resource, resource_pattern) for resource in resources)
            if has_action and has_resource:
                return True
        return False


class CloudScanner:
    """Orchestrates S3 and IAM scanning for a single account context."""

    def __init__(self, region_name: str | None = None, profile_name: str | None = None) -> None:
        session_args = {}
        if profile_name:
            session_args["profile_name"] = profile_name
        session = boto3.Session(**session_args)
        self.s3_scanner = S3Scanner(region_name=region_name, profile_name=profile_name)
        self.iam_scanner = IAMScanner(session=session)

    def scan(self, bucket_name: str | None = None) -> tuple[list[BucketScanResult], IAMScanResult]:
        """Scan S3 and IAM and return results in one payload."""
        bucket_results = (
            [self.s3_scanner.scan_bucket(bucket_name)] if bucket_name else self.s3_scanner.scan_all_buckets()
        )
        iam_result = self.iam_scanner.scan_account()
        return bucket_results, iam_result
