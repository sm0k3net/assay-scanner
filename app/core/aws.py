"""AWS cloud configuration checks (CIS AWS Foundations aligned, multi-region).

Collection is split into a global pass (IAM, S3) and a per-region pass; callers
inject boto3-style clients, so everything is testable with synthetic responses and
no AWS account. A failed API call leaves its fact absent so the rule is ``unknown``
— never a silent pass.

Facts are aggregated across every enabled region; rules that previously asked
"is X enabled at all" now ask "is X enabled in every region", which is what an
auditor actually needs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

PROFILE = "assay-aws-cis/3"
AUTHORITY = "CIS Amazon Web Services Foundations Benchmark"
MAX_BUCKETS = 50
MAX_VOLUMES = 500
MAX_SECURITY_GROUPS = 200
MAX_INSTANCES = 500
MAX_KMS_KEYS = 200
MAX_LOG_GROUPS = 500
MAX_VPCS = 200
MAX_USERS = 100
MAX_FUNCTIONS = 50
KEY_MAX_AGE_DAYS = 90


@dataclass(frozen=True)
class AwsRule:
    id: str
    title: str
    domain: str
    severity: str
    fact: str
    expected: Any
    comparison: str          # eq | ge | le | bool_true | zero
    remediation: str


RULES: tuple[AwsRule, ...] = (
    # ---- identity (global) -------------------------------------------------
    AwsRule("IAM-1", "Root account has MFA enabled", "identity", "critical",
            "iam.root_mfa", True, "bool_true",
            "Enable a virtual MFA device on the root account and store it offline."),
    AwsRule("IAM-2", "Root account has no access keys", "identity", "critical",
            "iam.root_access_keys", 0, "zero",
            "Delete any root access key; use IAM roles or users for programmatic access."),
    AwsRule("IAM-3", "IAM password policy requires 14+ characters", "identity", "medium",
            "iam.password_min_length", 14, "ge",
            "Raise the account password policy minimum length to at least 14."),
    AwsRule("IAM-4", "IAM password policy prevents reuse", "identity", "medium",
            "iam.password_reuse_prevention", 24, "ge",
            "Set PasswordReusePrevention to at least 24 in the account password policy."),
    AwsRule("IAM-5", "IAM password policy expires passwords within 90 days", "identity",
            "medium", "iam.password_max_age", 90, "le",
            "Set MaxPasswordAge to 90 days or fewer."),
    AwsRule("IAM-6", "IAM password policy requires symbols", "identity", "medium",
            "iam.password_requires_symbols", True, "bool_true",
            "Require at least one symbol in the account password policy."),
    AwsRule("IAM-7", "IAM password policy requires numbers", "identity", "medium",
            "iam.password_requires_numbers", True, "bool_true",
            "Require at least one number in the account password policy."),
    AwsRule("IAM-8", "IAM password policy requires mixed case", "identity", "medium",
            "iam.password_requires_mixed_case", True, "bool_true",
            "Require uppercase and lowercase characters in the account password policy."),
    AwsRule("IAM-9", "Console users have MFA enabled", "identity", "high",
            "iam.users_without_mfa", 0, "zero",
            "Enable MFA for every IAM user with console access."),
    AwsRule("IAM-10", "No access key is older than 90 days", "identity", "medium",
            "iam.access_keys_older_than_90d", 0, "zero",
            "Rotate or remove access keys older than 90 days."),
    AwsRule("IAM-11", "No active access key is unused for 90 days", "identity", "medium",
            "iam.inactive_access_keys", 0, "zero",
            "Disable or delete access keys that have not been used in 90 days."),
    AwsRule("IAM-12", "Users have no directly attached policies", "identity", "medium",
            "iam.users_with_direct_policies", 0, "zero",
            "Assign permissions through groups rather than directly to users."),
    # ---- logging / detective controls (regional) ---------------------------
    AwsRule("CT-1", "A multi-region CloudTrail trail exists", "logging", "high",
            "cloudtrail.multiregion_trails", 1, "ge",
            "Create a multi-region trail so API activity is recorded in every region."),
    AwsRule("CT-2", "CloudTrail log file validation is enabled", "logging", "medium",
            "cloudtrail.log_validation", True, "bool_true",
            "Enable log file validation on every trail."),
    AwsRule("CT-3", "CloudTrail is actively logging", "logging", "high",
            "cloudtrail.logging", True, "bool_true",
            "Start logging; a configured but stopped trail records nothing."),
    AwsRule("CT-4", "CloudTrail logs are KMS encrypted", "logging", "medium",
            "cloudtrail.kms_encrypted", True, "bool_true",
            "Encrypt CloudTrail logs with a customer-managed KMS key."),
    AwsRule("CFG-1", "AWS Config recorder exists in every region", "logging", "high",
            "regions_without_config_recorder", 0, "zero",
            "Enable AWS Config with a recorder in every region."),
    AwsRule("CFG-2", "AWS Config records all supported resource types", "logging", "medium",
            "config.all_resource_types", True, "bool_true",
            "Enable recordingGroup.allSupported on the configuration recorder."),
    AwsRule("GD-1", "GuardDuty is enabled in every region", "logging", "high",
            "regions_without_guardduty", 0, "zero",
            "Enable GuardDuty in every enabled region."),
    AwsRule("SH-1", "Security Hub is enabled in every region", "logging", "medium",
            "regions_without_securityhub", 0, "zero",
            "Enable Security Hub in every enabled region."),
    AwsRule("MAC-1", "Macie is enabled in every region", "logging", "medium",
            "regions_without_macie", 0, "zero",
            "Enable Macie in every region to discover sensitive data."),
    AwsRule("AA-1", "IAM Access Analyzer is enabled in every region", "logging", "medium",
            "regions_without_accessanalyzer", 0, "zero",
            "Create an account-level Access Analyzer in every region."),
    AwsRule("LOG-1", "CloudWatch log groups keep logs for at least a year", "logging",
            "low", "logs.unretained_groups", 0, "zero",
            "Set a retention of 365 days or more on log groups."),
    # ---- network (regional) ------------------------------------------------
    AwsRule("EC2-1", "No security group allows SSH/RDP from the internet",
            "network", "critical", "ec2.open_admin_rules", 0, "zero",
            "Restrict 0.0.0.0/0 and ::/0 ingress on ports 22 and 3389."),
    AwsRule("EC2-2", "No security group allows unrestricted inbound traffic",
            "network", "high", "ec2.open_world_rules", 0, "zero",
            "Remove 0.0.0.0/0 and ::/0 ingress unless explicitly required."),
    AwsRule("EC2-3", "Default security groups restrict all traffic", "network", "high",
            "ec2.default_sg_ingress", 0, "zero",
            "Remove every ingress rule from the default security group of each VPC."),
    AwsRule("VPC-1", "Every VPC has flow logs enabled", "network", "medium",
            "vpc.vpcs_without_flowlogs", 0, "zero",
            "Enable VPC Flow Logs for every VPC."),
    AwsRule("VPC-2", "Every VPC has an S3 gateway endpoint", "network", "low",
            "vpc.vpcs_without_s3_endpoint", 0, "zero",
            "Add an S3 gateway VPC endpoint so traffic to S3 stays off the internet."),
    AwsRule("NET-1", "No public subnet auto-assigns public IPs", "network", "medium",
            "vpc.public_subnets", 0, "zero",
            "Disable auto-assign public IPs and route public subnets through an ELB/NAT."),
    AwsRule("NET-2", "Network ACLs do not allow world ingress to admin ports",
            "network", "high", "ec2.nacl_world_admin", 0, "zero",
            "Restrict NACL ingress on 22/3389/1433/3306/5432 to trusted ranges."),
    AwsRule("EC2-4", "No EC2 instance has a public IP address", "network", "high",
            "ec2.public_ip_instances", 0, "zero",
            "Place instances in private subnets behind a load balancer or NAT."),
    # ---- compute / storage (regional) --------------------------------------
    AwsRule("EBS-1", "EBS default encryption is enabled in every region", "data", "high",
            "regions_without_ebs_encryption", 0, "zero",
            "Enable EBS encryption by default in every region."),
    AwsRule("EC2-5", "All EBS volumes are encrypted", "data", "high",
            "ec2.unencrypted_volumes", 0, "zero",
            "Re-create unencrypted volumes with encryption enabled."),
    AwsRule("EC2-6", "Instance metadata requires IMDSv2", "data", "high",
            "ec2.instances_without_imdsv2", 0, "zero",
            "Require IMDSv2 (metadata options HttpTokens=required)."),
    AwsRule("S3-1", "No S3 bucket is public", "data", "critical",
            "s3.public_buckets", 0, "zero",
            "Apply Block Public Access and remove public bucket policies/ACLs."),
    AwsRule("S3-2", "Every S3 bucket has default encryption", "data", "medium",
            "s3.unencrypted_buckets", 0, "zero",
            "Enable default encryption (SSE-S3 or SSE-KMS) on every bucket."),
    AwsRule("S3-3", "Every S3 bucket has versioning enabled", "data", "low",
            "s3.unversioned_buckets", 0, "zero",
            "Enable versioning so deleted or overwritten objects can be recovered."),
    AwsRule("S3-4", "Every S3 bucket has access logging enabled", "logging", "low",
            "s3.unlogged_buckets", 0, "zero",
            "Enable server access logging or CloudTrail data events for every bucket."),
    AwsRule("S3-5", "Every S3 bucket requires MFA delete", "data", "low",
            "s3.mfa_delete_missing", 0, "zero",
            "Enable MFA Delete on buckets holding critical data."),
    AwsRule("S3-6", "Every S3 bucket enforces TLS-only access", "data", "medium",
            "s3.no_tls_policy", 0, "zero",
            "Add a bucket policy that denies requests when aws:SecureTransport is false."),
    AwsRule("RDS-1", "No RDS instance is publicly accessible", "data", "high",
            "rds.public_instances", 0, "zero",
            "Disable PubliclyAccessible and place instances in private subnets."),
    AwsRule("RDS-2", "All RDS instances are encrypted", "data", "high",
            "rds.unencrypted_instances", 0, "zero",
            "Enable storage encryption on RDS instances."),
    AwsRule("RDS-3", "RDS instances keep automated backups", "data", "medium",
            "rds.no_backup_instances", 0, "zero",
            "Set BackupRetentionPeriod to at least 7 days."),
    AwsRule("KMS-1", "Customer managed KMS keys have rotation enabled", "data", "medium",
            "kms.unrotated_keys", 0, "zero",
            "Enable automatic key rotation on customer managed KMS keys."),
    AwsRule("LAM-1", "No Lambda function has a public resource policy", "data", "critical",
            "lambda.public_functions", 0, "zero",
            "Remove Principal '*' resource policies from Lambda functions."),
)

TrailMatcher = Callable[[dict[str, Any]], bool]


def _safe(call: Callable[[], Any], default: Any = None) -> Any:
    try:
        return call()
    except Exception:
        return default


def _iso_now():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def _days_since(value: Any) -> int | None:
    if not value:
        return None
    try:
        if isinstance(value, str):
            from datetime import datetime

            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (_iso_now() - value).days
    except Exception:
        return None


# ------------------------------------------------------------------ global pass

def collect_global(clients: dict[str, Any], limitations: list[str] | None = None) -> dict:
    """IAM and S3 facts (account-wide)."""
    notes = limitations if limitations is not None else []
    facts: dict[str, Any] = {}

    iam = clients.get("iam")
    if iam is not None:
        summary = _safe(lambda: iam.get_account_summary().get("SummaryMap", {}))
        if summary:
            facts["iam.root_mfa"] = int(summary.get("AccountMFAEnabled", 0)) > 0
            facts["iam.root_access_keys"] = int(summary.get("AccountAccessKeysPresent", 0))
        policy = None
        policy_missing = False
        try:
            policy = iam.get_account_password_policy().get("PasswordPolicy")
        except Exception as exc:
            # "NoSuchEntity" means the account genuinely has no password policy;
            # that is a weak-policy failure, not missing evidence. Other errors
            # (permissions, throttling) stay unknown.
            code = ""
            try:
                code = str(exc.response.get("Error", {}).get("Code") or "")
            except Exception:
                code = ""
            if code == "NoSuchEntity":
                policy_missing = True
                policy = {}
            else:
                notes.append(f"identity: password policy lookup failed ({code or type(exc).__name__})")
        if policy is not None:
            facts["iam.password_min_length"] = int(policy.get("MinimumPasswordLength") or 0)
            facts["iam.password_reuse_prevention"] = int(
                policy.get("PasswordReusePrevention") or 0)
            # No MaxPasswordAge (0) means passwords never expire: fail IAM-5.
            facts["iam.password_max_age"] = int(policy.get("MaxPasswordAge") or 9999)
            facts["iam.password_requires_symbols"] = bool(policy.get("RequireSymbols"))
            facts["iam.password_requires_numbers"] = bool(policy.get("RequireNumbers"))
            facts["iam.password_requires_mixed_case"] = bool(
                policy.get("RequireUppercase")) and bool(policy.get("RequireLowercase"))
            if policy_missing:
                notes.append("identity: no account password policy configured (counts as weak)")

        users = _safe(lambda: iam.list_users().get("Users", []))
        if users is not None:
            without_mfa: list[str] = []
            older_than_90: list[str] = []
            unused: list[str] = []
            direct_policies: list[str] = []
            for user in users[:MAX_USERS]:
                name = user.get("UserName")
                if not name:
                    continue
                profile = _safe(lambda: iam.get_login_profile(UserName=name))
                if profile:
                    devices = _safe(lambda: iam.list_mfa_devices(UserName=name).get(
                        "MFADevices", [])) or []
                    if not devices:
                        without_mfa.append(name)
                keys = _safe(lambda: iam.list_access_keys(UserName=name).get(
                    "AccessKeyMetadata", [])) or []
                for key in keys:
                    if str(key.get("Status") or "Active") != "Active":
                        continue
                    created_days = _days_since(key.get("CreateDate"))
                    if created_days is not None and created_days > KEY_MAX_AGE_DAYS:
                        older_than_90.append(f"{name}:{key.get('AccessKeyId')}")
                    last_used = _safe(lambda: iam.get_access_key_last_used(
                        AccessKeyId=key.get("AccessKeyId")).get("AccessKeyLastUsed", {}))
                    used = (last_used or {}).get("LastUsedDate")
                    if used is None:
                        days = created_days
                    else:
                        days = _days_since(used)
                    if days is not None and days > KEY_MAX_AGE_DAYS:
                        unused.append(f"{name}:{key.get('AccessKeyId')}")
                attached = _safe(lambda: iam.list_attached_user_policies(
                    UserName=name).get("AttachedPolicies", [])) or []
                inline = _safe(lambda: iam.list_user_policies(
                    UserName=name).get("PolicyNames", [])) or []
                if attached or inline:
                    direct_policies.append(name)
            facts["iam.users_without_mfa"] = without_mfa
            facts["iam.access_keys_older_than_90d"] = older_than_90
            facts["iam.inactive_access_keys"] = unused
            facts["iam.users_with_direct_policies"] = direct_policies

    s3_clients = clients.get("s3")
    if s3_clients is not None:
        facts.update(_collect_s3(s3_clients, notes))
    return facts


def _tls_only(policy_text: str) -> bool:
    """True when the bucket policy denies non-TLS access."""
    import json

    try:
        document = json.loads(policy_text)
    except Exception:
        return False
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if str(statement.get("Effect")) != "Deny":
            continue
        condition = statement.get("Condition") or {}
        bools = condition.get("Bool") or {}
        if str(bools.get("aws:SecureTransport")).lower() == "false" or \
                bools.get("aws:SecureTransport") is False:
            return True
    return False


def _collect_s3(s3: Any, notes: list[str]) -> dict:
    facts: dict[str, Any] = {}
    buckets = _safe(lambda: s3.list_buckets().get("Buckets", []))
    if buckets is None:
        notes.append("data: S3 bucket listing failed")
        return facts
    public: list[str] = []
    unencrypted: list[str] = []
    unversioned: list[str] = []
    unlogged: list[str] = []
    mfa_missing: list[str] = []
    no_tls: list[str] = []
    for bucket in buckets[:MAX_BUCKETS]:
        name = bucket.get("Name")
        if not name:
            continue
        block = _safe(lambda: s3.get_public_access_block(Bucket=name).get(
            "PublicAccessBlockConfiguration"), {})
        if not block or not all([
                block.get("BlockPublicAcls"), block.get("BlockPublicPolicy"),
                block.get("IgnorePublicAcls"), block.get("RestrictPublicBuckets")]):
            public.append(name)
        encryption = _safe(lambda: s3.get_bucket_encryption(Bucket=name), {})
        rules = (encryption.get("ServerSideEncryptionConfiguration") or {}).get(
            "Rules") if isinstance(encryption, dict) else None
        if not rules:
            unencrypted.append(name)
        versioning = _safe(lambda: s3.get_bucket_versioning(Bucket=name), {})
        if versioning.get("Status") != "Enabled":
            unversioned.append(name)
        if str(versioning.get("MFADelete") or "") != "Enabled":
            mfa_missing.append(name)
        logging = _safe(lambda: s3.get_bucket_logging(Bucket=name), {})
        if not logging.get("LoggingEnabled"):
            unlogged.append(name)
        policy_text = _safe(lambda: s3.get_bucket_policy(Bucket=name).get("Policy"))
        if not _tls_only(policy_text or ""):
            no_tls.append(name)
    facts["s3.public_buckets"] = public
    facts["s3.unencrypted_buckets"] = unencrypted
    facts["s3.unversioned_buckets"] = unversioned
    facts["s3.unlogged_buckets"] = unlogged
    facts["s3.mfa_delete_missing"] = mfa_missing
    facts["s3.no_tls_policy"] = no_tls
    return facts


# ----------------------------------------------------------------- regional pass

def collect_region(clients: dict[str, Any], limitations: list[str] | None = None,
                   region: str = "") -> dict:
    """Facts for one region's services."""
    notes = limitations if limitations is not None else []
    facts: dict[str, Any] = {}

    cloudtrail = clients.get("cloudtrail")
    if cloudtrail is not None:
        trails = _safe(lambda: cloudtrail.describe_trails(
            includeShadowTrails=True).get("trailList", []))
        if trails is None:
            notes.append(f"{region}: CloudTrail describe_trails failed")
            trails = []
        facts["cloudtrail.multiregion_trails"] = sum(
            1 for trail in trails if trail.get("IsMultiRegionTrail"))
        facts["cloudtrail.log_validation"] = bool(trails) and all(
            bool(trail.get("LogFileValidationEnabled")) for trail in trails)
        facts["cloudtrail.kms_encrypted"] = bool(trails) and all(
            bool(trail.get("KmsKeyId")) for trail in trails)
        primary = next((t for t in trails if not t.get("IsShadowTrail")), None) or (
            trails[0] if trails else None)
        if primary and primary.get("Name"):
            status = _safe(lambda: cloudtrail.get_trail_status(
                Name=primary["Name"])) or {}
            facts["cloudtrail.logging"] = bool(status.get("IsLogging"))
        else:
            facts["cloudtrail.logging"] = False

    config = clients.get("config")
    if config is not None:
        recorders = _safe(lambda: config.describe_configuration_recorders().get(
            "ConfigurationRecorders", []))
        if recorders is None:
            notes.append(f"{region}: AWS Config describe failed")
        else:
            facts["config.recorders"] = len(recorders)
            facts["config.all_resource_types"] = bool(recorders) and all(
                bool((recorder.get("recordingGroup") or {}).get("allSupported"))
                for recorder in recorders)

    guardduty = clients.get("guardduty")
    if guardduty is not None:
        detectors = _safe(lambda: guardduty.list_detectors().get("DetectorIds", []))
        if detectors is not None:
            facts["guardduty.detectors"] = len(detectors)

    securityhub = clients.get("securityhub")
    if securityhub is not None:
        hub = _safe(lambda: securityhub.describe_hub())
        facts["securityhub.enabled"] = bool(hub and hub.get("HubArn"))

    macie = clients.get("macie2")
    if macie is not None:
        session = _safe(lambda: macie.get_macie_session())
        facts["macie.enabled"] = bool(session and session.get("status") == "ENABLED")

    analyzer = clients.get("accessanalyzer")
    if analyzer is not None:
        analyzers = _safe(lambda: analyzer.list_analyzers(type="ACCOUNT").get(
            "analyzers", []))
        if analyzers is not None:
            facts["accessanalyzer.enabled"] = any(
                str(item.get("status")) == "ACTIVE" for item in analyzers)

    ec2 = clients.get("ec2")
    if ec2 is not None:
        facts.update(_collect_ec2(ec2, notes, region))

    rds = clients.get("rds")
    if rds is not None:
        instances = _safe(lambda: rds.describe_db_instances().get("DBInstances", []))
        if instances is not None:
            facts["rds.public_instances"] = [
                i.get("DBInstanceIdentifier") or "rds" for i in instances
                if i.get("PubliclyAccessible")]
            facts["rds.unencrypted_instances"] = [
                i.get("DBInstanceIdentifier") or "rds" for i in instances
                if not i.get("StorageEncrypted")]
            facts["rds.no_backup_instances"] = [
                i.get("DBInstanceIdentifier") or "rds" for i in instances
                if int(i.get("BackupRetentionPeriod") or 0) < 7]

    kms = clients.get("kms")
    if kms is not None:
        keys = _safe(lambda: kms.list_keys().get("Keys", []))
        if keys is not None:
            unrotated: list[str] = []
            for key in keys[:MAX_KMS_KEYS]:
                key_id = key.get("KeyId")
                if not key_id:
                    continue
                meta = _safe(lambda: kms.describe_key(KeyId=key_id).get("KeyMetadata", {}))
                if not meta or meta.get("KeyManager") != "CUSTOMER":
                    continue
                rotation = _safe(lambda: kms.get_key_rotation_status(
                    KeyId=key_id).get("KeyRotationEnabled"))
                if not rotation:
                    unrotated.append(str(key_id))
            facts["kms.unrotated_keys"] = unrotated

    logs = clients.get("logs")
    if logs is not None:
        groups = _safe(lambda: logs.describe_log_groups().get("logGroups", []))
        if groups is not None:
            def _unretained(group: dict) -> bool:
                retention = int(group.get("retentionInDays") or 0)
                return retention != 0 and retention < 365

            facts["logs.unretained_groups"] = [
                group.get("logGroupName") or "log-group"
                for group in groups[:MAX_LOG_GROUPS] if _unretained(group)]

    lam = clients.get("lambda")
    if lam is not None:
        functions = _safe(lambda: lam.list_functions().get("Functions", []))
        if functions is not None:
            public: list[str] = []
            for function in functions[:MAX_FUNCTIONS]:
                name = function.get("FunctionName")
                if not name:
                    continue
                policy = _safe(lambda: lam.get_policy(FunctionName=name).get("Policy"))
                import json

                try:
                    document = json.loads(policy or "{}")
                except Exception:
                    document = {}
                statements = document.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                if any(str(s.get("Effect")) == "Allow" and
                       str((s.get("Principal") or {}).get("AWS") or s.get("Principal"))
                       in {"*", "*:*"} for s in statements):
                    public.append(name)
            facts["lambda.public_functions"] = public
    return facts


def _collect_ec2(ec2: Any, notes: list[str], region: str) -> dict:
    facts: dict[str, Any] = {}
    groups = _safe(lambda: ec2.describe_security_groups().get("SecurityGroups", []))
    groups_ok = groups is not None
    open_admin: list[str] = []
    open_world: list[str] = []
    default_rules: list[str] = []
    if not groups_ok:
        notes.append(f"{region}: security group description failed")
        groups = []
    for group in groups[:MAX_SECURITY_GROUPS]:
        if str(group.get("GroupName") or "").lower() == "default":
            default_rules.extend(f"{region}:{group.get('GroupId')}" for _ in
                                 group.get("IpPermissions", []))
        for permission in group.get("IpPermissions", []):
            ranges = [r.get("CidrIp") for r in permission.get("IpRanges", [])]
            ranges += [r.get("CidrIpv6") for r in permission.get("Ipv6Ranges", [])]
            if not any(value in {"0.0.0.0/0", "::/0"} for value in ranges):
                continue
            open_world.append(f"{region}:{group.get('GroupId')}")
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")
            for port in (22, 3389):
                if from_port is not None and to_port is not None and \
                        int(from_port) <= port <= int(to_port):
                    open_admin.append(f"{region}:{group.get('GroupId')}:{port}")
    if groups_ok:
        facts["ec2.open_admin_rules"] = sorted(set(open_admin))
        facts["ec2.open_world_rules"] = sorted(set(open_world))
        facts["ec2.default_sg_ingress"] = default_rules

    volumes = _safe(lambda: ec2.describe_volumes().get("Volumes", []))
    if volumes is not None:
        facts["ec2.unencrypted_volumes"] = [
            f"{region}:{volume.get('VolumeId') or f'volume-{index}'}"
            for index, volume in enumerate(volumes[:MAX_VOLUMES])
            if not volume.get("Encrypted")]

    encryption_default = _safe(lambda: ec2.get_ebs_encryption_by_default().get(
        "EbsEncryptionByDefault"))
    if encryption_default is not None:
        facts["ec2.ebs_default_encryption_enabled"] = bool(encryption_default)

    reservations = _safe(lambda: ec2.describe_instances().get("Reservations", []))
    if reservations is not None:
        without_imds: list[str] = []
        public_ip: list[str] = []
        for reservation in reservations:
            for instance in (reservation.get("Instances") or [])[:MAX_INSTANCES]:
                instance_id = instance.get("InstanceId") or "instance"
                meta = instance.get("MetadataOptions") or {}
                if str(meta.get("HttpTokens") or "").lower() != "required":
                    without_imds.append(f"{region}:{instance_id}")
                if instance.get("PublicIpAddress"):
                    public_ip.append(f"{region}:{instance_id}")
        facts["ec2.instances_without_imdsv2"] = without_imds
        facts["ec2.public_ip_instances"] = public_ip

    vpcs = _safe(lambda: ec2.describe_vpcs().get("Vpcs", []))
    if vpcs is not None:
        flows = _safe(lambda: ec2.describe_flow_logs().get("FlowLogs", []))
        covered = {str(flow.get("ResourceId")) for flow in (flows or [])
                   if flow.get("ResourceType") == "VPC"}
        facts["vpc.vpcs_without_flowlogs"] = [
            str(vpc.get("VpcId")) for vpc in vpcs[:MAX_VPCS]
            if str(vpc.get("VpcId")) not in covered]

    endpoints = _safe(lambda: ec2.describe_vpc_endpoints().get("VpcEndpoints", []))
    if endpoints is not None and vpcs is not None:
        s3_endpoint_vpcs = set()
        for endpoint in endpoints:
            service = str(endpoint.get("ServiceName") or "")
            if service.endswith(".s3") and str(endpoint.get("VpcEndpointType")) == "Gateway":
                for vpc in vpcs:
                    if str(vpc.get("VpcId")) in str(endpoint.get("VpcId") or ""):
                        s3_endpoint_vpcs.add(str(vpc.get("VpcId")))
        facts["vpc.vpcs_without_s3_endpoint"] = [
            str(vpc.get("VpcId")) for vpc in vpcs[:MAX_VPCS]
            if str(vpc.get("VpcId")) not in s3_endpoint_vpcs]

    subnets = _safe(lambda: ec2.describe_subnets().get("Subnets", []))
    if subnets is not None:
        facts["vpc.public_subnets"] = [
            sub.get("SubnetId") or "subnet" for sub in subnets
            if sub.get("MapPublicIpOnLaunch")]

    nacls = _safe(lambda: ec2.describe_network_acls().get("NetworkAcls", []))
    if nacls is not None:
        world_admin: list[str] = []
        for nacl in nacls:
            for entry in nacl.get("Entries", []):
                if entry.get("Egress") or str(entry.get("RuleAction")) != "allow":
                    continue
                if entry.get("CidrBlock") not in {"0.0.0.0/0"}:
                    continue
                protocol = str(entry.get("Protocol"))
                port_range = entry.get("PortRange") or {}
                from_port = port_range.get("From")
                to_port = port_range.get("To")
                if protocol == "-1":
                    world_admin.append(f"{region}:{nacl.get('NetworkAclId')}")
                    continue
                if from_port is None or to_port is None:
                    continue
                for port in (22, 3389, 1433, 3306, 5432):
                    if int(from_port) <= port <= int(to_port):
                        world_admin.append(f"{region}:{nacl.get('NetworkAclId')}:{port}")
                        break
        facts["ec2.nacl_world_admin"] = world_admin
    return facts


# -------------------------------------------------------------------- aggregate

_LIST_KEYS = (
    "ec2.open_admin_rules", "ec2.open_world_rules", "ec2.default_sg_ingress",
    "ec2.unencrypted_volumes", "ec2.instances_without_imdsv2",
    "ec2.public_ip_instances", "ec2.nacl_world_admin",
    "vpc.vpcs_without_flowlogs", "vpc.vpcs_without_s3_endpoint",
    "vpc.public_subnets", "rds.public_instances", "rds.unencrypted_instances",
    "rds.no_backup_instances", "kms.unrotated_keys", "logs.unretained_groups",
    "lambda.public_functions",
)


def aggregate(global_facts: dict, regional_facts: list[dict], regions: list[str]) -> dict:
    """Merge per-region facts; every failing item keeps its region identity."""
    facts: dict[str, Any] = dict(global_facts)
    for key in _LIST_KEYS:
        merged: list[str] = []
        present = False
        for item in regional_facts:
            if key not in item:
                continue
            present = True
            value = item[key]
            if isinstance(value, list):
                merged.extend(value)
            elif isinstance(value, int) and value:
                merged.append(str(value))
        if present:
            facts[key] = merged
    if regional_facts:
        facts["cloudtrail.multiregion_trails"] = max(
            (item.get("cloudtrail.multiregion_trails", 0) for item in regional_facts),
            default=0)
        for key in ("cloudtrail.log_validation", "cloudtrail.logging",
                    "cloudtrail.kms_encrypted"):
            values = [item[key] for item in regional_facts if key in item]
            if values:
                facts[key] = any(values) if key == "cloudtrail.logging" else all(values)
        if any("config.all_resource_types" in item for item in regional_facts):
            values = [item["config.all_resource_types"] for item in regional_facts
                      if "config.all_resource_types" in item]
            facts["config.all_resource_types"] = all(values)

        def _missing(predicate) -> list[str]:
            return [regions[index] for index, item in enumerate(regional_facts)
                    if not predicate(item)]

        facts["regions_without_config_recorder"] = _missing(
            lambda item: item.get("config.recorders"))
        facts["regions_without_guardduty"] = _missing(
            lambda item: item.get("guardduty.detectors"))
        facts["regions_without_securityhub"] = _missing(
            lambda item: item.get("securityhub.enabled"))
        facts["regions_without_macie"] = _missing(lambda item: item.get("macie.enabled"))
        facts["regions_without_accessanalyzer"] = _missing(
            lambda item: item.get("accessanalyzer.enabled"))
        facts["regions_without_ebs_encryption"] = _missing(
            lambda item: item.get("ec2.ebs_default_encryption_enabled"))
    return facts


def collect(clients: dict[str, Any], limitations: list[str] | None = None,
            regions: list[str] | None = None) -> dict:
    """Backward-compatible single-pass collection for one region plus globals."""
    notes = limitations if limitations is not None else []
    global_facts = collect_global(clients, notes)
    regional = collect_region(clients, notes, "us-east-1")
    return aggregate(global_facts, [regional], regions or ["us-east-1"])


def _compare(rule: AwsRule, actual: Any) -> str:
    if actual is None or actual == "":
        return "unknown"
    if rule.comparison == "bool_true":
        return "pass" if bool(actual) is True else "fail"
    if rule.comparison == "eq":
        return "pass" if actual == rule.expected else "fail"
    if rule.comparison == "ge":
        return "pass" if isinstance(actual, int) and actual >= rule.expected else "fail"
    if rule.comparison == "le":
        return "pass" if isinstance(actual, int) and actual <= rule.expected else "fail"
    if rule.comparison == "zero":
        return "pass" if actual == 0 or actual == [] else "fail"
    return "unknown"


def evaluate(facts: dict[str, Any], rules: tuple[AwsRule, ...] = RULES) -> list[dict]:
    results = []
    for rule in rules:
        actual = facts.get(rule.fact)
        results.append({
            "rule": rule.id, "title": rule.title, "domain": rule.domain,
            "severity": rule.severity, "result": _compare(rule, actual),
            "expected": rule.expected, "actual": actual, "authority": AUTHORITY,
            "remediation": rule.remediation, "fact": rule.fact,
        })
    return results


def summary(results: list[dict]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "unknown": 0, "excluded": 0, "disputed": 0, "manual": 0}
    for item in results:
        counts[item["result"]] = counts.get(item["result"], 0) + 1
    return counts
