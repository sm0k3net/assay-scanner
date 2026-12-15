"""AWS CIS checks: multi-region aggregation, decisions and the adapter.

No AWS account, credentials or network; every API response is synthetic.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app import db
from app.core import aws, evidence
from app.core.tools import aws_audit
from app.core.tools.base import ToolContext, ToolTarget

db.init_db()
NOW = datetime.now(timezone.utc)


def _days_ago(days: int):
    return NOW - timedelta(days=days)


class FakeIAM:
    def __init__(self, mfa=0, keys=1, length=8, reuse=0, max_age=999, symbols=False,
                 numbers=False, upper=False, lower=False, users=()):
        self.state = dict(mfa=mfa, keys=keys, length=length, reuse=reuse,
                          max_age=max_age, symbols=symbols, numbers=numbers,
                          upper=upper, lower=lower)
        self.users = list(users)

    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": self.state["mfa"],
                               "AccountAccessKeysPresent": self.state["keys"]}}

    def get_account_password_policy(self):
        return {"PasswordPolicy": {
            "MinimumPasswordLength": self.state["length"],
            "PasswordReusePrevention": self.state["reuse"],
            "MaxPasswordAge": self.state["max_age"],
            "RequireSymbols": self.state["symbols"],
            "RequireNumbers": self.state["numbers"],
            "RequireUppercase": self.state["upper"],
            "RequireLowercase": self.state["lower"]}}

    def list_users(self):
        return {"Users": [{"UserName": u["name"]} for u in self.users]}

    def get_login_profile(self, UserName):
        user = next((u for u in self.users if u["name"] == UserName), {})
        if not user.get("console"):
            raise Exception("NoSuchEntity")
        return {"LoginProfile": {"UserName": UserName}}

    def list_mfa_devices(self, UserName):
        user = next((u for u in self.users if u["name"] == UserName), {})
        return {"MFADevices": [{"SerialNumber": "mfa"}] if user.get("mfa") else []}

    def list_access_keys(self, UserName):
        user = next((u for u in self.users if u["name"] == UserName), {})
        return {"AccessKeyMetadata": [
            {"AccessKeyId": key[0], "Status": "Active", "CreateDate": _days_ago(key[1])}
            for key in user.get("keys", [])]}

    def get_access_key_last_used(self, AccessKeyId):
        for user in self.users:
            for key in user.get("keys", []):
                if key[0] == AccessKeyId:
                    used = key[2] if len(key) > 2 else None
                    return {"AccessKeyLastUsed": {"LastUsedDate":
                                                  _days_ago(used) if used else None}}
        return {"AccessKeyLastUsed": {}}

    def list_attached_user_policies(self, UserName):
        user = next((u for u in self.users if u["name"] == UserName), {})
        return {"AttachedPolicies": [{"PolicyArn": "arn:p"}] if user.get("direct_policy") else []}

    def list_user_policies(self, UserName):
        return {"PolicyNames": []}


class FakeCloudTrail:
    def __init__(self, multi=False, validation=False, logging=False, kms=False):
        self.state = dict(multi=multi, validation=validation, logging=logging, kms=kms)

    def describe_trails(self, includeShadowTrails=True):
        trail = {"Name": "org-trail", "IsMultiRegionTrail": self.state["multi"],
                 "LogFileValidationEnabled": self.state["validation"],
                 "HomeRegion": "eu-central-1"}
        if self.state["kms"]:
            trail["KmsKeyId"] = "arn:aws:kms:eu-central-1:123456789012:key/abc"
        return {"trailList": [trail]}

    def get_trail_status(self, Name):
        return {"IsLogging": self.state["logging"]}


class FakeConfig:
    def __init__(self, recorders=0, all_types=False):
        self.state = dict(recorders=recorders, all_types=all_types)

    def describe_configuration_recorders(self):
        return {"ConfigurationRecorders": [
            {"name": f"r{i}", "recordingGroup": {"allSupported": self.state["all_types"]}}
            for i in range(self.state["recorders"])]}


class FakeGuardDuty:
    def __init__(self, detectors=0):
        self.detectors = detectors

    def list_detectors(self):
        return {"DetectorIds": [f"det-{i}" for i in range(self.detectors)]}


class FakeSecurityHub:
    def __init__(self, enabled=False):
        self.enabled = enabled

    def describe_hub(self):
        return {"HubArn": "arn:hub" if self.enabled else None}


class FakeMacie:
    def __init__(self, enabled=False):
        self.enabled = enabled

    def get_macie_session(self):
        return {"status": "ENABLED" if self.enabled else "PAUSED"}


class FakeAccessAnalyzer:
    def __init__(self, enabled=False):
        self.enabled = enabled

    def list_analyzers(self, type=None):
        return {"analyzers": [{"status": "ACTIVE" if self.enabled else "CREATING"}] if
                self.enabled else []}


class FakeEC2:
    def __init__(self, open_ssh=True, unencrypted=1, imdsv2=False, flowlogs=False,
                 default_sg_ingress=True, ebs_default=False, public_ip=True,
                 nacl_world=True, public_subnet=True, s3_endpoint=False, region="eu-central-1"):
        self.state = dict(open_ssh=open_ssh, unencrypted=unencrypted, imdsv2=imdsv2,
                          flowlogs=flowlogs, default_sg_ingress=default_sg_ingress,
                          ebs_default=ebs_default, public_ip=public_ip,
                          nacl_world=nacl_world, public_subnet=public_subnet,
                          s3_endpoint=s3_endpoint)
        self.region = region

    def describe_regions(self, AllRegions=False):
        return {"Regions": [{"RegionName": self.region}]}

    def describe_security_groups(self):
        if self.state["open_ssh"]:
            web = {"IpPermissions": [{"FromPort": 0, "ToPort": 65535,
                                      "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                      "Ipv6Ranges": []}]}
        else:
            web = {"IpPermissions": [{"FromPort": 443, "ToPort": 443,
                                      "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                                      "Ipv6Ranges": []}]}
        default_perms = [{"FromPort": 0, "ToPort": -1,
                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]
        return {"SecurityGroups": [
            {"GroupId": "sg-1", "GroupName": "web", **web},
            {"GroupId": "sg-default", "GroupName": "default",
             "IpPermissions": default_perms if self.state["default_sg_ingress"] else []}]}

    def describe_volumes(self):
        return {"Volumes": [{"Encrypted": i >= self.state["unencrypted"]} for i in range(3)]}

    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": self.state["ebs_default"]}

    def describe_instances(self):
        instance = {"MetadataOptions": {"HttpTokens": "required" if self.state["imdsv2"]
                                        else "optional"}}
        if self.state["public_ip"]:
            instance["PublicIpAddress"] = "203.0.113.10"
        return {"Reservations": [{"Instances": [instance]}]}

    def describe_vpcs(self):
        return {"Vpcs": [{"VpcId": "vpc-1"}]}

    def describe_flow_logs(self):
        return {"FlowLogs": ([{"ResourceType": "VPC", "ResourceId": "vpc-1"}]
                             if self.state["flowlogs"] else [])}

    def describe_vpc_endpoints(self):
        return {"VpcEndpoints": ([{"VpcId": "vpc-1", "VpcEndpointType": "Gateway",
                                   "ServiceName": f"com.amazonaws.{self.region}.s3"}]
                                 if self.state["s3_endpoint"] else [])}

    def describe_subnets(self):
        return {"Subnets": [{"SubnetId": "sub-1",
                             "MapPublicIpOnLaunch": self.state["public_subnet"]}]}

    def describe_network_acls(self):
        entries = ([{"Egress": False, "RuleAction": "allow", "CidrBlock": "0.0.0.0/0",
                     "Protocol": "-1"}] if self.state["nacl_world"] else [])
        return {"NetworkAcls": [{"NetworkAclId": "acl-1", "Entries": entries}]}


class FakeS3:
    def __init__(self, public=0, encrypted=True, versioned=True, logged=True,
                 mfa_delete=True, tls=True):
        self.state = dict(public=public, encrypted=encrypted, versioned=versioned,
                          logged=logged, mfa_delete=mfa_delete, tls=tls)

    def list_buckets(self):
        return {"Buckets": [{"Name": f"bucket-{i}"} for i in range(2)]}

    def get_public_access_block(self, Bucket):
        if self.state["public"]:
            return {"PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": False,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": False}}
        return {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "BlockPublicPolicy": True,
            "IgnorePublicAcls": True, "RestrictPublicBuckets": True}}

    def get_bucket_encryption(self, Bucket):
        if self.state["encrypted"]:
            return {"ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}
        return {}

    def get_bucket_versioning(self, Bucket):
        return {"Status": "Enabled" if self.state["versioned"] else "Suspended",
                "MFADelete": "Enabled" if self.state["mfa_delete"] else "Disabled"}

    def get_bucket_logging(self, Bucket):
        return {"LoggingEnabled": {"TargetBucket": "logs"}} if self.state["logged"] else {}

    def get_bucket_policy(self, Bucket):
        if not self.state["tls"]:
            return {"Policy": "{}"}
        return {"Policy": '{"Version":"2012-10-17","Statement":[{"Effect":"Deny",'
                          '"Principal":"*","Action":"s3:*","Resource":"*",'
                          '"Condition":{"Bool":{"aws:SecureTransport":false}}}]}'}


class FakeRDS:
    def __init__(self, public=True, encrypted=False, backup=0):
        self.state = dict(public=public, encrypted=encrypted, backup=backup)

    def describe_db_instances(self):
        return {"DBInstances": [{
            "PubliclyAccessible": self.state["public"],
            "StorageEncrypted": self.state["encrypted"],
            "BackupRetentionPeriod": self.state["backup"]}]}


class FakeKMS:
    def __init__(self, rotated=False):
        self.rotated = rotated

    def list_keys(self):
        return {"Keys": [{"KeyId": "key-1"}]}

    def describe_key(self, KeyId):
        return {"KeyMetadata": {"KeyManager": "CUSTOMER", "KeyId": KeyId}}

    def get_key_rotation_status(self, KeyId):
        return {"KeyRotationEnabled": self.rotated}


class FakeLogs:
    def __init__(self, retention=30):
        self.retention = retention

    def describe_log_groups(self):
        return {"logGroups": [{"logGroupName": "/aws/cloudtrail",
                               "retentionInDays": self.retention}]}


class FakeLambda:
    def __init__(self, public=0):
        self.public = public

    def list_functions(self):
        return {"Functions": [{"FunctionName": f"fn-{i}"} for i in range(2)]}

    def get_policy(self, FunctionName):
        if self.public:
            return {"Policy": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"}}]}'}
        return {"Policy": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:x"}}]}'}


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/assay"}


class FakeSession:
    def __init__(self, **overrides):
        self._has_credentials = overrides.pop("credentials", True)
        self.region_name = "eu-central-1"
        self.clients = {
            "iam": FakeIAM(**overrides.get("iam", {})),
            "cloudtrail": FakeCloudTrail(**overrides.get("cloudtrail", {})),
            "config": FakeConfig(**overrides.get("config", {})),
            "guardduty": FakeGuardDuty(**overrides.get("guardduty", {})),
            "securityhub": FakeSecurityHub(**overrides.get("securityhub", {})),
            "macie2": FakeMacie(**overrides.get("macie2", {})),
            "accessanalyzer": FakeAccessAnalyzer(**overrides.get("accessanalyzer", {})),
            "ec2": FakeEC2(**overrides.get("ec2", {})),
            "s3": FakeS3(**overrides.get("s3", {})),
            "rds": FakeRDS(**overrides.get("rds", {})),
            "kms": FakeKMS(**overrides.get("kms", {})),
            "logs": FakeLogs(**overrides.get("logs", {})),
            "lambda": FakeLambda(**overrides.get("lambda_", {})),
            "sts": FakeSTS(),
        }

    def client(self, name, region_name=None):
        return self.clients[name]

    def get_credentials(self):
        return object() if self._has_credentials else None


HOSTILE = FakeSession(
    iam={"mfa": 0, "keys": 1, "users": [
        {"name": "alice", "console": True, "mfa": False,
         "keys": [("AK1", 200, 200)], "direct_policy": True}]},
    ec2={"open_ssh": True, "unencrypted": 1, "imdsv2": False, "flowlogs": False,
         "default_sg_ingress": True, "ebs_default": False, "public_ip": True,
         "nacl_world": True, "public_subnet": True, "s3_endpoint": False},
    s3={"public": 1, "encrypted": False, "versioned": False, "logged": False,
        "mfa_delete": False, "tls": False},
    rds={"public": True, "encrypted": False, "backup": 0},
    kms={"rotated": False}, logs={"retention": 30}, lambda_={"public": 1})

COMPLIANT = FakeSession(
    iam={"mfa": 1, "keys": 0, "length": 16, "reuse": 24, "max_age": 90, "symbols": True,
         "numbers": True, "upper": True, "lower": True, "users": []},
    cloudtrail={"multi": True, "validation": True, "logging": True, "kms": True},
    config={"recorders": 1, "all_types": True},
    guardduty={"detectors": 1}, securityhub={"enabled": True},
    macie2={"enabled": True}, accessanalyzer={"enabled": True},
    ec2={"open_ssh": False, "unencrypted": 0, "imdsv2": True, "flowlogs": True,
         "default_sg_ingress": False, "ebs_default": True, "public_ip": False,
         "nacl_world": False, "public_subnet": False, "s3_endpoint": True},
    s3={"public": 0, "encrypted": True, "versioned": True, "logged": True,
        "mfa_delete": True, "tls": True},
    rds={"public": False, "encrypted": True, "backup": 14},
    kms={"rotated": True}, logs={"retention": 400}, lambda_={"public": 0})


def _clients(session: FakeSession) -> dict:
    return {name: session.client(name) for name in (*aws_audit.GLOBAL_SERVICES,
                                                    *aws_audit.REGIONAL_SERVICES)}


# --------------------------------------------------------------------- collect

def test_collection_aggregates_global_and_regional_facts():
    facts = aws.collect(_clients(HOSTILE))
    assert facts["iam.root_mfa"] is False
    assert facts["iam.users_without_mfa"] == ["alice"]
    assert facts["iam.access_keys_older_than_90d"] == ["alice:AK1"]
    assert facts["iam.inactive_access_keys"] == ["alice:AK1"]
    assert facts["iam.users_with_direct_policies"] == ["alice"]
    assert facts["cloudtrail.multiregion_trails"] == 0
    for key in ("regions_without_config_recorder", "regions_without_guardduty",
                "regions_without_securityhub", "regions_without_macie",
                "regions_without_accessanalyzer", "regions_without_ebs_encryption"):
        assert facts[key] == ["us-east-1"], key
    assert facts["ec2.open_admin_rules"] == ["us-east-1:sg-1:22", "us-east-1:sg-1:3389"]
    assert facts["ec2.unencrypted_volumes"] == ["us-east-1:volume-0"]
    assert facts["ec2.public_ip_instances"] == ["us-east-1:instance"]
    assert facts["ec2.nacl_world_admin"] == ["us-east-1:acl-1"]
    assert facts["vpc.vpcs_without_s3_endpoint"] == ["vpc-1"]
    assert facts["s3.public_buckets"] == ["bucket-0", "bucket-1"]
    assert facts["s3.mfa_delete_missing"] == ["bucket-0", "bucket-1"]
    assert facts["s3.no_tls_policy"] == ["bucket-0", "bucket-1"]
    assert facts["lambda.public_functions"] == ["fn-0", "fn-1"]


def test_collection_survives_a_broken_client():
    class Broken:
        def describe_security_groups(self):
            raise RuntimeError("AccessDenied")

    limitations: list[str] = []
    facts = aws.collect({"ec2": Broken(), "iam": FakeIAM()}, limitations)
    assert "ec2.open_admin_rules" not in facts
    assert any("security group description failed" in note for note in limitations)
    assert facts["iam.password_min_length"] == 8


# -------------------------------------------------------------------- evaluate

def test_hostile_account_fails_every_rule():
    results = aws.evaluate(aws.collect(_clients(HOSTILE)))
    assert {item["result"] for item in results} == {"fail"}
    assert aws.summary(results)["fail"] == len(aws.RULES)


def test_compliant_account_passes_every_rule():
    results = aws.evaluate(aws.collect(_clients(COMPLIANT)))
    assert {item["result"] for item in results} == {"pass"}


def test_missing_facts_are_unknown():
    results = aws.evaluate({})
    assert {item["result"] for item in results} == {"unknown"}


def test_rule_set_covers_the_expected_domains():
    domains = {rule.domain for rule in aws.RULES}
    assert {"identity", "logging", "network", "data"} <= domains
    assert len(aws.RULES) >= 40


# --------------------------------------------------------------------- adapter

def _seed(tmp_path):
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": "aws audit", "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})
    authorization = evidence.create_authorization(
        project_id, purpose="cloud audit", approver="ciso", hosts=["aws:123456789012"])
    scan_id = db.uid("scn_")
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": "aws",
                        "profile": "custom", "scan_type": "cloud",
                        "status": "running", "progress": 10,
                        "enabled_tools": db.dumps(["aws_audit"]), "options": "{}",
                        "stats": "{}", "error": None, "authorization_note": "test",
                        "authorization_id": authorization["id"], "created_at": now,
                        "started_at": now, "finished_at": None})
    return project_id, scan_id


def _ctx(tmp_path, project_id, scan_id):
    return ToolContext(scan_id=scan_id, project_id=project_id, tool="aws_audit",
                       binary="boto3", executor=None,
                       targets=[ToolTarget(host="10.0.0.5", kind="ip")],
                       workdir=tmp_path, remote_dir="/tmp/x", options={},
                       profile="custom", shared={})


def test_adapter_records_evidence_and_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(aws_audit, "_session_factory", lambda: HOSTILE)
    project_id, scan_id = _seed(tmp_path)

    outcome = aws_audit.AwsAuditTool().run(_ctx(tmp_path, project_id, scan_id))

    assert outcome.ok is True
    assert outcome.summary["account"] == "123456789012"
    assert outcome.summary["regions"] == ["eu-central-1"]
    assert outcome.summary["fail"] == len(aws.RULES)
    # More findings than rules: one per affected resource/region.
    assert len(outcome.findings) > len(aws.RULES)
    public = [f for f in outcome.findings if f["template_id"] == "S3-1"]
    assert len(public) == 2 and all("bucket-" in f["name"] for f in public)
    assert outcome.findings[0]["host"] == "aws:123456789012"

    assessment = db.query_one("SELECT * FROM assessments WHERE project_id = ?", (project_id,))
    assert assessment["provider"] == "assay-aws"
    observations = db.query("SELECT * FROM observations WHERE artifact_id = ?",
                            (outcome.summary["evidence"]["artifact_id"],))
    assert len(observations) == len(aws.RULES)


def test_adapter_preflight_reports_injected_boto3(monkeypatch):
    monkeypatch.setattr(aws_audit, "_session_factory", lambda: HOSTILE)
    ok, detail = aws_audit.AwsAuditTool().preflight(None, {})
    assert ok is True and "boto3" in detail


def test_adapter_skips_when_boto3_is_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(aws_audit, "_session_factory", None)
    monkeypatch.setattr(aws_audit, "_boto3", lambda: None)
    project_id, scan_id = _seed(tmp_path)
    outcome = aws_audit.AwsAuditTool().run(_ctx(tmp_path, project_id, scan_id))
    assert outcome.ok is True
    assert outcome.summary["skipped"] == "boto3 is not installed"


def test_injected_aws_credential_reaches_boto3(tmp_path, monkeypatch):
    captured = {}

    class FakeBoto3:
        __version__ = "test"

        class Session:
            def __init__(self, **kwargs):
                captured.update(kwargs)
                self._inner = FakeSession()

            def get_credentials(self):
                return object()

            def client(self, name, region_name=None):
                return self._inner.client(name)

    monkeypatch.setattr(aws_audit, "_session_factory", None)
    monkeypatch.setattr(aws_audit, "_boto3", lambda: FakeBoto3)
    project_id, scan_id = _seed(tmp_path)
    ctx = _ctx(tmp_path, project_id, scan_id)
    ctx.options["_credentials"] = [{
        "username": "AKIAEXAMPLEKEYID", "secret": "super-secret-key",
        "auth_type": "aws", "passphrase": "session-token", "target": "eu-central-1",
    }]
    outcome = aws_audit.AwsAuditTool().run(ctx)

    assert outcome.ok is True
    assert captured["aws_access_key_id"] == "AKIAEXAMPLEKEYID"
    assert captured["aws_secret_access_key"] == "super-secret-key"
    assert captured["aws_session_token"] == "session-token"
    assert captured["region_name"] == "eu-central-1"
    assert "super-secret-key" not in str(outcome.summary)


def test_non_aws_credential_is_ignored_by_the_cloud_collector(tmp_path, monkeypatch):
    captured = {}

    class FakeBoto3:
        __version__ = "test"

        class Session:
            def __init__(self, **kwargs):
                captured.update(kwargs)
                self._inner = FakeSession(credentials=False)

            def get_credentials(self):
                return None

            def client(self, name, region_name=None):
                return self._inner.client(name)

    monkeypatch.setattr(aws_audit, "_session_factory", None)
    monkeypatch.setattr(aws_audit, "_boto3", lambda: FakeBoto3)
    project_id, scan_id = _seed(tmp_path)
    ctx = _ctx(tmp_path, project_id, scan_id)
    ctx.options["_credentials"] = [{"username": "auditor", "secret": "ssh-secret",
                                    "auth_type": "password"}]
    ctx.options["_credential"] = ctx.options["_credentials"][0]
    outcome = aws_audit.AwsAuditTool().run(ctx)
    assert "aws_access_key_id" not in captured
    assert outcome.summary["skipped"] == "no AWS credentials available to this process"
