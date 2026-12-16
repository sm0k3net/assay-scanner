# AWS Cloud Security Audit — implementation notes

Profile `assay-aws-cis/3` · 45 rules · account-wide + every enabled region.

## Connect an account

1. Use a dedicated read-only IAM identity in the authorized AWS account. Compare the [AWS SecurityAudit policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) with the services below and grant only the required read permissions. Prefer temporary credentials valid for the full audit.
2. In **New scan → Cloud → Amazon Web Services**, choose a project and open **Manage credentials**. Save the AWS access key ID, secret access key and, for temporary credentials, the session token. Leave the region blank for enabled-region discovery or specify a region to narrow coverage.
3. Return to setup, choose **Reload credentials**, select the credential and project targets, and verify authorization. The credential determines the AWS account. The cloud audit does not probe project hosts.
4. Review the account ID, regions and unknown checks before relying on the result. Missing permissions can leave gaps. API clients that omit a project credential can still use the configured boto3 credential chain, so verify that identity separately.

For Azure subscriptions, follow the [Azure guide](AZURE-AUDIT.md).

## Why the first scan showed only 3 findings

Regional boto3 clients were created without a region when the AWS credential had no
`target` region, so CloudTrail/Config/GuardDuty/EC2/RDS/KMS/Logs all failed with
`NoRegionError`. Twenty-five of thirty-one checks became `unknown`, leaving only IAM
and S3 findings. The audit now resolves regions explicitly and collects per region.

## How it works

1. **Region resolution:** explicit `aws_audit_region` (single or comma-separated list),
   then the credential's `target` if it looks like a region, then
   `ec2:DescribeRegions` (enabled regions, capped at 32), falling back to `us-east-1`.
2. **Global pass:** IAM (root, password policy, users/MFA, key age/use, direct
   policies) and S3 (public access block, encryption, versioning, logging, MFA
   delete, TLS-only policy) — once per account.
3. **Regional pass:** CloudTrail, Config, GuardDuty, Security Hub, Macie, Access
   Analyzer, security groups, default SG, NACLs, public subnets, public IPs, EBS
   default encryption, volumes, IMDSv2, VPC flow logs, S3 gateway endpoints, RDS,
   KMS, CloudWatch log retention, Lambda public policies.
4. **Aggregation:** per-region facts merge into account facts; missing-service checks
   are lists of the regions lacking the control.
5. **Evaluation & findings:** one finding per affected resource/region (not one per
   rule). 311 findings across 17 regions on the account tested, vs 3 before.

## Unknown vs fail

- API error / missing permission → fact absent → `unknown` (never a pass).
- "Service simply not enabled in a region" → fail.
- Missing IAM password policy (`NoSuchEntity`) → treated as weak policy (fail),
  not unknown.

## Options

| Option | Effect |
|---|---|
| `aws_audit_region` | one region or comma list (e.g. `us-east-1,eu-west-1`); empty = all enabled regions |
| `aws_audit_profile` | boto3 shared profile when no project credential is bound |
| `credential_ids` | project AWS credential (access key, secret, optional session token, optional region in target) |

## Coverage vs the earlier Prowler-based engagement

The prior audit used Prowler 5.x (87 CIS checks) plus 60 custom deep checks = ~128
checks. This native engine implements 45 checks covering the highest-signal areas
(identity, detective controls, network exposure, data protection, logging). Not yet
implemented: Prowler adapter (OCSF/CSV ingestion), per-user IAM policy analysis,
Organizations SCP/guardrails, Inspector2, EKS/ELB/CloudFront/API Gateway/Bedrock,
S3 object-level checks, and CIS control mapping/coverage tables. The supplied guides
(`12-aws-cloud-security-audit-implementation-guide.md`,
`13-aws-cloud-security-audit-developer-guide.md`) describe those as the next phase.
