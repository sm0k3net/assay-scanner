# Azure cloud security audit

Assay imports CIS Azure Foundations evaluations from Microsoft Defender for Cloud in Azure public cloud. Each run covers one subscription. Use a separate project credential for each authorized subscription. No network targets are needed.

## Connect a subscription

1. In Defender for Cloud, open **Regulatory compliance** for the intended subscription. Check that the [CIS Azure Foundations standard](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-regulatory-compliance-standards) is assigned and has evaluation results. Have the subscription administrator enable it if necessary.
2. In Microsoft Entra ID, register a dedicated application. Record its **Directory (tenant) ID** and **Application (client) ID**. Create a short-lived client secret and save the **value** directly in the Assay credential form. The secret ID will not work.
3. In the subscription's **Access control (IAM)**, grant the service principal [Security Reader](https://learn.microsoft.com/en-us/azure/security-center/security-center-permissions) at subscription scope. Record the subscription ID. The collector needs read access to regulatory compliance standards, controls and assessments.
4. In Assay, choose **New scan → Cloud → Microsoft Azure** and select the project. Open **Manage credentials**. Choose Azure, enter the three IDs and secret value, then save. Return to setup and choose **Reload credentials**.
5. Select the saved credential. Verify the subscription ID before confirming authorization. Review the scan step and **Azure CIS evidence** in the report. Compare the standard, version and control totals with Defender for the same subscription.

Rotate the secret before expiry. Create a new credential to change subscription, tenant or application. Never put secret values in scan notes, project targets or tickets.

## API fields

Create the project credential with `POST /api/projects/{project_id}/credentials`. Supply a descriptive `name` and use the following mapping.

| Field | Azure value |
| --- | --- |
| auth_type | azure |
| username | Application ID (UUID) |
| passphrase | Tenant ID (UUID) |
| target | Subscription ID (UUID) |
| secret | Client secret value |
| port | 443 |

Use `POST /api/scans` with the saved project and credential IDs after verifying authorization.

```json
{
  "project_id": "<project-id>",
  "scan_type": "cloud",
  "profile": "custom",
  "tools": ["azure_audit"],
  "credential_ids": ["<credential-id>"],
  "target_ids": [],
  "authorization": {"confirmed": true, "note": "Approved subscription review"}
}
```

Use an explicit tool selection. Omitting tools defaults to AWS for compatibility. The Azure scope is recorded as `azure:<subscription-id>`. Assay uses Microsoft Entra client credentials and read-only Azure Resource Manager calls. It does not follow redirects or accept continuation links to a different subscription or collection.

## Interpret the report

Assay reads the [standards](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/regulatory-compliance-standards/list?view=rest-defenderforcloud-2019-01-01-preview), [controls](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/regulatory-compliance-controls/list?view=rest-defenderforcloud-2019-01-01-preview) and [assessments](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/regulatory-compliance-assessments/list?view=rest-defenderforcloud-2019-01-01-preview) for recognized CIS Azure Foundations versions. Versions are kept separate.

- **Fail** creates one finding per subscription, standard and failed control. Medium is the initial review priority. Use assessment descriptions and resource counts to investigate in Defender. Individual resource identities are outside this import.
- **Pass** requires a passing control with supporting passing assessments. Missing details, skipped evidence and conflicting results can make coverage partial.
- **Manual** identifies unsupported or skipped controls. **Unknown** means the available evidence cannot establish a result. Review both before signing off.
- **Complete** describes the retrieved evidence only. Defender determines which controls exist and when they were last evaluated. Assay does not independently execute the full CIS benchmark, evaluate omitted tenant policies through Microsoft Graph or certify compliance.

If authentication fails, verify tenant, application, secret value and expiry. For HTTP 403, check the role assignment and subscription. If no matching standard is available, verify assignment and wait for evaluation. If coverage is partial, review the step limitations and retry after resolving access or timeout issues. After remediation, wait for Defender to reevaluate before rerunning Assay.
