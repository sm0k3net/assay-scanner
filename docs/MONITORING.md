# Continuous inventory and lifecycle review

Select a project in **Assets**. **Inventory monitoring** shows internal and external feed status, open alerts, devices, last seen times, service observations and the active policy revision. **Lifecycle review** searches operating systems, services and packages by product, host and release. Open a host to review the underlying evidence and download a printable review.

The monitoring service consumes observations from trusted management systems, asset registers and external inventory providers. Assay does not initiate discovery traffic or collect Windows credentials in this workflow. An upstream system must provide the observations. No changes to target authorization occur.

## Try it with fictional data

1. Use an empty test project. Register finance.example.test and server.example.test as project targets. The samples require no network access.
2. Choose **Replace policy** and select [policy.json](samples/policy.json). This replaces all catalog entries and profiles for this project. Preserve your previous configuration first. The sample dates and profiles are fictional.
3. Choose **Import feed** and select [feed.json](samples/feed.json). The historical timestamp deliberately produces an overdue feed. Finance appears in inventory. The unregistered host appears only in monitoring. Review and acknowledge the two events.
4. Open finance.example.test and import [management.json](samples/management.json) in **Software & configuration**. Inspect the failed rule, exclusion and unknown rule. The project supplies the independent rule list and expected values.
5. To test absence, send the same feed twice with successively later timestamps, a complete list and the finance entry omitted. One miss changes presence to unconfirmed. The second opens one missing alert. Submitting a later list with the device present opens a return event. Acknowledging a change keeps it in history.
6. To try Linux audit import, include server.example.test in a later feed. Open its asset page and import [audit.xml](samples/audit.xml). Select **XCCDF audit** to review the result. The audit log rule passes. The retention check returned an error, so its status stays unknown.

## Operate a recurring feed

Use a stable name per collection boundary. Project, zone and feed name identify a stream. Submit the JSON object in the feed sample to POST /api/projects/{project_id}/monitoring/feeds. The instance API key grants broad privileges. Keep it in a protected integration service and use HTTPS. Never send endpoint credentials in a feed.

| Input | Meaning |
| --- | --- |
| zone | internal or external. The two streams have independent history. |
| name | Up to 64 letters, numbers, hyphens, underscores or dots |
| observed_at | Timestamp with an offset, in chronological order. Repeating the identical last payload is safe. |
| interval_minutes | Expected interval of 1 to 43,200 minutes. Two missed intervals mark the feed overdue. |
| complete | True only when collection covered the entire feed boundary. An empty complete array reports zero devices. Failed or partial collection must use false. |
| devices | Up to 5,000 distinct hostnames or IP addresses. Use a consistent representation for each host. DNS aliases do not merge automatically. |
| devices[].services | Up to 256 unique protocol and port pairs. Include product and optionally release. Omit the field if unobserved. Only complete lists establish removal. |
| devices[].inventory | Optional [management evidence](INVENTORY.md) for the same host, observed no later than the feed. Use one authoritative management producer per asset. |

Scope matching uses registered target hosts, including URL hosts and valid bounded address ranges. A match says only that the host is represented in project inventory. It grants no additional ports, URLs or scan permissions. A scope change takes effect on the next accepted observation. Unknown hosts receive a review alert. Their service and software details are discarded. Missing alerts require prior observation in the same stream. Decommissioned records remain for review. A silent source triggers an overdue indicator, never a mass disappearance. A host seen in both zones can have different service observations.

### Optional file delivery

Set ASSAY_INVENTORY_INBOX to an absolute private directory dedicated to Assay, writable only by trusted administrators and the delivery service. Enable ASSAY_SCHEDULER and restart. The scheduler checks this directory on each tick and processes up to 20 files in filename order. Use one scheduler process and sortable UTC filenames. Write outside the directory, then move the completed file into it atomically on the same filesystem. Limit each delivery to 8 MiB.

The envelope contains project_id and feed. The following is a partial heartbeat with no device observations.

```json
{
  "project_id": "replace-with-project-id",
  "feed": {
    "zone": "external",
    "name": "managed-edge",
    "observed_at": "2025-02-02T12:00:00Z",
    "interval_minutes": 60,
    "complete": false,
    "devices": []
  }
}
```

Use a fresh timestamp for each delivery. Accepted files are consumed. Preserve originals in your management system. Rejected files get a .rejected suffix and an audit entry. Review any .processing files after an interruption. Retry in chronological order. Database changes for one feed commit together or roll back together.

## Benchmarks and support dates

Supply authorized profiles for your exact platform, product, release, benchmark identifier, revision and profile. Include the full applicable rule set. Normalized checks support typed equality and integer ge and le comparisons. Missing observations, missing evidence and type mismatches count as unknown. The project profile overrides submitted expectations. Without a matching profile the report identifies the basis as submitted values.

XCCDF import accepts UTF-8 XML with the XCCDF 1.2 Benchmark root, one version, one TestResult with end-time, one target and one profile. Use a unique project profile for that benchmark, revision and profile ID with true expected for each rule. Identifiers must match the exported rule-result idref values. Duplicate results, foreign targets and unsafe XML are rejected. Pass and fail carry through. Not applicable is excluded. Other supported statuses remain unknown. The source digest is included with each matched rule. The importer does not verify signatures, retain the entire XML or independently prove that authentication succeeded. Keep originals for audit. The samples do not include official CIS benchmarks or certify compliance.

Support records match kind, exact product name ignoring case and exact release. Include edition, distribution and servicing channel in product names when those affect support. The reference must be HTTPS. Update the project catalog before review_due. Different project and package dates produce a conflict. Stale or conflicting dates require review. Ending means within 90 days. Review means the date has arrived. Listed means a later recorded date. The built-in catalog supplies limited OS and service hints when there is no exact project match. Unknown is a coverage gap. Confirm exceptions, vendor backports and paid support before acting. Counts are observations by source, so one asset can contribute multiple records. Replacing a policy re-evaluates stored observations on read. Archive both the policy and report for historical comparisons.

## API reference

Use /api/projects/{project_id}/monitoring as the base. Console alerts and this API are the notification channels. Poll events for integration into a ticketing system.

| Method | Path relative to base | Result |
| --- | --- | --- |
| GET | base | Feed status, device lists, open event count and policy revision |
| POST | /feeds | Accepted feed and generated event IDs |
| GET | /events | Open events. Use open_only=false for history and before with the next cursor. |
| POST | /events/{event_id}/acknowledge | Record acknowledgement |
| GET | /policy | Current policy and SHA-256. Save the policy field for re-import. |
| PUT | /policy | Replace the full project catalog and profile list |
| GET | /lifecycle | Filter by state and q. Use offset and limit to paginate. |

POST /api/assets/{asset_id}/inventory/xccdf takes a JSON object with the XML string in xml. Asset inventory and report GET routes support source=xccdf. API writes to inventory and monitoring are limited to 8 MiB. The asset page allows 4 MiB uploads. Protect inventory history, owner data and alert history in backups. Deleting the project deletes its feed states, policy and alerts.
