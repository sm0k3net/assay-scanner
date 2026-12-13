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

## CSV inventory and correlation

Choose a project in Assets and open **Import CSV inventory**. Supply the observation time in local time, a stable feed name and the zone. Use UTF-8 with a header row. The preview shows counts and a sample of out-of-scope hosts. Review it before importing.

```csv
host,product,release,port,protocol,service,version
server.example.test,Example Linux,1,443,tcp,Example Web,3
server.example.test,Example Linux,1,53,udp,Example DNS,2
finance.example.test,Windows Server,2019,,,,
```

Only host is mandatory for a system. Service observations require a port and service name. Protocol defaults to TCP. Conflicting entries for the same canonical host or endpoint reject the batch. Use up to 25,000 rows, 5,000 hosts and 256 services per host. POST `/csv` under the monitoring base with `name`, `zone`, `observed_at` (with offset), `text` and `commit`. Preview defaults to false for commit. Import repeats scope validation. CSV feeds are partial and cannot establish disappearance. Use complete JSON feeds for absence monitoring.

The Assets detail and project graph supplement existing service records with reported endpoints. The asset record wins a port/protocol collision. Review conflicting sources under changes and feeds. The graph shows a bounded subset of the inventory. Select a node or use search and Enter. Follow connected nodes in the card, open the asset, or view its findings. Service cards show the parent asset's totals. Findings links carry asset and, where applicable, scan IDs. Hostname fallback only applies to unlinked findings in the same project.

## Authorized benchmark templates

For Linux or Windows CIS Benchmark content you are authorized to use, obtain the XCCDF 1.2 checklist and a separately reviewed list of applicable rule identifiers. Create a manifest like this synthetic example, replacing the identifiers and labels.

```json
{
  "platform":"linux", "product":"Example Linux", "release":"1",
  "benchmark":"example_baseline", "revision":"1.0", "profile":"server",
  "rules":[
    {"rule":"audit", "controls":{"ISO 27001":["Demo logging"]},
     "remediation":"Review the audit service with the system owner."},
    {"rule":"retention"}
  ]
}
```

Run `python -m scripts.benchmark_profile benchmark.xml manifest.json > draft.json` from the repository root. The converter checks exact benchmark, revision, profile and rule identities and copies rule titles. The input may be a standalone checklist or an embedded Benchmark in a SCAP 1.2 source collection. To derive a draft rule list, replace the manifest's rules array with `"rules": "profile"`. This follows profile inheritance, group and rule defaults, and direct select overrides. It rejects circular inheritance, unresolved references, cluster membership and extended items. Use an explicit list for complex selections. Review tailoring, applicability, value refinements and manual checks independently. Review completeness against the licensed source and merge the draft into your existing catalog before replacing the project policy. No official CIS content ships here.

## OpenSCAP evidence and reports

Upload exported XML under **Software & configuration** on the matching asset. In addition to XCCDF, POST `/api/assets/{asset_id}/inventory/oval` with a JSON `xml` string accepts a bounded subset of OVAL 5 results. See [synthetic results](samples/oval.xml) and [matching policy](samples/policy.json). Use one system, a matching primary hostname, a timezone-aware generator timestamp, embedded compliance definitions and unique result IDs with matching versions. The importer supports up to 2,000 results and requires a single matching project profile. Every rule in that profile needs a positive integer `oval_version` and `expected: true`. Confirm that true means compliant for each definition. Unknown, error, not evaluated and omitted checks stay unknown. Not applicable is excluded. Assay reads submitted evidence offline. It does not execute OpenSCAP, evaluate OVAL instructions, validate full XML schemas or verify endpoint authentication. Keep original evidence and verify its origin separately.

Each rule can carry suggested remediation and owner-reviewed references under PCI DSS, HIPAA, GDPR, ISO 27001, SOC 2 and SOX. The example mappings illustrate data structure only. Include framework editions in real control references. A failed check takes priority over unknown, then pass, then excluded. A control with only excluded evidence remains excluded. Unmapped requirements are outside this summary. These reviews cannot establish regulatory compliance or certification. XML evidence is bound to a profile digest. A changed or unavailable profile leaves the original outcomes visible without new mappings. Older XML imports without a digest also use this fallback.

**Reports** separates saved scan files from live inventory and control reviews. `GET /api/reports/inventory` accepts `project_id`, `q`, `offset` and `limit`. Downloads use the latest observation for each asset and source. Archive the HTML with its policy and source files when a fixed record is needed.

## Schedule restrictions

The schedule editor displays estimated UTC starts. The API accepts `weekdays` (distinct integers from Monday 0 to Sunday 6) and optional `expires_at` with an explicit UTC offset. The interval is measured from the previous start. A blocked date defers the candidate to the same UTC time on the next permitted day. Expiration is exclusive and limits new starts, including Run now. No remaining eligible start pauses recurrence. Editing restrictions requires fresh authorization. Existing schedules default to all days with no expiration.

## Host configuration and software policy

Use [the example policy](samples/host-policy.json) to design a project-specific Linux or Windows review. Each of the two illustrative profiles has 14 checks. Example settings, thresholds, names and package versions are synthetic. They do not represent a published CIS Benchmark. Merge the reviewed `host_profiles` into your policy before uploading the full catalog. Select one profile per platform, product and exact release. Product matching ignores case. The other `profiles` array remains available for approved benchmark imports.

Add `settings` to a [management export](samples/management.json). Use evidence references to records in your management system. Keep raw configuration files, passwords, keys and tokens out of the export.

```json
{
  "host": "finance.example.test",
  "platform": "windows",
  "product": "Windows Server",
  "release": "2019",
  "observed_at": "2025-03-01T12:00:00Z",
  "complete": false,
  "packages": [{"name": "Example Agent", "version": "8.1"}],
  "settings": [
    {"service": "EventLog", "name": "running", "value": true, "evidence": "Service export 48"},
    {"name": "audit_retention_days", "value": 90, "evidence": "Policy export 12"}
  ]
}
```

| Rule kind | Evaluation |
| --- | --- |
| `system` | Match the setting name with no service. |
| `service` | Match the service name and setting exactly. |
| `package_present` | Check a package name and optional architecture. Only a complete package list can prove absence. |
| `package_version` | Compare the exact version string. Specify architecture when multiple builds are present. |

Setting values support strict boolean, integer and string equality. Integer thresholds use `ge` and `le`. Duplicated settings reject the import. Omitted settings, ambiguous builds and type mismatches remain unknown. `complete` applies only to packages. Supplied versions are not ranked across distributions. A version mismatch means a departure from the approved build. Confirm any advisory separately.

The inventory API returns the host policy under `snapshot.configuration`. Assets and printable reviews show the rule subject, expectation, observation, evidence and outcome. **Changed** compares consecutive same-source results for the same platform, product, release and profile. Host settings are evaluated under today's policy for both snapshots. XML comparisons require matching profile digests. Existing SSH package observations can supply package evidence. This feature does not collect remote settings or prove that a management export was authenticated.

## Additional XML formats

The XCCDF endpoint also accepts a standalone XCCDF 1.2 TestResult with an explicit version and benchmark element carrying an id. ARF 1.1 asset-report-collection wrappers can carry one matching report under reports/report/content. The XCCDF and OVAL endpoints each process their own format. The asset page sends XML to `POST /api/assets/{asset_id}/inventory/scap`. This endpoint accepts a JSON object with an `xml` string. For a combined ARF it validates both sources against the same asset and compatible project profiles, stores both together and returns a receipt per source. An invalid or older observation prevents both updates. The UI shows matched and unmapped counts. Use the individual API routes when intentionally reviewing just one source. Multiple candidate reports of the requested type are rejected. Original files remain necessary for independent verification.

## Inventory and finding views

Asset rows display up to four recorded endpoints ordered by port and protocol. Choose View all services to filter the complete list in place by port, protocol, product, version or source. Use Previous and Next for larger inventories. A missing OS name can fall back to the latest management observation. Feed and management labels identify the source. Historical scan counts exclude additional feed endpoints.

The Findings overview aggregates the full filtered result set before pagination. Each count narrows the current filters. Click an active count again to remove its filter. Known exploited, past due and unassigned groups can overlap. Past due means a recorded date earlier than today in UTC. Both listing and CSV export support `deadline=overdue`, `week` (today through six days ahead), `later` and `unset`. Use `sort=deadline&order=asc` for earliest due first. Undated items sort last.

The host review shows coverage of submitted package builds and service or system settings. The package list distinguishes presence checks, exact version matches, mismatches, ambiguous versions and unmapped builds. Filter using `view=unmapped` or `view=mismatch`. A package with no policy remains unmapped. Counts describe evidence submitted for this host. They cannot establish that collection was complete.
