# Reviewing software and configuration evidence

See [Continuous monitoring](MONITORING.md) for automatic file delivery, internal and external inventory feeds, lifecycle catalogs and offline XCCDF results.

Select a project under **Assets** to see package freshness. The panel refreshes once a minute while visible. A recent partial list counts as an observation. Open a host to see coverage, choose a source, import a JSON file, filter software or download a printable HTML review. The download always contains the full latest snapshot for the selected source, even when a search is active.

## Continuous monitoring

Use your endpoint management system to send normalized Windows or Linux exports on its regular reporting schedule. Keep the Assay instance key in the integration's secret store. Send it in the X-API-Key header over HTTPS. Grant access to this integration only if it may administer Assay. The instance key grants broad access.

| Method and route | Purpose |
| --- | --- |
| POST /api/assets/{asset_id}/inventory | Append management evidence for an existing asset |
| GET /api/assets/{asset_id}/inventory | Read the latest observation and a page of software |
| GET /api/assets/{asset_id}/inventory/report | Download a self-contained review |
| GET /api/projects/{project_id}/inventory?stale_days=7 | Check missing, stale and recent package evidence |

Poll the project route from your monitoring system. Alert on missing or stale records. Use the asset route for specific ownership follow-up. The default threshold is seven full days and the minimum is one day. Baseline-only exports do not reset package freshness. The monitor depends on incoming observations. Assay does not deploy endpoint agents or start new connections for this feature.

Use source=management (default), source=xccdf or source=ssh on asset GET requests. The package API accepts view=all, updates, expired, advisories or changes, plus q, offset and limit (1–500). SSH observations come from the existing Linux adapter and are always treated as partial. No Windows login or built-in benchmark collection is performed.

## Preparing imports

Start with the [fictional Windows export](samples/management.json). Replace host with the registered host, set the platform to windows or linux and supply the product and release actually observed. Use an ISO timestamp with a UTC offset. A retry of the identical latest payload returns the same ID. Conflicting or older records return 409. Invalid schema returns 422.

* Strip all secrets, personal information and raw command output before import. Limit browser uploads to 4 MiB. Configure a request size limit on your reverse proxy. Each record accepts up to 10,000 packages and 2,000 checks.
* Set complete only for a full list. The previous and current observations must both be complete, from the same source and platform, to infer additions, version changes and removals. Identify packages by name and architecture. Changes in naming or architecture can appear as removals and additions.
* Include an HTTPS reference for each package with advisory IDs, an offered version or a support date. These claims come from your management system. Assay does not fetch references or establish whether a version change is an upgrade. Review the applicable vendor bulletin, edition, servicing channel, backports and paid support.
* For a policy export, include benchmark, revision, profile, expected rule count and rule identifiers. Use authorized policy material and normalize each check to an exact typed comparison. For threshold or compound rules use an externally evaluated boolean and retain the underlying evidence reference. A missing value, type mismatch, missing evidence or omitted rule counts as unknown. An exclusion requires a reason. The supplied profile and rule set are not independently verified. This is not a CIS certification or a bundled CIS benchmark.
* The OS and service table is a limited offline catalog. Listed means a future date beyond 90 days is on file. Ending means the date falls within 90 days. Review means the recorded date has arrived. Unknown means the catalog could not match the product and release. Banner observations need independent confirmation.

Inventory history is stored in the Assay database until its asset is deleted. Deleting a scan removes its linked SSH observation. Plan database retention and backup protection accordingly. SHA-256 identifies the normalized submitted data and does not authenticate the sender. The latest asset review is separate from historical scan reports. Imported data does not prove SSH access or retroactively change scan coverage.
