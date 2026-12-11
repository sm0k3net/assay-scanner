# Assay v3 Contract — Infrastructure VA, Lifecycle, Mobility

Builds on v2. Existing endpoints stay compatible; fields are additive.

## Capabilities to add

1. **Infrastructure scanning (nmap NSE)** — vulnerability scripts, OS/service
   inventory, CVE mapping, missing patches, EOL detection.
2. **Asset inventory** — unique assets per project with OS/services/owner/
   criticality, de-duplicated across scans.
3. **Credentialed read-only SSH assessment** — encrypted credentials, package
   inventory, OSV/package CVE lookup, no sudo, no writes, no secret leakage.
4. **Risk & triage** — CVSS, CISA KEV, EPSS, confidence, lifecycle statuses,
   owner, due date, evidence.
5. **Schedules & deltas** — recurring scans, new/recurring/resolved/untested.
6. **API/status/mobile** — richer API docs/status page, asset/credential/schedule
   pages, light/mobile UI.

## Data model (already added in `db.py`; owners extend, do not drop)

`assets`, `asset_services`, `credentials`, `schedules`, `intel_cache`;
findings columns `owner,due_date,asset_id,kev,epss,risk_score,cvss_vector,
fixed_version,eol,first_seen,last_seen,scan_count,is_new,patch_status`;
projects `owner,criticality,tenant_id,exposure`.

Finding statuses: `open,triaged,assigned,accepted_risk,mitigated,verified_fixed,
false_positive,accepted` (`accepted` legacy → accepted_risk).

Confidence: `confirmed,likely,informational`. `informational` is not a
vulnerability; exclude from risk counts/key findings.

Asset identity: `(project_id, host)` unique; services `(asset_id, port, protocol)`.
Fingerprints dedupe across scans; `is_new=0`, `scan_count++`, `last_seen` update.

## API v3 (owner: CORE agent)

### Assets
`GET /api/assets?project_id=&q=&os_family=&criticality=&exposure=&limit=&offset=`
→ `{items:[{id,host,ip,hostname,os_family,os_name,os_version,os_accuracy,owner,
criticality,exposure,service_count,finding_count,severity:{...},first_seen,last_seen}],
total,facets:{os_family:{},criticality:{},project:{}}}`
`GET /api/assets/{id}` → asset + services[] + findings[] (same serialization).
`PATCH /api/assets/{id}` `{owner?,criticality?,exposure?,tags?}`.
`GET /api/scans/{id}/assets` → assets observed in the scan.

### Credentials (SSH, read-only)
`GET /api/projects/{id}/credentials` → metadata only, never secrets.
`POST /api/projects/{id}/credentials` `{name,username,auth_type:"password"|"key",
secret,target,port}` → 201 metadata; secret encrypted at rest (Fernet key
`data/.credential_key`, mode 0600); passphrase optional for keys.
`DELETE /api/credentials/{id}`. Audit every operation. Secrets never appear in
API responses, logs, reports or audit details.

### Schedules
`GET /api/schedules?project_id=`; `POST /api/schedules`
`{project_id,name,profile,target_ids?,tools?,options?,interval_hours,enabled}`;
`PATCH /api/schedules/{id}`; `DELETE`; `POST /api/schedules/{id}/run`.
Scheduler thread checks due schedules every 30 s; creates scans with
`authorization.note` referencing the schedule, sets `last_run_at/next_run_at`.
`next_run_at` is ISO UTC.

### Findings
Add filters `kev` (0/1), `eol` (0/1), `owner`, `patch_status`,
`min_cvss`, `min_epss`; sort `risk` (risk_score desc). Item adds
`owner,due_date,asset_id,kev,epss,risk_score,cvss_vector,fixed_version,eol,
first_seen,last_seen,scan_count,is_new,patch_status`.
PATCH accepts `status` (all lifecycle values), `owner`, `due_date`, `confidence`,
`note`. Facets add `lifecycle` counts (across all statuses), `kev`, `eol`.
CSV export gains `owner,due_date,kev,epss,risk_score,fixed_version,eol,
first_seen,last_seen,scan_count`.

### Scans / delta
Scan summary adds `asset_count`, `delta:{new,recurring,resolved,untested}`.
`GET /api/scans/{id}/delta` → `{new:[...],recurring:[...],resolved:[...],
untested:[...],counts:{}}` (resolved only when the newer scan completed and its
tool coverage includes the finding's tool; otherwise `untested`).

### Dashboard
Add `totals.assets,kev,eol,patchable,verified_fixed`, `asset_trend` (daily
unique assets), `top_risks` (top 8 by risk_score with cve/kev/epss), `eol_assets`
(top 8), `patch_backlog` count, `schedules:{enabled,due_soon}`.
Exclude `false_positive` from actionable totals/severity/trends (status counts
still show them). Informational severity still counts in info but not risk.

### Status / docs
`GET /api/status` →
`{version,time,uptime_s,db:{ok,path,size_bytes,wal_bytes,counts},executor:{mode,
container,docker,tools_ready,tools_total},scheduler:{enabled,due,next_run},
feeds:{kev:{present,updated,cves},epss:{mode,cache}},disk:{free,total}}`.
`POST /api/intel/refresh` refreshes KEV (and reports feed status). Keep
`/api/docs` OpenAPI; enrich app description/version.

### Risk enrichment
After scan finalize or on demand (`POST /api/scans/{id}/enrich`): set
`risk_score = cvss*10 + kev*15 + epss*20` (cap 100) with exposure/criticality
context; no invented universal score. `kev` from cached CISA KEV JSON; `epss`
from cache/API when available; otherwise NULL.

## Detection (owner: INFRA agent)

### nmap
- Default safe scripts: `vulners` (if reachable) plus optional `scripts` option
  (e.g. `smb-vuln-ms17-010,ssl-enum-ciphers,http-headers`), `os_detection` bool.
- XML parsing: hosts, addresses, hostnames, OS matches, ports/services/CPE.
- Emit `summary["assets"]` structured records and `shared["services"]`.
- Parse `<script id="vulners">` tables → CVE findings (`confidence="likely"`,
  CVSS, severity, evidence banner+CVSS, fixed version if present). Cap 50.
- Parse any other NSE output for CVE- IDs / `VULNERABLE` markers → finding
  (`confidence="likely"`, evidence) unless already covered by vulners.
- Missing patch framing: "Unpatched <product> <version> — CVE-...".
- Remove informational non-standard-port findings.
- EOL: use `app/core/eol.py` table to emit "End-of-life software" findings for
  matched OS/product versions (`eol=1`), confidence likely/confirmed.

### Credentialed SSH (`ssh_inventory` tool)
- Activated only when scan options include `credential_id` and the project has a
  credential; pipeline injects `ctx.options["_credential"]` with username,
  secret, auth_type, target, port (never logged).
- Use `paramiko` from the Assay host, read-only commands only: `uname -a`,
  `/etc/os-release`, `hostname`, `whoami`, `id`, `ss -lnt` or `netstat -lnt`,
  `dpkg-query -W -f=...` or `rpm -qa --qf ...`; no sudo, no writes, no file
  reads outside these; 30 s connect/command timeout.
- Package inventory → OSV.dev queries (`app/core/osv.py`) for Debian/Ubuntu/
  Rocky/Alpine ecosystems, max 40 packages / 60 findings, cache in
  `intel_cache`, 5 req/s. Emit missing-patch findings: name
  "Missing patch: <package> <version> (<CVE>)", severity from CVSS, confidence
  confirmed for exact installed version, `fixed_version`, evidence package+OSV.
- OS EOL findings. Evidence must not include credentials or secrets.
- Summary: authenticated, os, packages, findings, osv_queries, limitations.

### Intel (`app/core/intel.py`)
- KEV: download CISA JSON, cache `data/intel/kev.json` + `intel_cache`; TTL 24h;
  lookup by CVE.
- EPSS: optional; bulk cache or per-CVE API, TTL 24h; failures are non-fatal.
- `enrich_findings(scan_id=None)` sets kev/epss/risk_score; called by pipeline
  finalize and `/api/intel/refresh`.
- No telemetry; document outbound endpoints.

### EOL table (`app/core/eol.py`)
Curated minimum: Ubuntu, Debian, RHEL, CentOS, Windows Server, Apache httpd,
nginx, OpenSSH, PHP, MySQL, PostgreSQL, Redis, Tomcat, IIS, OpenSSL. Each entry:
product, version-prefix, eol_date, latest, confidence. Never guess; unknown
versions produce no finding.

## UI (owner: UI agent — finish v2 + new pages)

Light theme already partially implemented. Complete all views; preserve routes
and add:
- **Assets** (`#/assets`, `#/assets/:id`): filters (project, OS, criticality,
  exposure, search), asset table with OS/services/findings/risk, detail drawer
  with services, CVEs, EOL state, owner/criticality edit.
- **Schedules** (`#/schedules`): list, create/edit modal (project, profile,
  interval, tools, options, enabled), run-now, next/last run, status.
- **Credentials** in project detail: list/add/delete SSH credentials (secret
  write-only, never displayed), target/port/username/auth type.
- **Status/API** (`#/status`, `#/api`): system health (DB, executor, tools,
  scheduler, feeds, disk), API reference summary with `/api/docs` link,
  copyable endpoints.
- Findings: filters for KEV, EOL, owner, due date, lifecycle; risk score column;
  expanded detail with CVE/KEV/EPSS/fixed version/evidence/owner/due.
- Scan detail: Assets tab, delta (new/recurring/resolved/untested), credential
  coverage, missing patch/EOL sections.
- Dashboard: asset/KEV/EOL/patch backlog KPIs, top risks, EOL assets, schedules.
- **Mobile**: 390px polished; sidebar drawer, cards not wide tables, sticky
  filter bar, bottom-safe modals, no horizontal overflow; test every page.

## Reports (owner: REPORTS agent)

- Include asset inventory, OS/EOL, missing patches, CVE/KEV/EPSS, confidence,
  lifecycle/owner/due, credentialed coverage and limitations.
- Exclude false positives from counts/details; informational in appendix.
- Keep light print design; CSV adds new columns.

## Out of scope for this build (document as roadmap)
Tenant RBAC/SSO, Saudi-region deployment controls, commercial feed/OEM
licensing, Windows WinRM credentialed scans. Provide coverage matrix in docs.
