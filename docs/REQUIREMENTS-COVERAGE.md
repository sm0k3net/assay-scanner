# Requirements Coverage — VA/VM Addendum

Maps `VA_VM SCOPE & EVALUATION ADDENDUM.xlsx` (R01–R18) and the follow-up
requirements to the implementation in this repository.

Status: **Implemented** = working and verified; **Partial** = working with a
stated limitation; **Roadmap** = not in this build (evaluation/deployment item).

| ID | Requirement | Status | Implementation / evidence |
|---|---|---|---|
| R01 | Authorized asset inventory (hosts, IPs, OS, services, versions, owner, tenant association, de-dup) | **Implemented** | `assets` + `asset_services` tables, `app/core/assets.py`, `#/assets` UI, owner/criticality/exposure editing. Unique per project+host; `tenant_id` exists on projects but is not enforced (see R11). |
| R02 | Host/network VA: infrastructure CVEs, missing patches, EOL, service exposure on Windows/Linux/network | **Partial** | nmap + NSE `vulners`, optional `smb-vuln-*`/`ssl-enum-ciphers`/`http-*` scripts, OS detection, OSV package CVEs over credentialed SSH, curated EOL table. Windows is covered by uncredentialed SMB/NSE checks; Windows credentialed (WinRM) is roadmap. |
| R03 | Credentialed scanning, secure read-only, least privilege, no credential leakage | **Partial** | SSH read-only inventory via paramiko (`ssh_inventory`): OS, kernel, package list, listeners; no sudo/writes; secrets encrypted with Fernet (`data/.credential_key`, 0600), write-only API, never in logs/reports. Windows credentialed scanning is roadmap. |
| R04 | Non-exploitative defaults; no exploit payloads/chaining/DoS/destructive tests | **Implemented** | Quick/Standard profiles are detection-only. SQLMap/hydra are only in Deep/Custom, sqlmap runs `--batch` with no dump/OS-shell, hydra needs two explicit opt-ins. Every scan requires recorded authorization. |
| R05 | CVE evidence, confidence, false-positive triage, cannot-verify state | **Implemented** | `confidence` (confirmed/likely/informational), CVE/CVSS/vector, evidence, lifecycle statuses, `untested` delta state, triage UI and false-positive exclusion in reports. |
| R06 | Risk-based prioritization: CVSS + CISA KEV + EPSS + asset criticality/exposure | **Implemented** | `app/core/intel.py` risk = CVSS×10 + KEV×15 + EPSS×20 + criticality/exposure bonuses, capped 100; feeds cached locally with status page. |
| R07 | Lifecycle: open/triaged/assigned/accepted-risk/mitigated/verified-fixed, owner, due date | **Implemented** | Finding lifecycle fields/statuses; PATCH API; lifecycle filters/facets; triage panel; audit trail. |
| R08 | Scheduled scans + new/recurring/resolved/untested delta | **Implemented** | `schedules` + daemon thread (30 s), run-now; `app/core/delta.py`; “untested” for partial/unauthenticated coverage — never auto-closes a finding when a tool did not run. |
| R09 | Scope controls, exclusions, rate limits, profiles, proof of permission | **Partial** | Per-project targets, per-scan target selection, host caps, rate limits, profiles, authorization note + audit. Arbitrary path/domain exclusion lists are roadmap. |
| R11 | Tenant separation and RBAC | **Roadmap** | Multi-project separation exists and `tenant_id` is reserved, but there is no authentication/RBAC or enforced tenant isolation in this build. Do not expose it as multi-tenant SaaS without an identity layer. |
| R12 | Saudi-hostable deployment; data residency; no cross-border telemetry | **Partial (deployment)** | All data lives in local SQLite/`data/`, no telemetry. Optional outbound feeds: CISA KEV, OSV.dev, FIRST EPSS. Run entirely in-region and disable feeds for air-gapped deployments. |
| R13 | Commercial SaaS/OEM/licensing review | **Roadmap (commercial)** | Assay code is MIT. Third-party tools (`nmap`, `nuclei`, `sqlmap`, `ZAP`, `hydra`, `searchsploit`, `ffuf`) and feeds keep their own licences/terms; review before redistribution/white-labelling. |
| R15 | Reporting & verification: asset, issue, proof, remediation, owner, status, rescan evidence, coverage/limitations | **Implemented** | HTML/CSV/PDF reports with asset inventory, missing patches/EOL, KEV/EPSS, confidence, lifecycle/owner/due, credential coverage, limitations, false-positive appendix. |
| R16 | Operational resilience: feed updates, capacity, monitoring, backups, recovery | **Partial** | Status page, feed cache/TTL and refresh, scan recovery after restart, SQLite WAL, audit. Backups/HA/support SLAs are operational responsibilities. |
| R17 | Optional non-invasive web/API checks | **Partial** | ffuf (soft-404-safe), whatweb, nuclei, nikto, ZAP; API docs/OpenAPI exposure via wordlist. Full OpenAPI/GraphQL schema analysis is roadmap. |
| R18 | Commercial evaluation gate | **Roadmap (commercial)** | Out of scope for this build. |

## Explicit follow-up requirements

| Requirement | Status | Where |
|---|---|---|
| nmap vulnerability scripts (not only discovery) | **Implemented** | `scripts` option (default `vulners`), NSE XML parsing, CVE/CVSS findings, EOL checks, assets; optional SMB/SSL/HTTP scripts. |
| Light, professional UI | **Implemented** | Light security console, screenshots in `docs/screenshots/`. |
| Mobile improvements | **Implemented** | 390 px layouts, drawer nav, bottom nav, stacked cards, filter sheets; verified with no horizontal overflow. |
| API documentation + status page | **Implemented** | `/api/docs` OpenAPI 1.3.0, `#/api` reference, `#/status` control-plane page, `GET /api/status`. |
| Missing patch detection | **Implemented** | `vulners` banner correlation (likely) and OSV package/version correlation over SSH (confirmed, fixed version). |
| EOL software detection | **Implemented** | `app/core/eol.py` curated table (Ubuntu, Debian, Alpine, RHEL/CentOS, Windows Server, Apache, nginx, OpenSSH, PHP, MySQL, PostgreSQL, Redis, Tomcat, IIS, OpenSSL) — unknown versions are never guessed. |
| Infrastructure CVE coverage | **Partial** | Linux + network full; Windows uncredentialed NSE only. |
| Credentialed scanning | **Partial** | Linux/Unix SSH read-only; Windows WinRM roadmap. |
| CVE evidence, confidence, false-positive triage | **Implemented** | Confidence + evidence + lifecycle + FP triage/report exclusion. |

## Deployment notes for regulated/Saudi hosting

- Run the app, SQLite, reports, credential key and backups on in-region compute;
  no data leaves the instance by default.
- Only three optional outbound calls exist: CISA KEV JSON, `api.osv.dev`,
  `api.first.org` (EPSS), plus tool feeds (nuclei templates). Disable feed refresh
  and OSV for air-gapped installations; the scanner still works with local
  Exploit-DB/NSE data.
- Terminate TLS and authentication at a reverse proxy; Assay itself has no login.
- Review vendor licences (R13) before reselling or white-labelling reports.
