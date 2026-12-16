# Assay — Automated Vulnerability Assessment Platform

Assay is a self-hosted vulnerability assessment and reporting platform. It turns a
list of domains, IPs, CIDRs or IP ranges into a PTES-structured scan, orchestrates
industry-standard tools, normalizes their findings into one risk register, and
produces client-ready HTML, CSV and PDF reports.
[Console guide](docs/CONSOLE.md) · Dashboard, scan activity, finding searches and display settings.

See [Inventory CSV, lifecycle, XCCDF and OVAL evidence, benchmark templates and schedule limits](docs/MONITORING.md) for internal and external feed setup.

See [Software inventory and configuration reviews](docs/INVENTORY.md) for the import format, monitoring API and evidence limits.


- **Web UI** — light, responsive security console with brand mark, animated shell,
  dashboard, projects, targets, scan wizard, findings/assets/topology, schedules,
  reports, status and API pages.
- **PTES pipeline** — pre-engagement scope → discovery → enumeration →
  vulnerability analysis → verification/exploitation → reporting.
- **Per-scan tool control** — enable or disable every tool, tune ports, rate,
  discovery probes, timeouts, wordlists, severity filters and credential-attack
  guards. Advanced options are collapsed by default.
- **Infrastructure VA** — multi-probe host discovery (ICMP, TCP SYN/ACK, UDP),
  `-Pn` fallback for ICMP-filtered hosts, adaptive service/version depth,
  nmap/NSE vulnerability scripts, OS/service inventory, missing-patch detection
  (nmap vulners + OSV package correlation), canonical service identity, safe
  TLS/SMB/SSH/DNS/FTP/HTTP configuration checks, and a curated EOL table.
- **Credentialed, read-only SSH inventory** — encrypted credentials, package/OS
  inventory and OSV CVE correlation; secrets are write-only and never logged.
- **Asset inventory** — unique hosts with OS, normalized services plus raw banner
  evidence, owner, criticality,
  exposure and per-asset findings, plus an interactive topology graph with
  drag-to-pan, scroll zoom and Mermaid export.
- **Risk & lifecycle** — CVSS, CISA KEV, EPSS, confidence, false-positive triage,
  owner/due dates, validation status/method, and verified-fixed workflow.
- **Schedules & deltas** — recurring authorized scans with new/recurring/
  resolved/untested tracking; partial coverage never auto-closes a finding.
- **Reports** — self-contained professional HTML, Excel-friendly CSV, and a
  print-quality PDF with asset inventory, patches/EOL, KEV/EPSS, confidence,
  coverage and limitations.
- **Dual execution** — tools run on the host, or inside a Kali Docker container
  (recommended); explicit Docker mode never falls back to host execution.
- **Authorization gate** — a scan cannot be queued without explicit confirmation,
  and the acknowledgement is written to the audit log.

> ⚠️ **Authorized testing only.** The default Quick/Standard profiles are
> intended for detection. Use intrusive checks only with written authorization. The operator is
> responsible for complying with all applicable laws and contracts.

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Scan wizard](docs/screenshots/wizard.png) |
| **Dashboard** — posture, severity mix, recent activity | **Scan wizard** — profile, per-tool toggles, PTES phases |
| ![Scan detail](docs/screenshots/scan-detail.png) | ![Findings](docs/screenshots/findings.png) |
| **Scan detail** — live pipeline, logs, reports | **Findings** — normalized, filterable, triageable |
| ![Topology](docs/screenshots/topology.png) | ![Settings](docs/screenshots/settings.png) |
| **Topology** — project/scan asset graph + Mermaid | **Settings** — executor, feeds, security, tool health |
| ![Scan progress](docs/screenshots/scan-live.png) | ![Mobile](docs/screenshots/mobile-dashboard.png) |
| **Scan progress** — live PTES stages and logs | **Mobile** — responsive shell and cards |

More in [`docs/screenshots/`](docs/screenshots/); sample consultant-grade reports in
[`docs/samples/`](docs/samples/). The QA evidence and defect log are in
[`docs/QA-REPORT.md`](docs/QA-REPORT.md).

---

## 1. Quick start

Requirements: Python 3.11+, and Docker (recommended) with a Kali-based tool
container. On macOS/Linux:

```bash
cd assay-scanner
./run.sh
```

Open <http://127.0.0.1:8686>. The server binds to loopback by default
(`ASSAY_HOST`, `ASSAY_PORT` to change).

Sign in with the instance key. On first startup Assay creates
`data/.api_key` with owner-only permissions unless you supply `ASSAY_API_KEY`.
For a custom data directory, look for `.api_key` there. Existing schedules
are disabled on migration. Review and explicitly authorize each one again.
See [operator changes](docs/OPERATOR-CHANGES.md) before upgrading.

`run.sh` creates `.venv`, installs `requirements.txt`, and starts uvicorn.

### Tool container

Assay auto-detects a running container named by `ASSAY_DOCKER_CONTAINER`
(default `dsh-redteam-kali`) and uses a tool there if present; otherwise it falls
back to the same binary on the host.

To build a dedicated container with every supported tool:

```bash
./scripts/setup_scanner.sh          # builds aegis-tools:latest and starts "aegis-tools"
ASSAY_DOCKER_CONTAINER=aegis-tools ./run.sh
```

Verify from **Settings → Executor** (or `curl -s localhost:8686/api/health`):
each tool shows `available: true` with its version.

### Host-only mode

Install the tools with your package manager and run:

```bash
ASSAY_EXECUTOR=host ./run.sh
```

Missing tools are reported in the UI and skipped per scan — a scan still completes
with the tools that are available.

For deployments exposed beyond a trusted loopback/reverse-proxy boundary, set
`ASSAY_API_KEY` and send it as `X-API-Key` or `Authorization: Bearer <key>`.
Authentication is disabled only when the variable is empty.

---

## 2. Concepts

| Object | Meaning |
|---|---|
| **Project** | A client/engagement container holding targets, scans and findings. |
| **Target** | `domain` (FQDN), `ip`, `cidr`, `range`, or `url`. Bulk add accepts newline/comma separated values with a live validation preview. |
| **Scan** | A selected set of targets + profile + enabled tools + options, run through the PTES pipeline. |
| **Step** | One tool execution within a scan; carries status, duration, command, summary and a full log. |
| **Finding** | A normalized issue from any tool, with severity/CVSS/CVE/CWE/OWASP, evidence, remediation and triage status. |
| **Report** | HTML/CSV/PDF artifact generated from a scan. |

Target parsing rules:

- `example.com` → domain (DNS resolved by the tools at scan time)
- `10.0.0.0/24` → CIDR (hosts expanded, capped by **max hosts**, default 512)
- `192.168.1.10-50`, `10.0.0.10-10.0.0.60` → IPv4 range
- `https://app.example.com:8443/login?x=1` → URL (host + web entry point)
- Duplicate values are ignored; metadata addresses (`169.254.169.254`) and
  multicast/unspecified addresses are refused.

---

## 3. PTES pipeline

| Phase | Tools | Purpose |
|---|---|---|
| Pre-engagement | *built-in* | Validate targets, expand CIDR/ranges, enforce host caps, probe live web endpoints, record authorization. |
| Reconnaissance & discovery | `nmap`, `subfinder` | Ports, services, OS/version inventory, NSE scripts; subdomain enumeration. |
| Enumeration | `whatweb`, `ffuf`, `ssh_inventory` | Technology fingerprinting; soft-404-safe content discovery; read-only credentialed package inventory. |
| Vulnerability analysis | `nmap` (NSE), `nuclei`, `nikto`, `searchsploit`, `zap` | CVEs/missing patches, template checks, web checks, exploit mapping, ZAP scan. |
| Verification & exploitation | `sqlmap` | Bounded verification under server policy. |
| Reporting | *built-in* | Generate HTML + CSV automatically; PDF on demand. |

Tool results are shared across phases: nmap's service table feeds `searchsploit`
and URL discovery, discovered URLs feed `ffuf`, `nuclei`, `zap` and `sqlmap`, and
`whatweb` technologies are attached to the scan summary. The initial HTTP probe validates the full DNS
answer set and connects to a validated address. It reads response headers only.
Redirects, page-derived links, form parameters and API descriptions are excluded.
DNS observations cannot add targets. Custom HTTP headers and free-form tool
arguments are rejected. External executables can independently resolve names
or follow redirects. Isolate the executor and restrict network egress.

### Profiles

| Profile | Tools |
|---|---|
| **Quick** | `nmap`, `whatweb`, `nuclei` |
| **Standard** | `nmap`, `subfinder`, `whatweb`, `ffuf`, `nuclei`, `nikto`, `searchsploit`, `zap` (detection-only) |
| **Deep** | All of the above plus extended checks under server policy |
| **Custom** | Exactly the tools you toggle in the wizard |

Every tool has safe, bounded defaults; nothing is unbounded and every step has a
timeout. A scan also has an overall time budget.

### Server policy

Credential attacks, inline credential lists, sqlmap risk above 1 and level above 2 are disabled. Review older schedules before restarting. Baseline ZAP requires `zap-baseline.py` and fails if the script is missing. ZAP fingerprints now distinguish individual locations, methods and parameters. Historical findings can appear as new on the first comparison after upgrade.

---

## 4. Reports

For each scan:

- **HTML** — standalone, print-optimized, cover page, executive summary with
  severity distribution, scope & methodology, findings detail with evidence,
  tool-run appendix. No external assets.
- **CSV** — one row per finding with stable columns (severity, CVSS, CVE/CWE/OWASP,
  host, port, service, tool, description, evidence, remediation, references, status).
- **PDF** — the HTML report rendered to A4 PDF by headless Chrome
  (`ASSAY_CHROME` can point to a Chrome/Chromium binary). Falls back to WeasyPrint
  if installed.

HTML and CSV are generated automatically when a scan finishes; PDF is one click
away in the scan view or **Reports**. All artifacts live under `data/reports/`.

---

## 5. Infrastructure, credentials, assets and schedules

### Cloud security audits

Choose **New scan → Cloud** for a provider-specific connection guide. The
[AWS audit](docs/AWS-AUDIT.md) checks account and regional configuration.
The [Azure audit](docs/AZURE-AUDIT.md) reads assigned CIS Azure Foundations
evaluations from Defender for Cloud for one subscription. Review unknown and
manual controls alongside findings before drawing compliance conclusions.


### nmap vulnerability scripts
The nmap adapter is both discovery and vulnerability analysis: it parses OS
matches, services/CPE/banners and NSE script output. The profile selects the scripts.
Per-request script paths and lists are rejected. Banner results are
marked `likely` (banner correlation) with CVE/CVSS evidence. Known exploits are
enriched with CISA KEV and EPSS.

### Assets and missing patches
Assets are de-duplicated per project and host, services per port/protocol, with
OS/version/owner/criticality/exposure. Missing patches come from two sources:

- nmap `vulners` for exposed services (likely);
- safe Nmap NSE configuration checks for TLS ciphers and DH parameters, SSH
  algorithms, SMB signing/protocols, DNS recursion, anonymous FTP, HTTP security
  headers/methods, SNMP inventory, RDP encryption, MongoDB and Redis inventory;
- read-only SSH package inventory correlated with OSV.dev advisories (confirmed,
  includes installed and fixed versions).

EOL detection uses a curated table (`app/core/eol.py`) and never guesses unknown
versions. Credentialed Linux coverage is shown in the scan and report; Windows
WinRM credentialed scanning is a documented roadmap item.

### Validation and evaluation

Findings distinguish an observed condition, a correlated vulnerability indication,
and a directly validated safe check. Each finding retains the validation method and
evidence in the database and reports. Evidence-v1 calculates a bounded evaluation
score using severity, confidence, validation strength, and retained evidence. It is
for triage and prioritization only; it is not a replacement for CVSS, exploit
execution, or analyst confirmation.

### Credentialed SSH (read-only)
The credential must name a host in the selected scope. Verify its SSH host
key independently and provision it in the service account’s known_hosts.
Unknown or changed keys fail closed.

Project → Credentials stores SSH username/password or key (write-only secret,
encrypted at rest with a local Fernet key). The `ssh_inventory` tool runs only
`uname`, `/etc/os-release`, `hostname`, `id`, `ss/netstat`, and package queries;
no sudo, no writes, no file reads. Secrets never appear in API responses, logs,
audit details or reports. Use a least-privilege read-only account in production.

### Schedules and deltas
Schedules run every N hours through a singleton scheduler thread (30 s tick).
Creation and scope changes require `authorization.confirmed` set to true.
The selected target IDs and values are fixed at approval time. Each run records an authorization note. Delta compares the scan against the
previous completed scan by fingerprint and reports **new / recurring / resolved /
untested**; a finding from a tool that did not run (or an SSH step that did not
authenticate) is `untested`, never auto-resolved.

### Risk feeds
CISA KEV and FIRST EPSS are cached under `data/intel/` with 24 h TTL (status page
shows freshness). OSV queries are cached 7 days. Only CVE ids are sent to EPSS;
OSV receives package name/version/ecosystem. Disable outbound access for
air-gapped deployments; local scanning still works.

## 6. Architecture

```
Browser (vanilla ES-module SPA, no build step)
   │  JSON + polling
FastAPI  ── SQLite (WAL) ── data/aegis.db
   │
   ├── ScanManager (thread pool, cancellation, durable requeue/recovery on restart)
   │      └── pipeline: scope → discovery → enumeration → vuln analysis → exploitation → reporting
   │             └── tool adapters (nmap, nuclei, …) ── Executor
   │                                                    ├── Docker exec (Kali container)
   │                                                    └── host subprocess
   ├── Report engine (Jinja2 HTML, CSV, Chrome PDF)
   └── Audit log
```

Key paths:

```
app/main.py                 FastAPI app + static SPA
app/api/                    projects, scans, findings, reports, system
app/core/targets.py         target parsing/expansion
app/core/executor.py        host/Docker command execution, streams and timeouts
app/core/pipeline.py        PTES orchestration, findings persistence, progress
app/core/scanning.py        scan creation/queue/serialization/cancel
app/core/tools/             one adapter per tool + registry
app/core/reports.py         HTML/CSV/PDF generation
app/static/                 UI (index.html, css, js modules)
app/templates/              print report template + CSS
tests/                      unit + integration tests, local vulnerable lab
```

---

## 7. Configuration

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `ASSAY_HOST` / `ASSAY_PORT` | `127.0.0.1` / `8686` | Bind address |
| `ASSAY_DATA_DIR` | `./data` | Database, logs, report artifacts |
| `ASSAY_DB_PATH` | `./data/aegis.db` | SQLite location |
| `ASSAY_EXECUTOR` | `auto` | `auto`, `docker`, or `host` |
| `ASSAY_DOCKER_CONTAINER` | `dsh-redteam-kali` | Container used for tools |
| `ASSAY_MAX_HOSTS` | `512` | CIDR/range expansion cap |
| `ASSAY_TOOL_TIMEOUT` | `900` | Per-tool timeout (seconds) |
| `ASSAY_SCAN_TIMEOUT` | `5400` | Per-scan time budget |
| `ASSAY_ALLOW_LOCAL` | `0` | Permit loopback/lab targets |
| `ASSAY_REQUIRE_AUTHZ` | `1` | Require per-scan authorization confirmation |
| `ASSAY_API_KEY` | generated | Instance key for browser login and API clients |
| `ASSAY_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | Exact Host names without ports |
| `ASSAY_CREDENTIAL_KEY_PATH` | `data/.credential_key` | Fernet key path, separate from the API key |
| `ASSAY_CHROME` | auto | Chrome/Chromium binary for PDF |

Runtime executor settings can also be changed in **Settings** (stored in SQLite).

Use a dedicated HTTPS origin and one server process. Browser sessions expire
after eight hours or a restart. This remains a single-operator application.
See the [operator notes](docs/OPERATOR-CHANGES.md) for remaining limitations.

---

## 8. API

See the [MCP integration guide](docs/MCP.md) or open **MCP reference** at `/#/mcp` for the searchable catalogue, permissions, example requests and operator approval workflow. Use dedicated MCP keys. Older MCP write integrations must migrate before upgrading.

Open [interactive docs](http://127.0.0.1:8686/api/docs) after signing in.
API clients send `X-API-Key` or `Authorization: Bearer <instance-key>` on
every request except `GET /api/health`. Cross-origin browser calls are disabled.

Highlights: `GET /api/dashboard`, `GET/POST /api/projects`,
`POST /api/projects/{id}/targets`, `POST /api/scans`,
`GET /api/scans/{id}/progress`, `GET /api/scans/{id}/findings`,
`GET /api/scans/{id}/log/{step_id}`, `POST /api/scans/{id}/reports`,
`GET /api/reports/{id}/download`, `GET /api/system/status`.

---

## 9. Testing

Fast unit/API suite (the real-scan test is skipped unless explicitly enabled):

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q -rs
.venv/bin/pytest tests/test_tool_parsers.py -q
```

End-to-end scans against the deliberately vulnerable lab:

```bash
./scripts/dev_lab.sh                       # start the lab on 127.0.0.1:9090 (reuses a running one)
ASSAY_E2E=1 .venv/bin/pytest tests/test_e2e.py -q
./scripts/dev_lab.sh stop                  # stop a lab started by the script
```

The credentialed infrastructure demo uses a local Alpine 3.16 SSH lab:

```bash
./scripts/dev_ssh_lab.sh                   # loopback :2224, known lab root password
```

Then add a project credential (`root` / `Assay-Lab-2026!`, target 127.0.0.1,
port 2224) and run `nmap`, `ssh_inventory` and `ffuf`. Never expose this lab.

The legacy smoke script predates mandatory authentication and is not supported with this configuration. It defaults to `--base-url http://127.0.0.1:8686` and
`--target "http://127.0.0.1:9090/item?id=1"` (a confirmed SQL-injection point;
the site root is added automatically for ffuf). It creates a uniquely named disposable
project, runs `--tools nmap,ffuf,searchsploit,sqlmap`, asserts the expected
findings and downloadable HTML/CSV/PDF reports, exercises API error paths and a
finding PATCH, prints a PASS/FAIL summary, and returns non-zero on failure. Use
`--keep` to leave the project in place. The `ASSAY_E2E=1` pytest test runs
nmap/ffuf/sqlmap through the app and completes in well under five minutes.

The lab (`tests/fixtures/vuln_site.py`) intentionally contains SQL injection,
reflected XSS, exposed `.git`/backup files, an open redirect and missing security
headers. It binds to localhost only. **Never expose it.** The QA evidence
(screenshots, defect log and release recommendation) is in
[`docs/QA-REPORT.md`](docs/QA-REPORT.md); the v3 requirement matrix is in
[`docs/REQUIREMENTS-COVERAGE.md`](docs/REQUIREMENTS-COVERAGE.md) and the
false-positive review in
[`docs/FALSE-POSITIVE-REVIEW.md`](docs/FALSE-POSITIVE-REVIEW.md).

---

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| Tools show `available: false` | Start the Docker container (`docker ps`), install the tool, or check the container name in Settings. |
| Local target unreachable from the container | Assay rewrites `127.0.0.1` to `host.docker.internal`; confirm the target binds `0.0.0.0` or the host port is reachable (`docker exec <c> curl http://host.docker.internal:PORT`). |
| PDF generation fails | Install Chrome/Chromium or set `ASSAY_CHROME`; the HTML report is still available. |
| Nmap scans are slow | Reduce `ports` (e.g. `-p 1-1000` or top ports) and `nmap_timing`, or split CIDRs. |
| ZAP takes long / memory | ZAP is capped by `zap_timeout`; use the Quick profile to skip it. |
| Scan stuck after a crash | Restarting the API requeues interrupted scans and resubmits them; completed findings and step summaries remain durable and fingerprint-deduplicated. |

---

## 11. Legal

Assay is intended for authorized security assessments. The authorization checkbox
and audit trail are guardrails, not a substitute for a signed engagement. Only use
this software against systems for which you have explicit permission.
