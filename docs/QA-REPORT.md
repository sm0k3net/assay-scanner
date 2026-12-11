# Assay — QA & Release Report

> **v1.3.0 update (2026-12-08).** The product has since been extended with
> infrastructure NSE scanning, assets, credentialed SSH, EOL/missing patches,
> KEV/EPSS, lifecycle, schedules/deltas, a light responsive UI and v3 reports.
> Current verification is in [`VERIFICATION-v3.md`](VERIFICATION-v3.md):
> **107 passed / 1 skipped**, e2e **passed**, smoke **41/41**, and the uploaded
> 110-finding false-positive report was reduced to **1 actionable item after
> triage**, with the rewritten ffuf returning **0 findings** on the same SPA.
> The v1.0 defects D1–D4 remain fixed. The matrix in
> [`REQUIREMENTS-COVERAGE.md`](REQUIREMENTS-COVERAGE.md) lists remaining
> limitations (RBAC/tenant isolation, Windows credentialed scanning, commercial
> licensing/deployment items).



**Product:** Assay — self-hosted automated vulnerability assessment platform  
**Scope:** End-to-end verification of the FastAPI backend, 11 tool adapters, SPA,
report engine and the QA/repro scripts  
**Date:** 2026-12-07  
**QA owner:** QA / release engineering  
**Release recommendation:** **GO for self-hosted/internal use** (post-fix; see
the lead addendum below). D1–D4 are resolved and re-verified; D5 remains a
documented backlog item with no scanning impact.

---

> **Lead addendum (2026-12-07, post-QA fixes).** D1–D4 were fixed after QA and
> re-verified: sqlmap now parses the results CSV `Note(s)` column and drops
> `false positive or unexploitable` rows (live run against the lab reports only
> the confirmed `id` parameter on `/item?id=1`); Settings links point to
> `/api/docs`; tool versions are ANSI/error-sanitised; cancellation terminates a
> silent nmap process in ~0.5 s. Re-run results after the fixes: `pytest -q`
> **34 passed, 1 skipped**; `ASSAY_E2E=1 pytest tests/test_e2e.py -q` **1 passed**;
> `scripts/smoke_scan.py` **41/41 checks passed**; SQLMap false-positive
> regression tests were added to `tests/test_tool_parsers.py`. D5 (semantic scope
> overlap) remains a documented backlog item; the pipeline dedupes hosts so it
> causes no extra scanning. Release recommendation is now **GO for
> self-hosted/internal use**.

## 1. Environment

| Item | Value |
|---|---|
| Host | macOS (Apple silicon), loopback-only testing |
| Python | 3.11.14 in `.venv` |
| Backend | FastAPI 0.165.2, Uvicorn 0.55.0, Pydantic 2.14.4 |
| Persistence | SQLite (WAL), throwaway `/tmp/aegis-qa` data dir |
| HTTP client / tests | httpx 0.29.0, pytest 9.2.0, Jinja2 3.1.6 |
| Executor | `auto` → Kali Docker container `dsh-redteam-kali` |
| Tools | 10/10 available via Docker: nmap 7.991, nuclei, searchsploit, zaproxy, ffuf 2.3.0, sqlmap 1.10.11, hydra, subfinder, whatweb 0.6.4, nikto |
| Host nmap | 7.98 at `/opt/homebrew/bin/nmap` (not used; Docker preferred) |
| Browser | Google Chrome 159.0.8154.59, headless CDP (no Playwright) |
| Lab | `http://127.0.0.1:9090/` — `tests/fixtures/vuln_site.py`, pre-existing and reused |
| Assay under test | `http://127.0.0.1:8790`, fresh data dir `/tmp/aegis-qa`, started and stopped by QA |

Only `127.0.0.1` and the deliberately vulnerable lab were scanned. No external
host was contacted by any tool.

---

## 2. What was tested

1. Existing unit/API/parser/report suite, plus the tool-parser module separately.
2. A real end-to-end scan through the app (`tests/test_e2e.py`, TestClient +
   live scan worker) using `nmap`, `ffuf`, `sqlmap`.
3. A real HTTP-API smoke run (`scripts/smoke_scan.py`) with
   `nmap,ffuf,searchsploit,sqlmap`, findings/report assertions and API edge cases.
4. REST edge cases: unknown resources, invalid/duplicate targets, authorization
   gate, cancellation, cascade deletion, target validation, report downloads.
5. UI verification with headless Chrome over the DevTools protocol: every main
   route, the full create-scan wizard, finding-status persistence, step log
   drawer, PDF generation/download, console errors, offline banner and mobile
   layout.
6. Report integrity for HTML, CSV and PDF (content type, length, finding titles,
   CSV row count, `%PDF-` signature).

---

## 3. Commands run

```bash
cd aegis

# 1. Fast suite (real-scan test is skipped by default)
.venv/bin/pytest -q
.venv/bin/pytest tests/test_tool_parsers.py -q

# 2. Real end-to-end scan through the app
ASSAY_E2E=1 .venv/bin/pytest tests/test_e2e.py -q

# 3. Lab + fresh Assay instance used for smoke/UI
./scripts/dev_lab.sh                         # reuses the lab already on :9090
ASSAY_DATA_DIR=/tmp/aegis-qa ASSAY_DB_PATH=/tmp/aegis-qa/aegis.db \
  .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8790

# 4. HTTP smoke test
.venv/bin/python scripts/smoke_scan.py --base-url http://127.0.0.1:8790

# 5. UI pass (inline CDP driver; screenshots in docs/screenshots/)
#    Chrome --headless=new --remote-debugging-port=9333 ...
```

---

## 4. Results summary

| Area | Command / method | Result | Evidence |
|---|---|---|---|
| Unit + API + report suite | `pytest -q` | **32 passed, 1 skipped** (1.23 s) | e2e skipped by design |
| Tool parser suite | `pytest tests/test_tool_parsers.py -q` | **17 passed** (0.02 s) | isolated run |
| E2E scan (real tools) | `ASSAY_E2E=1 pytest tests/test_e2e.py -q` | **1 passed** (14.39 s) | findings + HTML/CSV + PATCH |
| HTTP API smoke | `scripts/smoke_scan.py` | **40/40 checks passed** | 7 findings, 3 report formats |
| API edge cases | httpx script vs :8790 | **Pass** | table in §5.3 |
| UI functional pass | headless Chrome CDP | **45/46 checks passed** | 1 failure = D2 |
| UI console health | CDP Runtime/Log + `window.onerror` | **0 errors** | banner hidden on every route |
| Reports | API + UI downloads | **Pass** | HTML 77,723 B; CSV 7 rows; PDF 723,218 B / `%PDF-` |

Normal `pytest` stays fast: the single `e2e` test is collected then skipped with
`ASSAY_E2E=1` required; total runtime stays ~1.2 s.

---

## 5. Detailed results

### 5.1 End-to-end scan (`tests/test_e2e.py`)

- Project + `http://127.0.0.1:9090/` target created through the API.
- Unauthorized scan rejected with HTTP 400.
- Authorized `custom` scan with `nmap,ffuf,sqlmap` and `ports=9090`.
- Scan reached `completed` in ~14 s; `tools_run=3`, `tools_failed=0`.
- ffuf findings included `.git/config` and `backup.zip`; sqlmap reported SQL
  injection and its evidence referenced the `q` parameter.
- HTML + CSV reports were generated and downloadable; HTML contained every
  finding title; CSV had exactly `findings + 1` rows and the stable header
  `id,severity,cvss`.
- Finding PATCH to `confirmed` persisted on re-read.
- Test deletes the project and asserts it is gone (cascade).

### 5.2 HTTP smoke (`scripts/smoke_scan.py`)

40/40 checks, representative output:

```
[PASS] scan status completed — status=completed error=none
[PASS] scan produced at least one finding — 7 finding(s)
[PASS] ffuf found .git/config
[PASS] ffuf found backup.zip
[PASS] sqlmap reported SQL injection — 1 finding(s)
[PASS] searchsploit mapped Apache 2.4.49
[PASS] HTML + CSV generated automatically — formats=['csv', 'html']
[PASS] CSV row count matches findings — 7 data rows / 7 findings
[PASS] HTML contains every finding title — 7/7
[PASS] PDF report downloadable — HTTP 200 723218B header=b'%PDF-'
[PASS] finding status PATCH — HTTP 200 status=confirmed
[PASS] project deleted (cascaded scans/findings/reports)
RESULT: 40/40 checks passed, 0 failed
```

### 5.3 API edge cases

| Case | Observed result |
|---|---|
| Unknown project | `404 {"detail":"project not found"}` |
| Unknown scan / steps / progress | `404 {"detail":"scan not found"}` |
| Unknown report download | `404 {"detail":"report not found"}` |
| Unknown finding PATCH | `404 {"detail":"finding not found"}` |
| Invalid + valid targets in one call | `201`, valid items returned, invalid values in `rejected[]` |
| Invalid-only / duplicate-only targets | `400` with per-value reason (`already in this project`) |
| Missing authorization confirmation | `400 authorization must be confirmed…` |
| Duplicate target (same canonical value) | `400 no targets added: … already in this project` |
| Validate FQDN / IP / CIDR / range / URL | correct `kind`, `hosts_count` (`/30`→2, `10.0.0.10-12`→3), `preview[]` |
| Blocked metadata address `169.254.169.254` | `valid:false`, clear error |
| Cancel running scan | `POST /cancel` → 200; terminal state `cancelled`; second cancel → 400 |
| Delete scan | scan, steps, findings, reports and both artifact dirs removed; subsequent GETs 404 |
| Report downloads | HTML `text/html`, CSV `text/csv`, PDF `application/pdf` + `%PDF-`; CSV rows = findings + 1 |

### 5.4 UI verification (CDP, no Playwright)

Routes exercised: `#/dashboard`, `#/projects`, `#/projects/{id}`,
`#/scans/new?project=…`, the full three-step wizard, the launched scan detail,
`#/findings`, `#/reports`, `#/settings`, plus a 390×844 mobile dashboard.

- Wizard: 3 targets selected, Quick profile then trimmed to
  `nmap,ffuf,searchsploit,sqlmap`, ports `9090`, authorization checked and note
  stored; launch navigated to the new scan and it completed successfully.
- Scan detail: header, severity stats, 6-step PTES timeline, finding table and
  reports panel rendered; a step Log drawer showed 175 chars of live output.
- Finding status changed to `confirmed`, verified in the API and still selected
  after a full page reload.
- PDF generated from the Reports panel and downloaded by Chrome through the UI;
  file was 676,973 B and started with `%PDF-`.
- API-offline banner stayed hidden on every route; `window.__qaErrors` and CDP
  console/exception streams were empty.
- Tables, chips, tags, KPI cards, profile cards, tool toggles and the project
  create modal all rendered. Screenshots are in §7.

The one failed UI check is a real navigation defect (D2): the Settings
"API docs" link points at `/docs` (404) instead of `/api/docs` (200).

---

## 6. Defects found

### D1 — sqlmap finding says “confirmed” while sqlmap says “false positive” (High)

**File:** `app/core/tools/sqlmap.py:212`, `:229`, `:243-248`, `:286-287`

The adapter treats *any* non-empty `results-*.csv` as proof of injection. A CSV
row whose `Note(s)` column says `false positive or unexploitable` therefore
still becomes a High finding with CVSS 8.8 and “confirmed” wording. The
contradiction is even copied into the finding evidence.

Observed finding on scan `scn_96d9079453a2feb5` (id
`fnd_97b6f60202e84cd0`):

```json
{"name":"SQL injection confirmed by sqlmap","severity":"high",
 "evidence":"... http://host.docker.internal:9090/search?q=ffbl,GET,q,U,false positive or unexploitable"}
```

Matching sqlmap log:

```
[INFO] GET parameter 'q' is 'Generic UNION query ...' injectable
[INFO] checking if the injection point on GET parameter 'q' is a false positive
[WARNING] false positive or unexploitable injection point detected
[WARNING] GET parameter 'q' does not seem to be injectable
```

**Repro (one line):** run `scripts/smoke_scan.py` against the lab, then
`curl -s :8790/api/scans/<id>/findings?tool=sqlmap` and compare the finding name
with the `Note(s)` column in its own evidence.

**Impact:** false High-severity SQL-injection claims in client reports (and the
inverse risk of masking a real negative) undermine report credibility.

**Suggested fix (owner: tools agent):** parse the CSV `Note(s)` column and treat
`false positive or unexploitable` / `does not seem to be injectable` as
non-confirmation; only emit `confirmed` for an explicit vulnerable verdict, and
label CSV-only matches as “needs verification”. Do not rely on CSV existence.

### D2 — Settings “API docs” link is broken (Low)

**File:** `app/static/js/views/settings.js:78` and `:148`

Both links use `href="/docs"`. The API docs are actually served at `/api/docs`
(`/docs` → 404, `/api/docs` → 200).

**Repro:** open `#/settings`, click **API docs** → 404.

**Impact:** broken in-product navigation; user must know the correct URL.
**Fix:** change both hrefs to `/api/docs`.

### D3 — Raw ANSI/version-probe output in Settings (Low)

**File:** `app/core/executor.py:291-296` (version probe keeps the first line
verbatim); rendered at `app/static/js/views/settings.js:41`.

Examples in the screenshot: Subfinder shows
`[34mINF[0m Current Version: v2.1…`, Nikto shows `Unknown option: version`.

**Repro:** open `#/settings`, inspect the Version column.
**Impact:** cosmetic; makes the tool-health table look broken.
**Fix:** strip ANSI/control sequences and skip stderr/usage text; use the
per-tool `-Version`/`-V` conventions.

### D4 — Cancellation is not immediate for silent tools (Low)

**File:** `app/core/executor.py:343-347` — the cancel callback is only polled
when the tool writes a line.

**Repro:** create an `nmap` scan with `ports=1-65535`, wait 2 s, call
`POST /api/scans/{id}/cancel`. Observed: cancellation accepted immediately, but
the scan stayed `running` for ~35 s while nmap finished; the nmap step ended
`completed`, then the scan became `cancelled`.

**Impact:** operator cannot stop a quiet long-running tool promptly; no data
loss or over-scan.
**Fix:** check `ctx.cancel()` on the pump’s idle tick (`queue.Empty` branch) and
terminate the process then, not only on output.

### D5 — Semantically duplicate targets are accepted (Low)

**File:** `app/api/projects.py:194-198` — uniqueness compares the canonical
string only, not “same host expressed another way”.

**Repro:** add `http://127.0.0.1:9090/`, `127.0.0.1/32` and `127.0.0.1-1` in one
project → all three stored (`target_count=3`), but the pipeline collapses them
to 2 scannable hosts. No duplicate scanning occurs because the pipeline dedupes.

**Impact:** cluttered scope lists / confusing counts; no extra traffic.
**Fix (optional):** warn on cross-kind host overlap in the validation preview.

---

## 7. Screenshots

All at 1600×1050, except mobile at 390×844. Files live in
[`docs/screenshots/`](screenshots/).

### Dashboard
![Dashboard](screenshots/dashboard.png)

### Projects
![Projects](screenshots/projects.png)

### Project detail (targets, bulk add, severity)
![Project detail](screenshots/project-detail.png)

### Project create modal
![Project modal](screenshots/project-modal.png)

### Scan wizard — configuration (profile + per-tool toggles)
![Wizard](screenshots/wizard.png)

### Scan wizard — authorization confirmation
![Wizard authorize](screenshots/wizard-authorize.png)

### Scan detail (PTES pipeline, stats, report generation)
![Scan detail](screenshots/scan-detail.png)

### Scan detail — findings + evidence
![Scan findings](screenshots/scan-findings.png)

### Step log drawer
![Scan log drawer](screenshots/scan-log-drawer.png)

### Findings explorer
![Findings](screenshots/findings.png)

### Reports
![Reports](screenshots/reports.png)

### Settings (executor + tool health; D2/D3 visible)
![Settings](screenshots/settings.png)

### Mobile dashboard (390×844)
![Mobile dashboard](screenshots/mobile-dashboard.png)

---

## 8. Known limitations / non-defects

- Assay has no built-in authentication; QA ran it loopback-only, as documented.
- Tool results can be nondeterministic. The same sqlmap selection produced one
  finding in the smoke run but zero in one UI run (`--smart` heuristic); this is
  sqlmap behaviour, not a crash, and is a reason to phrase tool output
  conservatively (see D1).
- Cancellation is cooperative (D4); a process that never writes output runs to
  completion before the scan is marked cancelled.
- PDF generation depends on Chrome/WeasyPrint. Chrome 159 was present; HTML and
  CSV remain available if PDF rendering is unavailable.
- Settings “Workers” shows `—` because `/api/system/status` does not expose a
  worker count; cosmetic only.
- Unit tests do not need Docker; the e2e/smoke tests do (executor=auto).
- Screenshots contain disposable QA fixture projects (“QA Manual”, “QA Edge”)
  and local-lab findings only.

---

## 9. Cleanup / reproducibility

- The lab was already running before QA started and was deliberately reused
  (`scripts/dev_lab.sh` does not start a duplicate and refuses to kill a
  process it did not start).
- The fresh Assay instance on `:8790` used `/tmp/aegis-qa`; all projects/scans
  created by the smoke runs were deleted through the API, and the server data
  dir was removed after verification.
- `pytest` uses an isolated temporary data dir (`tests/conftest.py`) and does not
  touch `data/`.
- No product code was modified during QA. Only the owned QA files
  (`tests/test_e2e.py`, `tests/helpers.py`, `scripts/dev_lab.sh`,
  `scripts/smoke_scan.py`, `docs/**`, README testing section) were changed.

---

## 10. Release recommendation

**Conditional GO.**

- The product is functionally complete and stable for a self-hosted/lab pilot:
  scans complete, findings normalize/dedupe, every report format downloads,
  the UI is responsive with no JS errors, and the API error/lifecycle contracts
  hold.
- **Must fix before client-facing production:** D1, because it can publish a
  false “confirmed” SQL injection with High severity.
- Recommended in the same release train: D2 (one-line link fix), D3 (version
  sanitizing), D4 (idle-tick cancellation). D5 can be a backlog item.
- Re-run `ASSAY_E2E=1 pytest tests/test_e2e.py -q`, `scripts/smoke_scan.py` and
  the CDP UI pass after the fixes; the expected baselines are 40/40 smoke checks
  and no UI failures.
