# Assay v1.3.0 — Completion Verification

Date: 2026-12-08. Scope: light UI, filters/dashboard, false-positive quality,
infrastructure scanning, credentialed SSH, EOL/missing patches, risk/lifecycle,
schedules/deltas, reports, API docs/status, mobile.

## Automated tests

| Check | Command | Result |
|---|---|---|
| Unit/API/parser/report/VM suite | `.venv/bin/pytest -q` | **107 passed, 1 skipped** (real-scan test skipped by design) |
| Real end-to-end scan | `ASSAY_E2E=1 .venv/bin/pytest tests/test_e2e.py -q` | **1 passed** (~38 s) |
| HTTP smoke (real tools, reports, triage) | `.venv/bin/python scripts/smoke_scan.py --base-url http://127.0.0.1:8686` | **41/41 checks passed** |

The e2e and smoke tests cover the local vulnerable lab: nmap discovery, ffuf
content validation (`.git/config`, `backup.zip`), sqlmap confirmation of the
`id` parameter, finding PATCH lifecycle, HTML/CSV/PDF downloads, CSP-safe report
HTML, authorization rejection and project cascade cleanup.

## False-positive quality (uploaded report)

The uploaded report had **110 findings**. Manual verification (GET-only,
authorized) showed:

- `app.finstore.by` returns the same **200 / 165,823 B / SHA `d250acff…`** HTML
  shell for `/`, a random path, `.htaccess`, `/admin` and `/backup`.
- `finstore.by` returns **403** for `/`, `/admin`, `.git/config` and `.env`.

So **109 of 110** were not actionable: 106 ffuf soft-404/403/redirect
false positives + 3 whatweb technology-metadata entries. The remaining nikto
CORS header observation is informational (wildcard `*` with credentials is
invalid in browsers).

Actions:

1. Triaged the 106 ffuf + 3 whatweb rows as `false_positive` with audit notes
   (`docs/FALSE-POSITIVE-REVIEW.md`), leaving 1 open low/informational item.
2. Rewrote ffuf detection: 3-probe per-origin baseline (status/length/type/
   SHA-256/Location), `-ac` auto-calibration, HTML-for-non-HTML rejection,
   real content validation for sensitive files, confirmed-only findings,
   canonical origin dedupe and discovered-path context instead of findings.
3. Removed whatweb findings; nmap no longer emits non-standard-port info noise.
4. Re-ran ffuf against `https://app.finstore.by/` with the bundled wordlist:
   **0 findings** (baseline identical; 1 rejected soft-404; 9 paths in context).
5. Regression fixtures cover SPA soft-404, 403-everything, and genuine
   `.git/config` / `.env` / `backup.zip` files (must stay confirmed).

## Credentialed + infrastructure scan

Local authorized target: Alpine Linux 3.16 (EOL) with OpenSSH, plus the web lab.

- Credential stored through write-only API; Fernet-encrypted at rest
  (`data/.credential_key`, mode 0600); API returns `has_secret` only; no plaintext
  found in logs, reports or database.
- `ssh_inventory`: **authenticated = true**, 62 installed packages, 40 OSV
  queries, read-only commands only, 100% credential coverage on the scan.
- Missing patches (confirmed): `musl 1.2.3-r3 → ALPINE-CVE-2025-26519`
  (fixed `1.2.3-r4`), `busybox 1.35.0-r17 → ALPINE-CVE-2023-42366`
  (fixed `1.35.0-r18`).
- EOL (confirmed): Alpine 3.16 (end of support 2024-05-23).
- nmap `vulners`: 50 CVE findings (likely), Apache 2.4.49/OpenSSH 9.0;
  KEV/EPSS enrichment applied (e.g. CVE-2023-38408 EPSS ~79.7%, risk 100).
- Assets: one de-duplicated host with OS, 3 services, findings, owner
  (`Platform Team`), criticality `high`, exposure `internal`.
- Scan stats: 55 findings, 5 confirmed, 50 likely, 1 EOL, 3 patchable,
  authenticated true.

## Schedules and delta

- Created a recurring 24 h schedule through the API; `run-now` created a scan and
  updated `last_run_at` / `next_run_at` / `last_scan_id`.
- Delta correctness: a scheduled run without a credential marked the three
  credential-only findings **untested**, not resolved. After attaching the
  credential to the schedule, coverage is 100% for the next run.
- Delta fields appear on scan detail and in the API:
  `{new, recurring, resolved, untested}`.

## Reports

- HTML (`~375 KB`), CSV (`~53 KB`, 34 columns incl. confidence/status/owner/due/
  KEV/EPSS/risk/fixed/eol/patch), PDF (`~3.6 MB`, 44 pages for 55 infra findings).
- Sections: confidence model, exec summary, scope/methodology with credentialed
  coverage and limitations, asset inventory, missing patches & EOL, findings
  overview/detail, false-positive triage appendix, tool coverage, glossary.
- False positives are excluded from counts and detailed findings; informational
  items are in the observations appendix.
- Corrected report for the uploaded scan: 1 open low finding, 109 FP triaged,
  available under `data/reports/scn_e565d849a82212ee/`.

## UI / API / mobile

Audited with headless Chrome via CDP at 1600×1050 and 390×844:

- Routes: dashboard, findings, scans, projects, project detail + credentials,
  assets + asset detail, topology, schedules, reports, settings, status, API reference,
  wizard steps 1–3, scan detail.
- Network topology: project/scan graph with OS/severity/KEV/EOL badges,
  Mermaid copy/download and node links to the asset inventory.
- Logo, animated light shell, sidebar footer (executor/API/links), global search quick-actions, unified filters, live scan progress.
- **Zero uncaught JS errors**, no offline banner, no horizontal overflow at
  390 px. Screenshots in `docs/screenshots/` (`dashboard`, `findings`, `assets`,
  `schedules`, `scan-detail`, `wizard*`, `status`, `mobile-*`, …).
- Light theme with filters (project, severity, status, tool, confidence, KEV, EOL,
  owner, date), URL-persisted filter state, CSV export, lifecycle triage,
  credential and schedule modals, asset ownership editing.
- API: OpenAPI 1.3.0 at `/api/docs`; `GET /api/status` shows DB/executor/tools,
  scheduler, KEV/EPSS feeds and disk; `#/status` and `#/api` render it.
- Mobile: bottom navigation, drawer, stacked cards, filter sheets, touch targets.

## Known limitations (documented, not hidden)

- No built-in authentication/RBAC/tenant enforcement; deploy loopback-only or
  behind an authenticating proxy. `tenant_id` is reserved but not enforced.
- Windows credentialed scanning (WinRM) is roadmap; Windows coverage is
  uncredentialed nmap SMB/NSE + EOL version matching.
- Arbitrary scope exclusion lists are roadmap; target allowlists, host caps,
  rate limits and authorization records are enforced.
- Outbound feeds (CISA KEV, OSV, EPSS) must be disabled for air-gapped hosting;
  no telemetry is sent. Saudi-region hosting/licensing is deployment/commercial.
- PDF rendering requires Chrome/WeasyPrint. The 55-finding infrastructure report
  is 44 pages (10 detailed + compact register) because each CVE is detailed; HTML/CSV are more compact.

See [`REQUIREMENTS-COVERAGE.md`](REQUIREMENTS-COVERAGE.md) for the R01–R18 matrix.
