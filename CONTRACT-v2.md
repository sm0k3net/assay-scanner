# Assay v2 Contract — Quality, Light UI, Filters, Dashboard

This supersedes v1 where it conflicts. Existing external API fields stay for
compatibility; new fields are additive.

## 1. Detection quality (owner: DETECTION agent)

The uploaded report proves the ffuf adapter produces soft-404 and 403 false positives
(see `docs/FALSE-POSITIVE-REVIEW.md`). Rules:

### ffuf
- Canonicalize and dedupe origins (`app/core/urlutils.py`); never fuzz the same
  origin twice (`:443` vs default).
- Baseline every origin with 3 random paths before fuzzing. Store status, length,
  content-type, body hash and redirect target.
- Filter hits matching baseline: same status + (same hash OR length within 1.5%
  with same content-type OR same redirect location). A 2xx HTML response equal to
  the site shell is a soft-404, never evidence.
- Add ffuf `-ac` (auto-calibration) as a second line of defence.
- Only 200/206 can become findings. 301/302/401/403/429/5xx are context counts,
  never "exposed" findings.
- Verify every sensitive candidate with a real GET (host-side httpx, verify=False,
  follow_redirects=False, UA from options) and validate content:
  `.git/config` → `[core]`/`repositoryformatversion`; `.env*` → ≥2 `KEY=value`
  lines; private key → `-----BEGIN`; archive → `PK`/gzip magic; SQL dump → SQL
  keywords; `.htaccess` → Apache directives; `.htpasswd` → `user:hash`;
  `phpinfo` → `phpinfo()`; `.DS_Store` → Bud1 magic; OpenAPI/JSON → parses and
  contains openapi/swagger; config files → non-HTML parseable/recognisable.
- If verification is impossible or content is not valid, emit **no finding**;
  record rejection reason in `summary["rejected_paths"]`.
- Findings from ffuf must set `confidence="confirmed"` only after content
  validation; skip `likely` for sensitive-file claims.
- No "Discoverable web paths" findings. Put `discovered_paths` (path, status,
  length, content-type, kind) into the step summary (max 250) for the UI.
- Evidence must not dump secret values: show validation marker, status, length,
  content-type and a redacted first line (e.g. `KEY=***`).
- New options: `ffuf_queue`? Keep: `autocalibrate` (true), `follow_redirects`
  (false), `extra_headers` (list), `exclude_status` ("403,404,429,500-599"),
  `wordlist`, `threads`, `rate`, `request_timeout`, `max_urls`, `timeout`.

### Other tools
- `whatweb`: never create a finding. Put technologies in
  `summary["technologies"]` and `ctx.shared["technologies"]`; confidence n/a.
- `nmap`: no informational "non-standard port" finding. Sensitive-service
  findings get `confidence="likely"`. Add optional `vulners` NSE script support
  (`scripts` option, default ""), parse CVE/CVSS from `<script id="vulners">`
  tables and emit findings with `confidence="likely"`, CVE and CVSS. Cap 50.
- `nuclei`: `confidence="confirmed"` for matched templates; `information`
  severity gets `confidence="informational"`. Add options `tags`, `exclude_tags`,
  `templates`, `severity`, `rate_limit`, `headers`. Keep info excluded by default.
- `nikto`: header-only observations (CORS wildcard, missing headers) →
  `severity="info"`/`low` + `confidence="informational"`; CVE/OSVDB items →
  `confidence="likely"`. Dedupe identical messages across URLs.
- `searchsploit`: `confidence="likely"` (correlation, not proof).
- `sqlmap`/`hydra`: `confidence="confirmed"` only on confirmed evidence.
- `zap`: alerts with concrete instances → `confidence="confirmed"`; informational
  alerts → `informational`.

### Tests
- Fixtures reproducing the uploaded case: SPA soft-404 (same 200 body for any
  path), 403-everything WAF, and a true `.git/config`/`.env`/`backup.zip`.
- Assert: soft-404 and 403 produce **zero** ffuf findings; true files produce
  high findings with `confidence="confirmed"`; `whatweb` produces no finding;
  canonical dedupe collapses `host` and `host:443`.

## 2. Data model (owner: BACKEND agent; confidence plumbing already added)

`findings.confidence TEXT DEFAULT 'likely'` in {`confirmed`,`likely`,`informational`}.
Migration is additive in `db._migrate`.

## 3. API v2 (owner: BACKEND agent)

Compatibility: keep existing fields. Add:

### GET /api/findings
Query: `project_id, scan_id, severity (csv), status, tool, confidence (csv),
q, date_from, date_to, sort (severity|cvss|created|name), order, limit (<=500),
offset`.
Response:
```json
{"items":[],"total":123,"limit":50,"offset":0,
 "facets":{"severity":{"critical":1,"high":2,"medium":3,"low":4,"info":5},
           "status":{"open":10,"confirmed":2,"false_positive":1,"accepted":0},
           "confidence":{"confirmed":2,"likely":8,"informational":3},
           "tool":{"ffuf":4,"nuclei":2},
           "project":{"prj_x":{"id":"prj_x","name":"Acme","count":7}}}}
```
Facets respect all other active filters. Sorting stable, parameterized.

### GET /api/findings/export
Same filters; returns `text/csv` with the report CSV columns (including confidence).

### GET /api/scans
Query: `project_id, status, profile, q, date_from, date_to, limit, offset`.
Response `{items, total, facets:{status:{},profile:{},project:{}}}`.

### GET /api/scans/{id}/discovered
Reads step summaries (`discovered_paths`) and returns
`{items:[{host,path,status,length,content_type,kind}], total}`.

### GET /api/dashboard
Query `days` (7|30|90|365, default 30), `project_id`.
Additive over current response:
```json
{"range_days":30,"project_id":null,
 "totals":{"findings":10,"open":8,"critical":1,"high":2,"medium":3,"low":2,"info":2,
           "projects":2,"targets":9,"scans":4,"confirmed":3,"likely":5,"informational":2},
 "deltas":{"findings_pct":-12.5,"scans_pct":0,"critical_pct":null},
 "severity":{},"confidence":{},"statuses":{},
 "trend":[{"date":"2026-12-01","critical":0,"high":1,"medium":2,"low":0,"info":1,"total":4}],
 "scan_trend":[{"date":"2026-12-01","completed":1,"failed":0,"total":1}],
 "top_assets":[{"host":"app.example.com","findings":7,"critical":1,"high":3,"risk_score":42}],
 "tool_activity":[{"tool":"ffuf","findings":2,"scans":3,"last_run":"..."}],
 "scan_status":{"completed":2,"running":1,"failed":0,"partial":0,"queued":0,"cancelled":0},
 "scan_profiles":[{"profile":"standard","count":2}],
 "active_scans":1,"tools_available":10,"version":"1.1.0"}
```
Trend covers every day in range with zeros. `risk_score = critical*10 + high*5 +
medium*2 + low*1` (informational 0), sorted desc, top 8. Deltas compare to the
preceding window of equal length; `null` when baseline is 0.

### GET /api/projects
Add `status`, `tag` filters; keep counts.

### GET /api/reports
Add `project_id`, `format`, `q`, `limit`, `offset`.

### PATCH /api/findings/{id}
Allow `confidence` (`confirmed|likely|informational`) in addition to status/note.
Audit it.

### Scan stats
Add `stats.confidence = {confirmed,likely,informational}` and
`stats.discovered_paths` count (sum of step summary lengths). Scan detail adds
`confidence` counts.

## 4. UI redesign — light professional (owner: UI agent)

Rewrite `app/static/**` only. Keep hash routes and all existing features.

Design system:
- Background `#f5f7fb`; surfaces `#ffffff`; surface-2 `#f8fafc`; border `#e5e9f0`;
  text `#0f172a`; muted `#64748b`; primary `#2563eb`; primary-soft `#eff6ff`;
  accent teal `#0d9488`.
- Severity: critical `#dc2626`, high `#ea580c`, medium `#d97706`, low `#0284c7`,
  info `#64748b`; soft backgrounds at 8–10% alpha. Confidence chips: confirmed
  green, likely amber, informational slate.
- Font stack Inter/system; 13px base; 12px table; cards 12px radius, 1px border,
  shadow `0 1px 2px rgba(15,23,42,.04)`; page max-width 1440px, 24px gutters.
- White sidebar 248px with grouped nav and active `#eff6ff`/primary pill; white
  64px topbar with breadcrumb, global search, primary "New scan".
- Generous whitespace, clear hierarchy, no gradients-on-text, no dark panels.
- Responsive: sidebar drawer < 900px, cards stack, tables scroll horizontally,
  filters wrap; 390px usable.

Pages:
- **Dashboard**: range + project filters; greeting/title; 4 KPI cards with
  period delta; severity donut + confidence/status bars; 30-day trend area/bar
  chart (inline SVG); scan activity; top vulnerable assets; tool activity;
  recent findings; recent scans; quick actions.
- **Findings**: filter bar (search, project, severity, status, tool, confidence,
  date preset), active-filter chips with clear-all, result count, sort control,
  table with severity/confidence/CVSS/CVE/asset/tool/status/age, row expand for
  evidence/remediation/refs, inline triage, CSV export button, load more.
- **Scans**: filters (search, project, status, profile, date), table/cards with
  progress, severity chips, actions; summary counters.
- **Scan detail**: header, tabs Overview / Findings / Steps / Reports; PTES
  timeline with step durations and logs drawer; confidence/severity stats;
  report generate/download; cancel/rescan; discovered paths panel.
- **Projects**: search/status filters, table with counts/severity/last scan;
  project view with targets, bulk validate, scans.
- **Wizard**: 3 steps, profile cards, per-tool toggles grouped by PTES phase with
  availability + intrusive warning, advanced options (ffuf verify/autocalibrate,
  nmap vulners, nuclei tags/exclude, sqlmap level/risk, hydra guards, custom
  headers, date?), authorization, review.
- **Reports**: filters (search/project/format), cards/table with format badges,
  size/date/download.
- **Settings**: executor, tool health table, versions sanitized, API docs link.

Keep XSS-safe escaping, no CDN, no build step, no external fonts.

## 5. Reports (owner: REPORTS agent)

- Add Confidence column/chip everywhere (summary table, detail, CSV column after
  severity).
- Executive summary: separate confirmed/likely/informational counts; narrative
  must not inflate totals.
- Keep light print theme; align accent with app (`#2563eb` primary, teal accent).
- Do not render "informational" findings as vulnerabilities in the key-findings
  table; list them in an appendix section.
- Ensure zero-finding reports look intentional.
