# Aegis — Build Contract (v1)

Aegis is a self-hosted, automated vulnerability assessment platform. Python 3.11 +
FastAPI + SQLite backend, vanilla-JS SPA frontend, tool execution on host or inside a
Kali Docker container. All scanning must be authorized and scoped.

## Layout (ownership — do not edit files outside your assignment)

```
aegis/
  app/
    config.py            [LEAD]
    db.py                [LEAD]
    models.py            [LEAD]
    main.py              [LEAD]  FastAPI wiring, static, startup
    api/
      __init__.py        [LEAD]
      projects.py        [LEAD]
      targets.py         [LEAD]
      scans.py           [LEAD]
      findings.py        [LEAD]
      reports.py         [LEAD]
      system.py          [LEAD]
    core/
      targets.py         [LEAD]  parse/expand/validate target specs
      executor.py        [LEAD]  host / docker command execution
      pipeline.py        [LEAD]  PTES orchestration, worker
      scanning.py        [LEAD]  scan lifecycle service
      tools/             [AGENT-TOOLS]
        __init__.py, base.py, registry.py, nmap.py, nuclei.py, searchsploit.py,
        zap.py, ffuf.py, sqlmap.py, hydra.py, subfinder.py, whatweb.py, nikto.py
      reports.py         [AGENT-REPORTS]
    templates/
      report.html        [AGENT-REPORTS]
      report_print.css   [AGENT-REPORTS]
    static/              [AGENT-FRONTEND]
      index.html, css/app.css, js/*.js, img/*
  tests/                 [AGENT-QA] + lead integration tests
  scripts/               [AGENT-QA]
  data/                  runtime (sqlite db, scan artifacts, reports)
```

## Product requirements

- Projects (CRUD), each with targets. Target kinds: `domain` (FQDN), `ip`, `cidr`,
  `range`, `url`. Bulk add (newline/comma separated), validation preview.
- Scans per project: select targets, choose profile (`quick|standard|deep|custom`),
  toggle every tool individually, set options (ports, rate, timeout, wordlist, max
  hosts), confirm authorization. A scan runs the PTES pipeline:
  pre-engagement → reconnaissance/discovery → enumeration → vulnerability analysis →
  verification/exploitation → reporting.
- Findings normalized across tools with severity, CVSS, CVE/CWE/OWASP, evidence,
  remediation, dedupe fingerprint. Status lifecycle (open/confirmed/false_positive/accepted).
- Reports: professional HTML, CSV, PDF (print-ready), downloadable per scan.
- Dashboard with aggregate stats, recent scans, severity distribution, tool health.
- Professional dark UI, responsive, no external network dependencies (no CDNs).
- Every scan requires `authorization.confirmed = true`; the note is stored in audit.

## Database schema (SQLite, WAL) — authoritative

```sql
projects(id TEXT PK, name TEXT, client TEXT, description TEXT, status TEXT DEFAULT 'active',
         tags TEXT DEFAULT '[]', created_at TEXT, updated_at TEXT)
targets(id TEXT PK, project_id TEXT, kind TEXT, value TEXT, label TEXT, tags TEXT DEFAULT '[]',
        created_at TEXT, UNIQUE(project_id, value))
scans(id TEXT PK, project_id TEXT, name TEXT, profile TEXT, status TEXT, progress INTEGER DEFAULT 0,
      enabled_tools TEXT, options TEXT, stats TEXT, error TEXT, authorization_note TEXT,
      created_at TEXT, started_at TEXT, finished_at TEXT)
scan_targets(scan_id TEXT, target_id TEXT, PRIMARY KEY(scan_id,target_id))
scan_steps(id TEXT PK, scan_id TEXT, key TEXT, name TEXT, phase TEXT, tool TEXT, status TEXT,
           started_at TEXT, finished_at TEXT, exit_code INTEGER, command TEXT, output_file TEXT,
           summary TEXT, findings_count INTEGER DEFAULT 0, error TEXT, ord INTEGER)
findings(id TEXT PK, scan_id TEXT, project_id TEXT, target TEXT, host TEXT, port INTEGER,
         service TEXT, tool TEXT, phase TEXT, template_id TEXT, name TEXT, severity TEXT,
         cvss REAL, cve TEXT, cwe TEXT, owasp TEXT, description TEXT, evidence TEXT,
         remediation TEXT, refs TEXT DEFAULT '[]', status TEXT DEFAULT 'open',
         fingerprint TEXT, created_at TEXT)
reports(id TEXT PK, scan_id TEXT, format TEXT, path TEXT, size INTEGER, created_at TEXT)
audit(id TEXT PK, ts TEXT, actor TEXT, action TEXT, detail TEXT, scan_id TEXT, project_id TEXT)
settings(key TEXT PK, value TEXT)
```

Severity ordering: critical=5, high=4, medium=3, low=2, info=1.

## REST API (all JSON; prefix `/api`)

```
GET    /api/health                          -> {status,version,time}
GET    /api/system/status                   -> {version,executor:{mode,docker,container},
                                                tools:[{name,label,phase,description,binary,
                                                available,version,intrusive}],
                                                active_scans,queued_scans,counts:{...}}
GET    /api/dashboard                       -> {projects,scans,targets,findings,
                                                severity:{critical,high,medium,low,info},
                                                recent_scans:[scan], recent_findings:[finding],
                                                top_tools:[{tool,count}]}
GET    /api/projects?q=                     -> {items:[project_with_counts]}
POST   /api/projects                        body {name,client?,description?,tags?[]}
GET    /api/projects/{id}                   -> project + targets[] + recent_scans[]
PATCH  /api/projects/{id}                   body {name?,client?,description?,status?,tags?}
DELETE /api/projects/{id}                   -> {ok:true} (cascades)
GET    /api/projects/{id}/targets           -> {items:[target]}
POST   /api/projects/{id}/targets           body {kind?,value?,values?[],label?,tags?[]}
DELETE /api/targets/{id}                    -> {ok:true}
POST   /api/projects/{id}/targets/validate  body {values:[str]} -> {items:[{input,kind,valid,
                                                error?,hosts_count,preview:[str]}]}
GET    /api/scans?project_id=&status=&limit= -> {items:[scan_summary]}
POST   /api/scans                           body {project_id,name?,profile,target_ids[],
                                                tools[]? ,options{},authorization:{confirmed,note}}
GET    /api/scans/{id}                      -> scan + steps[] + counts{severity}
GET    /api/scans/{id}/steps                -> {items:[step]}
GET    /api/scans/{id}/findings?severity=&tool=&q=&status= -> {items:[finding]}
GET    /api/scans/{id}/log/{step_id}        -> {content:[lines], truncated}
POST   /api/scans/{id}/cancel               -> {ok:true}
DELETE /api/scans/{id}                      -> {ok:true}
GET    /api/findings?project_id=&scan_id=&severity=&status=&q=&limit= -> {items, total}
PATCH  /api/findings/{id}                   body {status?,notes?}  (notes appended to description? use evidence? -> store in evidence tail)
GET    /api/scans/{id}/reports              -> {items:[report]}
POST   /api/scans/{id}/reports              body {format:"html"|"csv"|"pdf"} -> {report}
GET    /api/reports/{id}/download           -> file response
GET    /api/scans/{id}/progress             -> {status,progress,steps:[{key,status,tool}],counts}
GET    /api/audit?limit=                    -> {items:[audit]}
```

Error format everywhere: HTTP status + `{"detail": "message"}`.

## Tool adapter interface — authoritative (`app/core/tools/base.py`)

Each adapter subclasses `BaseTool`, sets class attrs, implements `run(ctx) -> ToolOutcome`.
Pipeline passes a `ToolContext` and a shared dict. Adapters MUST:

- Never raise out of `run`; catch exceptions and return `ToolOutcome(ok=False, error=...)`.
- Write raw artifacts into `ctx.workdir` when useful; list them in `outcome.artifacts`.
- Emit at most ~5000 chars per log line batch via `ctx.log(line)`; redact nothing needed.
- Use `ctx.executor` for ALL external commands. `ctx.executor` handles docker vs host,
  writes/reads remote files, maps localhost → host.docker.internal as needed.
- Use `ctx.opt(name, default)` for options; never mutate ctx.options.
- Respect `ctx.cancel()` between targets and in output callbacks.
- Findings dict exactly as in `app/core/tools/base.py` docstring; severity lowercase.
- Be time-bounded: per-target timeout defaults from `ctx.opt("timeout_<tool>")` or class default,
  overall budget from `ctx.opt("tool_timeout")` (default 900s).

Registry: `app/core/tools/registry.py` exposes
`get_tool(name)`, `all_tools()`, `tool_catalog(executor_manager)` (includes availability).
`app/core/tools/__init__.py` imports every adapter so registration is side-effect free.

## Pipeline phases / default tool order

| phase | tools |
|---|---|
| discovery | nmap, subfinder |
| enumeration | whatweb, ffuf |
| vulnerability-analysis | nuclei, nikto, searchsploit, zap |
| verification-exploitation | sqlmap, hydra |
| reporting | (internal report generation) |

Profiles: quick = nmap, whatweb, nuclei; standard = nmap, subfinder, whatweb, ffuf,
nuclei, nikto, searchsploit, zap, sqlmap; deep = all incl. hydra. `custom` = tools list.
Hydra and sqlmap are intrusive; UI must show a warning.

## Shared context keys (set by tools for later tools)

- `ctx.shared["urls"]`: list[str] live web URLs discovered
- `ctx.shared["services"]`: list[{host,port,service,product,version}]
- `ctx.shared["technologies"]`: list[str]

Nmap fills services + urls; whatweb fills technologies; ffuf appends urls (and discovered
paths); nuclei appends urls it confirmed. sqlmap consumes `urls` with query strings /
forms-ish paths, hydra consumes services with ssh/ftp/telnet/rdp/mysql/http.

## Frontend

Static SPA at `/` with hash routes:
`#/dashboard`, `#/projects`, `#/projects/{id}`, `#/scans`, `#/scans/{id}`,
`#/scans/new`, `#/findings`, `#/reports`, `#/settings`.
Use only the REST API above. Poll `/api/scans/{id}/progress` (2s) on scan detail.
Design: dark navy (#0a0f1a bg, #111a2b panels), accent cyan (#22d3ee) + violet (#7c5cff),
severity colors critical #ff4d6d, high #ff8a4c, medium #ffd166, low #4cc9f0, info #8b9bb4.
Inter/system font stack, inline SVG icons, responsive sidebar, no CDN. Must include:
project create modal, target bulk-add textarea with live validation preview, scan wizard
(profile cards, per-tool toggles grouped by PTES phase, advanced options, authorization
checkbox), scan detail with live progress/steps/findings/log drawer, findings table with
filters, report download buttons, toasts, empty states, skeleton loaders. Professional,
dense, product-quality — not a bootstrap demo.

## Reports

`app/core/reports.py`: `generate_report(scan_id, fmt) -> dict` writes to
`data/reports/<scan_id>/aegis-<scan_id>-<ts>.<ext>`, inserts `reports` row, returns row.
HTML: standalone, print-optimized, cover page, exec summary, methodology, findings detail,
evidence appendix. CSV: one row per finding, stable columns. PDF: render HTML via headless
Chrome (`config.CHROME_PATH`), fallback to WeasyPrint if installed, else raise clear error.
No external assets; charts as inline SVG or CSS bars.

## Runtime

`run.sh` creates venv if needed, installs requirements, starts uvicorn on 127.0.0.1:8686.
The app must also start via `python -m app` or `uvicorn app.main:app`.
