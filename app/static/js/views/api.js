/* API reference — curated endpoint summary with copyable URLs and /api/docs link. */

import { api } from "../api.js";
import {
  esc, icon, fmtNumber, copyText, toast, skeletonPage, errorCard,
} from "../ui.js";

const GROUPS = [
  {
    id: "system", label: "System", icon: "activity",
    endpoints: [
      ["GET", "/api/mcp/reference", "MCP protocol, tool schemas and configured permissions. See MCP reference for examples."],
      ["GET", "/api/health", "Liveness probe; returns status, version and server time."],
      ["GET", "/api/status", "v3 runtime status: database, executor, tools, scheduler, feeds, disk."],
      ["GET", "/api/system/status", "Legacy system status and tool catalog (kept for compatibility)."],
      ["GET", "/api/dashboard", "Posture KPIs, severity/confidence/status mix, trends, top risks. Query: days, project_id."],
      ["GET", "/api/audit", "Newest audit records. Query: limit."],
      ["POST", "/api/intel/refresh", "Refresh CISA KEV and EPSS caches, then enrich stored findings."],
    ],
  },
  {
    id: "projects", label: "Projects & targets", icon: "folder",
    endpoints: [
      ["GET", "/api/projects", "List projects with target/scan/finding counts. Query: q, status, tag."],
      ["POST", "/api/projects", "Create a project: name, client, description, tags."],
      ["GET", "/api/projects/{project_id}", "Project detail with targets and recent scans."],
      ["PATCH", "/api/projects/{project_id}", "Update project metadata, status, owner, criticality, exposure."],
      ["DELETE", "/api/projects/{project_id}", "Delete a project and all dependent scans, findings and reports."],
      ["GET", "/api/projects/{project_id}/targets", "List authorized targets in scope."],
      ["POST", "/api/projects/{project_id}/targets", "Add domains, URLs, IPs or CIDR ranges; rejects invalid entries."],
      ["POST", "/api/projects/{project_id}/targets/validate", "Validate candidate target values without adding them."],
      ["DELETE", "/api/targets/{target_id}", "Remove a target from future scans."],
    ],
  },
  {
    id: "assets", label: "Assets", icon: "server",
    endpoints: [
      ["GET", "/api/assets", "Inventory with facets. Query: project_id, q, os_family, criticality, exposure, limit, offset."],
      ["GET", "/api/assets/{asset_id}", "Asset detail with services, CVEs, lifecycle and related findings."],
      ["GET", "/api/projects/{project_id}/monitoring/lifecycle", "Support dates, conflicts and unknown coverage by observation."],
      ["GET", "/api/projects/{project_id}/monitoring", "Inventory feed health and device presence."],
      ["POST", "/api/projects/{project_id}/monitoring/feeds", "Reconcile a passive inventory feed."],
      ["GET", "/api/projects/{project_id}/monitoring/events", "Review inventory alerts."],
      ["POST", "/api/projects/{project_id}/monitoring/events/{event_id}/acknowledge", "Acknowledge a change."],
      ["GET", "/api/projects/{project_id}/monitoring/policy", "Download the current project policy."],
      ["PUT", "/api/projects/{project_id}/monitoring/policy", "Replace lifecycle catalog and profiles."],
      ["POST", "/api/assets/{asset_id}/inventory/xccdf", "Import an XCCDF 1.2 result."],
      ["GET", "/api/projects/{project_id}/inventory", "Software freshness by asset and stale_days."],
      ["POST", "/api/assets/{asset_id}/inventory", "Import normalized Linux or Windows management evidence."],
      ["GET", "/api/assets/{asset_id}/inventory", "Software, changes, baseline and lifecycle by source."],
      ["GET", "/api/assets/{asset_id}/inventory/report", "Printable inventory review."],
      ["PATCH", "/api/assets/{asset_id}", "Update owner, criticality, exposure or tags."],
      ["GET", "/api/scans/{scan_id}/assets", "Assets observed by a single scan."],
    ],
  },
  {
    id: "scans", label: "Scans", icon: "target",
    endpoints: [
      ["GET", "/api/scans", "Filter by project_id, status, profile, q and dates. Use activity=true for daily outcomes and day=YYYY-MM-DD for UTC drill-down."],
      ["POST", "/api/scans", "Create an authorized scan: project_id, profile, target_ids, tools, options, authorization."],
      ["GET", "/api/scans/{scan_id}", "Scan detail with steps, targets, severity/confidence and delta counts."],
      ["DELETE", "/api/scans/{scan_id}", "Delete a scan, its steps, findings and reports."],
      ["POST", "/api/scans/{scan_id}/approve", "Approve a pending proposal using its displayed digest. Same-origin console session required."],
      ["POST", "/api/scans/{scan_id}/cancel", "Request cancellation of a queued or running scan."],
      ["GET", "/api/scans/{scan_id}/steps", "PTES execution steps with status, command, duration and summaries."],
      ["GET", "/api/scans/{scan_id}/findings", "Findings recorded by the scan. Query: severity, tool, status, q, limit."],
      ["GET", "/api/scans/{scan_id}/log/{step_id}", "Tail of a step's execution log."],
      ["GET", "/api/scans/{scan_id}/progress", "Lightweight progress payload for live polling."],
      ["GET", "/api/scans/{scan_id}/discovered", "Baseline-filtered content-discovery paths."],
      ["GET", "/api/scans/{scan_id}/delta", "New, recurring, resolved and untested findings versus the previous scan."],
      ["POST", "/api/scans/{scan_id}/enrich", "Re-run KEV/EPSS/risk enrichment for this scan."],
    ],
  },
  {
    id: "findings", label: "Findings", icon: "bug",
    endpoints: [
      ["GET", "/api/findings", "Search with q, quoted phrases or host: and port: fields. Filters include project_id, severity, status, tool, confidence, validation, patch_status, kev, eol, owner, min_cvss, min_epss, date_from and date_to."],
      ["GET", "/api/findings/export", "CSV export using the same filters; includes owner, KEV, EPSS and risk columns."],
      ["PATCH", "/api/findings/{finding_id}", "Triage: status (lifecycle), owner, due_date, confidence, note."],
    ],
  },
  {
    id: "credentials", label: "Credentials", icon: "lock",
    endpoints: [
      ["GET", "/api/projects/{project_id}/credentials", "Credential metadata only. Secrets are never returned, logged or reported."],
      ["POST", "/api/projects/{project_id}/credentials", "Add an SSH credential: name, username, auth_type, secret, target, port. Encrypted at rest."],
      ["DELETE", "/api/credentials/{credential_id}", "Delete a credential and audit the operation."],
    ],
  },
  {
    id: "schedules", label: "Schedules", icon: "calendar",
    endpoints: [
      ["GET", "/api/schedules", "List recurring assessments. Query: project_id."],
      ["POST", "/api/schedules", "Requires authorization.confirmed. Targets are fixed at approval time."],
      ["PATCH", "/api/schedules/{schedule_id}", "Update interval, profile, tools, options, targets or enabled state."],
      ["DELETE", "/api/schedules/{schedule_id}", "Delete a schedule; previous scans are kept."],
      ["POST", "/api/schedules/{schedule_id}/run", "Run a schedule immediately and return the created scan."],
    ],
  },
  {
    id: "reports", label: "Reports", icon: "report",
    endpoints: [
      ["GET", "/api/reports", "All generated reports. Query: project_id, format, q, limit, offset."],
      ["GET", "/api/scans/{scan_id}/reports", "Reports generated for one scan."],
      ["POST", "/api/scans/{scan_id}/reports", "Generate a report for a scan: format html, pdf or csv."],
      ["GET", "/api/reports/{report_id}/download", "Download a stored report artifact."],
    ],
  },
  {
    id: "settings", label: "Settings", icon: "settings",
    endpoints: [
      ["GET", "/api/settings", "Executor mode and Docker container name."],
      ["PATCH", "/api/settings", "Persist executor mode (auto, docker, host) or container name."],
    ],
  },
];

function endpointRow([method, path, desc], groupId) {
  const search = `${method} ${path} ${desc}`.toLowerCase();
  return `<div class="endpoint" data-endpoint data-search="${esc(search)}" data-group="${esc(groupId)}">
    <span class="method ${esc(method.toLowerCase())}">${esc(method)}</span>
    <div class="endpoint-main">
      <div class="endpoint-path">${esc(path)}</div>
      <div class="endpoint-desc">${esc(desc)}</div>
    </div>
    <button class="icon-btn sm copy-btn" type="button" data-copy-endpoint data-method="${esc(method)}" data-path="${esc(path)}" title="Copy endpoint" aria-label="Copy ${esc(method)} ${esc(path)}">${icon("copy")}</button>
    ${method === "GET" ? `<a class="icon-btn sm copy-btn" href="${esc(path)}" target="_blank" rel="noopener" title="Open in a new tab" aria-label="Open ${esc(path)}">${icon("external")}</a>` : ""}
  </div>`;
}

function renderGroup(group) {
  return `<section class="card api-group" id="api-${esc(group.id)}">
    <div class="card-head"><div><h2 class="card-title">${esc(group.label)}</h2><p class="card-sub">${fmtNumber(group.endpoints.length)} endpoints</p></div><span class="chip">${esc(group.id)}</span></div>
    <div>${group.endpoints.map((endpoint) => endpointRow(endpoint, group.id)).join("")}</div>
  </section>`;
}

export async function apiReferenceView(ctx) {
  const { outlet } = ctx;
  ctx.setTitle("API reference");
  ctx.setCrumb([{ label: "API reference" }]);
  outlet.innerHTML = skeletonPage({ kpis: 0, cards: 2, rows: 6 });

  let spec = null;
  try {
    spec = await api.openapi({ signal: ctx.signal });
  } catch (error) {
    if (error?.name === "AbortError") return;
  }
  if (ctx.signal.aborted) return;

  const paths = spec && spec.paths && typeof spec.paths === "object" ? Object.keys(spec.paths).length : 0;
  const version = spec?.info?.version || "";
  const total = GROUPS.reduce((sum, group) => sum + group.endpoints.length, 0);
  const origin = location.origin;

  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("book")}Developer reference</div>
      <h1 class="page-title">API reference</h1>
      <p class="page-sub">REST API for the Assay control plane. ${fmtNumber(total)} curated endpoints${paths ? ` · ${fmtNumber(paths)} OpenAPI paths` : ""}${version ? ` · spec v${esc(version)}` : ""}.</p>
    </div>
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="api-copy-base">${icon("copy")}Copy base URL</button>
      <a class="btn btn-ghost" href="/api/openapi.json" target="_blank" rel="noopener">${icon("fileText")}OpenAPI JSON</a>
      <a class="btn btn-primary" href="/api/docs" target="_blank" rel="noopener">${icon("external")}Open /api/docs</a>
    </div>
  </div>

  <section class="card mb-16">
    <div class="card-body api-base" style="display:flex;gap:16px;flex-wrap:wrap;align-items:center">
      <div style="min-width:0;flex:1">
        <p class="detail-label">Base URL</p>
        <div class="row wrap" style="gap:8px"><span class="mono strong" style="font-size:12.5px">${esc(origin)}/api</span><span class="chip">JSON</span><span class="chip">Instance key required</span></div>
        <p class="section-note mt-8">Send X-API-Key or a Bearer token. Browser sessions last up to eight hours. Only the health check is public. Use a dedicated HTTPS host for remote access. Interactive docs: <a href="/api/docs" target="_blank" rel="noopener">/api/docs</a>.</p>
      </div>
      <div class="row api-base-chips" style="gap:6px;flex-wrap:wrap">
        <span class="chip"><b style="color:var(--text)">${fmtNumber(total)}</b> endpoints</span>
        <span class="chip"><b style="color:var(--text)">${fmtNumber(GROUPS.length)}</b> groups</span>
        ${paths ? `<span class="chip"><b style="color:var(--text)">${fmtNumber(paths)}</b> spec paths</span>` : ""}
      </div>
    </div>
  </section>

  <div class="filters">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="api-q" type="search" placeholder="Filter endpoints…" aria-label="Filter endpoints" autocomplete="off">
    </div>
    <div class="spacer"></div>
    <span class="result-count" id="api-count">${fmtNumber(total)} endpoints</span>
  </div>

  <div class="api-layout">
    <nav class="api-nav card" aria-label="API sections" style="padding:8px">
      ${GROUPS.map((group) => `<a href="#/api" data-api-jump="api-${esc(group.id)}">${icon(group.icon)}${esc(group.label)}<span class="ml-auto tiny faint">${fmtNumber(group.endpoints.length)}</span></a>`).join("")}
    </nav>
    <div class="stack" id="api-groups">
      ${GROUPS.map(renderGroup).join("")}
      <div class="empty small" id="api-empty" hidden>${icon("search")}<p class="empty-title">No endpoints match</p><p class="empty-text">Try a method, path fragment or capability.</p></div>
    </div>
  </div>`;

  const groupsEl = outlet.querySelector("#api-groups");
  const countEl = outlet.querySelector("#api-count");
  const search = outlet.querySelector("#api-q");

  function filter() {
    const query = search.value.trim().toLowerCase();
    let shown = 0;
    outlet.querySelectorAll("[data-endpoint]").forEach((row) => {
      const match = !query || row.dataset.search.includes(query);
      row.hidden = !match;
      if (match) shown += 1;
    });
    outlet.querySelectorAll(".api-group").forEach((group) => {
      const rows = group.querySelectorAll("[data-endpoint]");
      const any = [...rows].some((row) => !row.hidden);
      group.hidden = !any;
    });
    outlet.querySelector("#api-empty").hidden = shown > 0;
    countEl.innerHTML = `<strong>${fmtNumber(shown)}</strong> endpoint${shown === 1 ? "" : "s"}`;
  }

  search.addEventListener("input", filter);
  search.addEventListener("keydown", (event) => {
    if (event.key === "Escape") { search.value = ""; filter(); }
  });

  groupsEl.addEventListener("click", (event) => {
    const button = event.target.closest("[data-copy-endpoint]");
    if (!button) return;
    const url = `${origin}${button.dataset.path}`;
    copyText(`${button.dataset.method} ${url}`);
  });

  outlet.querySelector("#api-copy-base").addEventListener("click", () => copyText(`${origin}/api`));
  outlet.querySelectorAll("[data-api-jump]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      const target = document.getElementById(link.dataset.apiJump);
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  // Highlight the section closest to the top of the viewport.
  const onScroll = () => {
    const sections = [...outlet.querySelectorAll(".api-group")].filter((el) => !el.hidden);
    let active = sections[0]?.id || "";
    for (const section of sections) {
      if (section.getBoundingClientRect().top <= 120) active = section.id;
    }
    outlet.querySelectorAll("[data-api-jump]").forEach((link) => {
      link.classList.toggle("active", link.dataset.apiJump === active);
    });
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  return () => window.removeEventListener("scroll", onScroll);
}
