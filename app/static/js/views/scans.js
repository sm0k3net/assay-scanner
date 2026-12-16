import { activity } from "../activity.js";
import { preferences } from "../preferences.js";
/* Scans — list with filters and counters, plus scan detail with tabs, timeline, logs. */

import { api, reportDownloadUrl } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtBytes, fmtDate, fmtDateTime, fmtDuration, timeAgo, severityChip,
  confidenceChip, statusBadge, profileChip, severityMini, emptyState, errorCard, skeletonTable,
  skeletonPage, toast, confirmDialog, openModal, openDrawer, debounce, writeQuery, filterChip,
  progressBar, progressRow, initFilterSheet, copyText, SEVERITIES, CONFIDENCES, STATUS_LABEL, PROFILE_LABEL,
  pctOf, severityLegend, donut, kindBadge, truncate, safeUrl, riskPill, kevBadge, eolBadge,
} from "../ui.js";

const SCAN_STATUSES = ["pending_approval", "running", "completed", "partial", "failed", "queued", "cancelled"];
const PROFILE_OPTIONS = ["quick", "standard", "deep", "custom"];
const DATE_OPTIONS = [["", "Any time"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last 365 days"]];
const PHASE_LABEL = {
  "pre-engagement": "Pre-Engagement", discovery: "Discovery", enumeration: "Enumeration",
  "vulnerability-analysis": "Vulnerability Analysis", "verification-exploitation": "Exploits Suggesting",
  "post-exploitation": "Exploits Suggesting", reporting: "Reporting",
};

function dateFrom(days) {
  if (!days) return "";
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - (Number(days) - 1));
  return d.toISOString().slice(0, 10);
}

function scanFindings(counts) {
  const present = SEVERITIES.filter(key => Number(counts[key]) > 0);
  const total = present.reduce((sum, key) => sum + Number(counts[key]), 0);
  if (!total) return '<span class="muted">0 findings</span>';
  return `<div class="scan-breakdown">
    <strong>${fmtNumber(total)} ${total === 1 ? "finding" : "findings"}</strong>
    <div>${present.map(key => `<span><b>${fmtNumber(counts[key])}</b> ${key}</span>`).join("")}</div>
  </div>`;
}

function scanRow(scan) {
  const sev = scan.severity || {};
  const running = scan.status === "running";
  const profile = PROFILE_LABEL[scan.profile] || scan.profile || "—";
  return `<tr class="clickable" data-href="#/scans/${esc(scan.id)}">
    <td data-label="Scan">
      <div class="scan-title-cell">
        <span class="scan-glyph ${esc(scan.status || "")}">${icon(running ? "activity" : scan.status === "failed" ? "alert" : "shield")}</span>
        <div style="min-width:0">
          <div class="cell-main truncate" style="max-width:300px">${esc(scan.name)}</div>
          <div class="cell-sub mono">${esc(scan.id)}</div>
        </div>
      </div>
    </td>
    <td data-label="Project" class="truncate" style="max-width:170px">${esc(scan.project_name || "—")}</td>
    <td data-label="Profile">${profileChip(scan.profile)}</td>
    <td data-label="Status">
      ${scan.status === "pending_approval" ? `<a class="btn btn-ghost btn-sm" href="#/scans/${esc(scan.id)}">Review request</a>` : statusBadge(scan.status)}
      ${running ? `<div class="mt-4" style="min-width:110px">${progressRow(scan.progress, scan.status)}</div>` : ""}
    </td>
    <td data-label="Findings">${scanFindings(sev)}</td>
    <td data-label="Started" class="nowrap muted">${timeAgo(scan.started_at || scan.created_at)}</td>
    <td data-label="Duration" class="nowrap muted">${scan.finished_at ? fmtDuration(scan.started_at, scan.finished_at) : running ? "running" : "—"}</td>
    <td data-label="" class="stack-actions">
      <div class="row-actions">
        ${scan.status === "running" || scan.status === "queued"
          ? `<button class="btn btn-subtle btn-sm" type="button" data-cancel="${esc(scan.id)}">${icon("stop")}Cancel</button>`
          : ""}
        <a class="icon-btn sm" href="#/scans/${esc(scan.id)}" aria-label="Open ${esc(scan.name)}" title="Open scan">${icon("arrowRight")}</a>
      </div>
    </td>
  </tr>`;
}

/* ==================================================================== list */

export async function scansView(ctx) {
  const { outlet } = ctx;
  const state = {
    day: /^\d{4}-\d{2}-\d{2}$/.test(ctx.query.get("day")) ? ctx.query.get("day") : "",
    q: ctx.query.get("q") || "",
    project: ctx.query.get("project") || "",
    status: SCAN_STATUSES.includes(ctx.query.get("status")) ? ctx.query.get("status") : "",
    profile: PROFILE_OPTIONS.includes(ctx.query.get("profile")) ? ctx.query.get("profile") : "",
    date: DATE_OPTIONS.some(([v]) => v === ctx.query.get("date")) ? (ctx.query.get("date") || "") : "",
  };

  ctx.setTitle("Scans");
  ctx.setCrumb([{ label: "Scans" }]);

  let projects = [];
  let counts = {}, page = 0, offset = 0, total = 0, summary = {}, points = [];
  const interval = Number(preferences().refresh);
  try {
    const projectsData = await store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000);
    projects = projectsData?.items || [];
  } catch (error) {
    if (error?.name === "AbortError") return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Scans</h1></div></div>${errorCard(error.message, { title: "Scans could not load" })}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }

  outlet.innerHTML = `<div class="page-head">
    <div>
      <h1 class="page-title">Scans</h1>
      <p class="page-sub" id="scans-sub">Assessment runs across <strong>${fmtNumber(projects.length)}</strong> ${projects.length===1?"project":"projects"}.</p>
    </div>
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="scans-refresh">${icon("refresh")}Refresh</button>
      <a class="btn btn-primary" href="#/scans/new">${icon("plus")}New scan</a>
    </div>
  </div>

  <div class="scan-kpis" id="scan-kpis"></div>

  <div class="scan-activity" id="scan-activity"></div>

  <div class="scan-counters" id="scan-counters" role="group" aria-label="Filter by status"></div>

  <div class="filters">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="s-q" type="search" placeholder="Search scans or projects…" value="${esc(state.q)}" aria-label="Search scans" autocomplete="off">
    </div>
    <select class="select" id="s-project" aria-label="Project">
      <option value="">All projects</option>
      ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === state.project ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
    </select>
    <select class="select" id="s-status" aria-label="Status">
      <option value="">Any status</option>
      ${SCAN_STATUSES.map((s) => `<option value="${s}" ${s === state.status ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
    </select>
    <select class="select" id="s-profile" aria-label="Profile">
      <option value="">Any profile</option>
      ${PROFILE_OPTIONS.map((p) => `<option value="${p}" ${p === state.profile ? "selected" : ""}>${esc(PROFILE_LABEL[p] || p)}</option>`).join("")}
    </select>
    <select class="select" id="s-date" aria-label="Date range">
      ${DATE_OPTIONS.map(([value, label]) => `<option value="${value}" ${value === state.date ? "selected" : ""}>${esc(label)}</option>`).join("")}
    </select>
    <div class="spacer"></div>
    <button class="btn btn-subtle btn-sm" type="button" id="s-clear">Clear</button>
  </div>

  <div class="filters-meta">
    <div class="filter-chips" id="s-chips"></div>
    <span class="result-count" id="s-count"></span>
    <button class="btn btn-subtle btn-sm filter-toggle" type="button" data-filter-open aria-expanded="false" aria-label="Open scan filters"><span data-filter-label>Filters</span></button>
  </div>

  <div id="s-table">${skeletonTable(7)}</div>`;

  const tableEl = outlet.querySelector("#s-table");
  const countEl = outlet.querySelector("#s-count");
  const chipsEl = outlet.querySelector("#s-chips");
  const countersEl = outlet.querySelector("#scan-counters");
  const kpisEl = outlet.querySelector("#scan-kpis");
  const activityEl = outlet.querySelector("#scan-activity");
  const cleanupSheet = initFilterSheet(outlet);
  let controller = null;
  let timer = null;
  let rows = [];

  function projectName(id) {
    return projects.find((p) => p.id === id)?.name || id;
  }

  function renderKpis() {
    const number = key => !state.status || state.status===key ? counts[key] || 0 : 0;
    const running = number("running"), queued = number("queued"), completed = number("completed");
    const failed = number("failed")+number("partial");
    const findings = summary.findings || 0;
    const avg = Math.round(summary.duration || 0);
    const terminal = completed + failed + number("cancelled");
    const success = terminal ? Math.round(100 * completed/terminal)+"% of finished" : "no finished runs";
    const cards = [
      ["Total scans", fmtNumber(total), "matching filters", "activity", "#2563eb"],
      ["Active", fmtNumber(running + queued), `${running} running · ${queued} queued`, "radar", running ? "#2563eb" : "#0d9488"],
      ["Completed", fmtNumber(completed), success, "checkCircle", "#16a34a"],
      ["Needs attention", fmtNumber(failed + number("pending_approval")), `${failed} incomplete · ${number("pending_approval")} pending review`, "alert", failed ? "#d97706" : "#64748b"],
      ["Findings", fmtNumber(findings), "recorded by scans", "bug", "#7c3aed"],
      ["Average duration", avg ? (avg >= 60 ? `${Math.round(avg / 60)}m` : `${avg}s`) : "—", "completed scans", "clock", "#64748b"],
    ];
    kpisEl.innerHTML = cards.map(([label, value, sub, iconName, color]) => `
      <div class="scan-kpi">
        <span class="scan-kpi-icon" style="color:${color}">${icon(iconName)}</span>
        <div class="scan-kpi-value">${value}</div>
        <div class="scan-kpi-label">${esc(label)}</div>
        <div class="scan-kpi-sub">${esc(sub)}</div>
      </div>`).join("");
  }

  function renderActivity() {
    activity(activityEl,points,{
      days:Number(state.date)||30, page, selected:state.day,
      params:{project:state.project,profile:state.profile,q:state.q,date:state.date || "30",status:state.status},
      onPage:n=>{page=n;},
      onDay:day=>{state.day=day;persist();load();}
    });
  }

  function renderCounters() {
    const items = [["", "All scans", "#64748b"], ["pending_approval", "Awaiting approval", "#b45309"], ["running", "Running", "#2563eb"], ["completed", "Completed", "#16a34a"], ["partial", "Partial", "#d97706"], ["failed", "Failed", "#dc2626"], ["queued", "Queued", "#94a3b8"], ["cancelled","Cancelled","#94a3b8"]];
    countersEl.innerHTML = items.map(([value, label, color]) => `
      <button class="scan-counter ${state.status === value ? "active" : ""}" type="button" data-count-status="${value}" aria-pressed="${state.status === value}">
        ${value ? `<span class="dot" style="color:${color}"></span>` : ""}${esc(label)} <b>${fmtNumber(counts[value] || 0)}</b>
      </button>`).join("");
    countersEl.querySelectorAll("[data-count-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.status = btn.dataset.countStatus;
        outlet.querySelector("#s-status").value = state.status;
        persist();
        load();
      });
    });
  }

  function renderChips() {
    const chips = [];
    if (state.day) chips.push(filterChip("UTC day",state.day,"day"));
    if (state.q) chips.push(filterChip("Search", state.q, "q"));
    if (state.project) chips.push(filterChip("Project", projectName(state.project), "project"));
    if (state.status) chips.push(filterChip("Status", STATUS_LABEL[state.status] || state.status, "status"));
    if (state.profile) chips.push(filterChip("Profile", PROFILE_LABEL[state.profile] || state.profile, "profile"));
    if (state.date) chips.push(filterChip("Date", DATE_OPTIONS.find(([v]) => v === state.date)?.[1] || state.date, "date"));
    chipsEl.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="s-clear-inline">Clear all</button>`
      : `<span class="small muted">All scans</span>`;
    chipsEl.querySelector("#s-clear-inline")?.addEventListener("click", clear);
    chipsEl.querySelectorAll("[data-remove-filter]").forEach(btn=>btn.onclick=()=>{
      const key=btn.dataset.removeFilter;
      state[key]="";
      if(key==="date") page=0;
      const input=outlet.querySelector("#s-"+key);
      if(input) input.value="";
      persist();load();
    });
  }

  function persist() {
    offset=0;
    writeQuery({
      day: state.day || null,
      q: state.q.trim() || null,
      project: state.project || null,
      status: state.status || null,
      profile: state.profile || null,
      date: state.date || null,
    }, { replace: true });
  }

  function renderTable() {
    tableEl.innerHTML = `<div class="card">
      <div class="table-wrap">
        <table class="data table-stack">
          <thead><tr>
            <th>Scan</th><th style="width:170px">Project</th><th style="width:100px">Profile</th>
            <th style="width:150px">Status</th><th style="width:168px">Findings</th>
            <th style="width:110px">Started</th><th style="width:90px">Duration</th><th style="width:120px"></th>
          </tr></thead>
          <tbody>${rows.map(scanRow).join("")}</tbody>
        </table>
      </div>
      ${rows.length ? "" : emptyState({
        title: state.q || state.project || state.status || state.profile || state.date ? "No scans match these filters" : "No scans yet",
        text: state.q || state.project || state.status || state.profile || state.date
          ? "Remove a filter or start a new assessment."
          : "Configure an authorized assessment to get started.",
        iconName: "activity",
        actions: `<button class="btn btn-ghost btn-sm" type="button" data-clear-inline2>${icon("x")}Clear filters</button><a class="btn btn-primary btn-sm" href="#/scans/new">${icon("plus")}New scan</a>`,
      })}
      <div class="card-foot"><span class="muted small" id="s-foot">${total ? (offset+1)+"–"+(offset+rows.length)+" of "+total : "0 scans"} · ${interval ? "Updates every "+interval+"s" : "Manual refresh"}</span>
      <div class="row"><button class="btn btn-ghost btn-sm" data-s-prev ${offset?"":"disabled"}>Previous</button>
      <button class="btn btn-ghost btn-sm" data-s-next ${offset+rows.length>=total?"disabled":""}>Next</button></div></div>
    </div>`;
    tableEl.querySelector("[data-s-prev]").onclick=()=>{offset=Math.max(0,offset-50);load();};
    tableEl.querySelector("[data-s-next]").onclick=()=>{offset+=50;load();};
    tableEl.querySelectorAll("[data-href]").forEach((tr) => {
      tr.addEventListener("click", (event) => {
        if (event.target.closest("a, button")) return;
        ctx.navigate(tr.dataset.href.replace(/^#/, ""));
      });
    });
    tableEl.querySelectorAll("[data-cancel]").forEach((btn) => {
      btn.addEventListener("click", () => cancelScan(btn.dataset.cancel, btn));
    });
    tableEl.querySelector("[data-clear-inline2]")?.addEventListener("click", clear);
    countEl.innerHTML = `<strong>${fmtNumber(total)}</strong> scan${total === 1 ? "" : "s"}`;
  }

  async function load({ silent = false } = {}) {
    if (controller) controller.abort();
    controller = new AbortController();
    const current=controller;
    if (!silent) {
      tableEl.innerHTML = skeletonTable(7);
      countEl.textContent = "Loading scans…";
    }
    try {
      const response = await api.scans({
        project_id: state.project || undefined,
        status: state.status || undefined,
        profile: state.profile || undefined,
        q: state.q.trim() || undefined,
        date_from: dateFrom(state.date) || undefined,
        limit: 50, offset, activity: true, day:state.day,
      }, { signal: controller.signal });
      if (!tableEl.isConnected || ctx.signal.aborted || current!==controller) return;
      total=response.total;
      if(offset && offset>=total){offset=0;return load();}
      rows=response.items;
      counts=response.facets.status;
      counts[""]=Object.values(counts).reduce((a,b)=>a+b,0);
      points=response.activity;
      summary=response.summary;
      renderKpis();
      renderActivity();
      renderCounters();
      renderChips();
      renderTable();
      if (interval && !timer) timer=setInterval(()=>{
        if (!document.hidden && !ctx.signal.aborted && !outlet.querySelector("input:focus,select:focus,.sheet-open") &&
            !tableEl.contains(document.activeElement) && !activityEl.contains(document.activeElement) &&
            !countersEl.contains(document.activeElement)) load({silent:true});
      },interval*1000);
      return true;
    } catch (error) {
      if (error?.name === "AbortError") return;
      if (silent && rows.length) {
        countEl.textContent="Refresh failed · showing last results";
        return;
      }
      tableEl.innerHTML = errorCard(error.message, { title: "Scans could not load" });
      tableEl.querySelector("[data-retry]")?.addEventListener("click", () => load());
      countEl.textContent = "—";
    }
  }

  async function cancelScan(id, btn) {
    const scan = rows.find((s) => s.id === id);
    const ok = await confirmDialog({
      title: "Cancel scan?",
      message: `Stop “${scan?.name || id}”? The current step will be interrupted and the scan marked cancelled.`,
      confirmLabel: "Cancel scan",
      cancelLabel: "Keep running",
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      await api.cancelScan(id);
      toast("Cancellation requested", "success");
      store.invalidate("scans:all");
      await load({ silent: true });
    } catch (error) {
      if (btn) btn.disabled = false;
      toast(error.message, "error");
    }
  }

  function clear() {
    state.day=""; page=0; state.q = ""; state.project = ""; state.status = ""; state.profile = ""; state.date = "";
    outlet.querySelector("#s-q").value = "";
    outlet.querySelector("#s-project").value = "";
    outlet.querySelector("#s-status").value = "";
    outlet.querySelector("#s-profile").value = "";
    outlet.querySelector("#s-date").value = "";
    persist();
    load();
  }

  const onSearch = debounce(() => {
    state.q = outlet.querySelector("#s-q").value;
    persist();
    load();
  }, 300);
  outlet.querySelector("#s-q").addEventListener("input", onSearch);
  outlet.querySelector("#s-project").addEventListener("change", (e) => { state.project = e.target.value; persist(); load(); });
  outlet.querySelector("#s-status").addEventListener("change", (e) => { state.status = e.target.value; persist(); load(); });
  outlet.querySelector("#s-profile").addEventListener("change", (e) => { state.profile = e.target.value; persist(); load(); });
  outlet.querySelector("#s-date").addEventListener("change", (e) => { state.date = e.target.value; state.day=""; page=0; persist(); load(); });
  outlet.querySelector("#s-clear").addEventListener("click", clear);
  outlet.querySelector("#scans-refresh").addEventListener("click", async () => {
    store.invalidate("scans:all");
    if (await load())     toast("Scans refreshed", "success", { timeout: 1600 });
  });

  await load();

  return () => {
    if (controller) controller.abort();
    if (timer) clearInterval(timer);
    onSearch.cancel();
    cleanupSheet();
  };
}

/* ================================================================== detail */

function confidenceCounts(findings) {
  const out = { confirmed: 0, likely: 0, informational: 0 };
  for (const f of findings) {
    const key = CONFIDENCES.includes(f.confidence) ? f.confidence : "likely";
    out[key] += 1;
  }
  return out;
}

function severityCounts(findings) {
  const out = {};
  for (const sev of SEVERITIES) out[sev] = 0;
  for (const f of findings) if (out[f.severity] !== undefined) out[f.severity] += 1;
  return out;
}

function statusIcon(status) {
  if (status === "completed") return "check";
  if (status === "running") return "activity";
  if (status === "failed") return "alert";
  if (status === "skipped") return "chevronRight";
  return "clock";
}

function stepRows(steps) {
  return steps.map((step) => {
    const duration = step.started_at && step.finished_at ? fmtDuration(step.started_at, step.finished_at) : step.started_at ? "running" : "—";
    return `<div class="tl-item">
      <span class="tl-dot ${esc(step.status)}">${icon(statusIcon(step.status))}</span>
      <div class="tl-body">
        <div class="tl-title">${esc(PHASE_LABEL[step.phase] || step.phase || step.name || step.key)} ${step.status !== "completed" ? statusBadge(step.status) : ""}</div>
        <div class="tl-meta">
          <span>${esc(step.tool || "")}</span>
          <span>·</span>
          <span>${esc(duration)}</span>
          ${step.summary?.discovered_hosts ? `<span>·</span><span>${fmtNumber(step.summary.discovered_hosts)} live host${step.summary.discovered_hosts === 1 ? "" : "s"}</span>` : ""}
          ${step.summary?.open_ports ? `<span>·</span><span>${fmtNumber(step.summary.open_ports)} open port${step.summary.open_ports === 1 ? "" : "s"}</span>` : ""}
          ${step.findings_count ? `<span>·</span><span>${fmtNumber(step.findings_count)} finding${step.findings_count === 1 ? "" : "s"}</span>` : ""}
          ${step.started_at ? `<span> · ${fmtDateTime(step.started_at)}</span>` : ""}
          ${step.error || step.summary?.note ? `<span class="step-note">${esc(step.error || step.summary.note)}</span>` : ""}
        </div>
      </div>
      <div class="tl-right">
        ${step.status !== "pending" ? `<button class="btn btn-subtle btn-sm step-log-btn" type="button" data-log="${esc(step.id)}">${icon("terminal")}Logs</button>` : ""}
      </div>
    </div>`;
  }).join("");
}

function findingsTab(findings) {
  if (!findings.length) {
    return emptyState({ title: "No findings for this scan", text: "This run completed without recording vulnerabilities, or findings were filtered by detection quality rules.", iconName: "shield" });
  }
  return `<div class="card"><div class="table-wrap"><table class="data table-stack">
    <thead><tr><th style="width:88px">Severity</th><th style="width:112px">Confidence</th><th>Finding</th><th style="width:150px">Asset</th><th style="width:58px">CVSS</th><th style="width:82px">Tool</th><th style="width:120px">Status</th><th style="width:78px">Age</th></tr></thead>
    <tbody>${findings.map((f) => `<tr class="clickable" data-finding="${esc(f.id)}">
      <td data-label="Severity">${severityChip(f.severity)}</td>
      <td data-label="Confidence">${confidenceChip(f.confidence, f.confidence_score)}</td>
      <td data-label="Finding"><div class="cell-main truncate" style="max-width:340px">${esc(f.name)}</div><div class="cell-sub">${f.cve ? `<span class="mono">${esc(f.cve)}</span>` : ""}${f.kev ? ` ${kevBadge(true)}` : ""}${f.eol ? ` ${eolBadge(true)}` : ""}</div></td>
      <td data-label="Asset" class="mono truncate" style="max-width:150px">${esc(f.host || "—")}</td>
      <td data-label="CVSS" class="num">${f.cvss ? Number(f.cvss).toFixed(1) : "—"}</td>
      <td data-label="Tool"><span class="chip chip-mono">${esc(f.tool || "—")}</span></td>
      <td data-label="Status">${statusBadge(f.status)}</td>
      <td data-label="Age" class="muted">${timeAgo(f.created_at)}</td>
    </tr>`).join("")}</tbody>
  </table></div></div>`;
}

function discoveredTable(paths) {
  if (!paths.length) {
    return emptyState({ title: "No discovered paths", text: "Content discovery results will appear here after an ffuf phase.", iconName: "search" });
  }
  return `<div class="table-wrap discovered-table"><table class="data">
    <thead><tr><th style="width:190px">Host</th><th>Path</th><th style="width:74px">Status</th><th style="width:86px">Length</th><th style="width:120px">Content type</th><th style="width:100px">Kind</th></tr></thead>
    <tbody>${paths.map((p) => `<tr>
      <td class="mono truncate" style="max-width:190px">${esc(p.host || "—")}</td>
      <td><span class="mono">${esc(p.path || "")}</span></td>
      <td><span class="chip chip-mono">${fmtNumber(p.status)}</span></td>
      <td class="muted num">${fmtNumber(p.length)}</td>
      <td class="muted truncate" style="max-width:120px">${esc(p.content_type || "—")}</td>
      <td>${kindBadge(p.kind || "path")}</td>
    </tr>`).join("")}</tbody>
  </table></div>`;
}

function reportsTab(reports) {
  if (!reports.length) {
    return `<div class="card"><div class="card-body">${emptyState({
      title: "No reports generated",
      text: "Generate an HTML, PDF or CSV report from this scan's findings and evidence.",
      iconName: "report",
      actions: `<button class="btn btn-primary btn-sm" type="button" data-generate>${icon("plus")}Generate report</button>`,
    })}</div></div>`;
  }
  return `<div class="card"><div class="mini-list">${reports.map((report) => `
    <div class="mini-item" style="align-items:center">
      <span class="report-icon">${icon("fileText")}</span>
      <div class="mini-main">
        <div class="mini-title row" style="gap:6px"><span class="format-badge format-${esc(report.format)}">${esc(report.format)}</span>${esc(report.scan_name || "")}</div>
        <div class="mini-sub">${fmtBytes(report.size)} · generated ${fmtDateTime(report.created_at)}</div>
      </div>
      <div class="mini-meta">
        <a class="btn btn-ghost btn-sm" href="${esc(reportDownloadUrl(report))}" download>${icon("download")}Download</a>
      </div>
    </div>`).join("")}</div></div>`;
}

export async function scanView(ctx) {
  const { outlet, params } = ctx;
  const scanId = params.id;
  let scan = null;
  let steps = [];
  let findings = [];
  let reports = [];
  let discovered = null;
  let assets = [];
  let delta = null;
  let assetsError = "";
  let activeTab = ["overview", "findings", "steps", "assets", "reports"].includes(ctx.query.get("tab")) ? ctx.query.get("tab") : "overview";
  let pollTimer = null;

  ctx.setTitle("Scan");
  ctx.setCrumb([{ label: "Scans", href: "#/scans" }, { label: "Scan detail" }]);
  outlet.innerHTML = skeletonPage({ kpis: 5, cards: 2, rows: 4 });

  try {
    const [scanData, stepsData, findingsData, reportsData, discoveredData, assetsData, deltaData] = await Promise.all([
      api.scan(scanId, { signal: ctx.signal }),
      api.scanSteps(scanId, { signal: ctx.signal }).catch(() => ({ items: [] })),
      api.scanFindings(scanId, { limit: 500 }, { signal: ctx.signal }).catch(() => ({ items: [] })),
      api.scanReports(scanId, { signal: ctx.signal }).catch(() => ({ items: [] })),
      api.scanDiscovered(scanId, { signal: ctx.signal }).catch(() => null),
      api.scanAssets(scanId, { signal: ctx.signal }).catch((error) => ({ items: [], _error: error })),
      api.scanDelta(scanId, { signal: ctx.signal }).catch(() => null),
    ]);
    scan = scanData;
    steps = stepsData?.items || [];
    findings = (findingsData?.items || []).map((finding) => ({
      ...finding,
      project_name: finding.project_name || scanData?.project_name || "",
      scan_name: finding.scan_name || scanData?.name || "",
    }));
    reports = reportsData?.items || [];
    discovered = discoveredData;
    assets = assetsData?.items || [];
    if (assetsData?._error?.status && ![404, 405].includes(assetsData._error.status)) assetsError = assetsData._error.message;
    delta = deltaData;
  } catch (error) {
    if (error?.name === "AbortError") return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Scan</h1></div><a class="btn btn-ghost" href="#/scans">${icon("arrowLeft")}All scans</a></div>${errorCard(error.message, { title: "Scan could not load" })}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  if (ctx.signal.aborted) return;

  if (scan.status === "pending_approval") return reviewProposal(ctx, scan);
  const sev = findings.length ? severityCounts(findings) : (scan.severity || {});
  const conf = scan.stats?.confidence || confidenceCounts(findings);
  const paths = discovered?.items || steps.flatMap((step) => step.summary?.discovered_paths || []);
  const critHigh = Number(sev.critical || 0) + Number(sev.high || 0);
  const totalFindings = findings.length || Number(scan.finding_count || 0);
  const running = scan.status === "running" || scan.status === "queued";
  const deltaCounts = {
    new: Number(delta?.counts?.new ?? delta?.new?.length ?? 0),
    recurring: Number(delta?.counts?.recurring ?? delta?.recurring?.length ?? 0),
    resolved: Number(delta?.counts?.resolved ?? delta?.resolved?.length ?? 0),
    untested: Number(delta?.counts?.untested ?? delta?.untested?.length ?? 0),
  };
  const hasDelta = Boolean(delta);
  const assetCount = assets.length || Number(scan.asset_count || 0);
  const credentialId = String(scan.options?.credential_id || scan.credential_id || "");
  const coverage = scan.credential_coverage || scan.stats?.credential_coverage || {};
  const coverageAuthenticated = coverage.authenticated ?? scan.stats?.authenticated_hosts
    ?? (scan.stats?.authenticated ? 1 : null);
  const coverageTotal = coverage.total ?? assetCount;
  const authenticated = Boolean(coverage.authenticated || scan.stats?.authenticated || credentialId);
  const patchFindings = findings.filter((f) => f.fixed_version || f.patch_status === "unpatched" || /missing patch/i.test(String(f.name || "")));
  const eolFindings = findings.filter((f) => Number(f.eol) === 1 || /end-of-life|end of life/i.test(String(f.name || "")));
  const tabs = [
    ["overview", "Overview", null],
    ["findings", "Findings", fmtNumber(totalFindings)],
    ["steps", "Steps", fmtNumber(steps.length)],
    ["assets", "Assets", fmtNumber(assetCount)],
    ["reports", "Reports", fmtNumber(reports.length)],
  ];

  ctx.setTitle(scan.name || "Scan");
  ctx.setCrumb([{ label: "Scans", href: "#/scans" }, { label: scan.name || "Scan" }]);
  document.title = `${scan.name || "Scan"} · Assay`;

  outlet.innerHTML = `<div class="page-head">
    <div class="page-head-main">
      <h1 class="page-title">${esc(scan.name || "Scan")} <span id="scan-status" role="status">${statusBadge(scan.status)}</span></h1>
      <p class="page-sub">${esc(scan.project_name || "—")} · ${esc(scan.profile || "custom")} profile · started ${scan.started_at ? fmtDateTime(scan.started_at) : "pending"}${scan.authorization_note ? ` · ${esc(truncate(scan.authorization_note, 58))}` : ""}</p>
      <div class="row wrap mt-8" style="gap:5px">
        ${SEVERITIES.map((severity) => Number(sev[severity] || 0) ? severityChip(severity) : "").join("")}
        <span class="chip"><b style="color:var(--text)">${conf.confirmed ? pctOf(conf.confirmed, totalFindings || 1) : 0}%</b>&nbsp;confirmed</span>
        <span class="chip">${fmtNumber(assetCount)} assets</span>
        ${hasDelta ? `<span class="chip" style="color:var(--primary)">${fmtNumber(deltaCounts.new)} new</span>` : ""}
      </div>
    </div>
    <div class="page-actions">
      ${running ? `<button class="btn btn-danger-soft" type="button" id="scan-cancel">${icon("stop")}Cancel scan</button>` : ""}
      <a class="btn btn-ghost" href="#/topology?scan=${esc(scan.id)}">${icon("network")}Topology</a>
      <a class="btn btn-ghost" href="#/scans/new?project=${esc(scan.project_id)}">${icon("rotate")}Rescan</a>
      <button class="btn btn-primary" type="button" id="scan-generate">${icon("report")}Generate report</button>
      <button class="icon-btn" type="button" id="scan-delete" title="Delete scan" aria-label="Delete scan">${icon("trash")}</button>
    </div>
  </div>

  ${running ? `<div class="card mb-16 scan-live" role="status"><div class="card-body tight row" style="gap:12px">
    <span class="spinner"></span><span class="small strong">Scan in progress</span>
    <div class="grow" data-scan-bar>${progressBar(scan.progress || 0, scan.status)}</div>
    <span class="small muted" data-scan-pct>${Number(scan.progress || 0)}%</span>
  </div></div>` : ""}

  <div class="stats-strip">
    <div class="stat"><div class="stat-label">Findings</div><div class="stat-value">${fmtNumber(totalFindings)}</div><div class="stat-sub">${fmtNumber(conf.confirmed || 0)} confirmed · ${fmtNumber(conf.informational || 0)} info</div></div>
    <div class="stat"><div class="stat-label">Critical & high</div><div class="stat-value">${fmtNumber(critHigh)}</div><div class="stat-sub">${fmtNumber(sev.critical || 0)} critical · ${fmtNumber(sev.high || 0)} high</div></div>
    <div class="stat"><div class="stat-label">Assets</div><div class="stat-value">${fmtNumber(assetCount)}</div><div class="stat-sub">${assets.length ? `${fmtNumber(assets.filter((asset) => asset.eol).length)} EOL` : "inventory observed"}</div></div>
    <div class="stat"><div class="stat-label">Delta</div><div class="stat-value">${hasDelta ? fmtNumber(deltaCounts.new) : "<span class='faint'>—</span>"}<small>new</small></div><div class="stat-sub">${hasDelta ? `${fmtNumber(deltaCounts.recurring)} recurring · ${fmtNumber(deltaCounts.resolved)} resolved` : "delta not reported"}</div></div>
    <div class="stat"><div class="stat-label">Duration</div><div class="stat-value">${scan.started_at ? fmtDuration(scan.started_at, scan.finished_at) : "—"}</div><div class="stat-sub">${fmtNumber(scan.target_count || 0)} targets · ${fmtNumber((scan.enabled_tools || []).length)} tools</div></div>
  </div>

  <div class="tabs" role="tablist">
    ${tabs.map(([key, label, count]) => `<button class="tab ${key === activeTab ? "active" : ""}" type="button" role="tab" aria-selected="${key === activeTab}" data-tab="${key}">${esc(label)}${count !== null ? `<span class="tab-count">${count}</span>` : ""}</button>`).join("")}
  </div>

  <div id="scan-panel" class="tab-panel"></div>`;

  const panel = outlet.querySelector("#scan-panel");

  function cloudCoverage() {
    const step = steps.find(s => s.tool === "azure_audit");
    if (!step) return "";
    const c = step.summary || {};
    return `<section class="card review-panel mb-16">
      <div class="case-heading"><strong>Azure CIS coverage</strong>${statusBadge(step.status)}</div>
      <p>${esc(c.standards?.join(", ") || step.error || "Awaiting provider evidence")}</p>
      <div class="case-metrics">${["pass","fail","manual","unknown"].map(k=>`<div><span>${k}</span><strong>${fmtNumber(c[k] || 0)}</strong></div>`).join("")}</div>
      ${(c.limitations || []).map(note=>`<p class="step-note">${esc(note)}</p>`).join("")}
      ${(c.controls || []).length ? `<details class="mt-16"><summary>Review ${c.rules} controls · ${c.assessments} assessments</summary>
        ${c.controls.map(r=>`<details class="control-review"><summary>${statusBadge(r.result)} ${esc(r.rule)} · ${esc(r.title)}</summary>
          <p>Reported state · ${esc(r.actual)}</p>
          ${r.assessments.map(a=>`<p>${statusBadge(a.result)} ${esc(a.title)} · failed resources ${esc(a.failedResources ?? "unknown")}</p>`).join("") || "No assessment details supplied."}</details>`).join("")}</details>` : ""}
    </section>`;
  }

  function summaryCard() {
    return `<div class="card">
      <div class="card-head"><div><h2 class="card-title">Severity mix</h2><p class="card-sub">Findings recorded by this scan</p></div></div>
      <div class="card-body"><div class="donut-wrap">${donut(sev, 118, 12)}${severityLegend(sev)}</div></div>
    </div>
    <div class="card mt-16">
      <div class="card-head"><div><h2 class="card-title">Details</h2><p class="card-sub">Execution context</p></div></div>
      <div class="card-body">
        <div class="scan-meta-grid">
          <div class="scan-meta-item"><p class="detail-label">Project</p><div class="scan-meta-value"><a href="#/projects/${esc(scan.project_id)}">${esc(scan.project_name || "—")}</a></div></div>
          <div class="scan-meta-item"><p class="detail-label">Profile</p><div class="scan-meta-value">${esc(PROFILE_LABEL[scan.profile] || scan.profile || "—")}</div></div>
          <div class="scan-meta-item"><p class="detail-label">Started</p><div class="scan-meta-value">${scan.started_at ? fmtDateTime(scan.started_at) : "—"}</div></div>
          <div class="scan-meta-item"><p class="detail-label">Finished</p><div class="scan-meta-value">${scan.finished_at ? fmtDateTime(scan.finished_at) : "—"}</div></div>
          <div class="scan-meta-item"><p class="detail-label">Targets</p><div class="scan-meta-value">${fmtNumber(scan.target_count || 0)}</div></div>
          <div class="scan-meta-item"><p class="detail-label">Tools</p><div class="scan-meta-value">${fmtNumber((scan.enabled_tools || []).length)} enabled</div></div>
        </div>
        ${scan.authorization_note ? `<div class="banner banner-info mt-16">${icon("shield")}<div class="banner-body"><div class="banner-title">Authorization</div><div class="banner-text" style="color:#1d4ed8">${esc(scan.authorization_note)}</div></div></div>` : ""}
        ${scan.error ? `<div class="banner banner-warn mt-16">${icon("alert")}<div class="banner-body"><div class="banner-title">Execution note</div><div class="banner-text">${esc(scan.error)}</div></div></div>` : ""}
      </div>
    </div>`;
  }

  function deltaCard() {
    return `<section class="card">
      <div class="card-head"><div><h2 class="card-title">Delta</h2><p class="card-sub">Versus the previous scan</p></div></div>
      <div class="card-body">
        ${hasDelta ? `<div class="row wrap" style="gap:6px">
          <span class="delta-badge new">+${fmtNumber(deltaCounts.new)} new</span>
          <span class="delta-badge recurring">${fmtNumber(deltaCounts.recurring)} recurring</span>
          <span class="delta-badge resolved">${fmtNumber(deltaCounts.resolved)} resolved</span>
          <span class="delta-badge untested">${fmtNumber(deltaCounts.untested)} untested</span>
        </div>
        <p class="hint mt-12">Resolved requires a completed newer scan whose tool coverage includes the finding's tool; otherwise it stays untested.</p>`
          : `<p class="small muted" style="line-height:1.6">Delta is not reported by this build. Run a second scan to compare new, recurring, resolved and untested findings.</p>`}
      </div>
    </section>`;
  }

  function credentialCard() {
    const pct = coverageTotal > 0 && coverageAuthenticated !== null ? pctOf(coverageAuthenticated, coverageTotal) : 0;
    return `<section class="card">
      <div class="card-head"><div><h2 class="card-title">Credential coverage</h2><p class="card-sub">Read-only SSH inventory</p></div><span class="avail-badge ${authenticated ? "on" : "off"}">${authenticated ? "Credentialed" : "Anonymous"}</span></div>
      <div class="card-body">
        ${authenticated ? `
          <div class="intel-item"><span class="k">Credential</span><span class="v">${esc(scan.credential?.name || scan.credential_name || "Project credential")}</span></div>
          <div class="intel-item"><span class="k">Authenticated hosts</span><span class="v">${coverageAuthenticated === null ? "—" : `${fmtNumber(coverageAuthenticated)} / ${fmtNumber(coverageTotal)}`}</span></div>
          <div class="intel-item"><span class="k">Coverage</span><span class="v">${pct}%</span></div>
          ${coverageAuthenticated !== null ? `<div class="disk-bar mt-8"><span style="width:${pct}%"></span></div>` : ""}
          <p class="hint mt-12">No sudo, no writes. Package inventory is correlated with OSV advisories and the EOL table.</p>`
          : `<p class="small muted" style="line-height:1.6">This scan ran without a credential, so package-level patch evidence and confirmed OS versions are limited.</p>
             <a class="btn btn-ghost btn-sm btn-block mt-12" href="#/projects/${esc(scan.project_id)}?tab=credentials">${icon("lock")}Add SSH credential</a>`}
        ${assetsError ? `<p class="hint mt-8">${esc(assetsError)}</p>` : ""}
      </div>
    </section>`;
  }

  function patchEolCard() {
    const entries = [...eolFindings, ...patchFindings.filter((f) => !eolFindings.includes(f))].slice(0, 5);
    return `<section class="card">
      <div class="card-head"><div><h2 class="card-title">Missing patches &amp; EOL</h2><p class="card-sub">Lifecycle exposure from this scan</p></div><span class="chip">${fmtNumber(patchFindings.length + eolFindings.length)}</span></div>
      <div class="card-body">
        ${entries.length ? `<div class="stack-sm">${entries.map((f) => `
          <a class="row" href="#/findings?project=${esc(scan.project_id)}&q=${encodeURIComponent(f.cve || f.name)}" style="gap:8px;color:inherit;align-items:flex-start">
            <span class="sev-dot ${esc(f.severity || "info")}" style="margin-top:5px"></span>
            <div style="min-width:0;flex:1">
              <div class="small strong truncate">${esc(f.name || "Missing patch")}</div>
              <div class="tiny muted">${esc(f.host || "—")}${f.cve ? ` · <span class="mono">${esc(f.cve)}</span>` : ""}${f.fixed_version ? ` · fixed <span class="mono">${esc(f.fixed_version)}</span>` : ""}</div>
            </div>
            ${Number(f.eol) === 1 ? eolBadge(true) : ""}
          </a>`).join("")}</div>`
          : `<p class="small muted" style="line-height:1.6">No missing-patch or end-of-life evidence recorded by this scan.</p>`}
        <a class="card-link mt-12" href="#/findings?project=${esc(scan.project_id)}&eol=1">EOL findings ${icon("arrowRight")}</a>
      </div>
    </section>`;
  }

  function renderOverview() {
    let html = emptyState({ title: "No steps recorded", text: "Step-level execution data will appear once the scan starts.", iconName: "terminal" });
    if (steps.length) {
      const groups = [];
      for (const step of steps) {
        const phase = step.phase || "other";
        let group = groups[groups.length - 1];
        if (!group || group.phase !== phase) { group = { phase, steps: [] }; groups.push(group); }
        group.steps.push(step);
      }
      html = `<div class="timeline">${groups.map((group) => `<div class="phase-label">${esc(PHASE_LABEL[group.phase] || group.phase)}</div>${stepRows(group.steps)}`).join("")}</div>`;
    }
    panel.innerHTML = `<div class="split-main">
      <div class="card">
        <div class="card-head"><div><h2 class="card-title">PTES timeline</h2><p class="card-sub">Executed phases, durations and outcomes</p></div><span class="chip">${fmtNumber(steps.length)} steps</span></div>
        <div class="card-body" style="padding-top:10px">${html}</div>
      </div>
      <div>${cloudCoverage()}${summaryCard()}</div>
    </div>
    <div class="grid-3 mt-16">
      ${deltaCard()}
      ${credentialCard()}
      ${patchEolCard()}
    </div>
    <div class="card mt-16">
      <div class="card-head"><div><h2 class="card-title">Discovered paths</h2><p class="card-sub">Baseline-filtered content discovery from this scan</p></div><span class="chip">${fmtNumber(discovered?.total ?? paths.length)} paths</span></div>
      ${discoveredTable(paths.slice(0, 12))}
      ${paths.length > 12 ? `<div class="card-foot"><span class="muted small">Showing 12 of ${fmtNumber(paths.length)}</span><button class="btn btn-ghost btn-sm" type="button" data-tab-jump="steps">View steps ${icon("arrowRight")}</button></div>` : ""}
    </div>`;
    bindPanel();
  }

  function renderFindings() {
    panel.innerHTML = findingsTab(findings);
    panel.querySelectorAll("[data-finding]").forEach((row) => {
      row.addEventListener("click", () => {
        const finding = findings.find((f) => f.id === row.dataset.finding);
        if (finding) openFinding(finding);
      });
    });
  }

  function renderSteps() {
    panel.innerHTML = `<div class="card">
      <div class="card-head"><div><h2 class="card-title">Execution steps</h2><p class="card-sub">Each tool run with exit status, duration and findings</p></div></div>
      <div class="table-wrap"><table class="data">
        <thead><tr><th>Execution</th><th style="width:150px">Stage</th><th style="width:90px">Tool</th><th style="width:118px">Status</th><th style="width:80px">Findings</th><th style="width:86px">Duration</th><th style="width:96px"></th></tr></thead>
        <tbody>${steps.map((step) => `<tr>
          <td><div class="cell-main">${esc(step.name || step.key)}</div><div class="cell-sub mono">${esc(step.command || "")}</div></td>
          <td class="muted">${esc(PHASE_LABEL[step.phase] || step.phase || "—")}</td>
          <td><span class="chip chip-mono">${esc(step.tool || "—")}</span></td>
          <td>${statusBadge(step.status)}</td>
          <td class="num">${fmtNumber(step.findings_count || 0)}</td>
          <td class="muted">${step.started_at ? fmtDuration(step.started_at, step.finished_at) : "—"}</td>
          <td class="text-right">${step.status !== "pending" ? `<button class="btn btn-subtle btn-sm step-log-btn" type="button" data-log="${esc(step.id)}">${icon("terminal")}Logs</button>` : ""}</td>
        </tr>`).join("") || `<tr><td colspan="7">${emptyState({ title: "No steps yet", iconName: "terminal" })}</td></tr>`}</tbody>
      </table></div>
    </div>`;
    bindPanel();
  }

  function renderReports() {
    panel.innerHTML = `<div class="page-head" style="margin-bottom:12px">
        <div><h2 class="card-title">Reports</h2><p class="card-sub" style="margin-top:2px">Generated artefacts for this assessment</p></div>
        <button class="btn btn-primary btn-sm" type="button" data-generate>${icon("plus")}Generate report</button>
      </div>${reportsTab(reports)}`;
    bindPanel();
  }

  function renderAssets() {
    panel.innerHTML = `<div class="card">
      <div class="card-head"><div><h2 class="card-title">Assets observed</h2><p class="card-sub">De-duplicated inventory from this scan's nmap and SSH steps</p></div><span class="chip">${fmtNumber(assets.length)} hosts</span></div>
      ${assets.length ? `<div class="table-wrap"><table class="data table-stack">
        <thead><tr><th>Asset</th><th style="width:160px">OS</th><th style="width:70px">Services</th><th style="width:150px">Findings</th><th style="width:80px">Risk</th><th style="width:100px">Last seen</th></tr></thead>
        <tbody>${assets.map((asset) => {
          const risk = asset.risk_score ?? (Number(asset.severity?.critical || 0) * 10 + Number(asset.severity?.high || 0) * 5 + Number(asset.severity?.medium || 0) * 2 + Number(asset.severity?.low || 0));
          return `<tr class="clickable" data-asset="${esc(asset.id || "")}" data-host="${esc(asset.host || "")}">
            <td data-label="Asset"><div class="cell-main mono">${esc(asset.host || "—")}</div><div class="cell-sub">${esc(asset.ip || "")}</div></td>
            <td data-label="OS"><div class="truncate" style="max-width:160px">${esc(asset.os_name || asset.os_family || "—")}</div>${asset.eol ? eolBadge(true) : ""}</td>
            <td data-label="Services" class="num">${fmtNumber(asset.service_count)}</td>
            <td data-label="Findings">${severityMini(asset.severity || {})}</td>
            <td data-label="Risk">${riskPill(risk)}</td>
            <td data-label="Last seen" class="muted nowrap">${asset.last_seen ? timeAgo(asset.last_seen) : "—"}</td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>` : emptyState({
        title: assetsError ? "Asset inventory unavailable" : "No assets recorded",
        text: assetsError || "Assets appear when nmap or credentialed SSH inventory runs in this scan.",
        iconName: "server",
      })}
      ${assets.length ? `<div class="card-foot"><span class="muted small">${fmtNumber(assets.length)} hosts</span><a class="card-link" href="#/assets?project=${esc(scan.project_id)}">Open inventory ${icon("arrowRight")}</a></div>` : ""}
    </div>`;
    panel.querySelectorAll("[data-asset]").forEach((row) => {
      row.addEventListener("click", () => {
        if (row.dataset.asset) ctx.navigate(`/assets/${row.dataset.asset}`);
        else if (row.dataset.host) ctx.navigate(`/findings?q=${encodeURIComponent(row.dataset.host)}`);
      });
    });
  }

  function renderTab() {
    outlet.querySelectorAll("[data-tab]").forEach((btn) => {
      const active = btn.dataset.tab === activeTab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    if (activeTab === "findings") renderFindings();
    else if (activeTab === "steps") renderSteps();
    else if (activeTab === "assets") renderAssets();
    else if (activeTab === "reports") renderReports();
    else renderOverview();
  }

  function bindPanel() {
    panel.querySelectorAll("[data-tab-jump]").forEach((btn) => {
      btn.addEventListener("click", () => { activeTab = btn.dataset.tabJump; writeQuery({ tab: activeTab }); renderTab(); });
    });
    panel.querySelectorAll("[data-generate]").forEach((btn) => btn.addEventListener("click", () => openGenerate()));
    panel.querySelectorAll("[data-log]").forEach((btn) => btn.addEventListener("click", () => openLog(btn.dataset.log)));
  }

  function openFinding(finding) {
    const refs = Array.isArray(finding.refs) ? finding.refs : [];
    openDrawer({
      title: finding.name,
      subtitle: `${finding.host || ""} · ${finding.tool || ""}`,
      wide: true,
      body: `<div class="row wrap mb-16" style="gap:6px">
          ${severityChip(finding.severity)} ${confidenceChip(finding.confidence, finding.confidence_score)} ${statusBadge(finding.status)}
          ${finding.cvss ? `<span class="chip chip-mono">CVSS ${Number(finding.cvss).toFixed(1)}</span>` : ""}
          ${finding.cve ? `<span class="cve-chip">${esc(finding.cve)}</span>` : ""}
        </div>
        <p class="detail-label">Description</p><p class="detail-text">${esc(finding.description || "—")}</p>
        ${finding.evidence ? `<p class="detail-label mt-16">Evidence</p><pre class="code-block" style="max-height:260px">${esc(finding.evidence)}</pre>` : ""}
        ${finding.remediation ? `<p class="detail-label mt-16">Remediation</p><p class="detail-text">${esc(finding.remediation)}</p>` : ""}
        ${refs.length ? `<p class="detail-label mt-16">References</p><div class="ref-list">${refs.map((ref) => `<a href="${safeUrl(ref)}" target="_blank" rel="noopener noreferrer">${icon("external")}${esc(ref)}</a>`).join("")}</div>` : ""}`,
      footer: `<a class="btn btn-ghost" href="#/scans/${esc(scan.id)}?tab=findings">Back to scan</a><a class="btn btn-primary" href="#/findings?q=${encodeURIComponent(finding.name)}" data-drawer-close>Open in findings</a>`,
    });
  }

  async function openLog(stepId) {
    const step = steps.find((s) => s.id === stepId);
    const drawer = openDrawer({
      title: step?.name || "Step log",
      subtitle: `${step?.tool || ""} · ${step?.status || ""}`,
      wide: true,
      body: `<div class="loading-inline"><span class="spinner"></span>Loading log…</div>`,
      footer: `<button class="btn btn-ghost" type="button" data-copy>${icon("copy")}Copy log</button><button class="btn btn-ghost" data-drawer-close>Close</button>`,
    });
    try {
      const data = await api.scanLog(scan.id, stepId);
      const lines = Array.isArray(data?.content) ? data.content : String(data?.content || "").split("\n");
      const html = lines.map((line) => {
        const value = String(line ?? "");
        const cls = /error|fail|crit/i.test(value) ? "err" : /warn/i.test(value) ? "warn" : /\bok\b|completed|exit=0/i.test(value) ? "ok" : /^\[aegis\]/.test(value) ? "dim" : "";
        return `<span class="ln ${cls}">${esc(value) || "&nbsp;"}</span>`;
      }).join("");
      drawer.el.querySelector(".drawer-body").innerHTML = `<div class="log-view" id="scan-log">${html}</div>${data?.truncated ? '<p class="hint mt-8">Log truncated to the most recent lines.</p>' : ""}`;
      drawer.el.querySelector(".drawer-foot [data-copy]")?.addEventListener("click", () => copyText(lines.join("\n")));
    } catch (error) {
      drawer.el.querySelector(".drawer-body").innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Log unavailable</div><div class="banner-text">${esc(error.message)}</div></div></div>`;
    }
  }

  function openGenerate() {
    const modal = openModal({
      title: "Generate report",
      subtitle: `Include ${fmtNumber(totalFindings)} findings and evidence from this scan.`,
      body: `<div class="col" style="gap:8px">
        ${[["html", "HTML report", "Formatted, client-ready report with embedded evidence."],
           ["pdf", "PDF report", "Print-ready executive and technical report."],
           ["csv", "CSV export", "Findings spreadsheet for remediation tracking."]].map(([format, title, desc]) => `
          <button class="mode-card" type="button" data-format="${format}" style="text-align:left;width:100%">
            <span class="format-badge format-${format}">${format}</span>
            <span><span class="setting-name">${esc(title)}</span><span class="setting-desc">${esc(desc)}</span></span>
          </button>`).join("")}
      </div>`,
      footer: `<button class="btn btn-ghost" data-modal-close>Cancel</button>`,
      onMount(panel, close) {
        panel.querySelectorAll("[data-format]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const format = btn.dataset.format;
            btn.disabled = true;
            btn.innerHTML = `<span class="spinner"></span><span class="setting-name">Generating ${esc(format.toUpperCase())}…</span>`;
            try {
              const report = await api.createReport(scan.id, format);
              reports.unshift(report);
              toast(`${format.toUpperCase()} report generated`, "success");
              close();
              activeTab = "reports";
              writeQuery({ tab: "reports" });
              renderTab();
            } catch (error) {
              btn.disabled = false;
              toast(error.message, "error");
            }
          });
        });
      },
    });
    return modal;
  }

  outlet.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeTab = btn.dataset.tab;
      writeQuery({ tab: activeTab });
      renderTab();
    });
  });

  outlet.querySelector("#scan-generate").addEventListener("click", openGenerate);
  outlet.querySelector("#scan-delete").addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: "Delete scan?",
      message: "This permanently removes the scan, its steps, findings and generated reports. Project targets are kept.",
      confirmLabel: "Delete scan",
    });
    if (!ok) return;
    try {
      await api.deleteScan(scan.id);
      store.invalidate("scans:all");
      toast("Scan deleted", "success");
      ctx.navigate("/scans");
    } catch (error) {
      toast(error.message, "error");
    }
  });

  const cancelBtn = outlet.querySelector("#scan-cancel");
  if (cancelBtn) {
    cancelBtn.addEventListener("click", async () => {
      const ok = await confirmDialog({
        title: "Cancel this scan?",
        message: "The running step will be interrupted. Completed findings are preserved.",
        confirmLabel: "Cancel scan",
        cancelLabel: "Keep running",
      });
      if (!ok) return;
      try {
        await api.cancelScan(scan.id);
        toast("Cancellation requested", "success");
        ctx.reload();
      } catch (error) {
        toast(error.message, "error");
      }
    });
  }

  if (running) {
    pollTimer = setInterval(async () => {
      if (document.hidden) return;
      try {
        const fresh = await api.scan(scan.id);
        if (!fresh) return;
        const pct = Number(fresh.progress || 0);
        const bar = outlet.querySelector("[data-scan-bar]");
        const label = outlet.querySelector("[data-scan-pct]");
        if (bar) bar.innerHTML = progressBar(pct, fresh.status);
        if (label) label.textContent = `${pct}%`;
        if (fresh.status !== scan.status) {
          clearInterval(pollTimer);
          pollTimer = null;
          ctx.reload();
        }
      } catch { /* keep polling quietly */ }
    }, 6000);
  }

  renderTab();

  return () => {
    if (pollTimer) clearInterval(pollTimer);
  };
}

function reviewProposal(ctx, scan) {
  const { outlet } = ctx;
  ctx.setTitle("Review request");
  outlet.innerHTML = `<header class="page-head">
    <div><h1 class="page-title">Review scan request</h1>
      <p class="page-sub">${esc(scan.project_name)} · Requested via MCP · ${fmtDateTime(scan.created_at)}</p></div>
    <a class="btn btn-ghost" href="#/scans?status=pending_approval">${icon("arrowLeft")}All requests</a>
  </header>
  <section class="card review-panel">
    <div class="reference-head">${statusBadge(scan.status)}<span class="muted">No tools have started</span></div>
    <div class="reference-grid">
      <div><b>${scan.targets.length} selected targets</b><ul>${scan.targets.map(t =>
        `<li><code>${esc(t.value)}</code> · ${esc(t.kind)}</li>`).join("")}</ul></div>
      <div><b>${esc(scan.profile)} · ${esc(scan.scan_type)}</b>
        <p>${scan.enabled_tools.map(esc).join(" · ")}</p>Credentials · None</div>
    </div>
    <details><summary>Effective options and snapshot ID</summary>
      <pre>${esc(JSON.stringify(scan.options, null, 2))}</pre><code>${esc(scan.approval_digest)}</code>
    </details>
    <p role="alert" class="error-text">${esc(scan.error || "")}</p>
    <label class="check"><input type="checkbox" id="permit">I have permission to run these tools against every listed target.</label>
    <div class="page-actions mt-16">
      <button class="btn btn-danger-soft" id="reject">Reject request</button>
      <button class="btn btn-primary" id="approve" disabled>${icon("check")}Approve and queue</button>
    </div>
  </section>`;
  const approve = outlet.querySelector("#approve");
  const reject = outlet.querySelector("#reject");
  const permit = outlet.querySelector("#permit");
  permit.onchange = () => { approve.disabled = !permit.checked; };
  async function decide(accepted) {
    if (permit.disabled || (accepted && !permit.checked)) return;
    permit.disabled = approve.disabled = reject.disabled = true;
    const btn = accepted ? approve : reject;
    btn.setAttribute("aria-busy", "true");
    try {
      if (accepted) await api.request(`/scans/${encodeURIComponent(scan.id)}/approve`, {
        method: "POST", body: { digest: scan.approval_digest },
      });
      else await api.cancelScan(scan.id);
      if (ctx.signal.aborted) return;
      toast(accepted ? "Scan approved" : "Request rejected", "success");
      if (accepted) ctx.reload();
      else ctx.navigate("/scans?status=pending_approval");
    } catch (err) {
      outlet.querySelector("[role=alert]").textContent = err.message;
      btn.removeAttribute("aria-busy");
      permit.disabled = reject.disabled = false;
      approve.disabled = !permit.checked;
    }
  }
  approve.onclick = () => decide(true);
  reject.onclick = () => decide(false);
}
