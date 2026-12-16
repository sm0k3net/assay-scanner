/* Projects — searchable portfolio, create/edit, targets, validation and scans. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtDate, timeAgo, statusBadge, severityMini, severityChip,
  confidenceChip, emptyState, errorCard, skeletonTable, skeletonPage, toast,
  confirmDialog, openModal, debounce, writeQuery, filterChip, initials, kindBadge,
  severityLegend, donut, pctOf, riskPill, exposureChip, eolBadge, setButtonBusy,
  CONFIDENCES, CONFIDENCE_LABEL, CONFIDENCE_COLOR,
  SEVERITIES, SEVERITY_LABEL, SEVERITY_COLOR, STATUS_LABEL,
} from "../ui.js";

const PROJECT_STATUSES = ["active", "archived"];

function avatarTone(index) {
  return ["", "teal", "amber", "slate"][index % 4];
}

function normalizedProject(project) {
  return {
    ...project,
    tags: Array.isArray(project.tags) ? project.tags : [],
    severity: project.severity || {},
  };
}

/* --------------------------------------------------------------- portfolio */

export async function projectsView(ctx) {
  const { outlet } = ctx;
  const state = {
    q: ctx.query.get("q") || "",
    status: PROJECT_STATUSES.includes(ctx.query.get("status")) ? ctx.query.get("status") : "",
  };
  ctx.setTitle("Projects");
  ctx.setCrumb([{ label: "Projects" }]);

  let all = [];
  try {
    const data = await store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000);
    all = (data?.items || []).map(normalizedProject);
  } catch (error) {
    if (error?.name === "AbortError") return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Projects</h1></div></div>${errorCard(error.message, { title: "Projects could not load" })}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }

  outlet.innerHTML = `<div class="page-head">
    <div>
      <h1 class="page-title">Projects</h1>
      <p class="page-sub" id="p-sub">Authorized scope, targets and assessment history.</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" href="#/reports">${icon("report")}Reports</a>
      <button class="btn btn-primary" type="button" id="p-new">${icon("plus")}New project</button>
    </div>
  </div>

  <div class="scan-counters" id="p-counters" role="group" aria-label="Filter by status"></div>

  <div class="filters">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="p-q" type="search" placeholder="Search projects or clients…" value="${esc(state.q)}" aria-label="Search projects" autocomplete="off">
    </div>
    <select class="select" id="p-status" aria-label="Status">
      <option value="">Any status</option>
      ${PROJECT_STATUSES.map((s) => `<option value="${s}" ${s === state.status ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
    </select>
    <div class="spacer"></div>
    <button class="btn btn-subtle btn-sm" type="button" id="p-clear">Clear</button>
  </div>

  <div class="filters-meta">
    <div class="filter-chips" id="p-chips"></div>
    <span class="result-count" id="p-count"></span>
  </div>

  <div id="p-table">${skeletonTable(6)}</div>`;

  const tableEl = outlet.querySelector("#p-table");
  const countEl = outlet.querySelector("#p-count");
  const chipsEl = outlet.querySelector("#p-chips");
  const countersEl = outlet.querySelector("#p-counters");
  let rows = [];

  function filtered() {
    return all.filter((project) => {
      if (state.status && project.status !== state.status) return false;
      if (state.q) {
        const hay = `${project.name} ${project.client} ${project.description}`.toLowerCase();
        if (!hay.includes(state.q.toLowerCase())) return false;
      }
      return true;
    });
  }

  function renderCounters() {
    const counts = { "": all.length, active: all.filter((p) => p.status === "active").length, archived: all.filter((p) => p.status === "archived").length };
    const items = [["", "All projects", "#64748b"], ["active", "Active", "#16a34a"], ["archived", "Archived", "#94a3b8"]];
    countersEl.innerHTML = items.map(([value, label, color]) => `
      <button class="scan-counter ${state.status === value ? "active" : ""}" type="button" data-status="${value}" aria-pressed="${state.status === value}">
        ${value ? `<span class="dot" style="color:${color}"></span>` : ""}${esc(label)} <b>${fmtNumber(counts[value] || 0)}</b>
      </button>`).join("");
    countersEl.querySelectorAll("[data-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.status = btn.dataset.status;
        outlet.querySelector("#p-status").value = state.status;
        persist();
        render();
      });
    });
  }

  function renderChips() {
    const chips = [];
    if (state.q) chips.push(filterChip("Search", state.q, "q"));
    if (state.status) chips.push(filterChip("Status", STATUS_LABEL[state.status] || state.status, "status"));
    chipsEl.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="p-clear-inline">Clear all</button>`
      : `<span class="small muted">All projects</span>`;
    chipsEl.querySelector("#p-clear-inline")?.addEventListener("click", clear);
  }

  function persist() {
    writeQuery({ q: state.q.trim() || null, status: state.status || null }, { replace: true });
  }

  function render() {
    rows = filtered();
    if (!rows.length) {
      tableEl.innerHTML = `<div class="card">${emptyState({
        title: all.length ? "No projects match these filters" : "No projects yet",
        text: all.length ? "Try a different search or status." : "Create a project, add authorized targets, then launch an assessment.",
        iconName: "folder",
        actions: `<button class="btn btn-ghost btn-sm" type="button" data-clear-inline2>${icon("x")}Clear filters</button><button class="btn btn-primary btn-sm" type="button" data-new-inline>${icon("plus")}New project</button>`,
      })}</div>`;
      tableEl.querySelector("[data-clear-inline2]")?.addEventListener("click", clear);
      tableEl.querySelector("[data-new-inline]")?.addEventListener("click", () => openProjectModal());
    } else {
      tableEl.innerHTML = `<div class="card"><div class="table-wrap"><table class="data">
        <thead><tr>
          <th>Project</th><th style="width:96px">Status</th><th style="width:74px">Targets</th>
          <th style="width:66px">Scans</th><th style="width:190px">Findings</th>
          <th style="width:110px">Last scan</th><th style="width:76px"></th>
        </tr></thead>
        <tbody>${rows.map((project, index) => `<tr class="clickable" data-href="#/projects/${esc(project.id)}">
          <td>
            <div class="project-cell">
              <span class="project-avatar ${avatarTone(index)}">${esc(initials(project.name))}</span>
              <div style="min-width:0">
                <div class="cell-main truncate" style="max-width:300px">${esc(project.name)}</div>
                <div class="cell-sub truncate" style="max-width:300px">${esc(project.client || "No client")}${project.tags.length ? ` · ${project.tags.slice(0, 3).map((t) => esc(t)).join(", ")}` : ""}</div>
              </div>
            </div>
          </td>
          <td>${statusBadge(project.status)}</td>
          <td class="num strong">${fmtNumber(project.target_count)}</td>
          <td class="num">${fmtNumber(project.scan_count)}</td>
          <td>${severityMini(project.severity, { showZero: true })}</td>
          <td class="muted nowrap">${project.last_scan_at ? timeAgo(project.last_scan_at) : "Never"}</td>
          <td><div class="row-actions">
            <button class="icon-btn sm" type="button" data-edit="${esc(project.id)}" aria-label="Edit ${esc(project.name)}" title="Edit project">${icon("edit")}</button>
            <a class="icon-btn sm" href="#/projects/${esc(project.id)}" aria-label="Open ${esc(project.name)}" title="Open project">${icon("arrowRight")}</a>
          </div></td>
        </tr>`).join("")}</tbody>
      </table></div>
      <div class="card-foot"><span class="muted small">${fmtNumber(rows.length)} of ${fmtNumber(all.length)} projects</span><span class="muted small">${fmtNumber(rows.reduce((sum, p) => sum + Number(p.target_count || 0), 0))} authorized targets</span></div>
    </div>`;
      tableEl.querySelectorAll("[data-href]").forEach((tr) => {
        tr.addEventListener("click", (event) => {
          if (event.target.closest("a, button")) return;
          ctx.navigate(tr.dataset.href.replace(/^#/, ""));
        });
      });
      tableEl.querySelectorAll("[data-edit]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const project = all.find((p) => p.id === btn.dataset.edit);
          if (project) openProjectModal(project);
        });
      });
    }
    countEl.innerHTML = `<strong>${fmtNumber(rows.length)}</strong> project${rows.length === 1 ? "" : "s"}`;
    renderCounters();
    renderChips();
  }

  function clear() {
    state.q = ""; state.status = "";
    outlet.querySelector("#p-q").value = "";
    outlet.querySelector("#p-status").value = "";
    persist();
    render();
  }

  async function refresh() {
    store.invalidate("projects:all");
    try {
      const data = await api.projects({ limit: 200 });
      all = (data?.items || []).map(normalizedProject);
      render();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function openProjectModal(project = null) {
    const editing = Boolean(project);
    openModal({
      title: editing ? "Edit project" : "New project",
      subtitle: editing ? "Update client details, status and tags." : "Group authorized targets and assessments under one scope.",
      body: `<form id="project-form" class="col" style="gap:14px">
        <div class="field"><label for="pf-name">Project name <span class="req">*</span></label>
          <input class="input" id="pf-name" name="name" maxlength="120" required value="${esc(project?.name || "")}" placeholder="e.g. Acme Commerce Q4"></div>
        <div class="field"><label for="pf-client">Client</label>
          <input class="input" id="pf-client" name="client" maxlength="160" value="${esc(project?.client || "")}" placeholder="Client or business unit"></div>
        <div class="field"><label for="pf-desc">Description</label>
          <textarea class="textarea" id="pf-desc" name="description" rows="3" maxlength="4000" placeholder="Scope summary, environment, constraints…">${esc(project?.description || "")}</textarea></div>
        <div class="grid-2" style="gap:12px">
          <div class="field"><label for="pf-status">Status</label>
            <select class="select" id="pf-status" name="status">
              ${PROJECT_STATUSES.map((s) => `<option value="${s}" ${(project?.status || "active") === s ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
            </select></div>
          <div class="field"><label for="pf-tags">Tags <span class="hint" style="font-weight:400">comma separated</span></label>
            <input class="input" id="pf-tags" name="tags" value="${esc((project?.tags || []).join(", "))}" placeholder="production, pci"></div>
        </div>
      </form>`,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button>
        <button class="btn btn-primary" type="button" data-save>${editing ? "Save changes" : "Create project"}</button>`,
      onMount(panel, close) {
        panel.querySelector("#pf-name").focus();
        panel.querySelector("[data-save]").addEventListener("click", async () => {
          const form = panel.querySelector("#project-form");
          const payload = {
            name: form.querySelector("#pf-name").value.trim(),
            client: form.querySelector("#pf-client").value.trim(),
            description: form.querySelector("#pf-desc").value.trim(),
            tags: form.querySelector("#pf-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
          };
          if (!payload.name) { form.querySelector("#pf-name").focus(); return; }
          if (editing) payload.status = form.querySelector("#pf-status").value;
          const btn = panel.querySelector("[data-save]");
          btn.disabled = true;
          try {
            if (editing) await api.updateProject(project.id, payload);
            else await api.createProject(payload);
            toast(editing ? "Project updated" : "Project created", "success");
            close();
            await refresh();
          } catch (error) {
            btn.disabled = false;
            toast(error.message, "error");
          }
        });
      },
    });
  }

  const onSearch = debounce(() => {
    state.q = outlet.querySelector("#p-q").value;
    persist();
    render();
  }, 260);
  outlet.querySelector("#p-q").addEventListener("input", onSearch);
  outlet.querySelector("#p-status").addEventListener("change", (event) => {
    state.status = event.target.value;
    persist();
    render();
  });
  outlet.querySelector("#p-clear").addEventListener("click", clear);
  outlet.querySelector("#p-new").addEventListener("click", () => openProjectModal());

  render();
  if (ctx.query.get("new") === "1") {
    openProjectModal();
    writeQuery({ new: null }, { keep: true });
  }

  return () => onSearch.cancel();
}

/* --------------------------------------------------------------- detail -- */

function projectFindingsCard(findings) {
  const conf = { confirmed: 0, likely: 0, informational: 0 };
  for (const f of findings) {
    const key = CONFIDENCES.includes(f.confidence) ? f.confidence : "likely";
    conf[key] += 1;
  }
  const total = findings.length;
  const bars = total ? `<div class="barlist">${CONFIDENCES.map((key) => `
    <div class="barrow">
      <div class="barrow-head"><span class="legend-label">${esc(CONFIDENCE_LABEL[key])}</span><span class="legend-value">${fmtNumber(conf[key])}</span><span class="legend-pct">${pctOf(conf[key], total)}%</span></div>
      <div class="bar-track"><span class="bar-fill" style="width:${pctOf(conf[key], total)}%;background:${CONFIDENCE_COLOR[key]}"></span></div>
    </div>`).join("")}</div>` : `<p class="small muted">No findings recorded yet.</p>`;
  return `<div class="card">
    <div class="card-head"><div><h2 class="card-title">Confidence mix</h2><p class="card-sub">How evidence was validated</p></div></div>
    <div class="card-body">${bars}</div>
  </div>`;
}

export async function projectView(ctx) {
  const { outlet, params } = ctx;
  ctx.setTitle("Project");
  ctx.setCrumb([{ label: "Projects", href: "#/projects" }, { label: "Project" }]);
  outlet.innerHTML = skeletonPage({ kpis: 4, cards: 2, rows: 4 });

  let project = null;
  let findings = [];
  try {
    const [projectData, findingsData] = await Promise.all([
      api.project(params.id, { signal: ctx.signal }),
      api.findings({ project_id: params.id, limit: 500 }, { signal: ctx.signal }).catch(() => ({ items: [] })),
    ]);
    project = normalizedProject(projectData);
    findings = findingsData?.items || [];
  } catch (error) {
    if (error?.kind === "AbortError") return;
    if (error?.name === "AbortError") return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Project</h1></div><a class="btn btn-ghost" href="#/projects">${icon("arrowLeft")}Projects</a></div>${errorCard(error.message, { title: "Project could not load" })}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  if (ctx.signal.aborted) return;

  const targets = project.targets || [];
  const scans = project.recent_scans || [];
  const sev = project.severity || {};
  const critHigh = Number(sev.critical || 0) + Number(sev.high || 0);
  ctx.setTitle(project.name);
  ctx.setCrumb([{ label: "Projects", href: "#/projects" }, { label: project.name }]);
  document.title = `${project.name} · Assay`;

  outlet.innerHTML = `<div class="page-head">
    <div class="page-head-main">
      <div class="row" style="gap:12px;flex-wrap:wrap">
        <span class="project-avatar lg">${esc(initials(project.name))}</span>
        <h1 class="page-title">${esc(project.name)} ${statusBadge(project.status)}</h1>
      </div>
      <p class="page-sub">${esc(project.description || "No description provided.")} ${project.tags.length ? `· ${project.tags.map((t) => `<span class="chip" style="height:18px">${esc(t)}</span>`).join(" ")}` : ""}</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" href="#/topology?project=${esc(project.id)}">${icon("network")}Topology</a>
      <button class="btn btn-ghost" type="button" id="pr-edit">${icon("edit")}Edit</button>
      <a class="btn btn-primary" href="#/scans/new?project=${esc(project.id)}">${icon("play")}New scan</a>
      <button class="icon-btn" type="button" id="pr-delete" title="Delete project" aria-label="Delete project">${icon("trash")}</button>
    </div>
  </div>

  <div class="stats-strip">
    <div class="stat"><div class="stat-label">Authorized targets</div><div class="stat-value">${fmtNumber(targets.length || project.target_count)}</div><div class="stat-sub">${targets.filter((t) => t.kind === "domain").length} domains · ${targets.filter((t) => t.kind === "ip").length} IPs</div></div>
    <div class="stat"><div class="stat-label">Scans</div><div class="stat-value">${fmtNumber(project.scan_count)}</div><div class="stat-sub">${scans.filter((s) => s.status === "running").length} running</div></div>
    <div class="stat"><div class="stat-label">Findings</div><div class="stat-value">${fmtNumber(findings.length || project.finding_count)}</div><div class="stat-sub">${fmtNumber(critHigh)} critical & high</div></div>
    <div class="stat"><div class="stat-label">Last assessment</div><div class="stat-value" style="font-size:15px;padding-top:3px">${project.last_scan_at ? timeAgo(project.last_scan_at) : "Never"}</div><div class="stat-sub">${project.last_scan_at ? fmtDate(project.last_scan_at) : "Awaiting first scan"}</div></div>
  </div>

  <div class="tabs" role="tablist" aria-label="Project sections">
    <button class="tab active" type="button" role="tab" aria-selected="true" data-project-tab="overview">${icon("dashboard")}Overview</button>
    <button class="tab" type="button" role="tab" aria-selected="false" data-project-tab="credentials">${icon("lock")}Credentials <span class="tab-count" id="pr-cred-count">—</span></button>
    <button class="tab" type="button" role="tab" aria-selected="false" data-project-tab="assets">${icon("server")}Assets</button>
  </div>

  <div id="pr-overview" class="tab-panel">
  <div class="split-main">
    <div class="col" style="gap:16px">
      <section class="card">
        <div class="card-head">
          <div><h2 class="card-title">Targets</h2><p class="card-sub">${fmtNumber(targets.length)} authorized assets in scope</p></div>
          <div class="row" style="gap:6px">
            <button class="btn btn-ghost btn-sm" type="button" id="pr-validate">${icon("checkCircle")}Bulk validate</button>
            <button class="btn btn-primary btn-sm" type="button" id="pr-add">${icon("plus")}Add targets</button>
          </div>
        </div>
        ${targets.length ? `<div class="target-list" style="max-height:340px;overflow-y:auto">${targets.map((target) => `
          <div class="target-row">
            ${kindBadge(target.kind)}
            <span class="mono" title="${esc(target.value)}">${esc(target.value)}</span>
            <span class="chip" style="height:18px">${esc(target.label || "")}</span>
            <div class="row-actions">
              <button class="icon-btn sm" type="button" data-remove-target="${esc(target.id)}" data-target-value="${esc(target.value)}" aria-label="Remove ${esc(target.value)}" title="Remove target">${icon("trash")}</button>
            </div>
          </div>`).join("")}</div>`
          : emptyState({ title: "No targets in scope", text: "Add domains, URLs, IPs or CIDR ranges before launching an assessment.", iconName: "target", actions: `<button class="btn btn-primary btn-sm" type="button" data-add-inline>${icon("plus")}Add targets</button>` })}
        <div class="card-foot"><span class="muted small">Bulk validate checks syntax and duplicates before adding.</span><span class="muted small">${fmtNumber(targets.length)} total</span></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div><h2 class="card-title">Recent scans</h2><p class="card-sub">Assessment runs for this project</p></div>
          <a class="card-link" href="#/scans?project=${esc(project.id)}">All scans ${icon("arrowRight")}</a>
        </div>
        ${scans.length ? `<div class="table-wrap"><table class="data">
          <thead><tr><th>Scan</th><th style="width:110px">Status</th><th style="width:150px">Findings</th><th style="width:100px">Started</th><th style="width:40px"></th></tr></thead>
          <tbody>${scans.map((scan) => `<tr class="clickable" data-href="#/scans/${esc(scan.id)}">
            <td><div class="cell-main truncate" style="max-width:280px">${esc(scan.name)}</div><div class="cell-sub">${esc(scan.profile || "")} · ${scan.finished_at ? `completed ${timeAgo(scan.finished_at)}` : "in progress"}</div></td>
            <td>${statusBadge(scan.status)}</td>
            <td>${severityMini(scan.severity)}</td>
            <td class="muted nowrap">${timeAgo(scan.created_at)}</td>
            <td><a class="icon-btn sm" href="#/scans/${esc(scan.id)}" aria-label="Open scan">${icon("arrowRight")}</a></td>
          </tr>`).join("")}</tbody>
        </table></div>`
          : emptyState({ title: "No scans yet", text: "Launch the first assessment for this project.", iconName: "activity", actions: `<a class="btn btn-primary btn-sm" href="#/scans/new?project=${esc(project.id)}">${icon("play")}New scan</a>` })}
      </section>

      <section class="card">
        <div class="card-head"><div><h2 class="card-title">Recent findings</h2><p class="card-sub">Latest evidence from this scope</p></div>
          <a class="card-link" href="#/findings?project=${esc(project.id)}">Open findings ${icon("arrowRight")}</a></div>
        ${findings.length ? `<div class="table-wrap"><table class="data">
          <thead><tr><th style="width:88px">Severity</th><th>Finding</th><th style="width:112px">Confidence</th><th style="width:120px">Status</th><th style="width:76px">Age</th></tr></thead>
          <tbody>${findings.slice(0, 6).map((f) => `<tr>
            <td>${severityChip(f.severity)}</td>
            <td><div class="cell-main truncate" style="max-width:340px">${esc(f.name)}</div><div class="cell-sub mono">${esc(f.host || "")}</div></td>
            <td>${confidenceChip(f.confidence, f.confidence_score)}</td>
            <td>${statusBadge(f.status)}</td>
            <td class="muted">${timeAgo(f.created_at)}</td>
          </tr>`).join("")}</tbody>
        </table></div>` : emptyState({ title: "No findings yet", text: "Findings from this project's scans will appear here.", iconName: "shield" })}
      </section>
    </div>

    <div class="col" style="gap:16px">
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">Severity mix</h2><p class="card-sub">Across all project findings</p></div></div>
        <div class="card-body">
          <div class="donut-wrap">${donut(sev, 118, 12)}${severityLegend(sev)}</div>
        </div>
      </section>
      ${projectFindingsCard(findings)}
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">About</h2><p class="card-sub">Scope metadata</p></div></div>
        <div class="card-body">
          <div class="scan-meta-grid">
            <div class="scan-meta-item"><p class="detail-label">Client</p><div class="scan-meta-value">${esc(project.client || "—")}</div></div>
            <div class="scan-meta-item"><p class="detail-label">Status</p><div class="scan-meta-value">${statusBadge(project.status)}</div></div>
            <div class="scan-meta-item"><p class="detail-label">Created</p><div class="scan-meta-value">${fmtDate(project.created_at)}</div></div>
            <div class="scan-meta-item"><p class="detail-label">Updated</p><div class="scan-meta-value">${project.updated_at ? timeAgo(project.updated_at) : "—"}</div></div>
          </div>
          ${project.tags.length ? `<p class="detail-label mt-16">Tags</p><div class="row wrap">${project.tags.map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</div>` : ""}
        </div>
      </section>
    </div>
  </div>
  </div>

  <div id="pr-credentials" class="tab-panel" hidden></div>
  <div id="pr-assets" class="tab-panel" hidden></div>
  `;

  let credentials = null;
  let credentialsError = "";
  let credentialsLoading = false;
  let assets = null;
  let assetsError = "";
  let assetsLoading = false;

  function renderCredentials() {
    const el = outlet.querySelector("#pr-credentials");
    if (!el) return;
    if (credentialsLoading) {
      el.innerHTML = `<div class="card"><div class="loading-inline"><span class="spinner"></span>Loading credentials…</div></div>`;
      return;
    }
    if (credentialsError) {
      el.innerHTML = `<div class="card"><div class="card-body"><div class="banner banner-warn">${icon("lock")}<div class="banner-body"><div class="banner-title">Credential store unavailable</div><div class="banner-text">${esc(credentialsError)}</div></div></div></div></div>`;
      return;
    }
    const list = credentials || [];
    el.innerHTML = `<section class="card">
      <div class="card-head">
        <div><h2 class="card-title">Credentials</h2><p class="card-sub">Read-only authenticated inventory. Secrets are encrypted at rest and never displayed.</p></div>
        <button class="btn btn-primary btn-sm" type="button" id="pr-cred-add">${icon("plus")}Add credential</button>
      </div>
      ${list.length ? `<div class="table-wrap"><table class="data table-stack">
        <thead><tr><th>Name</th><th style="width:170px">Username / target</th><th style="width:120px">Auth</th><th style="width:120px">Port</th><th style="width:120px">Created</th><th style="width:80px"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${list.map((credential) => `<tr>
          <td data-label="Name"><div class="row" style="gap:8px"><span class="cred-icon">${icon("lock")}</span><div><div class="cell-main">${esc(credential.name || "Unnamed credential")}</div><div class="cell-sub">${esc(credential.protocol || "ssh")} · write-only secret</div></div></div></td>
          <td data-label="Username / target"><span class="mono">${esc(credential.username || "—")}@${esc(credential.target || "target")}</span></td>
          <td data-label="Auth"><span class="chip">${esc(credential.auth_type || "password")}</span></td>
          <td data-label="Port" class="mono">${esc(String(credential.port || 22))}</td>
          <td data-label="Created" class="muted nowrap">${credential.created_at ? timeAgo(credential.created_at) : "—"}</td>
          <td data-label="" class="stack-actions"><div class="row-actions"><button class="icon-btn sm" type="button" data-edit-cred="${esc(credential.id)}" aria-label="Edit credential ${esc(credential.name || "")}" title="Edit credential">${icon("edit")}</button><button class="icon-btn sm" type="button" data-delete-cred="${esc(credential.id)}" aria-label="Delete credential ${esc(credential.name || "")}" title="Delete credential">${icon("trash")}</button></div></td>
        </tr>`).join("")}</tbody>
      </table></div>` : emptyState({
        title: "No credentials",
        text: "Add an SSH credential for host inventory and audits, an AWS key or Azure service principal for cloud audits, or a web session header for authenticated web scanning.",
        iconName: "lock",
        actions: `<button class="btn btn-primary btn-sm" type="button" data-add-cred-inline>${icon("plus")}Add credential</button>`,
      })}
      <div class="card-foot"><span class="muted small">${fmtNumber(list.length)} credential${list.length === 1 ? "" : "s"}</span><span class="muted small">Secrets are never returned by the API</span></div>
    </section>`;
    el.querySelector("#pr-cred-add")?.addEventListener("click", () => openCredentialModal());
    el.querySelector("[data-add-cred-inline]")?.addEventListener("click", () => openCredentialModal());
    el.querySelectorAll("[data-delete-cred]").forEach((btn) => btn.addEventListener("click", () => deleteCredential(btn.dataset.deleteCred)));
    el.querySelectorAll("[data-edit-cred]").forEach((btn) => btn.addEventListener("click", () => {
      const credential = (credentials || []).find((item) => item.id === btn.dataset.editCred);
      if (credential) openCredentialModal(credential);
    }));
  }

  async function loadCredentials(force = false) {
    if (credentials !== null && !force) { renderCredentials(); return; }
    credentialsLoading = true;
    credentialsError = "";
    renderCredentials();
    try {
      const data = await api.credentials(project.id);
      credentials = Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : [];
      const badge = outlet.querySelector("#pr-cred-count");
      if (badge) badge.textContent = fmtNumber(credentials.length);
    } catch (error) {
      if (error?.name === "AbortError") return;
      credentials = [];
      credentialsError = error.status === 404 || error.status === 405
        ? "This Assay build does not expose the credentials API yet."
        : error.message;
    } finally {
      credentialsLoading = false;
      renderCredentials();
    }
  }

  function openCredentialModal(editing = null) {
    const isEdit = Boolean(editing && editing.id);
    const modal = openModal({
      title: isEdit ? "Edit credential" : "Add credential",
      subtitle: isEdit
        ? "Update metadata or rotate the secret. Blank secret fields keep the stored value."
        : "Secrets are encrypted at rest and never returned. Use read-only AWS and Azure identities; Windows uses WinRM; web sessions drive authenticated scanning.",
      body: `<form id="cred-form" class="stack-sm">
        <div class="form-grid" style="gap:12px">
          <div class="field"><label for="cr-name">Name <span class="req">*</span></label><input class="input" id="cr-name" maxlength="120" placeholder="e.g. Linux fleet read-only" value="${esc(editing?.name || "")}"></div>
          <div class="field"><label for="cr-auth">Authentication</label><select class="select" id="cr-auth"><option value="password">SSH password</option><option value="key">SSH private key</option><option value="windows">Windows (WinRM) password</option><option value="aws">AWS access key</option><option value="azure">Azure service principal</option><option value="http">Web session (header / cookie / basic)</option></select></div>
          <div class="field"><label for="cr-user" id="cr-user-label">Username <span class="req">*</span></label><input class="input mono" id="cr-user" maxlength="120" autocomplete="username" placeholder="aegis-audit" value="${esc(editing?.username || "")}"></div>
          <div class="field"><label for="cr-port" id="cr-port-label">SSH port</label><input class="input" id="cr-port" type="number" min="1" max="65535" value="${esc(String(editing?.port || 22))}"></div>
          <div class="field full"><label for="cr-target" id="cr-target-label">Target host <span class="req">*</span></label><input class="input mono" id="cr-target" maxlength="255" placeholder="10.10.4.12 or app.example.com" value="${esc(editing?.target || "")}"></div>
          <div class="field full" id="cr-secret-field"><label for="cr-secret" id="cr-secret-label">Password <span class="req">*</span></label><input class="input" id="cr-secret" type="password" autocomplete="new-password" placeholder="Write-only — never displayed again"></div>
          <div class="field full" id="cr-key-field" hidden><label for="cr-key">Private key <span class="req">*</span></label><textarea class="textarea mono" id="cr-key" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea><span class="hint">Never displayed after saving. Use a dedicated read-only audit account.</span></div>
          <div class="field full" id="cr-passphrase-field" hidden><label for="cr-passphrase" id="cr-passphrase-label">Key passphrase <span class="hint" style="font-weight:400">optional, keys only</span></label><input class="input" id="cr-passphrase" type="password" autocomplete="new-password"></div>
        </div>
        <div class="banner banner-info">${icon("lock")}<div class="banner-body"><div class="banner-title">Least privilege</div><div class="banner-text">Only allow the <span class="mono">uname</span>, OS release, hostname and package query commands. Do not use root or sudo-capable accounts.</div></div></div>
        <div id="cr-error" hidden></div>
      </form>`,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button><button class="btn btn-primary" type="button" data-save>${isEdit ? "Save changes" : "Add credential"}</button>`,
      onMount(panel) {
        const auth = panel.querySelector("#cr-auth");
        const secretField = panel.querySelector("#cr-secret-field");
        const keyField = panel.querySelector("#cr-key-field");
        const passphraseField = panel.querySelector("#cr-passphrase-field");
        const sync = () => {
          const kind = auth.value;
          const isKey = kind === "key";
          const isAws = kind === "aws";
          const azure = kind === "azure";
          panel.querySelector("#cr-port").closest(".field").hidden = azure || isAws;
          panel.querySelector("#cr-target").placeholder = azure ? "Subscription UUID" : isAws ? "Region" : "Target";
          const advice = panel.querySelector(".banner-info .banner-text");
          if (advice) advice.textContent = azure
            ? "Use a dedicated Entra application with Security Reader on this subscription. Enter the client secret value. Create a new credential to change the identity."
            : isAws ? "Use a dedicated read-only identity. Include the session token for temporary credentials."
            : "Use an assessment identity with the minimum permissions needed.";
          const isHttp = kind === "http";
          const isWindows = kind === "windows";
          secretField.hidden = isKey;
          keyField.hidden = !isKey;
          if (passphraseField) passphraseField.hidden = !(isKey || isAws || azure);
          panel.querySelector("#cr-secret").required = !isKey;
          panel.querySelector("#cr-key").required = isKey;
          panel.querySelector("#cr-user-label").textContent = azure ? "Application (client) ID" : isAws ? "Access key ID"
            : isHttp ? "Header name or mode" : "Username";
          panel.querySelector("#cr-user").placeholder = azure ? "Application UUID" : isAws ? "AKIA…"
            : isHttp ? "Authorization / Cookie / X-Api-Key / basic / bearer" : "aegis-audit";
          panel.querySelector("#cr-secret-label").textContent = azure ? "Client secret value" : isAws ? "Secret access key"
            : isHttp ? "Header value or token"
            : isWindows ? "Windows password" : "Password";
          panel.querySelector("#cr-secret").placeholder = isEdit
            ? "Leave blank to keep the stored secret" : "Write-only — never displayed again";
          panel.querySelector("#cr-passphrase-label").textContent = azure ? "Directory (tenant) ID" : isAws
            ? "Session token (optional)" : "Key passphrase (optional)";
          panel.querySelector("#cr-target-label").textContent = azure ? "Subscription ID" : isAws ? "Region (optional)"
            : isHttp ? "URL prefix (optional)" : "Target host";
          panel.querySelector("#cr-target").required = !(isAws || isHttp);
          panel.querySelector("#cr-port-label").textContent = isWindows ? "WinRM port"
            : isAws ? "Port" : isHttp ? "Port" : "SSH port";
          if (!isEdit) {
            panel.querySelector("#cr-port").value = isWindows ? "5985"
              : isAws || azure || isHttp ? "443" : "22";
          }
        };
        auth.addEventListener("change", sync);
        if (editing?.auth_type) auth.value = editing.auth_type;
        sync();
        panel.querySelector("[data-save]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const errorBox = panel.querySelector("#cr-error");
          const isKey = auth.value === "key";
          const secret = isKey ? panel.querySelector("#cr-key").value.trim()
            : panel.querySelector("#cr-secret").value;
          const payload = {
            name: panel.querySelector("#cr-name").value.trim(),
            username: panel.querySelector("#cr-user").value.trim(),
            auth_type: auth.value,
            secret: secret || undefined,
            passphrase: panel.querySelector("#cr-passphrase").value || undefined,
            target: panel.querySelector("#cr-target").value.trim(),
            port: Number(panel.querySelector("#cr-port").value) || 22,
          };
          const targetRequired = !(auth.value === "aws" || auth.value === "http");
          if (auth.value === "azure" && !isEdit && !payload.passphrase) {
            errorBox.hidden = false;
            errorBox.textContent = "Enter the Directory (tenant) ID.";
            return;
          }
          if (!payload.name || !payload.username
              || (targetRequired && !payload.target)
              || (!isEdit && !secret)) {
            errorBox.hidden = false;
            errorBox.innerHTML = `<div class="banner banner-warn">${icon("alert")}<div class="banner-body"><div class="banner-title">Missing fields</div><div class="banner-text">Name, username${isEdit ? "" : ", secret"} and (for SSH/Windows) a target are required.</div></div></div>`;
            return;
          }
          setButtonBusy(btn, true, "Saving…");
          try {
            if (isEdit) {
              await api.updateCredential(editing.id, payload);
              toast("Credential updated", "success");
            } else {
              await api.createCredential(project.id, payload);
              toast("Credential stored (secret encrypted at rest)", "success");
            }
            modal.close();
            credentials = null;
            await loadCredentials(true);
          } catch (error) {
            setButtonBusy(btn, false);
            errorBox.hidden = false;
            errorBox.innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Could not store credential</div><div class="banner-text">${esc(error.status === 404 ? "The credentials API is not available on this build." : error.message)}</div></div></div>`;
          }
        });
      },
    });
    return modal;
  }

  async function deleteCredential(id) {
    const credential = (credentials || []).find((item) => item.id === id);
    const ok = await confirmDialog({
      title: "Delete credential?",
      message: `“${credential?.name || "This credential"}” will be removed. Scans that already used it keep their evidence; the secret is deleted permanently.`,
      confirmLabel: "Delete credential",
    });
    if (!ok) return;
    try {
      await api.deleteCredential(id);
      toast("Credential deleted", "success");
      credentials = null;
      await loadCredentials(true);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function renderAssets() {
    const el = outlet.querySelector("#pr-assets");
    if (!el) return;
    if (assetsLoading) {
      el.innerHTML = `<div class="card"><div class="loading-inline"><span class="spinner"></span>Loading assets…</div></div>`;
      return;
    }
    if (assetsError) {
      el.innerHTML = `<div class="card"><div class="card-body"><div class="banner banner-warn">${icon("server")}<div class="banner-body"><div class="banner-title">Asset inventory unavailable</div><div class="banner-text">${esc(assetsError)}</div></div></div></div></div>`;
      return;
    }
    const rows = assets || [];
    el.innerHTML = `<section class="card">
      <div class="card-head"><div><h2 class="card-title">Project assets</h2><p class="card-sub">De-duplicated hosts observed across this project's scans</p></div><a class="card-link" href="#/assets?project=${esc(project.id)}">Open inventory ${icon("arrowRight")}</a></div>
      ${rows.length ? `<div class="table-wrap"><table class="data table-stack">
        <thead><tr><th>Asset</th><th style="width:150px">OS</th><th style="width:70px">Services</th><th style="width:150px">Findings</th><th style="width:80px">Risk</th><th style="width:90px">Last seen</th></tr></thead>
        <tbody>${rows.map((asset) => `<tr class="clickable" data-href="#/assets/${esc(asset.id)}">
          <td data-label="Asset"><div class="cell-main mono">${esc(asset.host || "—")}</div><div class="cell-sub">${esc(asset.ip || "")}</div></td>
          <td data-label="OS"><div class="truncate" style="max-width:150px">${esc(asset.os_name || asset.os_family || "—")}</div>${asset.eol ? eolBadge(true) : ""}</td>
          <td data-label="Services" class="num">${fmtNumber(asset.service_count)}</td>
          <td data-label="Findings">${severityMini(asset.severity)}</td>
          <td data-label="Risk">${riskPill(asset.risk_score ?? (Number(asset.severity?.critical || 0) * 10 + Number(asset.severity?.high || 0) * 5 + Number(asset.severity?.medium || 0) * 2 + Number(asset.severity?.low || 0)))}</td>
          <td data-label="Last seen" class="muted nowrap">${asset.last_seen ? timeAgo(asset.last_seen) : "—"}</td>
        </tr>`).join("")}</tbody>
      </table></div>` : emptyState({ title: "No assets inventoried", text: "Run an nmap or credentialed SSH scan to build the asset inventory.", iconName: "server", actions: `<a class="btn btn-primary btn-sm" href="#/scans/new?project=${esc(project.id)}">${icon("play")}New scan</a>` })}
      <div class="card-foot"><span class="muted small">${fmtNumber(rows.length)} assets</span><span class="muted small">${fmtNumber(rows.filter((asset) => asset.eol).length)} end-of-life</span></div>
    </section>`;
    el.querySelectorAll("[data-href]").forEach((row) => row.addEventListener("click", () => ctx.navigate(row.dataset.href.replace(/^#/, ""))));
  }

  async function loadAssets(force = false) {
    if (assets !== null && !force) { renderAssets(); return; }
    assetsLoading = true;
    assetsError = "";
    renderAssets();
    try {
      const data = await api.assets({ project_id: project.id, limit: 200 });
      assets = (data?.items || []).map((asset) => ({ ...asset, severity: asset.severity || {} }));
    } catch (error) {
      if (error?.name === "AbortError") return;
      assets = [];
      assetsError = error.status === 404 || error.status === 405
        ? "This Assay build does not expose the asset inventory API yet."
        : error.message;
    } finally {
      assetsLoading = false;
      renderAssets();
    }
  }

  function setTab(tab, { updateUrl = true } = {}) {
    const valid = ["overview", "credentials", "assets"].includes(tab) ? tab : "overview";
    outlet.querySelectorAll("[data-project-tab]").forEach((btn) => {
      const active = btn.dataset.projectTab === valid;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    outlet.querySelector("#pr-overview").hidden = valid !== "overview";
    outlet.querySelector("#pr-credentials").hidden = valid !== "credentials";
    outlet.querySelector("#pr-assets").hidden = valid !== "assets";
    if (valid === "credentials") loadCredentials();
    if (valid === "assets") loadAssets();
    if (updateUrl) writeQuery({ tab: valid === "overview" ? null : valid }, { keep: true });
  }

  outlet.querySelectorAll("[data-project-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.projectTab));
  });
  const initialTab = ctx.query.get("tab");
  if (["credentials", "assets"].includes(initialTab)) setTab(initialTab, { updateUrl: false });
  else if (initialTab) setTab("overview", { updateUrl: false });

  function bind() {
    outlet.querySelectorAll("[data-href]").forEach((tr) => {
      tr.addEventListener("click", (event) => {
        if (event.target.closest("a, button")) return;
        ctx.navigate(tr.dataset.href.replace(/^#/, ""));
      });
    });
    outlet.querySelectorAll("[data-add-inline]").forEach((btn) => btn.addEventListener("click", openAddTargets));
    outlet.querySelectorAll("[data-remove-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ok = await confirmDialog({
          title: "Remove target?",
          message: `“${btn.dataset.targetValue}” will no longer be in scope for future scans. Existing findings are kept.`,
          confirmLabel: "Remove target",
        });
        if (!ok) return;
        try {
          await api.deleteTarget(btn.dataset.removeTarget);
          toast("Target removed", "success");
          ctx.reload();
        } catch (error) {
          toast(error.message, "error");
        }
      });
    });
  }

  function openAddTargets() {
    openModal({
      title: "Add targets",
      subtitle: "One domain, URL, IP or CIDR range per line.",
      body: `<form id="target-form" class="add-target">
        <div class="field"><label for="tf-values">Targets <span class="req">*</span></label>
          <textarea class="textarea mono" id="tf-values" rows="6" placeholder="app.example.com&#10;https://api.example.com&#10;203.0.113.24&#10;10.10.4.0/24"></textarea>
          <span class="hint">Duplicates and invalid entries are rejected safely.</span></div>
        <div class="field"><label for="tf-label">Label <span class="hint" style="font-weight:400">optional</span></label>
          <input class="input" id="tf-label" placeholder="e.g. Production edge"></div>
        <div id="tf-result"></div>
      </form>`,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button>
        <button class="btn btn-ghost" type="button" data-validate>${icon("checkCircle")}Validate</button>
        <button class="btn btn-primary" type="button" data-add>Add targets</button>`,
      onMount(panel, close) {
        const values = () => panel.querySelector("#tf-values").value.split("\n").map((v) => v.trim()).filter(Boolean);
        panel.querySelector("#tf-values").focus();
        panel.querySelector("[data-validate]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const list = values();
          if (!list.length) return;
          btn.disabled = true;
          try {
            const result = await api.validateTargets(project.id, list);
            const items = result?.items || [];
            panel.querySelector("#tf-result").innerHTML = `<div class="validate-list">${items.map((item) => `
              <div class="validate-row ${item.valid === false || item.error ? "bad" : "ok"}">
                ${icon(item.valid === false || item.error ? "x" : "check")}
                <span class="mono">${esc(item.value || item.input)}</span>
                <span>${esc(item.valid === false ? (item.error || "invalid") : (item.kind || "valid"))}</span>
              </div>`).join("")}</div>`;
          } catch (error) {
            panel.querySelector("#tf-result").innerHTML = `<p class="error-text">${esc(error.message)}</p>`;
          } finally {
            btn.disabled = false;
          }
        });
        panel.querySelector("[data-add]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const list = values();
          if (!list.length) { panel.querySelector("#tf-values").focus(); return; }
          btn.disabled = true;
          try {
            const result = await api.addTargets(project.id, { values: list, label: panel.querySelector("#tf-label").value.trim() });
            const added = (result?.items || []).length;
            const rejected = result?.rejected || [];
            toast(`${added} target${added === 1 ? "" : "s"} added${rejected.length ? ` · ${rejected.length} rejected` : ""}`, added ? "success" : "warn");
            close();
            ctx.reload();
          } catch (error) {
            btn.disabled = false;
            toast(error.message, "error");
          }
        });
      },
    });
  }

  async function openBulkValidate() {
    openModal({
      title: "Bulk validate targets",
      subtitle: "Check syntax, duplicates and scope before adding.",
      size: "modal-lg",
      body: `<div class="field"><label for="bv-values">Candidate targets</label>
        <textarea class="textarea mono" id="bv-values" rows="7" placeholder="One per line: app.example.com, https://api.example.com, 203.0.113.0/24"></textarea></div>
        <div id="bv-result" class="mt-12"></div>`,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Close</button>
        <button class="btn btn-primary" type="button" data-run>${icon("checkCircle")}Validate</button>`,
      onMount(panel) {
        panel.querySelector("#bv-values").focus();
        panel.querySelector("[data-run]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const list = panel.querySelector("#bv-values").value.split("\n").map((v) => v.trim()).filter(Boolean);
          if (!list.length) return;
          btn.disabled = true;
          try {
            const result = await api.validateTargets(project.id, list);
            const items = result?.items || [];
            const valid = items.filter((i) => i.valid !== false && !i.error).length;
            panel.querySelector("#bv-result").innerHTML = `<div class="row-between mb-8"><span class="small muted">${items.length} checked · ${valid} valid</span><span class="small ${valid === items.length ? "success-text" : "error-text"}">${items.length - valid} need attention</span></div>
              <div class="validate-list" style="max-height:260px">${items.map((item) => `
                <div class="validate-row ${item.valid === false || item.error ? "bad" : "ok"}">${icon(item.valid === false || item.error ? "x" : "check")}<span class="mono">${esc(item.value || item.input)}</span><span>${esc(item.error || item.kind || "valid")}</span></div>`).join("")}</div>`;
          } catch (error) {
            panel.querySelector("#bv-result").innerHTML = `<p class="error-text">${esc(error.message)}</p>`;
          } finally {
            btn.disabled = false;
          }
        });
      },
    });
  }

  outlet.querySelector("#pr-add").addEventListener("click", openAddTargets);
  outlet.querySelector("#pr-validate").addEventListener("click", openBulkValidate);
  outlet.querySelector("#pr-edit").addEventListener("click", () => {
    const editing = { ...project };
    openModal({
      title: "Edit project",
      body: `<form id="pe-form" class="col" style="gap:14px">
        <div class="field"><label for="pe-name">Name <span class="req">*</span></label><input class="input" id="pe-name" value="${esc(editing.name)}" maxlength="120"></div>
        <div class="field"><label for="pe-client">Client</label><input class="input" id="pe-client" value="${esc(editing.client || "")}" maxlength="160"></div>
        <div class="field"><label for="pe-desc">Description</label><textarea class="textarea" id="pe-desc" rows="3">${esc(editing.description || "")}</textarea></div>
        <div class="grid-2" style="gap:12px">
          <div class="field"><label for="pe-status">Status</label><select class="select" id="pe-status">
            ${PROJECT_STATUSES.map((s) => `<option value="${s}" ${editing.status === s ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
          </select></div>
          <div class="field"><label for="pe-tags">Tags</label><input class="input" id="pe-tags" value="${esc((editing.tags || []).join(", "))}" placeholder="comma separated"></div>
        </div>
      </form>`,
      footer: `<button class="btn btn-ghost" data-modal-close>Cancel</button><button class="btn btn-primary" type="button" data-save>Save changes</button>`,
      onMount(panel, close) {
        panel.querySelector("[data-save]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const name = panel.querySelector("#pe-name").value.trim();
          if (!name) { panel.querySelector("#pe-name").focus(); return; }
          btn.disabled = true;
          try {
            await api.updateProject(project.id, {
              name,
              client: panel.querySelector("#pe-client").value.trim(),
              description: panel.querySelector("#pe-desc").value.trim(),
              status: panel.querySelector("#pe-status").value,
              tags: panel.querySelector("#pe-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
            });
            toast("Project updated", "success");
            close();
            ctx.reload();
          } catch (error) {
            btn.disabled = false;
            toast(error.message, "error");
          }
        });
      },
    });
  });
  outlet.querySelector("#pr-delete").addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: "Delete project?",
      message: `“${project.name}”, its targets, scans, findings and reports will be permanently removed.`,
      confirmLabel: "Delete project",
    });
    if (!ok) return;
    try {
      await api.deleteProject(project.id);
      store.invalidate("projects:all");
      toast("Project deleted", "success");
      ctx.navigate("/projects");
    } catch (error) {
      toast(error.message, "error");
    }
  });

  bind();
}
