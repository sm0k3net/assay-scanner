/* Reports — generate, filter, download and regenerate assessment artefacts. */

import { request, api, reportDownloadUrl } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtBytes, fmtDateTime, timeAgo, emptyState, errorCard,
  skeletonTable, toast, openModal, setButtonBusy, debounce, writeQuery, filterChip,
  initFilterSheet, statusBadge,
} from "../ui.js";

const FORMATS = [
  ["html", "HTML report", "Client-ready report with embedded evidence."],
  ["pdf", "PDF report", "Print-ready executive and technical report."],
  ["csv", "CSV export", "Findings spreadsheet for remediation tracking."],
];

function formatBadge(format) {
  const key = String(format || "html").toLowerCase();
  const safe = ["html", "pdf", "csv"].includes(key) ? key : "html";
  return `<span class="format-badge format-${safe}">${esc(safe)}</span>`;
}

function reportIcon(format) {
  return `<span class="report-icon"><span class="format-badge format-${esc(String(format || "html").toLowerCase())}">${esc(String(format || "html").toUpperCase())}</span></span>`;
}

function normalise(report, scan) {
  return {
    ...report,
    id: String(report?.id || ""),
    scan_id: String(report?.scan_id || scan?.id || ""),
    format: String(report?.format || "html").toLowerCase(),
    size: Number(report?.size || 0),
    created_at: report?.created_at || null,
    scan_name: report?.scan_name || scan?.name || "",
    project_id: report?.project_id || scan?.project_id || "",
    project_name: report?.project_name || scan?.project_name || "",
  };
}

export async function reportsView(ctx) {
  const { outlet } = ctx;
  const state = {
    q: ctx.query.get("q") || "",
    project: ctx.query.get("project") || "",
    format: ["html", "pdf", "csv"].includes((ctx.query.get("format") || "").toLowerCase()) ? ctx.query.get("format").toLowerCase() : "",
  };
  ctx.setTitle("Reports");
  ctx.setCrumb([{ label: "Reports" }]);
  outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Reports</h1><p class="page-sub">Generated assessment artefacts across every scan.</p></div></div>${skeletonTable(7)}`;

  let projects = [];
  let scans = [];
  let reports = [];
  let offset=0, total=0, sequence=0;
  const size=30;
  let inventory=ctx.query.get("view")==="inventory";
  if(inventory) state.format="";
  const scanMap = new Map();
  try {
    const [projectData, scanData] = await Promise.all([
      store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000),
      api.scans({ limit: 150 }, { signal: ctx.signal }),
    ]);
    projects = (projectData?.items || []).slice().sort((a, b) => String(a.name).localeCompare(String(b.name)));
    scans = scanData?.items || [];
    for (const scan of scans) scanMap.set(scan.id, scan);
  } catch (error) {
    if (error?.name === "AbortError") return;
    outlet.innerHTML = errorCard(error.message, { title: "Reports could not load" });
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  if (ctx.signal.aborted) return;

  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("report")}Deliverables</div>
      <h1 class="page-title">Reports</h1>
      <p class="page-sub">Download assessment files or review the latest inventory and control evidence.</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" href="#/scans">${icon("target")}Browse scans</a>
      <button class="btn btn-primary" type="button" id="rp-generate">${icon("plus")}Generate report</button>
    </div>
  </div>

  <div class="row wrap mb-16" style="gap:8px">
    <button class="btn" id="rp-scans">Scan reports</button>
    <button class="btn" id="rp-inventory">Inventory &amp; compliance</button>
    <span class="spacer"></span><div class="row wrap" style="gap:8px" id="rp-summary"></div>
  </div>
  <div class="filters" role="search">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="rp-q" type="search" placeholder="Search scan or project…" value="${esc(state.q)}" aria-label="Search reports" autocomplete="off">
    </div>
    <select class="select" id="rp-project" aria-label="Project">
      <option value="">All projects</option>
      ${projects.map((project) => `<option value="${esc(project.id)}" ${project.id === state.project ? "selected" : ""}>${esc(project.name)}</option>`).join("")}
    </select>
    <select class="select" id="rp-format" aria-label="Format">
      <option value="">All formats</option>
      ${FORMATS.map(([value, label]) => `<option value="${value}" ${value === state.format ? "selected" : ""}>${esc(label)}</option>`).join("")}
    </select>
    <div class="spacer"></div>
    <button class="btn btn-subtle btn-sm" type="button" id="rp-clear">Clear</button>
  </div>
  <div class="filters-meta">
    <div class="filter-chips" id="rp-chips"></div>
    <div class="row" style="gap:8px">
      <span class="result-count" id="rp-count">${fmtNumber(reports.length)} reports</span>
      <button class="btn btn-ghost btn-sm filter-toggle" type="button" data-filter-open aria-expanded="false" aria-label="Open report filters">${icon("filter")}<span data-filter-label>Filters</span><span class="count-pill" data-filter-count hidden></span></button>
    </div>
  </div>
  <div id="rp-table">${skeletonTable(7)}</div>
  <div class="row mt-16" style="gap:10px" id="rp-pages" hidden>
    <button class="btn btn-subtle" id="rp-prev">Previous</button><span id="rp-range"></span>
    <button class="btn btn-subtle" id="rp-next">Next</button></div>`;

  const tableEl = outlet.querySelector("#rp-table");
  const countEl = outlet.querySelector("#rp-count");
  const chipsEl = outlet.querySelector("#rp-chips");
  const cleanupSheet = initFilterSheet(outlet);

  function projectName(id) {
    return projects.find((project) => project.id === id)?.name || id;
  }

  function persist() {
    writeQuery({
      q: state.q.trim() || null,
      project: state.project || null,
      view:inventory?"inventory":null, format: state.format || null,
    }, { replace: true });
  }

  function renderChips() {
    const chips = [];
    if (state.q) chips.push(filterChip("Search", state.q, "q"));
    if (state.project) chips.push(filterChip("Project", projectName(state.project), "project"));
    if (state.format) chips.push(filterChip("Format", state.format.toUpperCase(), "format"));
    chipsEl.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="rp-clear-inline">Clear all</button>`
      : `<span class="small muted">All report artefacts</span>`;
    chipsEl.querySelector("#rp-clear-inline")?.addEventListener("click", clear);
  }

  function render() {
    const rows = reports;
    const filtered = state.q || state.project || state.format;
    countEl.innerHTML = `<strong>${fmtNumber(total)}</strong> report${total === 1 ? "" : "s"}`;
    if (!rows.length) {
      tableEl.innerHTML = `<div class="card">${emptyState({
        title: filtered ? "No reports match these filters" : "No reports generated yet",
        text: filtered ? "Clear the format or project filter, or search a different scan." : "Generate an HTML, PDF or CSV report from a completed scan.",
        iconName: "report",
        actions: filtered ? `<button class="btn btn-ghost btn-sm" type="button" data-clear-inline>${icon("x")}Clear filters</button>` : `<button class="btn btn-primary btn-sm" type="button" id="rp-generate-empty">${icon("plus")}Generate report</button>`,
      })}</div>`;
      tableEl.querySelector("[data-clear-inline]")?.addEventListener("click", clear);
      tableEl.querySelector("#rp-generate-empty")?.addEventListener("click", openGenerate);
      renderChips();
      return;
    }
    tableEl.innerHTML = `<div class="card">
      <div class="table-wrap">
        <table class="data table-stack">
          <thead><tr><th>Report</th><th style="width:220px">Scan</th><th style="width:170px">Project</th><th style="width:90px">Size</th><th style="width:150px">Generated</th><th style="width:170px"><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${rows.map((report) => `<tr>
            <td data-label="Report"><div class="row" style="gap:9px">${reportIcon(report.format)}<div><div class="cell-main">${esc(report.format.toUpperCase())} report</div><div class="cell-sub mono">${esc(report.id || "—")}</div></div></div></td>
            <td data-label="Scan"><a class="scan-name" href="#/scans/${esc(report.scan_id)}">${esc(report.scan_name || report.scan_id || "Untitled scan")}</a><div class="scan-sub">${report.scan_id ? `scan ${esc(report.scan_id)}` : ""}</div></td>
            <td data-label="Project">${report.project_id ? `<a class="small" href="#/projects/${esc(report.project_id)}">${esc(report.project_name || projectName(report.project_id))}</a>` : '<span class="faint">—</span>'}</td>
            <td data-label="Size" class="num mono muted">${esc(fmtBytes(report.size))}</td>
            <td data-label="Generated"><div class="nowrap">${timeAgo(report.created_at)}</div><div class="tiny faint">${esc(fmtDateTime(report.created_at))}</div></td>
            <td data-label="" class="stack-actions"><div class="row-actions">
              <a class="btn btn-ghost btn-sm" href="${esc(reportDownloadUrl(report))}" download>${icon("download")}Download</a>
              <button class="icon-btn sm" type="button" data-regenerate="${esc(report.scan_id)}" data-format="${esc(report.format)}" title="Regenerate ${esc(report.format.toUpperCase())}" aria-label="Regenerate ${esc(report.format.toUpperCase())} report">${icon("refresh")}</button>
            </div></td>
          </tr>`).join("")}</tbody>
        </table>
      </div>
      <div class="card-foot"><span class="muted small">${fmtNumber(rows.length)} of ${fmtNumber(total)} reports</span><span class="muted small">${esc(fmtBytes(rows.reduce((sum, report) => sum + Number(report.size || 0), 0)))}</span></div>
    </div>`;
    tableEl.querySelectorAll("[data-regenerate]").forEach((btn) => btn.addEventListener("click", () => regenerate(btn.dataset.regenerate, btn.dataset.format, btn)));
    renderChips();
  }

  const get=id=>outlet.querySelector("#rp-"+id);
  function evidence(rows){
    countEl.textContent=total+" latest records";
    get("summary").textContent="Latest per asset and source · Current project policy";
    tableEl.innerHTML=rows.length?`<div class="card"><div class="table-wrap"><table class="data">
      <thead><tr><th>Asset / project</th><th>Source</th><th>Profile</th><th>Packages</th><th>Observed</th><th>Review</th></tr></thead>
      <tbody>${rows.map(r=>`<tr><td><a href="#/assets/${encodeURIComponent(r.asset_id)}">${esc(r.host)}</a><div class="cell-sub">${esc(r.project)}</div></td>
        <td><span class="chip">${esc(r.source.toUpperCase())}</span></td><td>${esc(r.profile||"—")}<div class="cell-sub">${esc(r.benchmark||"")}</div></td>
        <td>${r.packages||"—"}</td><td>${esc(fmtDateTime(r.observed))}</td>
        <td><a class="btn btn-subtle btn-sm" download href="/api/assets/${encodeURIComponent(r.asset_id)}/inventory/report?source=${encodeURIComponent(r.source)}">${icon("download")}HTML</a></td></tr>`).join("")}</tbody></table></div></div>`:
      emptyState({title:"No matching inventory",text:"Import evidence on an asset or adjust the filters.",iconName:"layers"});
    renderChips();
  }
  async function refresh(start=0) {
    const token=++sequence;
    offset=start;
    get("pages").hidden=true;
    get("summary").replaceChildren();
    get("format").hidden=inventory;
    get("generate").hidden=inventory;
    get("q").placeholder=inventory?"Search host, project, profile or source…":"Search scan or project…";
    for(const [id,selected] of [["inventory",inventory],["scans",!inventory]]){
      get(id).className="btn "+(selected?"btn-primary":"btn-ghost");
      get(id).setAttribute("aria-pressed",String(selected));
    }
    tableEl.innerHTML=skeletonTable(5);
    countEl.textContent="Loading…";
    const params={limit:size,offset,q:state.q.trim(),project_id:state.project,format:state.format};
    try {
      const result=inventory?await request("/reports/inventory?"+new URLSearchParams(params),{signal:ctx.signal}):
        await api.reports(params,{signal:ctx.signal});
      if(token!==sequence || ctx.signal.aborted) return;
      total=result.total;
      if(offset && !result.items.length) return refresh();
      if(inventory) evidence(result.items);
      else {
        reports=result.items.map(r=>normalise(r,scanMap.get(r.scan_id)));
        const groups=result.breakdown||[];
        get("summary").innerHTML=groups.map(g=>`<span class="chip">${formatBadge(g.format)} ${fmtNumber(g.count)}</span>`).join("")+
          `<span class="chip">${fmtBytes(groups.reduce((n,g)=>n+g.bytes,0))}</span>`;
        render();
      }
      get("pages").hidden=total<=size;
      get("prev").disabled=!offset;
      get("next").disabled=offset+size>=total;
      get("range").textContent=`${offset+1}–${offset+result.items.length} of ${total}`;
    } catch(error) {
      if(token!==sequence || ctx.signal.aborted) return;
      countEl.textContent="Unavailable";
      tableEl.innerHTML=errorCard(error.message,{title:"Could not load reports"});
      tableEl.querySelector("[data-retry]")?.addEventListener("click",()=>refresh(offset));
    }
  }
  get("prev").onclick=()=>refresh(offset-size);
  get("next").onclick=()=>refresh(offset+size);
  for(const mode of ["inventory","scans"]) get(mode).onclick=()=>{
    inventory=mode==="inventory";
    state.format=get("format").value="";
    persist();
    refresh();
  };

  async function regenerate(scanId, format, btn) {
    if (!scanId) { toast("This report has no scan to regenerate from.", "error"); return; }
    setButtonBusy(btn, true, "…");
    try {
      await api.createReport(scanId, format);
      toast(`Regenerated ${format.toUpperCase()} report`, "success");
      await refresh();
    } catch (error) {
      setButtonBusy(btn, false);
      toast(error.message, "error");
    }
  }

  function openGenerate() {
    const available = scans.slice(0, 300);
    const modal = openModal({
      title: "Generate report",
      subtitle: "Choose a scan and an output format. Reports include evidence and triage context.",
      body: `<div class="stack-sm">
        <div class="field"><label for="rg-scan">Scan <span class="req">*</span></label>
          <select class="select" id="rg-scan">
            <option value="">Select a scan…</option>
            ${available.map((scan) => `<option value="${esc(scan.id)}">${esc(scan.project_name || "")} — ${esc(scan.name || scan.id)} (${esc(scan.status || "")})</option>`).join("")}
          </select>
          ${available.length ? "" : `<span class="hint">No scans available. <a href="#/scans/new">Start an assessment</a> first.</span>`}
        </div>
        <div class="field"><span class="field-label">Format</span>
          <div class="stack-sm">${FORMATS.map(([value, label, desc]) => `
            <label class="mode-card" style="align-items:flex-start">
              <input type="radio" name="rg-format" value="${value}" ${value === "html" ? "checked" : ""}>
              <span style="flex:1;min-width:0"><span class="row" style="gap:7px">${formatBadge(value)}<span class="setting-name">${esc(label)}</span></span><span class="setting-desc" style="display:block">${esc(desc)}</span></span>
            </label>`).join("")}</div>
        </div>
        <div id="rg-error" hidden></div>
      </div>`,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button><button class="btn btn-primary" type="button" data-generate ${available.length ? "" : "disabled"}>${icon("report")}Generate</button>`,
      onMount(panel) {
        panel.querySelector("[data-generate]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const scanId = panel.querySelector("#rg-scan").value;
          const format = panel.querySelector('input[name="rg-format"]:checked')?.value || "html";
          const errorBox = panel.querySelector("#rg-error");
          if (!scanId) { errorBox.hidden = false; errorBox.innerHTML = `<div class="banner banner-warn">${icon("alert")}<div class="banner-body"><div class="banner-title">Select a scan</div></div></div>`; return; }
          setButtonBusy(btn, true, "Generating…");
          try {
            const report = await api.createReport(scanId, format);
            toast(`${format.toUpperCase()} report generated`, "success");
            modal.close();
            if (report && !reports.some((row) => row.id === report.id)) {
              reports.unshift(normalise(report, scanMap.get(scanId)));
            }
            await refresh();
          } catch (error) {
            setButtonBusy(btn, false);
            errorBox.hidden = false;
            errorBox.innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Could not generate report</div><div class="banner-text">${esc(error.message)}</div></div></div>`;
          }
        });
      },
    });
    return modal;
  }

  function clear() {
    state.q = ""; state.project = ""; state.format = "";
    outlet.querySelector("#rp-q").value = "";
    outlet.querySelector("#rp-project").value = "";
    outlet.querySelector("#rp-format").value = "";
    persist();
    refresh();
  }

  const onSearch = debounce(() => {
    state.q = outlet.querySelector("#rp-q").value;
    persist();
    refresh();
  }, 260);
  outlet.querySelector("#rp-q").addEventListener("input", onSearch);
  outlet.querySelector("#rp-project").addEventListener("change", (event) => { state.project = event.target.value; persist(); refresh(); });
  outlet.querySelector("#rp-format").addEventListener("change", (event) => { state.format = event.target.value; persist(); refresh(); });
  outlet.querySelector("#rp-clear").addEventListener("click", clear);
  outlet.querySelector("#rp-generate").addEventListener("click", openGenerate);
  outlet.addEventListener("click", (event) => {
    const remove = event.target.closest("[data-remove-filter]");
    if (!remove) return;
    state[remove.dataset.removeFilter] = "";
    persist();
    refresh();
  });

  await refresh();

  return () => { onSearch.cancel(); cleanupSheet(); };
}
