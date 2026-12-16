import { mountMonitoring } from "./monitoring.js";
import { mountInventory, monitorInventory } from "./inventory.js";
/* Asset inventory — filters, table/cards, detail page and inspect drawer. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtDate, timeAgo, severityMini, severityChip, confidenceChip,
  statusBadge, emptyState, errorCard, skeletonTable, skeletonPage, toast, debounce,
  writeQuery, filterChip, initFilterSheet, openDrawer, exposureChip, eolBadge, kevBadge,
  riskPill, patchChip,
} from "../ui.js";

const OS_FAMILIES = [
  ["", "Any OS"],
  ["linux", "Linux"],
  ["windows", "Windows"],
  ["network", "Network"],
  ["unix", "Unix"], ["macos","macOS"], ["unknown","Unknown OS"],
  ["other", "Other"],
];
const CRITICALITIES = ["", "critical", "high", "medium", "low"];
const EXPOSURES = ["", "external", "internal", "partner"];

function normalizeAsset(raw) {
  const asset = raw && typeof raw === "object" ? raw : {};
  return {
    ...asset,
    id: String(asset.id || asset.host || ""),
    host: String(asset.host || asset.ip || "unknown"),
    ip: String(asset.ip || ""),
    hostname: String(asset.hostname || ""),
    os_family: String(asset.os_family || "").toLowerCase(),
    os_name: String(asset.os_name || ""),
    os_version: String(asset.os_version || ""),
    os_accuracy: Number(asset.os_accuracy || 0),
    owner: String(asset.owner || ""),
    criticality: String(asset.criticality || "medium").toLowerCase(),
    exposure: String(asset.exposure || "external").toLowerCase(),
    service_count: Number(asset.service_count || (Array.isArray(asset.services) ? asset.services.length : 0)),
    finding_count: Number(asset.finding_count || (Array.isArray(asset.findings) ? asset.findings.length : 0)),
    severity: asset.severity && typeof asset.severity === "object" ? asset.severity : {},
    first_seen: asset.first_seen || null,
    last_seen: asset.last_seen || null,
    eol: Boolean(asset.eol || asset.is_eol || asset.eol_products?.length),
    services: Array.isArray(asset.services) ? asset.services : [],
    findings: Array.isArray(asset.findings) ? asset.findings : [],
  };
}

function weight(asset) {
  if (asset.risk_score !== undefined && asset.risk_score !== null && asset.risk_score !== "") {
    return Number(asset.risk_score);
  }
  const sev = asset.severity || {};
  return Number(sev.critical || 0) * 10 + Number(sev.high || 0) * 5
    + Number(sev.medium || 0) * 2 + Number(sev.low || 0);
}

function osLine(asset) {
  const family = asset.os_family || "unknown";
  const label = asset.os_name || OS_FAMILIES.find(([key])=>key===family)?.[1] || family;
  const version = asset.os_version && !label.endsWith(asset.os_version) ? ` ${asset.os_version}` : "";
  return { family, label: `${label}${version}`.trim(), version };
}

const systems = {
  ubuntu: '<circle cx="12.5" cy="12.5" r="12" fill="#e95420"/><g fill="white" stroke="#e95420"><circle cx="12.5" cy="12.5" r="6.5" fill="none" stroke="white" stroke-width="3"/><circle cx="4.8" cy="12.5" r="2.6"/><circle cx="16.5" cy="5.9" r="2.6"/><circle cx="16.5" cy="19.1" r="2.6"/><path d="M12 12.5h10M12 12.5L8 5m4 7.5L8 20"/></g>',
  unix: '<rect x="1" y="3" width="23" height="19" rx="4" fill="#24576a"/><path d="M6 8l5 4-5 4m6 0h7" stroke="white" stroke-width="2" fill="none"/>',
  windows: '<path fill="#0878d1" d="M2 5l9-1.4V12H2zm10.5-1.6L23 2v10H12.5zM2 13.5h9V22l-9-1.4zm10.5 0H23V24l-10.5-1.7z"/>',
  linux: '<path fill="#18263b" d="M6 10C6 5 7 1 12 1s6 4 6 9c0 3 5 6 4 10-2 4-18 4-20 0-1-4 4-7 4-10Z"/><ellipse cx="12" cy="15" rx="6" ry="7" fill="white"/><g fill="white"><ellipse cx="10" cy="7" rx="1.6" ry="2.4"/><ellipse cx="14" cy="7" rx="1.6" ry="2.4"/></g><circle cx="10" cy="7" r=".8"/><circle cx="14" cy="7" r=".8"/><path fill="#edaa08" d="M8 9l4-2 4 2-4 3zM1 22l4-4 5 5-7 1zm22 0-4-4-5 5 7 1z"/>',
  macos: '<path fill="#334155" d="M16 5c-2 1-3 1-4 1 0-3 2-5 5-6 0 2 0 3-1 5Zm5 4c-4 3-3 7 1 9-2 5-4 7-7 5-2-1-3-1-6 0C5 25 1 15 3 10c2-4 5-5 9-3 3 0 5-3 9 2Z"/>'
};
function glyph(asset) {
  const family=/\bubuntu\b/i.test(asset.os_name)&&asset.os_family==="linux"?"ubuntu":asset.os_family;
  const art=Object.hasOwn(systems,family)?systems[family]:null;
  return `<span class="asset-glyph ${art?family:"network"}" aria-hidden="true">${art?`<svg viewBox="0 0 25 25">${art}</svg>`:icon(family==="network"?"globe":"server")}</span>`;
}
function endpoints(asset) {
  const rows=asset.service_preview||[];
  if(!rows.length) return asset.service_count?fmtNumber(asset.service_count)+" recorded":"No records";
  return `<div class="asset-ports">${rows.map(s=>`<span title="${esc([s.product,s.version,s.source||s.state].filter(Boolean).join(" · "))}"><b>${esc(String(s.port??"—"))}/${esc(s.protocol||"tcp")}</b> ${esc(s.service||s.product||"Unknown")}${s.version?`<small> ${esc(s.version)}</small>`:""}</span>`).join("")}
    <button type="button" data-services="${esc(asset.id)}" aria-expanded="false" class="btn btn-ghost btn-sm">View all ${asset.service_count} ${asset.service_count===1?"service":"services"}</button></div>`;
}

function ownerCell(owner) {
  if (!owner) return `<span class="faint">Unassigned</span>`;
  return `<span class="owner-chip truncate" title="${esc(owner)}">${esc(owner)}</span>`;
}

function computedFacets(items) {
  const facets = { os_family: {}, criticality: {}, project: {}, exposure: {} };
  for (const item of items) {
    const os = item.os_family || "unknown";
    facets.os_family[os] = (facets.os_family[os] || 0) + 1;
    const crit = item.criticality || "medium";
    facets.criticality[crit] = (facets.criticality[crit] || 0) + 1;
    const exp = item.exposure || "external";
    facets.exposure[exp] = (facets.exposure[exp] || 0) + 1;
    const project = item.project_name || item.project_id || "—";
    facets.project[project] = (facets.project[project] || 0) + 1;
  }
  return facets;
}

/* ================================================================ inventory */

export async function assetsView(ctx) {
  const { outlet } = ctx;
  const state = {
    q: ctx.query.get("q") || "",
    project: ctx.query.get("project") || "",
    os: ctx.query.get("os") || "",
    criticality: ctx.query.get("criticality") || "",
    exposure: ctx.query.get("exposure") || "",
    offset: Math.max(0,Math.min(10000000,parseInt(ctx.query.get("offset"),10)||0)),
    limit: 100,
  };
  ctx.setTitle("Assets");
  ctx.setCrumb([{ label: "Assets" }]);
  outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Assets</h1><p class="page-sub">Infrastructure inventory discovered by assessments.</p></div></div>${skeletonTable(7)}`;

  let projects = [];
  try {
    const data = await store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000);
    projects = (data?.items || []).slice().sort((a, b) => String(a.name).localeCompare(String(b.name)));
  } catch (error) {
    if (error?.name === "AbortError") return;
  }

  let controller = null;
  let items = [];
  let total = 0;
  let facets = null;
  let unavailable = "";

  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("server")}Infrastructure</div>
      <h1 class="page-title">Asset inventory</h1>
      <p class="page-sub" id="a-sub">Select a project to review inventory changes and manage internal and external feeds.</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" id="asset-map" href="#/topology?project=${esc(state.project || "")}">${icon("network")}Topology</a>
      <a class="btn btn-ghost" id="asset-export" href="${api.findingsExportUrl({})}" download>${icon("download")}Export findings</a>
      <a class="btn btn-primary" href="#/scans/new">${icon("play")}Scan assets</a>
    </div>
  </div>

  <div class="filters" role="search">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="a-q" type="search" placeholder="Search host, IP, OS or owner…" value="${esc(state.q)}" autocomplete="off" aria-label="Search assets">
    </div>
    <select class="select" id="a-project" aria-label="Project">
      <option value="">All projects</option>
      ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === state.project ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
    </select>
    <select class="select" id="a-os" aria-label="Operating system">
      ${OS_FAMILIES.map(([value, label]) => `<option value="${value}" ${value === state.os ? "selected" : ""}>${esc(label)}</option>`).join("")}
    </select>
    <select class="select" id="a-criticality" aria-label="Criticality">
      ${CRITICALITIES.map((value) => `<option value="${value}" ${value === state.criticality ? "selected" : ""}>${value ? value.charAt(0).toUpperCase() + value.slice(1) : "Any criticality"}</option>`).join("")}
    </select>
    <select class="select" id="a-exposure" aria-label="Exposure">
      ${EXPOSURES.map((value) => `<option value="${value}" ${value === state.exposure ? "selected" : ""}>${value ? value.charAt(0).toUpperCase() + value.slice(1) : "Any exposure"}</option>`).join("")}
    </select>
    <div class="spacer"></div>
    <button class="btn btn-subtle btn-sm" type="button" id="a-clear">Clear</button>
  </div>

  <div class="filters-meta">
    <div class="filter-chips" id="a-chips"></div>
    <div class="row" style="gap:8px">
      <span class="result-count" id="a-count">Loading assets…</span>
      <button class="btn btn-ghost btn-sm filter-toggle" type="button" data-filter-open aria-expanded="false" aria-label="Open asset filters">
        ${icon("filter")}<span data-filter-label>Filters</span><span class="count-pill" data-filter-count hidden></span>
      </button>
    </div>
  </div>

  <div id="asset-overview" class="case-metrics mb-16" aria-label="Filtered asset totals"></div>
  <div id="a-feed"></div>
  <div id="a-monitor"></div>
  <div id="a-table">${skeletonTable(8)}</div>`;

  const tableEl = outlet.querySelector("#a-table");
  const cleanupSheet = initFilterSheet(outlet);

  function projectName(id) {
    return projects.find((p) => p.id === id)?.name || id;
  }

  function persist(page=0) {
    state.offset=page;
    writeQuery({
      offset:state.offset||null,
      q: state.q.trim() || null,
      project: state.project || null,
      os: state.os || null,
      criticality: state.criticality || null,
      exposure: state.exposure || null,
    }, { replace: true });
  }

  function renderChips() {
    const chips = [];
    if (state.q) chips.push(filterChip("Search", state.q, "q"));
    if (state.project) chips.push(filterChip("Project", projectName(state.project), "project"));
    if (state.os) chips.push(filterChip("OS", OS_FAMILIES.find(([v]) => v === state.os)?.[1] || state.os, "os"));
    if (state.criticality) chips.push(filterChip("Criticality", state.criticality, "criticality"));
    if (state.exposure) chips.push(filterChip("Exposure", state.exposure, "exposure"));
    const el = outlet.querySelector("#a-chips");
    el.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="a-clear-inline">Clear all</button>`
      : `<span class="small muted">All observed assets</span>`;
    el.querySelector("#a-clear-inline")?.addEventListener("click", clear);
  }

  function renderTable() {
    if (!items.length) {
      tableEl.innerHTML = `<div class="card">${emptyState({
        title: unavailable ? "Asset inventory is not available yet" : (state.q || state.project || state.os || state.criticality || state.exposure) ? "No assets match these filters" : "No assets inventoried yet",
        text: unavailable || ((state.q || state.project || state.os || state.criticality || state.exposure)
          ? "Try removing a filter or widening the project scope."
          : "Assets are created when nmap or credentialed SSH inventory runs during a scan."),
        iconName: "server",
        actions: unavailable ? `<a class="btn btn-ghost btn-sm" href="#/status">${icon("activity")}System status</a>` : `<a class="btn btn-primary btn-sm" href="#/scans/new">${icon("play")}Run an assessment</a>`,
      })}</div>`;
      outlet.querySelector("#a-count").textContent = "0 assets";
      return;
    }
    tableEl.innerHTML = `<div class="card">
      <div class="table-wrap">
        <table class="data table-stack">
          <thead><tr>
            <th>Asset</th><th style="width:150px">Project</th><th style="width:160px">Operating system</th><th style="width:200px">Ports &amp; services</th>
            <th style="width:158px">Findings</th><th style="width:86px">Risk</th>
            <th style="width:96px">Exposure</th><th style="width:150px">Owner / criticality</th>
            <th style="width:96px">Last seen</th><th style="width:44px"><span class="sr-only">Actions</span></th>
          </tr></thead>
          <tbody>${items.map((asset) => {
            const os = osLine(asset);
            const risk = weight(asset);
            return `<tr class="clickable" data-asset-row="${esc(asset.id)}" data-href="#/assets/${esc(asset.id)}">
              <td data-label="Asset">
                <div class="asset-cell">${glyph(asset)}
                  <div style="min-width:0">
                    <div class="asset-host-name truncate" title="${esc(asset.host)}">${esc(asset.host)}</div>
                    <div class="asset-host-ip">${esc(asset.ip || asset.hostname || "—")}</div>
                  </div>
                </div>
              </td>
              <td data-label="Project"><div class="truncate" style="max-width:150px" title="${esc(asset.project_name || projectName(asset.project_id))}">${esc(asset.project_name || projectName(asset.project_id) || "—")}</div>
              </td>
              <td data-label="OS">
                <div class="os-cell"><div class="os-name truncate">${esc(os.label)}</div>
                <div class="os-version">${asset.eol ? eolBadge(true) : esc(asset.os_accuracy ? `${asset.os_accuracy}% match` : [os.family,asset.os_source==="management"?"Management":asset.os_source?.startsWith("feed:")?"Feed":""].filter(Boolean).join(" · "))}</div></div>
              </td>
              <td data-label="Services">${endpoints(asset)}
                <a class="asset-map-link" href="#/topology?project=${encodeURIComponent(asset.project_id)}&amp;node=asset:${encodeURIComponent(asset.id)}">${icon("network")}View connections</a></td>
              <td data-label="Findings"><div class="row wrap" style="gap:4px">${severityMini(asset.severity)}</div><div class="tiny mt-4"><a href="#/findings?asset=${encodeURIComponent(asset.id)}&status=all">${fmtNumber(asset.finding_count)} findings →</a></div></td>
              <td data-label="Risk">${riskPill(risk)}</td>
              <td data-label="Exposure">${exposureChip(asset.exposure)}</td>
              <td data-label="Owner">${ownerCell(asset.owner)}<div class="tiny faint" style="margin-top:3px;text-transform:capitalize">${esc(asset.criticality)}</div></td>
              <td data-label="Last seen" class="muted nowrap">${asset.last_seen ? timeAgo(asset.last_seen) : "—"}<div class="cell-sub">${esc(asset.source || "Unknown source")}</div></td>
              <td class="stack-actions" data-label="">
                <div class="row-actions">
                  <button class="icon-btn sm" type="button" data-inspect="${esc(asset.id)}" title="Inspect asset" aria-label="Inspect ${esc(asset.host)}">${icon("eye")}</button>
                  <a class="icon-btn sm" href="#/assets/${esc(asset.id)}" aria-label="Open ${esc(asset.host)}" title="Open asset">${icon("arrowRight")}</a>
                </div>
              </td>
            </tr>`;
          }).join("")}</tbody>
        </table>
      </div>
      <div class="card-foot row wrap">
        <button id="a-prev" class="btn btn-subtle btn-sm" ${state.offset?"":"disabled"}>Previous</button>
        <span class="muted small">${fmtNumber(state.offset+1)}–${fmtNumber(state.offset+items.length)} of ${fmtNumber(total)} assets</span>
        <button id="a-next" class="btn btn-subtle btn-sm" ${state.offset+items.length<total?"":"disabled"}>Next</button>
        <span class="muted small">Risk = critical×10 + high×5 + medium×2 + low</span>
      </div>
    </div>`;
    outlet.querySelector("#a-count").innerHTML = `<strong>${fmtNumber(total || items.length)}</strong> asset${(total || items.length) === 1 ? "" : "s"}`;
    tableEl.querySelectorAll("[data-href]").forEach((row) => {
      row.addEventListener("click", (event) => {
        if (event.target.closest("a, button")) return;
        ctx.navigate(row.dataset.href.replace(/^#/, ""));
      });
    });
    for (const [id,step] of [["prev",-1],["next",1]]) {
      tableEl.querySelector("#a-"+id).onclick=()=>{
        persist(Math.max(0,state.offset+step*state.limit));
        load();
      };
    }
    tableEl.querySelectorAll("[data-services]").forEach(button=>{
      const title=button.textContent;
      let detail;
      button.onclick=async()=>{
        if(detail){
          detail.remove(); detail=null;
          button.textContent=title;
          button.setAttribute("aria-expanded","false");
          return;
        }
        const row=button.closest("tr");
        const panel=document.createElement("tr");
        detail=panel;
        const cell=panel.insertCell();
        cell.colSpan=row.cells.length;
        cell.className="stack-skip stack-block";
        cell.textContent="Loading services…";
        row.after(panel);
        button.textContent="Hide services";
        button.setAttribute("aria-expanded","true");
        try {
          const asset=normalizeAsset(await api.asset(button.dataset.services,{signal:ctx.signal}));
          if(!panel.isConnected) return;
          cell.innerHTML=`<section class="endpoint-panel">
            <div class="row wrap"><b>${esc(asset.host)}</b> ${glyph(asset)} ${esc(osLine(asset).label)}
              <input class="input" type="search" aria-label="Filter recorded services" placeholder="Port, protocol, product or version">
              <span role="status"></span><a href="#/assets/${encodeURIComponent(asset.id)}">Open asset</a></div>
            <div class="table-wrap"><table class="data"><thead><tr><th>Port</th><th>Service</th><th>Product / version</th><th>CPE</th><th>First seen</th></tr></thead><tbody></tbody></table></div></section>`;
          const field=cell.querySelector("input");
          field.oninput=()=>{
            const q=field.value.trim().toLowerCase();
            const rows=asset.services.filter(s=>[s.port+"/"+s.protocol,s.service,s.product,s.version,s.source].join(" ").toLowerCase().includes(q));
            cell.querySelector("[role=status]").textContent=rows.length+" of "+asset.services.length;
            cell.querySelector("tbody").innerHTML=rows.length?serviceRows(rows):'<tr><td colspan="5">No matching services</td></tr>';
          };
          field.oninput();
        } catch(error){cell.textContent=error.message;}
      };
    });
    tableEl.querySelectorAll("[data-inspect]").forEach((btn) => {
      btn.addEventListener("click", () => openAssetDrawer(btn.dataset.inspect, ctx));
    });
  }

  async function load() {
    if (controller) controller.abort();
    controller = new AbortController();
    mountMonitoring(outlet.querySelector("#a-feed"),state.project,AbortSignal.any([controller.signal,ctx.signal]),load);
    monitorInventory(outlet.querySelector("#a-monitor"), state.project, AbortSignal.any([controller.signal, ctx.signal]));
    outlet.querySelector("#asset-map").href="#/topology?project="+encodeURIComponent(state.project);
    outlet.querySelector("#asset-export").href=api.findingsExportUrl({project_id:state.project || undefined});
    outlet.querySelector("#asset-export").textContent=state.project ? "Export project findings" : "Export all findings";
    outlet.querySelector("#asset-overview").replaceChildren();
    tableEl.innerHTML = skeletonTable(8);
    outlet.querySelector("#a-count").textContent = "Loading assets…";
    try {
      const data = await api.assets({
        project_id: state.project || undefined,
        q: state.q.trim() || undefined,
        os_family: state.os || undefined,
        criticality: state.criticality || undefined,
        exposure: state.exposure || undefined,
        limit: state.limit,
        offset: state.offset,
      }, { signal: controller.signal });
      if (data.summary) {
        const totals = [["Assets",data.total],["External",data.summary.external],["Unassigned",data.summary.unassigned],["OS unknown",data.summary.unknown_os]];
        outlet.querySelector("#asset-overview").innerHTML=totals.map(([key,n])=>`<div><span>${esc(key)}</span><strong>${fmtNumber(n)}</strong></div>`).join("");
      }
      items = (data?.items || []).map(normalizeAsset);
      total = Number(data?.total ?? items.length);
      if(!items.length && state.offset){persist();return load();}
      facets = data?.facets && typeof data.facets === "object" ? data.facets : computedFacets(items);
      const projectFilter = state.project;
      if (projectFilter) items = items.filter((asset) => !asset.project_id || asset.project_id === projectFilter);
      renderTable();
      renderChips();
    } catch (error) {
      if (error?.name === "AbortError") return;
      unavailable = error.status === 404 || error.status === 405
        ? "This Assay build does not expose the asset inventory API yet. Scans and findings remain available."
        : "";
      if (error.status && error.status !== 404 && error.status !== 405) {
        tableEl.innerHTML = errorCard(error.message, { title: "Assets could not load" });
        tableEl.querySelector("[data-retry]")?.addEventListener("click", load);
      } else {
        items = [];
        renderTable();
      }
      outlet.querySelector("#a-count").textContent = "0 assets";
      renderChips();
    }
  }

  function clear() {
    state.q = ""; state.project = ""; state.os = ""; state.criticality = ""; state.exposure = "";
    outlet.querySelector("#a-q").value = "";
    outlet.querySelector("#a-project").value = "";
    outlet.querySelector("#a-os").value = "";
    outlet.querySelector("#a-criticality").value = "";
    outlet.querySelector("#a-exposure").value = "";
    persist();
    load();
  }

  const onSearch = debounce(() => { state.q = outlet.querySelector("#a-q").value; persist(); load(); }, 300);
  outlet.querySelector("#a-q").addEventListener("input", onSearch);
  outlet.querySelector("#a-project").addEventListener("change", (e) => { state.project = e.target.value; persist(); load(); });
  outlet.querySelector("#a-os").addEventListener("change", (e) => { state.os = e.target.value; persist(); load(); });
  outlet.querySelector("#a-criticality").addEventListener("change", (e) => { state.criticality = e.target.value; persist(); load(); });
  outlet.querySelector("#a-exposure").addEventListener("change", (e) => { state.exposure = e.target.value; persist(); load(); });
  outlet.querySelector("#a-clear").addEventListener("click", clear);
  outlet.addEventListener("click", (event) => {
    const remove = event.target.closest("[data-remove-filter]");
    if (!remove) return;
    const key = remove.dataset.removeFilter;
    state[key] = "";
    const control = outlet.querySelector(`#a-${key === "os" ? "os" : key}`);
    if (control) control.value = "";
    persist();
    load();
  });

  await load();
  return () => { if (controller) controller.abort(); onSearch.cancel(); cleanupSheet(); };
}

/* =================================================================== detail */

function serviceRows(services) {
  if (!services.length) {
    return `<tr><td colspan="5">${emptyState({ title: "No services recorded", text: "Service fingerprints appear after an nmap or credentialed inventory step.", iconName: "layers" })}</td></tr>`;
  }
  return services.map((service) => {
    const cpes = Array.isArray(service.cpe) ? service.cpe : (service.cpe ? [service.cpe] : []);
    return `<tr>
      <td data-label="Port"><span class="service-port">${esc(service.port ?? "—")}</span><span class="muted tiny">/${esc(service.protocol || "tcp")}</span></td>
      <td data-label="Service"><div class="cell-main">${esc(service.service || "unknown")}</div>${service.state ? `<div class="cell-sub"><span class="service-state">${esc(service.state)} ${esc(service.source||"")}</span></div>` : ""}</td>
      <td data-label="Product"><div class="truncate" style="max-width:220px">${esc(service.product || "—")} ${esc(service.version || "")}</div><div class="cell-sub">Support hint · ${esc(service.support?.state || "unknown")} ${esc(service.support?.end || "")}</div>${service.banner ? `<div class="cell-sub"><span class="mono">${esc(service.banner)}</span></div>` : ""}</td>
      <td data-label="CPE"><span class="mono tiny muted">${esc(cpes[0] || "—")}${cpes.length > 1 ? ` +${cpes.length - 1}` : ""}</span></td>
      <td data-label="First seen" class="muted nowrap">${service.first_seen ? fmtDate(service.first_seen) : "—"}</td>
    </tr>`;
  }).join("");
}

function findingRow(f) {
  return `<tr class="clickable" data-scan-finding="${esc(f.id || "")}" data-href="#/scans/${esc(f.scan_id || "")}?tab=findings">
    <td data-label="Severity">${severityChip(f.severity)}</td>
    <td data-label="Finding"><div class="cell-main">${esc(f.name || "Unnamed finding")}</div><div class="cell-sub">${esc(f.cve || f.template_id || f.tool || "")}</div></td>
    <td data-label="CVSS" class="num">${f.cvss ? Number(f.cvss).toFixed(1) : "—"}</td>
    <td data-label="KEV">${f.kev ? kevBadge(true) : `<span class="faint">—</span>`}</td>
    <td data-label="Confidence">${confidenceChip(f.confidence, f.confidence_score)}</td>
    <td data-label="Status">${statusBadge(f.status || "open")}</td>
  </tr>`;
}

function cveEntries(findings) {
  const rows = findings.filter((f) => f.cve || f.kev || f.eol || f.fixed_version);
  if (!rows.length) {
    return `<p class="small muted">No CVE, KEV or missing-patch data recorded for this asset.</p>`;
  }
  return `<div class="cve-block">${rows.slice(0, 12).map((f) => `
    <div class="cve-entry">
      <div class="cve-entry-top">
        ${f.cve ? `<span class="cve-chip">${esc(f.cve)}</span>` : ""}
        ${f.kev ? kevBadge(true) : ""}
        ${f.eol ? eolBadge(true) : ""}
        ${severityChip(f.severity)}
      </div>
      <div class="cve-entry-name">${esc(f.name || "Finding")}</div>
      <div class="cve-entry-meta">
        ${f.cvss ? `<span>CVSS <b>${Number(f.cvss).toFixed(1)}</b></span>` : ""}
        ${f.epss !== null && f.epss !== undefined ? `<span>EPSS <b>${(Number(f.epss) * 100).toFixed(1)}%</b></span>` : ""}
        ${f.fixed_version ? `<span>Fixed in <b class="mono">${esc(f.fixed_version)}</b></span>` : ""}
        ${f.owner ? `<span>Owner <b>${esc(f.owner)}</b></span>` : ""}
      </div>
    </div>`).join("")}${rows.length > 12 ? `<p class="hint">Showing 12 of ${fmtNumber(rows.length)} risk entries.</p>` : ""}</div>`;
}

function assetShell(asset) {
  const os = osLine(asset);
  const risk = weight(asset);
  const eol = asset.eol || asset.findings.some((f) => Number(f.eol) === 1);
  return `
    <div class="stats-strip">
      <div class="stat"><div class="stat-label">Services</div><div class="stat-value">${fmtNumber(asset.services.length || asset.service_count)}</div><div class="stat-sub">observed ports</div></div>
      <div class="stat"><div class="stat-label">Findings</div><div class="stat-value">${fmtNumber(asset.findings.length || asset.finding_count)}</div><div class="stat-sub">${fmtNumber(asset.severity.critical || 0)} critical · ${fmtNumber(asset.severity.high || 0)} high</div></div>
      <div class="stat"><div class="stat-label">Risk score</div><div class="stat-value">${riskPill(risk, { meter: true })}</div><div class="stat-sub">weighted severity</div></div>
      <div class="stat"><div class="stat-label">Criticality</div><div class="stat-value" style="font-size:17px;text-transform:capitalize">${esc(asset.criticality)}</div><div class="stat-sub">${esc(asset.exposure)} exposure</div></div>
      <div class="stat"><div class="stat-label">Last seen</div><div class="stat-value" style="font-size:15px;padding-top:3px">${asset.last_seen ? timeAgo(asset.last_seen) : "—"}</div><div class="stat-sub">${asset.first_seen ? `first ${fmtDate(asset.first_seen)}` : ""}</div></div>
    </div>
    <div class="asset-detail-grid">
      <div class="stack">
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Services</h2><p class="card-sub">Open ports, products and fingerprints</p></div><span class="chip">${fmtNumber(asset.services.length)} services</span></div>
          <div class="table-wrap"><table class="data table-stack">
            <thead><tr><th style="width:96px">Port</th><th style="width:130px">Service</th><th>Product / version</th><th style="width:220px">CPE</th><th style="width:100px">First seen</th></tr></thead>
            <tbody>${serviceRows(asset.services)}</tbody>
          </table></div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">CVE &amp; lifecycle exposure</h2><p class="card-sub">Known exploited, missing patches and EOL software</p></div></div>
          <div class="card-body">${cveEntries(asset.findings)}</div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Related findings</h2><p class="card-sub">All findings observed on this asset</p></div><a class="card-link" href="#/findings?asset=${encodeURIComponent(asset.id)}&status=all">Open in findings ${icon("arrowRight")}</a></div>
          ${asset.findings.length ? `<div class="table-wrap"><table class="data table-stack">
            <thead><tr><th style="width:88px">Severity</th><th>Finding</th><th style="width:58px">CVSS</th><th style="width:64px">KEV</th><th style="width:110px">Confidence</th><th style="width:110px">Status</th></tr></thead>
            <tbody>${asset.findings.map(findingRow).join("")}</tbody>
          </table></div>` : emptyState({ title: "No findings on this asset", text: "This host is currently clean in the assessment record.", iconName: "shield" })}
        </section>
      </div>
      <div class="stack">
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Ownership</h2><p class="card-sub">Accountability and business context</p></div></div>
          <div class="card-body">
            <form id="asset-owner-form" class="stack-sm">
              <div class="field"><label for="as-owner">Owner</label><input class="input" id="as-owner" maxlength="120" placeholder="Team or person" value="${esc(asset.owner)}"></div>
              <div class="field"><label for="as-criticality">Criticality</label>
                <select class="select" id="as-criticality">${CRITICALITIES.filter(Boolean).map((c) => `<option value="${c}" ${c === asset.criticality ? "selected" : ""}>${c.charAt(0).toUpperCase() + c.slice(1)}</option>`).join("")}</select>
              </div>
              <div class="field"><label for="as-exposure">Exposure</label>
                <select class="select" id="as-exposure">${EXPOSURES.filter(Boolean).map((x) => `<option value="${x}" ${x === asset.exposure ? "selected" : ""}>${x.charAt(0).toUpperCase() + x.slice(1)}</option>`).join("")}</select>
              </div>
              <button class="btn btn-primary btn-sm" type="submit">${icon("check")}Save asset context</button>
            </form>
          </div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Operating system</h2></div>${eol ? eolBadge(true) : ""}</div>
          <div class="card-body">
            <div class="kv"><span class="k">Family</span><span class="v" style="text-transform:capitalize">${esc(asset.os_family || "unknown")}</span></div>
            <div class="kv"><span class="k">Name</span><span class="v">${esc(os.label)}</span></div>
            <div class="kv"><span class="k">Accuracy</span><span class="v">${asset.os_accuracy ? `${asset.os_accuracy}%` : "—"}</span></div>
            <div class="kv"><span class="k">End of life</span><span class="v">${eol ? "Yes — unsupported" : "No data"}</span></div>
            <div class="kv"><span class="k">Hostname</span><span class="v mono">${esc(asset.hostname || "—")}</span></div>
            <div class="kv"><span class="k">Address</span><span class="v mono">${esc(asset.ip || asset.host)}</span></div>
          </div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Missing patches</h2></div></div>
          <div class="card-body">
            ${(() => {
              const patches = asset.findings.filter((f) => f.fixed_version || f.patch_status === "unpatched" || Number(f.eol) === 1).slice(0, 6);
              if (!patches.length) return `<p class="small muted">No missing-patch evidence recorded.</p>`;
              return `<div class="stack-sm patch-list">${patches.map((f) => `<div class="intel-item"><span class="k">${esc(f.name || "Update available")}</span><span class="v">${f.fixed_version ? `<span class="mono">${esc(f.fixed_version)}</span>` : patchChip(f.patch_status)}</span></div>`).join("")}</div>`;
            })()}
          </div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2 class="card-title">Actions</h2></div></div>
          <div class="card-body stack-sm">
            <a class="btn btn-ghost btn-sm btn-block" href="#/findings?asset=${encodeURIComponent(asset.id)}&status=all">${icon("bug")}Findings on this asset</a>
            <a class="btn btn-ghost btn-sm btn-block" href="#/scans/new?project=${esc(asset.project_id || "")}">${icon("play")}Scan this project</a>
            <a class="btn btn-subtle btn-sm btn-block" href="#/assets">${icon("arrowLeft")}All assets</a>
          </div>
        </section>
      </div>
    </div>`;
}

function bindOwnerForm(root, asset, ctx) {
  const form = root.querySelector("#asset-owner-form");
  if (!form) return;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      await api.updateAsset(asset.id, {
        owner: form.querySelector("#as-owner").value.trim(),
        criticality: form.querySelector("#as-criticality").value,
        exposure: form.querySelector("#as-exposure").value,
      });
      toast("Asset context saved", "success");
      if (ctx?.reload) ctx.reload();
    } catch (error) {
      btn.disabled = false;
      toast(error.status === 404 ? "Asset editing is not available on this build." : error.message, "error");
    }
  });
}

export async function assetView(ctx) {
  const { outlet, params } = ctx;
  ctx.setTitle("Asset");
  ctx.setCrumb([{ label: "Assets", href: "#/assets" }, { label: "Asset" }]);
  outlet.innerHTML = skeletonPage({ kpis: 5, cards: 2, rows: 4 });
  let asset;
  try {
    asset = normalizeAsset(await api.asset(params.id, { signal: ctx.signal }));
  } catch (error) {
    if (error?.name === "AbortError") return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Asset</h1></div><a class="btn btn-ghost" href="#/assets">${icon("arrowLeft")}Assets</a></div>${errorCard(
      error.status === 404 ? "This asset was not found, or the asset inventory API is not available on this Assay build yet." : error.message,
      { title: "Asset could not load" },
    )}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  if (ctx.signal.aborted) return;

  const os = osLine(asset);
  ctx.setTitle(asset.host);
  document.title = `${asset.host} · Assay`;
  ctx.setCrumb([{ label: "Assets", href: "#/assets" }, { label: asset.host }]);
  outlet.innerHTML = `<div class="page-head">
    <div class="page-head-main">
      <h1 class="page-title">${glyph(asset)} ${esc(asset.host)} ${exposureChip(asset.exposure)} ${asset.eol ? eolBadge(true) : ""}</h1>
      <p class="page-sub">${esc(os.label)} · ${fmtNumber(asset.services.length || asset.service_count)} services · ${fmtNumber(asset.findings.length || asset.finding_count)} findings${asset.owner ? ` · owned by ${esc(asset.owner)}` : ""}</p>
    </div>
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="asset-inspect">${icon("eye")}Inspect</button>
      <a class="btn btn-ghost" href="#/findings?asset=${encodeURIComponent(asset.id)}&status=all">${icon("bug")}Findings</a>
      <a class="btn btn-ghost" href="#/topology?project=${encodeURIComponent(asset.project_id || "")}&node=asset:${encodeURIComponent(asset.id)}">${icon("network")}Topology</a>
      <a class="btn btn-primary" href="#/scans/new?project=${esc(asset.project_id || "")}">${icon("play")}Scan project</a>
    </div>
  </div>
  <div id="software"></div>
  <div id="asset-body">${assetShell(asset)}</div>`;

  mountInventory(outlet.querySelector("#software"), asset, ctx.signal);
  bindOwnerForm(outlet, asset, ctx);
  outlet.querySelector("#asset-inspect")?.addEventListener("click", () => openDrawer({
    title: asset.host,
    subtitle: `${os.label} · ${asset.criticality} criticality`,
    wide: true,
    body: `<div class="row wrap mb-16" style="gap:6px">${severityChip(asset.severity.critical ? "critical" : asset.severity.high ? "high" : "info")}${exposureChip(asset.exposure)}${asset.eol ? eolBadge(true) : ""}</div>${assetShell(asset)}`,
    footer: `<a class="btn btn-ghost" href="#/assets">All assets</a><a class="btn btn-primary" href="#/assets/${esc(asset.id)}" data-drawer-close>Open full asset</a>`,
    onMount(panel) {
      panel.querySelectorAll("[data-href]").forEach((row) => row.addEventListener("click", () => {
        const href = row.dataset.href || "";
        if (href) window.location.hash = href.replace(/^#/, "");
      }));
    },
  }));
}

/* ================================================================== drawer */

export async function openAssetDrawer(assetId, ctx) {
  const drawer = openDrawer({
    title: "Asset detail",
    subtitle: "Loading inventory…",
    wide: true,
    body: `<div class="loading-inline"><span class="spinner"></span>Loading asset…</div>`,
    footer: `<button class="btn btn-ghost" type="button" data-drawer-close>Close</button>`,
  });
  try {
    const asset = normalizeAsset(await api.asset(assetId));
    const os = osLine(asset);
    drawer.el.querySelector(".drawer-title").textContent = asset.host;
    drawer.el.querySelector(".drawer-sub").textContent = `${os.label} · ${asset.criticality} criticality · ${asset.exposure}`;
    drawer.el.querySelector(".drawer-body").innerHTML = `
      <div class="row wrap mb-16" style="gap:6px">${exposureChip(asset.exposure)}${asset.eol ? eolBadge(true) : ""}<span class="chip">${fmtNumber(asset.services.length)} services</span><span class="chip">${fmtNumber(asset.findings.length)} findings</span></div>
      <p class="detail-label">Services</p>
      <div class="table-wrap mb-16"><table class="data"><thead><tr><th>Port</th><th>Service</th><th>Product</th></tr></thead>
        <tbody>${asset.services.slice(0, 10).map((svc) => `<tr><td><span class="service-port">${esc(svc.port ?? "—")}</span></td><td>${esc(svc.service || "—")}</td><td class="truncate" style="max-width:220px">${esc(svc.product || "—")} ${esc(svc.version || "")}</td></tr>`).join("") || `<tr><td colspan="3" class="muted small">No services recorded.</td></tr>`}</tbody></table></div>
      <p class="detail-label">CVE &amp; lifecycle exposure</p>
      <div class="mb-16">${cveEntries(asset.findings)}</div>
      <p class="detail-label">Owner</p>
      <p class="small">${asset.owner ? esc(asset.owner) : "Unassigned"} · <span style="text-transform:capitalize">${esc(asset.criticality)}</span> criticality</p>`;
    drawer.el.querySelector(".drawer-foot").innerHTML = `<a class="btn btn-ghost" href="#/findings?asset=${encodeURIComponent(asset.id)}&status=all" data-drawer-close>${icon("bug")}Findings</a><a class="btn btn-primary" href="#/assets/${esc(asset.id)}" data-drawer-close>${icon("arrowRight")}Open asset</a>`;
    drawer.el.querySelectorAll(".drawer-foot a").forEach((link) => link.addEventListener("click", () => {
      const href = link.getAttribute("href") || "";
      if (href.startsWith("#")) window.location.hash = href.slice(1);
    }));
  } catch (error) {
    drawer.el.querySelector(".drawer-body").innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Asset unavailable</div><div class="banner-text">${esc(error.status === 404 ? "The asset inventory API is not available on this build yet." : error.message)}</div></div></div>`;
  }
}
