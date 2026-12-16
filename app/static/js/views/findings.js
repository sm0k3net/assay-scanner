/* Findings explorer — lifecycle filters, risk intel, triage, URL state, export. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtDate, fmtDateTime, timeAgo, severityChip, confidenceChip,
  statusBadge, emptyState, errorCard, skeletonTable, toast, debounce, writeQuery,
  filterChip, initFilterSheet, riskPill, kevBadge, eolBadge, patchChip, truncate, safeUrl,
  FINDING_STATUSES, STATUS_LABEL, SEVERITIES, SEVERITY_LABEL, SEVERITY_COLOR,
  CONFIDENCES, CONFIDENCE_LABEL, safeUrl as linkUrl,
} from "../ui.js";

const LIMIT = 25;
const TOOL_OPTIONS = ["nmap", "subfinder", "whatweb", "ffuf", "nuclei", "nikto", "searchsploit", "zap", "sqlmap", "hydra", "ssh_inventory"];
const DATE_OPTIONS = [["", "Any time"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last 365 days"]];
const SORT_OPTIONS = [["severity", "Severity"], ["risk", "Risk score"], ["cvss", "CVSS"], ["deadline","Due date"], ["created", "Newest"], ["name", "Name"], ["confidence","Confidence"], ["asset","Asset"], ["tool","Tool"], ["status","Lifecycle"], ["age","Age"]];
const BULK_STATUSES = ["open", "triaged", "assigned", "accepted_risk", "mitigated", "verified_fixed", "false_positive"];

function normalizeFinding(raw) {
  const f = raw && typeof raw === "object" ? raw : {};
  return {
    ...f,
    id: String(f.id || ""),
    name: String(f.name || "Unnamed finding"),
    severity: String(f.severity || "info"),
    confidence: String(f.confidence || "likely"),
    likelihood: f.likelihood == null ? null : Number(f.likelihood),
    status: String(f.status || "open"),
    refs: Array.isArray(f.refs) ? f.refs : [],
    kev: Boolean(Number(f.kev) || f.kev === true),
    eol: Boolean(Number(f.eol) || f.eol === true),
    risk_score: f.risk_score === undefined ? null : f.risk_score,
    epss: f.epss === undefined ? null : f.epss,
    cvss: f.cvss === undefined ? null : f.cvss,
    owner: String(f.owner || ""),
    due_date: f.due_date || "",
    fixed_version: String(f.fixed_version || ""),
    patch_status: f.patch_status || "",
    first_seen: f.first_seen || f.created_at || null,
    last_seen: f.last_seen || f.created_at || null,
    scan_count: Number(f.scan_count || 1),
    is_new: Boolean(Number(f.is_new)),
  };
}

function dateFrom(days) {
  if (!days) return "";
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - (Number(days) - 1));
  return d.toISOString().slice(0, 10);
}

const extra = {
  deadline: ["Due date", [["overdue","Past due"],["week","Next 7 days"],["later","Later"],["unset","No valid date"]]],
  validation: ["Validation", [["validated","Validated"],["correlated","Correlated"],["observed","Observed"],["not_applicable","Not applicable"]]],
  min_cvss: ["CVSS", [["4","4+"],["7","7+"],["9","9+"]]],
  min_epss: ["EPSS", [["0.01","1%+"],["0.1","10%+"],["0.5","50%+"],["0.9","90%+"]]],
  patch_status: ["Patch", [["available,update_available","Update available"],["eol","End of life"],["unknown","Unknown"]]]
};
const presets = {
  "High priority": {severity:["critical","high"],sort:"risk"},
  "Unassigned": {owner:"unassigned"},
  "Known exploited": {kev:"1",sort:"risk"},
  "End of life": {eol:"1"},
  "Verified fixes": {status:"verified_fixed",sort:"created"}
};
function stateFromQuery(query) {
  const hasStatus = query.has("status");
  const status = hasStatus ? (query.get("status") || "all") : "open";
  return {
    ...Object.fromEntries(Object.keys(extra).map(k=>[k,query.get(k)||""])),
    q: query.get("q") || "",
    asset: query.get("asset") || "",
    scan: query.get("scan") || "",
    project: query.get("project") || "",
    severity: (query.get("severity") || "").split(",").filter(Boolean),
    status: status === "" ? "all" : status,
    tool: query.get("tool") || "",
    confidence: (query.get("confidence") || "").split(",").filter(Boolean),
    kev: ["0", "1"].includes(query.get("kev")) ? query.get("kev") : "",
    eol: ["0", "1"].includes(query.get("eol")) ? query.get("eol") : "",
    owner: query.get("owner") || "",
    date: DATE_OPTIONS.some(([value]) => value === (query.get("date") || "")) ? (query.get("date") || "") : "",
    sort: SORT_OPTIONS.some(([value]) => value === query.get("sort")) ? query.get("sort") : "severity",
    group: query.get("group") === "1",
    order: query.get("order") === "asc" ? "asc" : "desc",
    offset: 0,
  };
}

function apiParams(state, { paging = true } = {}) {
  return {
    ...Object.fromEntries(Object.keys(extra).map(k=>[k,state[k]])),
    asset_id: state.asset || undefined,
    scan_id: state.scan || undefined,
    project_id: state.project || undefined,
    q: state.q.trim() || undefined,
    severity: state.severity,
    status: state.status && state.status !== "all" ? state.status : undefined,
    tool: state.tool || undefined,
    confidence: state.confidence,
    kev: state.kev || undefined,
    eol: state.eol || undefined,
    owner: state.owner || undefined,
    date_from: dateFrom(state.date) || undefined,
    sort: state.sort,
    order: state.order,
    ...(paging ? { limit: state.group ? 500 : LIMIT, offset: state.group ? 0 : state.offset } : {}),
  };
}

function cvssCell(f) {
  const value = Number(f.cvss);
  if (f.cvss === null || f.cvss === undefined || f.cvss === "" || !Number.isFinite(value)) {
    return `<span class="faint">—</span>`;
  }
  const tone = value >= 9 ? "var(--crit)" : value >= 7 ? "var(--high)" : value >= 4 ? "var(--med)" : "var(--low)";
  return `<span class="cvss" title="CVSS ${value.toFixed(1)}">${value.toFixed(1)}<span class="cvss-bar"><span style="width:${Math.min(100, value * 10)}%;background:${tone}"></span></span></span>`;
}

function epssPct(value) {
  const n = Number(value);
  if (value === null || value === undefined || value === "" || !Number.isFinite(n)) return "—";
  return `${(n * 100).toFixed(1)}%`;
}

function triagePanel(f) {
  return `<div class="triage-panel">
    <div class="case-heading"><strong>Triage</strong><span>Changes are audited</span></div>
    <div class="triage-grid">
      <div class="field"><label for="tri-status-${esc(f.id)}">Lifecycle status</label>
        <select class="select input-sm" id="tri-status-${esc(f.id)}" data-triage-field="status">
          ${BULK_STATUSES.map((value) => `<option value="${value}" ${value === f.status ? "selected" : ""}>${esc(STATUS_LABEL[value] || value)}</option>`).join("")}
        </select>
      </div>
      <div class="field"><label for="tri-owner-${esc(f.id)}">Owner</label>
        <input class="input input-sm" id="tri-owner-${esc(f.id)}" data-triage-field="owner" maxlength="120" placeholder="Team or analyst" value="${esc(f.owner)}">
      </div>
      <div class="field"><label for="tri-due-${esc(f.id)}">Due date</label>
        <input class="input input-sm" id="tri-due-${esc(f.id)}" type="date" data-triage-field="due_date" value="${esc(String(f.due_date || "").slice(0, 10))}">
      </div>
      <div class="field"><label for="tri-ticket-${esc(f.id)}">Ticket reference <span data-required-ticket ${["triaged","assigned"].includes(f.status) ? "" : "hidden"}>Required</span></label>
        <input class="input input-sm mono" id="tri-ticket-${esc(f.id)}" data-triage-field="ticket_ref" maxlength="240" placeholder="JIRA-123 / SEC-456" value="${esc(f.ticket_ref || "")}">
      </div>
      <div class="field full"><label for="tri-note-${esc(f.id)}">Analyst note</label>
        <input class="input input-sm" id="tri-note-${esc(f.id)}" data-triage-field="note" maxlength="2000" placeholder="Why this decision?">
      </div>
      <fieldset class="triage-grid full" data-acceptance ${f.status === "accepted_risk" ? "" : "hidden"}>
      <legend>Risk acceptance</legend>
      <div class="field full"><label for="tri-reason-${esc(f.id)}">Justification *</label>
        <textarea class="textarea input-sm" id="tri-reason-${esc(f.id)}" data-triage-field="triage_reason" rows="2" maxlength="2000" placeholder="Business/technical justification for accepting this risk">${esc(f.triage_reason || "")}</textarea>
      </div>
      <div class="field"><label for="tri-acc-ref-${esc(f.id)}">Reference *</label>
        <input class="input input-sm mono" id="tri-acc-ref-${esc(f.id)}" data-triage-field="acceptance_ref" maxlength="500" placeholder="Ticket, risk register ID or document URL" value="${esc(f.acceptance_ref || "")}">
      </div>
      <div class="field"><label for="tri-acc-by-${esc(f.id)}">Approved by *</label>
        <input class="input input-sm" id="tri-acc-by-${esc(f.id)}" data-triage-field="acceptance_approved_by" maxlength="160" placeholder="Name / role" value="${esc(f.acceptance_approved_by || "")}">
      </div>
      <div class="field"><label for="tri-acc-exp-${esc(f.id)}">Acceptance expiry</label>
        <input class="input input-sm" id="tri-acc-exp-${esc(f.id)}" type="date" data-triage-field="acceptance_expires" value="${esc(String(f.acceptance_expires || "").slice(0, 10))}">
      </div>
      </fieldset>
    </div>
    <input type="checkbox" hidden data-confirm-confidence>
    <p class="hint mt-12">Stage a decision, then save to apply it.</p>
    <div class="case-actions">
      <button class="btn btn-primary btn-sm" type="button" data-save-triage="${esc(f.id)}">${icon("check")}Save triage</button>
      <button class="btn btn-ghost btn-sm" type="button" data-quick-triage="${esc(f.id)}" data-status="confirmed">${icon("checkCircle")}Confirm</button>
      <button class="btn btn-ghost btn-sm" type="button" data-quick-triage="${esc(f.id)}" data-status="false_positive">${icon("x")}False positive</button>
      <button class="btn btn-ghost btn-sm" type="button" data-quick-triage="${esc(f.id)}" data-status="verified_fixed">${icon("check")}Fixed</button>
    </div>
  </div>`;
}

function detailPanel(f) {
  const refs = f.refs;
  const metrics = [
    ["Risk score", riskPill(f.risk_score)], ["Severity", severityChip(f.severity)],
    ["Confidence", confidenceChip(f.confidence, f.confidence_score)],
    ["Validation", esc((f.validation_status || "observed").replaceAll("_"," "))],
    ...(f.cvss != null ? [["CVSS", cvssCell(f)]] : []),
    ...(f.cve ? [["CVE",esc(f.cve)],["CISA KEV", f.kev ? kevBadge(true) : "No match recorded"],
      ["EPSS", f.epss == null ? "Unavailable" : epssPct(f.epss)]] : []),
    ...(f.cwe ? [["CWE",esc(f.cwe)]] : []),
    ...(f.owasp ? [["OWASP",esc(f.owasp)]] : []),
    ...(!["aws_audit","azure_audit"].includes(f.tool) && f.likelihood != null ? [["Estimated likelihood",esc(fmtNumber(f.likelihood)) + "%"]] : []),
    ...(f.eol ? [["Lifecycle", eolBadge(true)]] : []),
    ...(f.fixed_version || f.patch_status ? [["Patch", f.fixed_version ? "Fixed in " + esc(f.fixed_version) : patchChip(f.patch_status)]] : [])
  ];
  return `<div class="finding-detail">
    <div class="detail-grid">
      <div class="stack-sm"><section class="case-card">
        <p class="detail-label">Description</p>
        <p class="detail-text">${esc(f.description || "No description was recorded for this finding.")}</p>
        ${f.evidence ? `<p class="detail-label mt-16">Evidence</p><pre class="evidence-block">${esc(f.evidence)}</pre>` : ""}
        ${f.remediation ? `<p class="detail-label mt-16">Remediation</p><p class="detail-text">${esc(f.remediation)}</p>` : ""}
        ${refs.length ? `<p class="detail-label mt-16">References</p><div class="ref-list">${refs.map((ref) => `<a href="${esc(linkUrl(ref))}" target="_blank" rel="noopener noreferrer">${icon("external")}${esc(truncate(ref, 70))}</a>`).join("")}</div>` : ""}
      </section>
      ${triagePanel(f)}
      </div>
      <div class="stack-sm">
        <section class="case-card">
          <div class="case-heading"><strong>Risk &amp; intelligence</strong>${f.is_new ? '<span class="new-badge">New</span>' : ""}</div>
          <div class="case-metrics">${metrics.map(([label,value]) => `<div><span>${label}</span><strong>${value}</strong></div>`).join("")}</div>
          ${!f.cve ? '<p class="hint mt-8">No CVE linked. CVE-based intelligence is unavailable.</p>' : ""}
        </section>
        <section class="case-card">
          <div class="case-heading"><strong>Context</strong><span data-detail-status>${statusBadge(f.status)}</span></div>
          <div class="intel-grid">
            <div class="intel-item"><span class="k">Project</span><span class="v">${esc(f.project_name || "—")}</span></div>
            <div class="intel-item"><span class="k">Scan</span><span class="v"><a href="#/scans/${esc(f.scan_id || "")}?tab=findings">${esc(f.scan_name || f.scan_id || "—")}</a></span></div>
            <div class="intel-item"><span class="k">Asset</span><span class="v mono"><a href="${f.asset_id ? "#/assets/"+encodeURIComponent(f.asset_id) : "#/findings?q="+encodeURIComponent(f.host || "")}">${esc(f.host || "—")}</a></span></div>
            <div class="intel-item"><span class="k">Tool</span><span class="v">${esc(f.tool || "—")}</span></div>
            <div class="intel-item"><span class="k">First seen</span><span class="v">${f.first_seen ? esc(fmtDate(f.first_seen)) : "—"}</span></div>
            <div class="intel-item"><span class="k">Last seen</span><span class="v">${f.last_seen ? esc(timeAgo(f.last_seen)) : "—"}</span></div>
            <div class="intel-item"><span class="k">Occurrences</span><span class="v">${fmtNumber(f.scan_count)} scan${Number(f.scan_count) === 1 ? "" : "s"}</span></div>
          </div>
          ${f.cvss_vector ? `<code>${esc(f.cvss_vector)}</code>` : ""}
        </section>
      </div>
    </div>
  </div>`;
}

function rowHtml(f) {
  const fp = f.status === "false_positive";
  return `<tr data-row="${esc(f.id)}" class="${fp ? "finding-fp" : ""}">
    <td data-label="" style="width:34px"><button class="expander" type="button" data-expand="${esc(f.id)}" aria-expanded="false" aria-label="Show details for ${esc(f.name)}">${icon("chevronRight")}</button></td>
    <td data-label="Severity">${severityChip(f.severity)}</td>
    <td data-label="Risk"><div class="row" style="gap:5px;justify-content:flex-end">${riskPill(f.risk_score)}${f.kev ? kevBadge(true) : ""}</div></td>
    <td data-label="Finding">
      <div class="cell-main truncate" title="${esc(f.name)}">${esc(f.name)}</div>
      <div class="cell-sub">${esc(f.project_name || "")}${f.owner ? ` · ${esc(f.owner)}` : ""}${f.cve ? ` · <span class="mono">${esc(f.cve)}</span>` : ""}${f.is_new ? ' · <span class="new-badge">New</span>' : ""}${f.eol ? " · EOL" : ""}</div>
    </td>
    <td data-label="Confidence">${confidenceChip(f.confidence, f.confidence_score)}<div class="cell-sub">${esc((f.validation_status||"observed").replaceAll("_"," "))}</div></td>
    <td data-label="CVSS" class="num">${cvssCell(f)}</td>
    <td data-label="Asset"><span class="mono truncate" style="max-width:150px" title="${esc(f.host || "")}">${esc(f.host || "—")}</span></td>
    <td data-label="Tool"><span class="chip chip-mono">${esc(f.tool || "—")}</span></td>
    <td data-label="Status"><select class="status-select" data-status="${esc(f.id)}" aria-label="Triage status for ${esc(f.name)}">
      ${BULK_STATUSES.map((s) => `<option value="${s}" ${s === f.status ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
    </select></td>
    <td data-label="Age" class="muted nowrap">${timeAgo(f.first_seen || f.created_at)}
      <div class="cell-sub ${f.due_date && f.due_date<new Date().toISOString().slice(0,10)?"due-late":""}">${f.due_date?"Due "+esc(f.due_date):"No deadline"}</div></td>
  </tr><tr class="expand-row" data-detail="${esc(f.id)}" hidden><td colspan="10" class="stack-skip">${detailPanel(f)}</td></tr>`;
}

function multiPopover(id, label, options, selected) {
  const activeCount = selected.length;
  return `<div class="popover-wrap" data-popover="${id}">
    <button class="popover-btn ${activeCount ? "active" : ""}" type="button" data-popover-toggle="${id}" aria-expanded="false" aria-haspopup="true">
      ${esc(label)}${activeCount ? `<span class="count-pill">${activeCount}</span>` : ""}${icon("chevronDown")}
    </button>
    <div class="popover" data-popover-panel="${id}" hidden>
      <div class="popover-head"><span>${esc(label)}</span><span>${activeCount ? `${activeCount} selected` : "Any"}</span></div>
      ${options.map(([value, text, dot]) => `
        <label class="popover-opt">
          <input type="checkbox" value="${esc(value)}" data-multi="${id}" ${selected.includes(value) ? "checked" : ""}>
          ${dot ? `<span class="legend-dot" style="background:${dot}"></span>` : ""}
          <span>${esc(text)}</span>
          <span class="opt-count" data-facet="${id}:${esc(value)}">0</span>
        </label>`).join("")}
      <div class="popover-foot"><button class="btn btn-subtle btn-sm btn-block" type="button" data-multi-clear="${id}">Clear</button></div>
    </div>
  </div>`;
}

/* ------------------------------------------------------------------- view */

export async function findingsView(ctx) {
  const { outlet } = ctx;
  const state = stateFromQuery(ctx.query);
  let projects = [];
  try {
    const data = await store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000);
    projects = (data?.items || []).slice().sort((a, b) => String(a.name).localeCompare(String(b.name)));
  } catch (error) {
    if (error?.name === "AbortError") return;
  }

  ctx.setTitle("Findings");
  ctx.setCrumb([{ label: "Findings" }]);

  outlet.innerHTML = `<div class="page-head">
    <div>
      <h1 class="page-title">Findings</h1>
      <p class="page-sub">Evidence-backed vulnerabilities with KEV, EPSS, lifecycle and ownership context.</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" id="f-export" href="${api.findingsExportUrl(apiParams(state, { paging: false }))}">${icon("download")}Export CSV</a>
      <a class="btn btn-primary" href="#/scans/new">${icon("plus")}New scan</a>
    </div>
  </div>

  <section id="f-overview" aria-label="Finding overview" aria-live="polite"></section>
  <div id="f-dates" hidden></div>
  <div class="review-shortcuts" role="group" aria-label="Finding presets">
    ${Object.keys(presets).map(label=>`<button type="button" data-view="${label}">${label}</button>`).join("")}
    <button type="button" id="f-pin">${icon("bookmark")}Save view</button>
    <button type="button" id="f-recall" hidden>Restore view</button>
    <button type="button" id="f-forget" hidden>Forget view</button>
  </div>
  <details class="search-help"><summary>Search tips</summary>Combine words, quoted phrases and fields. Try <code>host:example.test port:443</code> or <code>owner:"Web Team" cve:2025</code>. Fields include name, service, tool, host, target, cve, cwe, id and port. Each term must match. Press / to focus search.</details>
  <div class="filters" role="search">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="f-q" type="search" maxlength="512" placeholder="Search words or host:… port:…  /" value="${esc(state.q)}" autocomplete="off" aria-label="Search findings">
    </div>
    <select class="select" id="f-project" aria-label="Project">
      <option value="">All projects</option>
      ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === state.project ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
    </select>
    ${multiPopover("severity", "Severity", SEVERITIES.map((s) => [s, SEVERITY_LABEL[s], SEVERITY_COLOR[s]]), state.severity)}
    <select class="select" id="f-status" aria-label="Lifecycle status">
      <option value="open" ${state.status === "open" ? "selected" : ""}>Open (actionable)</option>
      <option value="reported" ${state.status==="reported"?"selected":""}>Exclude false positives</option>
      <option value="all" ${state.status === "all" ? "selected" : ""}>All statuses</option>
      ${FINDING_STATUSES.filter(s=>s!=="open").map((s) => `<option value="${s}" ${state.status === s ? "selected" : ""}>${esc(STATUS_LABEL[s] || s)}</option>`).join("")}
    </select>
    <select class="select" id="f-tool" aria-label="Tool">
      <option value="">Any tool</option>
      ${TOOL_OPTIONS.map((t) => `<option value="${esc(t)}" ${t === state.tool ? "selected" : ""}>${esc(t)}</option>`).join("")}
    </select>
    ${multiPopover("confidence", "Confidence", CONFIDENCES.map((c) => [c, CONFIDENCE_LABEL[c], null]), state.confidence)}
    <button type="button" class="btn btn-ghost btn-sm" id="f-more" aria-expanded="false">More filters</button>
    <button class="btn btn-subtle btn-sm" type="button" id="f-clear-top">Clear</button>
    <select class="select" id="f-kev" aria-label="CISA KEV">
      <option value="" ${!state.kev ? "selected" : ""}>KEV: any</option>
      <option value="1" ${state.kev === "1" ? "selected" : ""}>KEV only</option>
      <option value="0" ${state.kev === "0" ? "selected" : ""}>Not in KEV</option>
    </select>
    <select class="select" id="f-eol" aria-label="End-of-life">
      <option value="" ${!state.eol ? "selected" : ""}>EOL: any</option>
      <option value="1" ${state.eol === "1" ? "selected" : ""}>EOL only</option>
      <option value="0" ${state.eol === "0" ? "selected" : ""}>No EOL flag</option>
    </select>
    <select class="select" id="f-owner" aria-label="Owner">
      <option value="">Any owner</option>
    </select>
    ${Object.entries(extra).map(([k,[label,options]])=>`<select class="select" id="f-${k}" aria-label="${label}">
      <option value="">Any ${label}</option>${options.map(([v,l])=>`<option value="${v}">${label} · ${l}</option>`).join("")}
    </select>`).join("")}
    <select class="select" id="f-date" aria-label="Date range">
      ${DATE_OPTIONS.map(([value, label]) => `<option value="${value}" ${value === state.date ? "selected" : ""}>${esc(label)}</option>`).join("")}
    </select>

  </div>

  <div class="filters-meta">
    <div class="filter-chips" id="f-chips"></div>
    <div class="row" style="gap:8px;flex-wrap:wrap">
      <span class="result-count" id="f-count" role="status">Loading findings…</span>
      <span class="vertical-rule desktop-only" aria-hidden="true"></span>
      <label class="small muted desktop-only" for="f-sort">Sort</label>
      <select class="select select-sm" id="f-sort" style="width:118px" aria-label="Sort findings">
        ${SORT_OPTIONS.map(([value, label]) => `<option value="${value}" ${value === state.sort ? "selected" : ""}>${esc(label)}</option>`).join("")}
      </select>
      <button class="icon-btn sm" type="button" id="f-order" aria-label="Toggle sort direction" title="Toggle sort direction">${icon(state.order === "asc" ? "arrowUp" : "arrowDown")}</button>
      <button class="btn btn-ghost btn-sm ${state.group ? "active" : ""}" type="button" id="f-group" aria-pressed="${state.group}">${icon("layers")}Group CVEs</button>
      <button class="btn btn-ghost btn-sm filter-toggle" type="button" data-filter-open aria-expanded="false" aria-label="Open finding filters">
        ${icon("filter")}<span data-filter-label>Filters</span><span class="count-pill" data-filter-count hidden></span>
      </button>
    </div>
  </div>

  <div id="f-table">${skeletonTable(8)}</div>`;

  const chipsEl = outlet.querySelector("#f-chips");
  const countEl = outlet.querySelector("#f-count");
  const tableEl = outlet.querySelector("#f-table");
  const ownerSelect = outlet.querySelector("#f-owner");
  let controller = null;
  let items = [];
  let total = 0;
  let facets = null;
  let owners = [];
  const cleanupSheet = initFilterSheet(outlet);
  const more=outlet.querySelector("#f-more");
  const advanced=["kev","eol","owner","date",...Object.keys(extra)];
  function toggleAdvanced(open) {
    more.setAttribute("aria-expanded",String(open));
    more.textContent=open?"Fewer filters":"More filters";
  }
  more.onclick=()=>toggleAdvanced(more.getAttribute("aria-expanded")!=="true");
  toggleAdvanced(advanced.some(k=>state[k]));

  function projectName(id) {
    return projects.find((p) => p.id === id)?.name || id;
  }

  function persistUrl() {
    writeQuery({
      ...Object.fromEntries(Object.keys(extra).map(k=>[k,state[k]])),
      q: state.q.trim() || null,
      asset: state.asset || null, scan: state.scan || null,
      project: state.project || null,
      severity: state.severity,
      status: state.status === "open" ? null : state.status,
      tool: state.tool || null,
      confidence: state.confidence,
      kev: state.kev || null,
      eol: state.eol || null,
      owner: state.owner || null,
      date: state.date || null,
      sort: state.sort === "severity" ? null : state.sort,
      order: state.order === "desc" ? null : state.order,
      group: state.group ? "1" : null,
    }, { replace: true });
  }

  const overview=outlet.querySelector("#f-overview");
  const metrics=[
    ["critical","Critical","severity",["critical"]],
    ["high","High","severity",["high"]],
    ["exploited","Known exploited","kev","1"],
    ["overdue","Past due","deadline","overdue"],
    ["unassigned","Unassigned","owner","unassigned"]
  ];
  function overviewCards(data) {
    const dates=outlet.querySelector("#f-dates");
    dates.hidden=state.status!=="open";
    const buckets=extra.deadline[1];
    dates.innerHTML=`<div class="date-bar" aria-hidden="true">${buckets.map(([key])=>`<i data-bucket="${key}" style="flex:${Number(data[key])}"></i>`).join("")}</div>
      <div class="row wrap"><strong>Remediation deadlines</strong>${buckets.map(([key,label])=>`<button type="button" data-bucket="${key}" aria-pressed="${state.deadline===key}" ${!data[key]&&key!==state.deadline?"disabled":""}>${label} <b>${fmtNumber(data[key])}</b></button>`).join("")}
      <span class="spacer"></span><button type="button" data-order>Earliest due first</button></div>`;
    dates.onclick=e=>{
      const btn=e.target.closest("button");
      if(!btn) return;
      if(btn.hasAttribute("data-order")) setView({sort:"deadline",order:"asc"});
      else setView({deadline:state.deadline===btn.dataset.bucket?"":btn.dataset.bucket});
    };
    const headline=state.status==="open"?"Open findings":"Matching findings";
    overview.innerHTML=`<div class="finding-total"><span>${headline}</span>
      <strong>${fmtNumber(data.total)}</strong>
      <small>${fmtNumber(data.hosts)} distinct hosts${data.oldest?" · Oldest "+esc(timeAgo(data.oldest)):""}</small></div>
      ${metrics.map(([key,label,field,value])=>{
        const pressed=String(state[field])===String(value);
        return `<button type="button" data-metric="${key}" aria-pressed="${pressed}" ${!pressed&&!data[key]?"disabled":""}>
          <span>${label}</span><strong>${fmtNumber(data[key])}</strong>
          <small>${pressed?"Remove filter":data.total?Math.round(data[key]*100/data.total)+"% of results":"—"}</small>
        </button>`;
      }).join("")}`;
  }
  overview.onclick=e=>{
    const button=e.target.closest("[data-metric]");
    if(!button) return;
    const [, ,key,value]=metrics.find(m=>m[0]===button.dataset.metric);
    const selected=button.getAttribute("aria-pressed")==="true";
    setView({[key]:selected?(Array.isArray(value)?[]:""):Array.isArray(value)?[...value]:value});
  };
  function renderChips() {
    const chips = [];
    for (const [k,[label,options]] of Object.entries(extra)) {
      if(state[k]) chips.push(filterChip(label,options.find(([v])=>v===state[k])?.[1]||state[k],k));
    }
    if (state.q) chips.push(filterChip("Search", state.q, "q"));
    if (state.asset) chips.push(filterChip("Asset", state.asset, "asset"));
    if (state.scan) chips.push(filterChip("Scan", state.scan, "scan"));
    if (state.project) chips.push(filterChip("Project", projectName(state.project), "project"));
    for (const sev of state.severity) chips.push(filterChip("Severity", SEVERITY_LABEL[sev] || sev, `severity:${sev}`));
    if (state.status && state.status !== "open") chips.push(filterChip("Lifecycle", state.status === "all" ? "All statuses" : state.status==="reported" ? "Excluding false positives" : STATUS_LABEL[state.status] || state.status, "status"));
    if (state.tool) chips.push(filterChip("Tool", state.tool, "tool"));
    for (const conf of state.confidence) chips.push(filterChip("Confidence", CONFIDENCE_LABEL[conf] || conf, `confidence:${conf}`));
    if (state.kev) chips.push(filterChip("KEV", state.kev === "1" ? "Only KEV" : "Not KEV", "kev"));
    if (state.eol) chips.push(filterChip("EOL", state.eol === "1" ? "Only EOL" : "No EOL flag", "eol"));
    if (state.owner) chips.push(filterChip("Owner", state.owner, "owner"));
    if (state.date) chips.push(filterChip("Date", DATE_OPTIONS.find(([v]) => v === state.date)?.[1] || state.date, "date"));
    chipsEl.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="f-clear">Clear all</button>`
      : `<span class="small muted">Open only · select a count above to narrow the list</span>`;
    chipsEl.querySelector("#f-clear")?.addEventListener("click", clearFilters);
    outlet.querySelector("#f-export").setAttribute("href", api.findingsExportUrl(apiParams(state, { paging: false })));
  }

  function syncMulti(id) {
    const wrap = outlet.querySelector(`[data-popover="${id}"]`);
    if (!wrap) return;
    wrap.querySelectorAll(`input[data-multi="${id}"]`).forEach((box) => {
      box.checked = state[id].includes(box.value);
    });
    const btn = wrap.querySelector("[data-popover-toggle]");
    const active = state[id].length;
    btn.classList.toggle("active", active > 0);
    btn.innerHTML = `${id === "severity" ? "Severity" : "Confidence"}${active ? `<span class="count-pill">${active}</span>` : ""}${icon("chevronDown")}`;
    const head = wrap.querySelector(".popover-head span:last-child");
    if (head) head.textContent = active ? `${active} selected` : "Any";
  }

  function refreshOwnerOptions() {
    const current = ownerSelect.value;
    const set = new Set(["unassigned", ...owners]);
    if (state.owner) set.add(state.owner);
    const list = [...set].sort((a, b) => a.localeCompare(b));
    ownerSelect.innerHTML = `<option value="">Any owner</option>${list.map((owner) => `<option value="${esc(owner)}" ${owner === current ? "selected" : ""}>${esc(owner)}</option>`).join("")}`;
    ownerSelect.value = current;
  }

  function syncControls() {
    for (const k of Object.keys(extra)) {
      const control=outlet.querySelector("#f-"+k);
      if (state[k] && !Array.from(control.options).some(o=>o.value===state[k])) control.add(new Option(extra[k][0]+" · "+state[k],state[k]));
      control.value=state[k];
    }
    outlet.querySelector("#f-q").value = state.q;
    outlet.querySelector("#f-project").value = state.project;
    outlet.querySelector("#f-status").value = state.status;
    outlet.querySelector("#f-tool").value = state.tool;
    outlet.querySelector("#f-kev").value = state.kev;
    outlet.querySelector("#f-eol").value = state.eol;
    outlet.querySelector("#f-date").value = state.date;
    outlet.querySelector("#f-sort").value = state.sort;
    outlet.querySelector("#f-order").innerHTML = icon(state.order === "asc" ? "arrowUp" : "arrowDown");
    refreshOwnerOptions();
    ownerSelect.value = state.owner;
    syncMulti("severity");
    syncMulti("confidence");
    renderChips();
  }

  function updateFacetCounts() {
    if (!facets) return;
    outlet.querySelectorAll("[data-facet]").forEach((el) => {
      const [group, value] = el.dataset.facet.split(":");
      const counts = facets[group] || {};
      el.textContent = fmtNumber(counts[value] || 0);
    });
  }

  function groupedRows() {
    const groups = new Map();
    for (const f of items) {
      if (!f.cve) continue;
      const base = String(f.name || "").replace(/\s+[—-]\s+CVE-\d{4}-\d{4,}.*$/i, "").trim();
      const key = `${f.host}|${base}`;
      if (!groups.has(key)) groups.set(key, { key, title: base || f.name, host: f.host, items: [] });
      groups.get(key).items.push(f);
    }
    return [...groups.values()].sort((a, b) => Math.max(...b.items.map((f) => Number(f.risk_score) || 0))
      - Math.max(...a.items.map((f) => Number(f.risk_score) || 0)));
  }

  function renderGroups() {
    const groups = groupedRows();
    const sevRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    tableEl.innerHTML = `<div class="cve-group-list">
      <div class="cve-group-head"><div><span class="detail-label">Grouped by asset and product</span><h3>${fmtNumber(groups.length)} vulnerability groups from ${fmtNumber(items.length)} loaded findings</h3></div>
      <span class="hint">Same product/CVE family on one asset is shown once; expand for individual CVEs.</span></div>
      ${groups.map((group) => {
        const worst = group.items.reduce((best, f) => sevRank[f.severity] > sevRank[best.severity] ? f : best, group.items[0]);
        const maxRisk = Math.max(...group.items.map((f) => Number(f.risk_score) || 0));
        const kev = group.items.filter((f) => f.kev).length;
        const cves = [...new Set(group.items.map((f) => f.cve).filter(Boolean))];
        return `<details class="cve-group">
          <summary><span class="cve-group-sev">${severityChip(worst.severity)}</span>
            <span class="cve-group-title">${esc(group.title)}</span>
            <span class="mono cve-group-host">${esc(group.host || "—")}</span>
            <span class="cve-group-count">${fmtNumber(group.items.length)} CVE${group.items.length === 1 ? "" : "s"}</span>
            ${kev ? `<span class="kev-badge">${icon("zap")}KEV ${kev}</span>` : ""}
            <span class="cve-group-risk">${riskPill(maxRisk)}</span>
          </summary>
          <div class="cve-group-body">
            <div class="cve-group-cves">${cves.slice(0, 12).map((cve) => `<span class="cve-chip">${esc(cve)}</span>`).join("")}${cves.length > 12 ? `<span class="chip">+${cves.length - 12}</span>` : ""}</div>
            <table class="data compact"><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Confidence</th><th>Status</th><th>Fixed in</th></tr></thead><tbody>
              ${group.items.map((f) => `<tr><td class="mono">${esc(f.cve || "—")}</td><td>${severityChip(f.severity)}</td><td>${f.cvss == null ? "—" : Number(f.cvss).toFixed(1)}</td><td>${confidenceChip(f.confidence, f.confidence_score)}</td><td>${statusBadge(f.status)}</td><td class="mono">${esc(f.fixed_version || "—")}</td></tr>`).join("")}
            </tbody></table>
          </div>
        </details>`;
      }).join("") || emptyState({ title: "No CVE findings to group", text: "Try widening the filters.", iconName: "shield" })}</div>`;
    countEl.innerHTML = `<strong>${fmtNumber(items.length)}</strong> findings · <strong>${fmtNumber(groups.length)}</strong> groups`;
  }

  function tableShell() {
    return `<div class="card">
      <div class="table-wrap">
        <table class="data table-stack findings-table" id="f-datatable">
          <thead><tr>
            <th style="width:46px"><span class="sr-only">Details</span></th>
            ${[["severity","Severity",94],["risk","Risk",70],["name","Finding",0],
              ["confidence","Confidence",128],["cvss","CVSS",74],["asset","Asset",150],
              ["tool","Tool",116],["status","Lifecycle",130],["age","Age",110]].map(([key,label,width])=>{
                const active = state.sort === key;
                const direction = state.order === "asc" ? "ascending" : "descending";
                return `<th scope="col" ${width ? `style="width:${width}px"` : ""}
                  aria-sort="${active ? direction : "none"}"><button class="col-sort" data-sort="${key}"
                  aria-label="Sort by ${label}">${label}<span aria-hidden="true">${active ? (state.order === "asc" ? "↑" : "↓") : "↕"}</span></button></th>`;
              }).join("")}
          </tr></thead>
          <tbody id="f-rows"></tbody>
        </table>
      </div>
      <div class="pager" id="f-pager"></div>
    </div>`;
  }

  function renderTable({ append = false, incoming = items } = {}) {
    if (state.group) { renderGroups(); return; }
    if (!append) tableEl.innerHTML = tableShell();
    const tbody = tableEl.querySelector("#f-rows");
    if (!tbody) return;
    const html = incoming.map(rowHtml).join("");
    if (append) tbody.insertAdjacentHTML("beforeend", html);
    else tbody.innerHTML = html;

    if (!items.length) {
      const filtered = state.asset || state.scan || advanced.some(k=>state[k]) || state.q || state.project || state.severity.length || state.status !== "open" || state.tool
        || state.confidence.length || state.kev || state.eol || state.owner || state.date;
      tbody.innerHTML = `<tr><td colspan="10">${emptyState({
        title: filtered ? "No findings match these filters" : "No open findings",
        text: filtered
          ? "Widen the lifecycle filter, date range or project scope. Triaged false positives are excluded by default."
          : "Open findings will appear here after a scan. Triaged items stay available under All statuses.",
        iconName: filtered ? "search" : "shield",
        actions: filtered
          ? `<button class="btn btn-ghost btn-sm" type="button" data-clear-inline>${icon("x")}Clear filters</button><a class="btn btn-primary btn-sm" href="#/scans/new">${icon("plus")}New scan</a>`
          : `<a class="btn btn-primary btn-sm" href="#/scans/new">${icon("plus")}New scan</a>`,
      })}</td></tr>`;
      tbody.querySelector("[data-clear-inline]")?.addEventListener("click", clearFilters);
    }

    const pager = tableEl.querySelector("#f-pager");
    pager.innerHTML = `<span class="pager-info">Showing <strong>${fmtNumber(items.length)}</strong> of <strong>${fmtNumber(total)}</strong> findings</span>
      <div class="pager-actions">
        ${items.length < total ? `<button class="btn btn-ghost btn-sm" type="button" id="f-load-more">Load ${Math.min(LIMIT, total - items.length)} more ${icon("chevronDown")}</button>` : ""}
        <button class="btn btn-subtle btn-sm" type="button" id="f-reset">Back to top</button>
      </div>`;
    pager.querySelector("#f-load-more")?.addEventListener("click", loadMore);
    pager.querySelector("#f-reset")?.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
    countEl.innerHTML = `<strong>${fmtNumber(total)}</strong> finding${total === 1 ? "" : "s"}`;
  }

  function toggleDetail(id) {
    const row = tableEl.querySelector(`tr[data-detail="${CSS.escape(id)}"]`);
    const btn = tableEl.querySelector(`[data-expand="${CSS.escape(id)}"]`);
    if (!row || !btn) return;
    const open = row.hidden;
    btn.title = open ? "Collapse details" : "Expand details";
    btn.setAttribute("aria-label", (open ? "Hide" : "Show") + " details for " + (items.find(f=>f.id===id)?.name || "finding"));
    row.hidden = !open;
    btn.classList.toggle("open", open);
    btn.setAttribute("aria-expanded", String(open));
  }

  async function saveTriage(id, payload, control) {
    const entry = items.find((f) => f.id === id);
    if (!entry) return;
    if (control) control.disabled = true;
    try {
      const updated = await api.updateFinding(id, payload);
      const merged = normalizeFinding({ ...entry, ...(updated && typeof updated === "object" ? updated : payload) });
      if (payload.note) merged.evidence = (updated?.evidence) || entry.evidence;
      items = items.map((f) => (f.id === id ? merged : f));
      const select = tableEl.querySelector(`[data-status="${CSS.escape(id)}"]`);
      if (select) select.value = merged.status;
      const statusHost = tableEl.querySelector(`tr[data-detail="${CSS.escape(id)}"] [data-detail-status]`);
      if (statusHost) statusHost.innerHTML = statusBadge(merged.status);
      const detailRow = tableEl.querySelector(`tr[data-detail="${CSS.escape(id)}"] td`);
      if (detailRow) detailRow.innerHTML = detailPanel(merged);
      const mainRow = tableEl.querySelector(`tr[data-row="${CSS.escape(id)}"]`);
      if (mainRow) {
        mainRow.classList.toggle("finding-fp", merged.status === "false_positive");
        const nameCell = mainRow.querySelector(".cell-main");
        if (nameCell) nameCell.innerHTML = `${esc(merged.name)}`;
      }
      toast("Finding triage updated", "success", { timeout: 2600 });
      if (["status","owner","due_date","confidence"].some(key=>key in payload)) {
        state.offset=0;
        await load();
      }
    } catch (error) {
      toast(error.status === 404 || error.status === 405 ? "Triage is not available on this build." : error.message, "error");
    } finally {
      if (control) control.disabled = false;
    }
  }

  async function load({ append = false } = {}) {
    if (controller) controller.abort();
    controller = new AbortController();
    if (!append) {
      tableEl.innerHTML = skeletonTable(8);
      countEl.textContent = "Loading findings…";
    }
    try {
      const response = await api.findings(apiParams(state), { signal: controller.signal });
      if (!tableEl.isConnected) return;
      const incoming = (response?.items || []).map(normalizeFinding);
      items = append ? items.concat(incoming) : incoming;
      total = Number(response?.total ?? items.length);
      facets = response?.facets || null;
      if(response.summary) overviewCards(response.summary);
      const toolSelect=outlet.querySelector("#f-tool");
      const tools=new Set([...TOOL_OPTIONS,...Object.keys(facets?.tool||{}),state.tool]);
      toolSelect.replaceChildren(new Option("Any tool",""));
      for(const t of [...tools].filter(Boolean).sort()) toolSelect.add(new Option(t+" ("+(facets?.tool?.[t]||0)+")",t));
      toolSelect.value=state.tool;
      const ownerMap = new Map();
      for (const f of items) if (f.owner) ownerMap.set(f.owner, true);
      if (facets?.owner && typeof facets.owner === "object" && !Array.isArray(facets.owner)) {
        for (const owner of Object.keys(facets.owner)) if (owner) ownerMap.set(owner, true);
      }
      owners = [...ownerMap.keys()];
      renderTable({ append, incoming });
      refreshOwnerOptions();
      ownerSelect.value = state.owner;
      updateFacetCounts();
      renderChips();
    } catch (error) {
      if (error?.name === "AbortError") return;
      overview.replaceChildren();
      outlet.querySelector("#f-dates").hidden=true;
      tableEl.innerHTML = errorCard(error.message, { title: "Findings could not load" });
      tableEl.querySelector("[data-retry]")?.addEventListener("click", () => load());
      countEl.textContent = "—";
    }
  }

  async function loadMore() {
    state.offset = items.length;
    await load({ append: true });
  }

  function refilter() {
    state.offset = 0;
    persistUrl();
    renderChips();
    load();
  }

  function clearFilters() {
    for(const k of Object.keys(extra)) state[k]="";
    onSearch.cancel();
    state.q = "";
    state.asset = state.scan = state.project = "";
    state.severity = [];
    state.status = "open";
    state.tool = "";
    state.confidence = [];
    state.kev = "";
    state.eol = "";
    state.owner = "";
    state.date = "";
    state.sort = "severity";
    state.order = "desc";
    syncControls();
    persistUrl();
    closePopovers();
    load();
  }

  function closePopovers(except = null) {
    outlet.querySelectorAll("[data-popover-panel]").forEach((panel) => {
      if (except && panel.dataset.popoverPanel === except) return;
      panel.hidden = true;
      const btn = outlet.querySelector(`[data-popover-toggle="${panel.dataset.popoverPanel}"]`);
      if (btn) btn.setAttribute("aria-expanded", "false");
    });
  }

  /* ----------------------------------------------------------------- events */

  const pinKey="assay.findings.view.v1";
  const recall=outlet.querySelector("#f-recall"), forget=outlet.querySelector("#f-forget");
  function refreshPin(){
    try {recall.hidden=forget.hidden=!localStorage.getItem(pinKey);} catch {recall.hidden=forget.hidden=true;}
  }
  refreshPin();
  function setView(values) {
    onSearch.cancel();
    Object.assign(state,values);
    if(advanced.some(k=>state[k])) toggleAdvanced(true);
    const btn=outlet.querySelector("#f-group");
    btn.classList.toggle("active",state.group);
    btn.setAttribute("aria-pressed",String(state.group));
    syncControls();refilter();
  }
  outlet.querySelectorAll("[data-view]").forEach(btn=>btn.onclick=()=>setView({
    ...stateFromQuery(new URLSearchParams()),asset:state.asset,scan:state.scan,project:state.project,date:state.date,...presets[btn.dataset.view]
  }));
  outlet.querySelector("#f-pin").onclick=()=>{
    try {
      if(state.q!==outlet.querySelector("#f-q").value){onSearch.cancel();state.q=outlet.querySelector("#f-q").value;refilter();}
      persistUrl();
      localStorage.setItem(pinKey,location.hash.split("?").slice(1).join("?")||"status=open");
      refreshPin();toast("Filters saved in this browser","success");
    } catch {toast("Browser storage unavailable","error");}
  };
  recall.onclick=()=>setView(stateFromQuery(new URLSearchParams(localStorage.getItem(pinKey))));
  forget.onclick=()=>{localStorage.removeItem(pinKey);refreshPin();};
  for(const k of Object.keys(extra)) outlet.querySelector("#f-"+k).onchange=e=>{state[k]=e.target.value;refilter();};
  const onSearch = debounce(() => {
    state.q = outlet.querySelector("#f-q").value;
    refilter();
  }, 320);
  outlet.querySelector("#f-q").addEventListener("input", onSearch);
  outlet.querySelector("#f-q").addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      onSearch.cancel();
      outlet.querySelector("#f-q").value = "";
      state.q = "";
      refilter();
    }
  });

  outlet.querySelector("#f-project").addEventListener("change", (e) => { state.asset=state.scan=""; state.project = e.target.value; refilter(); });
  outlet.querySelector("#f-status").addEventListener("change", (e) => { state.status = e.target.value; refilter(); });
  outlet.querySelector("#f-tool").addEventListener("change", (e) => { state.tool = e.target.value; refilter(); });
  outlet.querySelector("#f-kev").addEventListener("change", (e) => { state.kev = e.target.value; refilter(); });
  outlet.querySelector("#f-eol").addEventListener("change", (e) => { state.eol = e.target.value; refilter(); });
  outlet.querySelector("#f-owner").addEventListener("change", (e) => { state.owner = e.target.value; refilter(); });
  outlet.querySelector("#f-date").addEventListener("change", (e) => { state.date = e.target.value; refilter(); });
  outlet.querySelector("#f-sort").addEventListener("change", (e) => { state.sort = e.target.value; refilter(); });
  outlet.querySelector("#f-group").addEventListener("click", () => {
    state.group = !state.group;
    state.offset = 0;
    outlet.querySelector("#f-group").classList.toggle("active", state.group);
    outlet.querySelector("#f-group").setAttribute("aria-pressed", String(state.group));
    persistUrl();
    load();
  });
  outlet.querySelector("#f-order").addEventListener("click", () => {
    state.order = state.order === "asc" ? "desc" : "asc";
    syncControls();
    refilter();
  });
  outlet.querySelector("#f-clear-top").addEventListener("click", clearFilters);

  outlet.addEventListener("click", (event) => {
    const toggle = event.target.closest("[data-popover-toggle]");
    if (toggle) {
      const id = toggle.dataset.popoverToggle;
      const panel = outlet.querySelector(`[data-popover-panel="${id}"]`);
      const willOpen = panel.hidden;
      closePopovers(willOpen ? id : null);
      panel.hidden = !willOpen;
      toggle.setAttribute("aria-expanded", String(willOpen));
      return;
    }
    const clearMulti = event.target.closest("[data-multi-clear]");
    if (clearMulti) {
      state[clearMulti.dataset.multiClear] = [];
      syncControls();
      refilter();
      return;
    }
    const remove = event.target.closest("[data-remove-filter]");
    if (remove) {
      const key = remove.dataset.removeFilter;
      if (key.startsWith("severity:")) state.severity = state.severity.filter((s) => s !== key.split(":")[1]);
      else if (key.startsWith("confidence:")) state.confidence = state.confidence.filter((c) => c !== key.split(":")[1]);
      else if (key === "status") state.status = "open";
      else state[key] = "";
      syncControls();
      refilter();
    }
  });

  outlet.addEventListener("change", (event) => {
    const box = event.target.closest("[data-multi]");
    if (!box) return;
    const id = box.dataset.multi;
    if (box.checked) state[id] = [...new Set([...state[id], box.value])];
    else state[id] = state[id].filter((v) => v !== box.value);
    syncMulti(id);
    refilter();
  });

  tableEl.addEventListener("click", (event) => {
    const column = event.target.closest("[data-sort]");
    if (column) {
      const sort = column.dataset.sort;
      const asc = state.sort === sort ? state.order !== "asc" : ["name","asset","tool","status"].includes(sort);
      setView({sort, order:asc ? "asc" : "desc"});
      return;
    }
    const expand = event.target.closest("[data-expand]");
    if (expand) { toggleDetail(expand.dataset.expand); return; }
    const save = event.target.closest("[data-save-triage]");
    if (save) {
      const id = save.dataset.saveTriage;
      const panel = tableEl.querySelector(`tr[data-detail="${CSS.escape(id)}"]`);
      const field = (name) => panel?.querySelector(`[data-triage-field="${name}"]`)?.value ?? "";
      const payload = {
        status: field("status"),
        owner: field("owner").trim(),
        due_date: field("due_date"),
        note: field("note").trim(),
        ticket_ref: field("ticket_ref").trim(),
        triage_reason: field("triage_reason").trim(),
        acceptance_ref: field("acceptance_ref").trim(),
        acceptance_approved_by: field("acceptance_approved_by").trim(),
        acceptance_expires: field("acceptance_expires"),
      };
      if (panel.querySelector("[data-confirm-confidence]").checked) payload.confidence = "confirmed";
      if (!payload.note) delete payload.note;
      if (payload.status !== "accepted_risk") {
        for (const key of ["triage_reason","acceptance_ref","acceptance_approved_by","acceptance_expires"]) delete payload[key];
      }
      if (["triaged", "assigned"].includes(payload.status) && !payload.ticket_ref) {
        toast("A ticket reference is required for triaged/assigned findings.", "error");
        return;
      }
      if (payload.status === "accepted_risk" && (!payload.triage_reason || !payload.acceptance_ref || !payload.acceptance_approved_by)) {
        toast("Risk acceptance requires a reason, reference and approver.", "error");
        return;
      }
      saveTriage(id, payload, save);
      return;
    }
    const quick = event.target.closest("[data-quick-triage]");
    if (quick) {
      if (quick.dataset.status === "accepted_risk") {
        toast("Open the finding and complete the acceptance reason, reference and approver.", "info");
        return;
      }
      const panel = quick.closest(".triage-panel");
      if (quick.dataset.status === "confirmed") {
        const confirm = panel.querySelector("[data-confirm-confidence]");
        confirm.checked = !confirm.checked;
        quick.setAttribute("aria-pressed", String(confirm.checked));
        quick.lastChild.textContent = confirm.checked ? "Confirmation pending" : "Confirm";
      } else {
        const field = panel.querySelector('[data-triage-field="status"]');
        field.value = quick.dataset.status;
        field.dispatchEvent(new Event("change", {bubbles:true}));
      }
      panel.querySelector("[data-save-triage]").focus();
      return;
    }
    const row = event.target.closest("tr[data-row]");
    if (row && !event.target.closest("select, button, a, input")) toggleDetail(row.dataset.row);
  });

  tableEl.addEventListener("change", (event) => {
    if (event.target.matches('[data-triage-field="status"]')) {
      const panel = event.target.closest(".triage-panel");
      panel.querySelector("[data-acceptance]").hidden = event.target.value !== "accepted_risk";
      panel.querySelector("[data-required-ticket]").hidden = !["triaged","assigned"].includes(event.target.value);
      return;
    }
    const select = event.target.closest("select[data-status]");
    if (!select) return;
    const entry = items.find((f) => f.id === select.dataset.status);
    if (select.value === "accepted_risk" ||
        (["triaged", "assigned"].includes(select.value) && !entry?.ticket_ref)) {
      const row = tableEl.querySelector(`tr[data-detail="${CSS.escape(select.dataset.status)}"]`);
      if (row.hidden) toggleDetail(select.dataset.status);
      const status = row.querySelector('[data-triage-field="status"]');
      status.value = select.value;
      status.dispatchEvent(new Event("change", {bubbles:true}));
      row.querySelector(`[data-triage-field="${select.value === "accepted_risk" ? "triage_reason" : "ticket_ref"}"]`).focus();
      select.value = entry?.status || "open";
      return;
    }
    saveTriage(select.dataset.status, { status: select.value }, select);
  });

  const onDocKey = (event) => {
    if(event.key==="Escape") {
      closePopovers();
      const detail = event.target.closest("tr[data-detail]");
      if (detail) {
        toggleDetail(detail.dataset.detail);
        tableEl.querySelector(`[data-expand="${CSS.escape(detail.dataset.detail)}"]`)?.focus();
      }
    }
    if(event.key==="/" && !document.querySelector(".modal,.drawer") && !event.metaKey && !event.ctrlKey && !event.altKey && !event.target.closest("input,textarea,select,[contenteditable]")){
      event.preventDefault();outlet.querySelector("#f-q").focus();
    }
  };
  const onDocDown = (event) => {
    if (!outlet.contains(event.target) || !event.target.closest(".popover-wrap")) closePopovers();
  };
  document.addEventListener("keydown", onDocKey);
  document.addEventListener("mousedown", onDocDown);

  syncControls();
  await load();
  renderChips();

  return () => {
    if (controller) controller.abort();
    onSearch.cancel();
    cleanupSheet();
    document.removeEventListener("keydown", onDocKey);
    document.removeEventListener("mousedown", onDocDown);
  };
}
