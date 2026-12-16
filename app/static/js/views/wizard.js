/* Scan wizard — scope, PTES tools & advanced options, authorization review. */

import { api } from "../api.js";
import {
  esc, icon, fmtNumber, emptyState, errorCard, toast, kindBadge, writeQuery, safeUrl,
  SEVERITIES, SEVERITY_LABEL, PROFILE_LABEL,
} from "../ui.js";

const PROFILES = {
  quick: {
    label: "Quick",
    description: "Fast surface check: ports, technology fingerprint and safe nuclei templates.",
    tools: ["nmap", "whatweb", "nuclei"],
  },
  standard: {
    label: "Standard",
    description: "Discovery, web enumeration, CVE correlation and baseline web checks.",
    tools: ["nmap", "nmap_vuln", "subfinder", "whatweb", "ffuf", "nuclei", "nikto", "searchsploit", "zap"],
  },
  deep: {
    label: "Deep",
    description: "Extended web and network assessment. Intrusive — authorized targets only.",
    tools: ["nmap", "nmap_vuln", "subfinder", "amass", "dnsx", "naabu", "whatweb", "ffuf", "nuclei", "nikto", "searchsploit", "zap", "param_fuzz", "wapiti", "sqlmap"],
  },
  custom: { label: "Custom", description: "Pick exactly the tools you need from the catalog.", tools: [] },
};

// Mirrors app/config.py:SCAN_TYPES. A scan may only use tools from its type.
const SCAN_TYPES = {
  vulnerability: {
    label: "Vulnerability scanning",
    hint: "Network and web assessment: discovery, CVEs, templates, safe web tests.",
    tools: ["nmap", "nmap_vuln", "subfinder", "amass", "dnsx", "naabu", "whatweb",
            "ffuf", "nuclei", "nikto", "zap", "searchsploit", "param_fuzz", "wapiti",
            "sqlmap"],
  },
  infrastructure: {
    label: "Infrastructure security audit",
    hint: "Host patching, configuration and privilege-escalation review (nmap + SSH/WinRM).",
    tools: ["nmap", "nmap_vuln", "ssh_inventory", "linux_audit", "windows_audit",
            "linpeas", "winpeas"],
  },
  cloud: {
    label: "Cloud security audit",
    hint: "Read-only cloud configuration review against a CIS baseline for AWS or Azure.",
    tools: ["aws_audit", "azure_audit"],
  },
};

const PHASES = [
  ["pre-engagement", "Pre-engagement", "shield"],
  ["discovery", "Reconnaissance & discovery", "globe"],
  ["enumeration", "Enumeration", "layers"],
  ["vulnerability-analysis", "Vulnerability analysis", "bug"],
  ["verification-exploitation", "Verification & exploitation", "zap"],
  ["post-exploitation", "Post-exploitation", "lock"],
  ["reporting", "Reporting", "report"],
];

const FALLBACK_TOOLS = [
  { name: "nmap", label: "Nmap discovery", phase: "discovery", available: true, binary: "nmap", description: "Host, port, service and OS discovery." },
  { name: "nmap_vuln", label: "Nmap vulnerability", phase: "vulnerability-analysis", available: true, binary: "nmap", description: "NSE vulnerability correlation on discovered services." },
  { name: "subfinder", label: "Subfinder", phase: "discovery", available: true, binary: "subfinder", description: "Passive subdomain discovery." },
  { name: "amass", label: "OWASP Amass", phase: "discovery", available: true, binary: "amass", description: "Passive attack-surface and DNS relationship discovery." },
  { name: "dnsx", label: "DNSx", phase: "discovery", available: true, binary: "dnsx", description: "Resolve discovered names and DNS records." },
  { name: "param_fuzz", label: "Parameter fuzzing", phase: "vulnerability-analysis", available: true, binary: "python", description: "Targeted XSS, LFI, SQLi and redirect checks on discovered parameters." },
  { name: "naabu", label: "Naabu", phase: "discovery", available: true, binary: "naabu", description: "Fast port discovery before nmap validation." },
  { name: "whatweb", label: "WhatWeb", phase: "enumeration", available: true, binary: "whatweb", description: "Web technology fingerprinting." },
  { name: "ffuf", label: "ffuf", phase: "enumeration", available: true, binary: "ffuf", description: "Content discovery with baseline soft-404 filtering." },
  { name: "nuclei", label: "Nuclei", phase: "vulnerability-analysis", available: true, binary: "nuclei", description: "Template-based vulnerability checks." },
  { name: "nikto", label: "Nikto", phase: "vulnerability-analysis", available: true, binary: "nikto", description: "Web server misconfiguration checks." },
  { name: "searchsploit", label: "SearchSploit", phase: "vulnerability-analysis", available: true, binary: "searchsploit", description: "Exploit correlation for detected versions." },
  { name: "ssh_inventory", label: "SSH inventory", phase: "vulnerability-analysis", available: true, binary: "ssh_inventory", description: "Read-only credentialed package and OS inventory." },
  { name: "zap", label: "ZAP", phase: "vulnerability-analysis", available: true, binary: "zap.sh", description: "Baseline web application scan." },
  { name: "sqlmap", label: "sqlmap", phase: "verification-exploitation", available: true, binary: "sqlmap", description: "SQL injection verification.", intrusive: true },
];

const NUCLEI_SEVERITIES = [
  ["critical,high,medium,low", "Critical → Low (default)"],
  ["critical,high", "Critical & high"],
  ["critical,high,medium", "Critical → Medium"],
  ["low,info", "Low & informational"],
  ["critical,high,medium,low,info", "Everything including info"],
];

const DEFAULT_OPTIONS = {
  ports: "1-1000,3306,3389,5432,5900,6379,8000-8100,8443,9000,9200,27017",
  rate_limit: 150,
  max_hosts: 512,
  tool_timeout: 900,
  discovery: true,
  discovery_probes: "pe,ps,pa,pu",
  discovery_timeout: 90,
  discovery_fallback: true,
  pn: false,
  min_rate: 0,
  max_retries: 1,
  version_intensity: 5,
  host_timeout: 0,
  ffuf_autocalibrate: true,
  ffuf_threads: 40,
  ffuf_extensions: ".php,.bak,.old,.zip",
  ffuf_recursion: false,
  nuclei_tags: "",
  nuclei_exclude_tags: "",
  nuclei_severity: "critical,high,medium,low",
  nuclei_dast: false,
  zap_mode: "baseline",
  sqlmap_level: 1,
  sqlmap_risk: 1,
  sqlmap_forms: true,
  credential_ids: [],
  credential_id: "",
  allow_peass: false,
  linpeas_script: "",
  winpeas_script: "",
};

function initialState() {
  return {
    step: 1,
    projects: [],
    projectId: "",
    project: null,
    targets: [],
    selected: new Set(),
    credentials: [],
    credentialsError: "",
    loadingTargets: false,
    projectsLoaded: false,
    name: "",
    profile: "standard",
    scanType: "vulnerability",
    tools: new Set(),
    catalog: [],
    options: { ...DEFAULT_OPTIONS },
    auth: { confirmed: false, note: "" },
    error: "",
    submitting: false,
    advancedOpen: false,
  };
}

let state = initialState();

/* --------------------------------------------------------------- renderers */

function stepper(step) {
  const labels = ["Scope", "Configuration", "Authorization"];
  return `<div class="stepper" aria-label="Scan wizard progress">${labels.map((label, index) => {
    const n = index + 1;
    const cls = n === step ? "active" : n < step ? "done" : "";
    return `<div class="step ${cls}" aria-current="${n === step ? "step" : "false"}">
      <span class="step-num">${n < step ? "✓" : n}</span>
      <span class="step-label">${esc(label)}</span>
      ${index < labels.length - 1 ? '<span class="step-line"></span>' : ""}
    </div>`;
  }).join("")}</div>`;
}

function selectedTargets() {
  return state.targets.filter((target) => state.selected.has(target.id));
}

function typeToolNames() {
  return new Set((SCAN_TYPES[state.scanType] || SCAN_TYPES.vulnerability).tools);
}

function toolByPhase(phase) {
  const allowed = typeToolNames();
  return state.catalog.filter((tool) => (tool.phase || "vulnerability-analysis") === phase
    && allowed.has(tool.name));
}

function availableByDefault(tool) {
  return tool.available !== false && tool.baseline_available !== false;
}

function defaultToolsForType() {
  const allowed = typeToolNames();
  const wanted = state.scanType === "vulnerability"
    ? (PROFILES[state.profile]?.tools || [])
    : [...allowed];
  return state.catalog.filter((tool) => availableByDefault(tool) && allowed.has(tool.name)
    && (state.scanType !== "vulnerability" || wanted.includes(tool.name)))
    .map((tool) => tool.name);
}

function availableTools() {
  return state.catalog.filter((tool) => state.tools.has(tool.name) && tool.available !== false);
}

function intrusiveTools() {
  return state.catalog.filter((tool) => state.tools.has(tool.name) && tool.intrusive);
}

function profileFor(tools) {
  const names = [...tools].sort().join(",");
  for (const [key, profile] of Object.entries(PROFILES)) {
    if (key !== "custom" && [...profile.tools].sort().join(",") === names) return key;
  }
  return "custom";
}

const CREDENTIAL_GROUPS = [
  ["ssh", "Linux / SSH"],
  ["winrm", "Windows / WinRM"],
  ["http", "Web session"],
];

function credentialGroups(selected) {
  const chosen = new Set(selected || []);
  return CREDENTIAL_GROUPS.map(([protocol, label]) => {
    const list = state.credentials.filter((credential) => (credential.protocol || "ssh") === protocol);
    if (!list.length) return "";
    return `<optgroup label="${esc(label)}">${list.map((credential) => `<option value="${esc(credential.id)}" ${chosen.has(credential.id) ? "selected" : ""}>${esc(credentialLabel(credential))}</option>`).join("")}</optgroup>`;
  }).join("");
}

function credentialLabel(credential) {
  const target = credential.target ? `${credential.username || "user"}@${credential.target}` : credential.username;
  return `${credential.name || "credential"} — ${target}${credential.port ? `:${credential.port}` : ""} (${credential.auth_type || "password"})`;
}

function errorBanner(title) {
  if (!state.error) return "";
  return `<div class="banner mb-16">${icon("alert")}<div class="banner-body"><div class="banner-title">${esc(title)}</div><div class="banner-text">${esc(state.error)}</div></div></div>`;
}

/* ------------------------------------------------------------------- step 1 */

function azureScope() {
  return state.scanType === "cloud" && state.tools.has("azure_audit");
}

function cloudSetup() {
  const azure = azureScope();
  const provider = azure ? "azure" : "aws";
  const credentials = state.credentials.filter(c => c.auth_type === provider);
  return `<section class="cloud-setup">
    <div class="cloud-choice" aria-label="Cloud provider">
      ${[["aws","Amazon Web Services","Account configuration"],["azure","Microsoft Azure","Subscription compliance"]].map(([id,title,scope]) =>
        `<button type="button" data-cloud="${id}" aria-pressed="${provider===id}"><b>${title}</b><span>${scope}</span></button>`).join("")}
    </div>
    <div class="case-card"><div class="case-heading"><strong>${azure ? "Azure" : "AWS"} connection guide</strong><span>Read only</span></div>
      <ol>${azure ? `<li>Enable the CIS Azure Foundations standard under Defender for Cloud → Regulatory compliance. Allow time for policies to evaluate.</li>
        <li>Register an application in Microsoft Entra ID. Assign its service principal Security Reader at the intended subscription.</li>
        <li>Save the tenant, application and subscription IDs with the client secret value in project credentials. Select it below.</li>` :
        `<li>Use a dedicated read-only IAM identity for the authorized account. Review the permissions in the AWS audit guide.</li>
        <li>Save the access key ID and secret in project credentials. For temporary keys include the session token. Set a region if required.</li>
        <li>Select the AWS credential and the project scope below. AWS checks cover the credential’s account. Project hosts are not probed.</li>`}
      </ol>
      <div class="row wrap"><a target="_blank" rel="noopener" href="#/projects/${encodeURIComponent(state.projectId)}?tab=credentials">Manage credentials ↗</a>
        <button type="button" class="btn btn-ghost btn-sm" data-reload-cloud>Reload credentials</button>
        <a target="_blank" rel="noopener" href="https://github.com/sm0k3net/assay-scanner/blob/main/docs/${azure ? "AZURE" : "AWS"}-AUDIT.md">Audit guide ↗</a></div>
      <label class="field mt-16">Project credential<select class="select" id="cloud-credential">
        <option value="">Select ${azure ? "an Azure service principal" : "an AWS key"}…</option>
        ${credentials.map(c=>`<option value="${esc(c.id)}" ${state.options.credential_id===c.id?"selected":""}>${esc(c.name)} · ${esc(c.target||"Default region")}</option>`).join("")}
      </select></label>
      <p class="hint" role="status">${esc(state.credentialsError || (credentials.length ? "Confirm the provider scope before approval." : "No matching credentials yet. Add one, then reload."))}</p>
    </div>
  </section>`;
}

function stepScope() {
  const hint = state.project
    ? `${fmtNumber(state.selected.size)} of ${fmtNumber(state.targets.length)} targets selected`
    : "Select a project first";
  return `<div class="wizard-body">
    <div class="wizard-head" style="margin-bottom:16px">
      <h2 class="wizard-title">Choose scope</h2>
      <p class="wizard-sub">Select the authorized targets this assessment may touch. Only assets in the project's scope can be selected.</p>
    </div>
    ${errorBanner("Check the scope")}
    <div class="form-grid">
      <div class="field">
        <label for="wz-project">Project <span class="req">*</span></label>
        <select class="select" id="wz-project">
          <option value="">Select a project…</option>
          ${state.projects.map((project) => `<option value="${esc(project.id)}" ${project.id === state.projectId ? "selected" : ""}>${esc(project.name)}${project.client && !project.name.toLowerCase().includes(project.client.toLowerCase()) ? ` (${esc(project.client)})` : ""}</option>`).join("")}
        </select>
      </div>
      <div class="field full">
        <label for="wz-type">Scan type <span class="req">*</span></label>
        <select class="select" id="wz-type">
          ${Object.entries(SCAN_TYPES).map(([key, value]) => `<option value="${key}" ${key === state.scanType ? "selected" : ""}>${esc(value.label)}</option>`).join("")}
        </select>
        <span class="hint">${esc((SCAN_TYPES[state.scanType] || SCAN_TYPES.vulnerability).hint)}</span>
      </div>
      <div class="field">
        <label for="wz-name">Scan name <span class="hint" style="font-weight:400">optional</span></label>
        <input class="input" id="wz-name" maxlength="120" placeholder="${esc(state.project ? `${state.project.name} — ${PROFILES[state.profile].label} scan` : "Auto-generated from project & profile")}" value="${esc(state.name)}">
      </div>
    </div>

    ${state.scanType==="cloud" ? cloudSetup() : ""}
    <div ${azureScope() ? "hidden" : ""}>
    <div class="row-between mt-24 mb-8">
      <div><h2 class="card-title">Targets</h2><p class="hint">${esc(hint)}</p></div>
      <div class="input-wrap" style="width:220px;max-width:100%"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg><input class="input input-sm" id="target-filter" type="search" placeholder="Filter targets…" aria-label="Filter targets" ${state.targets.length ? "" : "disabled"}></div>
    </div>

    <div class="target-picker">
      <div class="target-picker-head">
        <label class="check" style="font-size:11.5px"><input type="checkbox" id="select-all" ${state.selected.size && state.selected.size === state.targets.length ? "checked" : ""} ${state.targets.length ? "" : "disabled"}> Select all targets</label>
        <span class="count">${fmtNumber(state.targets.length)} in scope</span>
      </div>
      ${state.loadingTargets
        ? `<div class="loading-inline"><span class="spinner"></span>Loading targets…</div>`
        : !state.project
          ? `<div class="card-body" style="padding:8px">${emptyState({ title: "No project selected", text: "Choose a project above to load its authorized targets.", iconName: "folder" })}</div>`
          : !state.targets.length
            ? `<div class="card-body" style="padding:8px">${emptyState({
                title: "This project has no targets",
                text: "Add domains, URLs, IPs or CIDR ranges before launching an authorized scan.",
                iconName: "target",
                actions: `<a class="btn btn-primary btn-sm" href="#/projects/${esc(state.project.id)}?tab=overview">${icon("plus")}Add targets</a>`,
              })}</div>`
            : `<div class="target-list" id="target-list">${state.targets.map((target) => `
                <label class="target-option ${state.selected.has(target.id) ? "checked" : ""}" data-target-row data-search="${esc(`${target.value} ${target.label || ""} ${target.kind || ""}`.toLowerCase())}">
                  <input type="checkbox" class="target-check" value="${esc(target.id)}" ${state.selected.has(target.id) ? "checked" : ""}>
                  ${kindBadge(target.kind)}
                  <span class="mono" title="${esc(target.value)}">${esc(target.value)}</span>
                  <span class="target-label">${esc(target.label || "")}</span>
                </label>`).join("")}</div>`}
    </div></div>
  </div>
  <div class="wizard-foot">
    <span class="hint">${azureScope() ? "One subscription per audit" : state.selected.size ? `${fmtNumber(state.selected.size)} targets selected` : "At least one target is required."}</span>
    <a class="btn btn-ghost" href="#/scans">Cancel</a>
    <button class="btn btn-primary" type="button" data-action="next" ${(azureScope() || state.selected.size) && (state.scanType!=="cloud" || state.options.credential_id) ? "" : "disabled"}>Continue ${icon("arrowRight")}</button>
  </div>`;
}

/* ------------------------------------------------------------------- step 2 */

function toolRow(tool) {
  const enabled = state.tools.has(tool.name);
  const available = tool.available !== false;
  const backend = tool.backend && tool.backend !== "missing" ? tool.backend : "";
  return `<div class="tool-item ${enabled ? "enabled" : ""} ${available ? "" : "unavailable"}">
    <div class="tool-row">
      <label class="switch" title="${available ? "Toggle tool" : "Unavailable on host and in container"}">
        <input type="checkbox" class="tool-check" data-tool="${esc(tool.name)}" ${enabled ? "checked" : ""} ${available ? "" : "disabled"} aria-label="Enable ${esc(tool.label || tool.name)}">
        <span class="track"></span>
      </label>
      <div class="tool-main">
        <div class="tool-name-row">
          <span class="tool-name">${esc(tool.label || tool.name)}</span>
          <span class="tool-binary">${esc(tool.binary || tool.name)}</span>
          <span class="tool-avail ${available ? "on" : "off"}">${available ? "Available" : "Unavailable"}${available && backend ? ` · ${esc(backend)}` : ""}</span>
          ${tool.intrusive ? `<span class="intrusive-note">${icon("alert")}Intrusive</span>` : ""}
        </div>
        <div class="tool-desc" title="${esc(tool.description || "")}">${esc(tool.description || "No description available.")}</div>
        ${tool.baseline_note && !tool.baseline_available ? `<p class="hint">${esc(tool.baseline_note)}</p>` : ""}
      </div>
    </div>
  </div>`;
}

function stepConfigure() {
  if (state.scanType === "cloud") {
    const tool = state.catalog.find(t=>state.tools.has(t.name));
    return `<div class="wizard-body">${errorBanner("Configuration issue")}
      <h2 class="wizard-title">${esc(tool?.label || "Cloud audit")}</h2>
      <p class="wizard-sub">${esc(tool?.description)}</p>
      <div class="case-card mt-16"><b>Assessment coverage</b><p>${azureScope()
        ? "Assay reads controls and assessments for assigned CIS Azure Foundations versions in Defender for Cloud. Manual, skipped and unavailable evidence stays visible. This does not certify the subscription."
        : "Assay reads the AWS account and regional services using the selected credential. Review missing permissions and incomplete coverage after the run."}</p>
        <span class="chip">${tool?.available ? "Adapter ready · access verified during run" : "Adapter unavailable"}</span></div></div>
      <div class="wizard-foot"><button class="btn btn-ghost" data-action="back">Back</button>
      <button class="btn btn-primary" data-action="next" ${tool?.available ? "" : "disabled"}>Review scope</button></div>`;
  }
  const baselineOnly = ["quick", "standard"].includes(state.profile);
  const enabled = state.tools.size;
  const intrusive = intrusiveTools();
  const options = state.options;
  return `<div class="wizard-body">
    <div class="wizard-head" style="margin-bottom:16px">
      <h2 class="wizard-title">Configure assessment</h2>
      <p class="wizard-sub">Pick a profile, then tune the tools and execution limits. Unavailable tools are skipped by the executor.</p>
    </div>
    ${errorBanner("Configuration issue")}
    <div class="row-between mb-8"><h2 class="card-title">Scan profile</h2><span class="hint">${fmtNumber(enabled)} tools selected</span></div>
    <div class="profile-grid">
      ${Object.entries(PROFILES).map(([key, profile]) => `
        <button class="profile-card ${state.profile === key ? "selected" : ""}" type="button" data-profile="${key}" aria-pressed="${state.profile === key}">
          <span class="profile-name">${esc(profile.label)}</span>
          <span class="profile-desc">${esc(profile.description)}</span>
          <span class="profile-tools">${profile.tools.length ? `${profile.tools.length} tools` : "Manual selection"}</span>
        </button>`).join("")}
    </div>
    ${intrusive.length ? `<div class="banner banner-warn mt-16">${icon("alert")}<div class="banner-body"><div class="banner-title">Intrusive tooling enabled</div><div class="banner-text">${intrusive.map((tool) => esc(tool.label || tool.name)).join(" and ")} ${intrusive.length === 1 ? "is" : "are"} intrusive . Confirm written authorization covers this activity.</div></div></div>` : ""}

    <div class="row-between mt-24 mb-8"><h2 class="card-title">Tools by PTES phase</h2><span class="hint">Availability is resolved from the executor.</span></div>
    ${PHASES.map(([phase, label, phaseIcon]) => {
      const tools = toolByPhase(phase);
      if (!tools.length) return "";
      const active = tools.filter((tool) => state.tools.has(tool.name)).length;
      return `<section class="tool-phase">
        <div class="tool-phase-head">${icon(phaseIcon)}<h4>${esc(label)}</h4><span class="count">${active}/${tools.length}</span><span class="phase-line"></span></div>
        <div class="tool-list">${tools.map(toolRow).join("")}</div>
      </section>`;
    }).join("")}

    <details class="card mt-24 advanced-panel" id="advanced-options" ${state.advancedOpen ? "open" : ""}>
      <summary class="card-head advanced-summary">
        <div><h2 class="card-title">Advanced options</h2><p class="card-sub">Execution limits, discovery probes and tool-specific safeguards</p></div>
        <span class="advanced-toggle">${icon("sliders", "tiny dim")}${icon("chevronDown", "adv-chevron")}</span>
      </summary>
      <div class="card-body">
        <p class="detail-label">Execution limits</p>
        <div class="form-grid">
          <div class="field"><label for="opt-ports">Ports</label><input class="input mono" id="opt-ports" data-opt="ports" value="${esc(options.ports)}"><span class="hint">nmap range syntax, e.g. <span class="mono">1-1000,443,8443</span></span></div>
          <div class="field"><label for="opt-rate">HTTP rate limit <span class="hint" style="font-weight:400">req/s</span></label><input class="input" id="opt-rate" type="number" min="1" max="500" data-opt="rate_limit" value="${esc(options.rate_limit)}"></div>
          <div class="field"><label for="opt-hosts">Max hosts</label><input class="input" id="opt-hosts" type="number" min="1" max="4096" data-opt="max_hosts" value="${esc(options.max_hosts)}"><span class="hint">Hard ceiling for expanded CIDR ranges.</span></div>
          <div class="field"><label for="opt-timeout">Per-tool timeout <span class="hint" style="font-weight:400">seconds</span></label><input class="input" id="opt-timeout" type="number" min="30" max="86400" data-opt="tool_timeout" value="${esc(options.tool_timeout)}"><span class="hint">Capped by the selected profile.</span></div>
          <div class="field"><label for="opt-min-rate">Nmap minimum packet rate</label><input class="input" id="opt-min-rate" type="number" min="0" max="10000" data-opt="min_rate" value="${esc(options.min_rate)}"><span class="hint">0 = adaptive. Raise for faster scans on reliable networks.</span></div>
          <div class="field"><label for="opt-retries">Nmap retries</label><input class="input" id="opt-retries" type="number" min="1" max="5" data-opt="max_retries" value="${esc(options.max_retries)}"><span class="hint">Lower is faster; higher is more reliable on lossy links.</span></div>
          <div class="field"><label for="opt-version-intensity">Service/version depth</label>
            <select class="select" id="opt-version-intensity" data-opt="version_intensity">
              <option value="2" ${Number(options.version_intensity) === 2 ? "selected" : ""}>2 — fast</option>
              <option value="5" ${Number(options.version_intensity) === 5 ? "selected" : ""}>5 — balanced (recommended)</option>
              <option value="7" ${Number(options.version_intensity) === 7 ? "selected" : ""}>7 — deep</option>
              <option value="9" ${Number(options.version_intensity) === 9 ? "selected" : ""}>9 — exhaustive</option>
            </select>
          </div>
          <div class="field"><label for="opt-host-timeout">Per-host timeout <span class="hint" style="font-weight:400">seconds</span></label><input class="input" id="opt-host-timeout" type="number" min="0" max="3600" data-opt="host_timeout" value="${esc(options.host_timeout)}"><span class="hint">0 = no per-host cap.</span></div>
          <div class="field full">
            <label class="check"><input type="checkbox" data-opt="allow_peass" ${options.allow_peass ? "checked" : ""}> Authorize privilege-escalation enumeration (LinPEAS / WinPEAS)</label>
            <span class="hint">Intrusive: runs an operator-supplied PEASS script on the target. Scripts are not bundled; place them in ASSAY_PEASS_DIR.</span>
          </div>
          <div class="field"><label for="opt-linpeas">LinPEAS script path</label><input class="input mono" id="opt-linpeas" data-opt="linpeas_script" value="${esc(options.linpeas_script)}" placeholder="~/peass/linpeas.sh"></div>
          <div class="field"><label for="opt-winpeas">WinPEAS script path</label><input class="input mono" id="opt-winpeas" data-opt="winpeas_script" value="${esc(options.winpeas_script)}" placeholder="~/peass/winpeas.bat"></div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Host discovery · nmap</p>
        <div class="form-grid">
          <div class="field"><label for="opt-discovery-probes">Discovery probes</label>
            <select class="select" id="opt-discovery-probes" data-opt="discovery_probes">
              <option value="pe,ps,pa,pu" ${options.discovery_probes === "pe,ps,pa,pu" ? "selected" : ""}>Comprehensive — ICMP + TCP SYN/ACK + UDP</option>
              <option value="pe,ps,pa" ${options.discovery_probes === "pe,ps,pa" ? "selected" : ""}>ICMP + TCP SYN/ACK</option>
              <option value="ps,pa" ${options.discovery_probes === "ps,pa" ? "selected" : ""}>TCP only — ICMP-disabled friendly</option>
              <option value="pe" ${options.discovery_probes === "pe" ? "selected" : ""}>ICMP echo only — fastest, least reliable</option>
            </select>
            <span class="hint">Multiple probes find hosts behind ICMP filtering and strict firewalls.</span>
          </div>
          <div class="field"><label for="opt-discovery-timeout">Discovery timeout <span class="hint" style="font-weight:400">seconds</span></label><input class="input" id="opt-discovery-timeout" type="number" min="15" max="300" data-opt="discovery_timeout" value="${esc(options.discovery_timeout)}"><span class="hint">Service scanning gets the remaining tool budget.</span></div>
          <div class="field full">
            <label class="check"><input type="checkbox" data-opt="discovery" ${options.discovery ? "checked" : ""}> Discover live hosts first (recommended)</label>
            <label class="check mt-8"><input type="checkbox" data-opt="discovery_fallback" ${options.discovery_fallback ? "checked" : ""}> Fall back to <span class="mono">-Pn</span> service scanning for hosts that ignore discovery probes</label>
            <label class="check mt-8"><input type="checkbox" data-opt="pn" ${options.pn ? "checked" : ""}> Assume every target is up (<span class="mono">-Pn</span>) — skip discovery entirely</label>
            <span class="hint">The fallback is what catches hardened hosts that drop ICMP. <span class="mono">-Pn</span> is slower but comprehensive.</span>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Content discovery · ffuf</p>
        <div class="form-grid">
          <div class="field"><label for="opt-ffuf-threads">Threads</label><input class="input" id="opt-ffuf-threads" type="number" min="1" max="200" data-opt="ffuf_threads" value="${esc(options.ffuf_threads)}"></div>
          <div class="field"><label for="opt-ffuf-ext">Extensions</label><input class="input mono" id="opt-ffuf-ext" data-opt="ffuf_extensions" value="${esc(options.ffuf_extensions)}" placeholder=".php,.bak,.old,.zip"><span class="hint">Comma-separated suffixes tried for every word. Empty disables.</span></div>
          <div class="field" style="justify-content:flex-end;gap:8px">
            <label class="check"><input type="checkbox" data-opt="ffuf_autocalibrate" ${options.ffuf_autocalibrate ? "checked" : ""}> Auto-calibrate against soft-404 baselines</label>
            <label class="check"><input type="checkbox" data-opt="ffuf_recursion" ${options.ffuf_recursion ? "checked" : ""}> Recurse into discovered directories (slower)</label>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Web application · ZAP</p>
        <div class="form-grid">
          <div class="field"><label for="opt-zap-mode">ZAP mode</label>
            <select class="select" id="opt-zap-mode" data-opt="zap_mode" ${baselineOnly ? "disabled" : ""}>
              <option value="baseline" ${baselineOnly || options.zap_mode === "baseline" ? "selected" : ""}>Baseline — passive alerts (recommended)</option>
              ${baselineOnly ? "" : `<option value="baseline+active" ${options.zap_mode === "baseline+active" ? "selected" : ""}>Baseline + active — authorized targets only</option>
              <option value="active" ${options.zap_mode === "active" ? "selected" : ""}>Active — authorized targets only</option>`}
            </select>
            <span class="hint">${esc(state.catalog.find(t => t.name === "zap")?.baseline_note || "Baseline requires zap-baseline.py on the selected executor. Availability has not been verified.")}</span>
          </div>
          <div class="field"></div>
        </div>

        <p class="detail-label">Templates · nuclei</p>
        <div class="form-grid">
          <div class="field"><label for="opt-nuclei-tags">Include tags</label><input class="input mono" id="opt-nuclei-tags" data-opt="nuclei_tags" value="${esc(options.nuclei_tags)}" placeholder="cve,exposure,misconfig"><span class="hint">Comma separated. Empty uses safe defaults.</span></div>
          <div class="field"><label for="opt-nuclei-exclude">Exclude tags</label><input class="input mono" id="opt-nuclei-exclude" data-opt="nuclei_exclude_tags" value="${esc(options.nuclei_exclude_tags)}" placeholder="dos,fuzz,brute-force"></div>
          <div class="field"><label for="opt-nuclei-severity">Severity</label><select class="select" id="opt-nuclei-severity" data-opt="nuclei_severity">${NUCLEI_SEVERITIES.map(([value, label]) => `<option value="${esc(value)}" ${value === options.nuclei_severity ? "selected" : ""}>${esc(label)}</option>`).join("")}</select></div>
          <div class="field full"><label class="check"><input type="checkbox" data-opt="nuclei_dast" ${options.nuclei_dast ? "checked" : ""}> Enable DAST/fuzzing templates (authorized targets only; slower)</label><span class="hint">Uses nuclei's fuzzing template set for parameter-level checks. Leave off for detection-only baselines.</span></div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">SQL injection · sqlmap</p>
        <p class="hint">Server policy permits levels 1–2 and fixes risk at 1.</p>
        <div class="form-grid">
          <div class="field"><label for="opt-sqlmap-level">Level</label><select class="select" id="opt-sqlmap-level" data-opt="sqlmap_level">${[1, 2].map((n) => `<option value="${n}" ${Number(options.sqlmap_level) === n ? "selected" : ""}>${n}${n === 1 ? " — minimal" : n === 5 ? " — exhaustive" : ""}</option>`).join("")}</select></div>
          <div class="field"><label for="opt-sqlmap-risk">Risk</label><select class="select" id="opt-sqlmap-risk" data-opt="sqlmap_risk" disabled>${[1].map((n) => `<option value="${n}" ${Number(options.sqlmap_risk) === n ? "selected" : ""}>${n}${n === 1 ? " — safe" : n === 3 ? " — dangerous" : ""}</option>`).join("")}</select></div>
          <div class="field full"><label class="check"><input type="checkbox" data-opt="sqlmap_forms" ${options.sqlmap_forms ? "checked" : ""}> Parse and test HTML forms</label></div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Credentials · select every account this scan may use</p>
        <div class="form-grid">
          <div class="field full">
            <label for="opt-credentials">Bound credentials</label>
            <select class="select" id="opt-credentials" multiple size="${Math.min(6, Math.max(3, state.credentials.length))}" ${state.credentialsError ? "disabled" : ""}>
              ${credentialGroups(options.credential_ids || [])}
            </select>
            <span class="hint">${state.credentialsError
              ? esc(state.credentialsError)
              : state.credentials.length
                ? "Each tool uses only the credential of its own transport: SSH for Linux, WinRM for Windows, header/cookie for web. Secrets are write-only."
                : `No credentials stored for this project. <a href="#/projects/${esc(state.projectId)}?tab=credentials">Add credentials</a> to enable authenticated assessment.`}</span>
          </div>
        </div>

        <p class="hint">Saved credentials support authenticated checks. Credential attacks are disabled.</p>
      </div>
    </details>
  </div>
  <div class="wizard-foot">
    <span class="hint">${enabled ? `${fmtNumber(enabled)} tools across ${fmtNumber(state.selected.size)} targets` : "Select at least one tool."}</span>
    <button class="btn btn-ghost" type="button" data-action="back">${icon("arrowLeft")}Back</button>
    <button class="btn btn-primary" type="button" data-action="next" ${enabled ? "" : "disabled"}>Continue ${icon("arrowRight")}</button>
  </div>`;
}

/* ------------------------------------------------------------------- step 3 */

function optionChips() {
  if (state.scanType === "cloud") return '<span class="chip">Read-only cloud configuration</span>';
  const o = state.options;
  const chips = [
    `${fmtNumber(o.max_hosts)} max hosts`,
    `${fmtNumber(o.rate_limit)} req/s`,
    `timeout ${fmtNumber(o.tool_timeout)}s`,
    `ports ${o.ports}`,
    `nuclei: ${o.nuclei_severity || "default"}`,
    o.nuclei_tags ? `tags ${o.nuclei_tags}` : "",
    `ffuf: ${o.ffuf_autocalibrate ? "auto-calibrated" : "raw"}`,
    `sqlmap L${o.sqlmap_level}/R${o.sqlmap_risk}${o.sqlmap_forms ? " · forms" : ""}`,
    (Array.isArray(o.credential_ids) && o.credential_ids.length) ? `${o.credential_ids.length} credential${o.credential_ids.length === 1 ? "" : "s"}` : "",
  ].filter(Boolean);
  return chips.map((chip) => `<span class="chip">${esc(chip)}</span>`).join("");
}

function stepAuthorize() {
  const targets = azureScope() ? [{kind:"subscription",value:state.credentials.find(c=>c.id===state.options.credential_id)?.target}] : selectedTargets();
  const tools = availableTools();
  const intrusive = intrusiveTools();
  const boundIds = Array.isArray(state.options.credential_ids) ? state.options.credential_ids : [];
  const boundCreds = state.credentials.filter((item) => boundIds.includes(item.id));
  return `<div class="wizard-body">
    <div class="wizard-head" style="margin-bottom:16px">
      <h2 class="wizard-title">Review &amp; authorize</h2>
      <p class="wizard-sub">Every scan requires explicit confirmation that you are authorized to test these assets.</p>
    </div>
    ${errorBanner("Cannot launch yet")}
    <div class="summary-grid">
      <div class="summary-block"><div class="summary-label">Project</div><div class="summary-value">${esc(state.project?.name || "—")}</div><div class="hint">${esc(state.project?.client || "")}</div></div>
      <div class="summary-block"><div class="summary-label">Targets</div><div class="summary-value">${fmtNumber(targets.length)} selected</div><div class="hint mono truncate" title="${esc(targets.map((target) => target.value).join(", "))}">${esc(targets.slice(0, 3).map((target) => target.value).join(", "))}${targets.length > 3 ? " …" : ""}</div></div>
      <div class="summary-block"><div class="summary-label">Profile</div><div class="summary-value">${esc(PROFILES[state.profile].label)}</div><div class="summary-tools">${tools.slice(0, 8).map((tool) => `<span class="chip chip-mono">${esc(tool.name)}</span>`).join("")}${tools.length > 8 ? `<span class="chip">+${tools.length - 8}</span>` : ""}</div></div>
      <div class="summary-block"><div class="summary-label">Credentials</div><div class="summary-value" style="font-size:12px">${boundCreds.length ? esc(boundCreds.map((item) => item.protocol || "ssh").join(", ")) : "Unauthenticated"}</div><div class="hint">${boundCreds.length ? esc(boundCreds.map((item) => item.name || "credential").join(" · ")) : "No credential selected"}</div></div>
    </div>

    <div class="row-between mt-24 mb-8"><h2 class="card-title">Execution options</h2><span class="hint">Applied to this run only</span></div>
    <div class="row wrap" style="gap:5px">${optionChips()}</div>

    <div class="row-between mt-24 mb-8"><h2 class="card-title">Target list</h2><span class="hint">${fmtNumber(targets.length)} authorized assets</span></div>
    <div class="target-picker"><div class="target-list" style="max-height:190px">${targets.map((target) => `
      <div class="target-option"><span class="sev-dot info"></span>${kindBadge(target.kind)}<span class="mono">${esc(target.value)}</span><span class="target-label">${esc(target.label || "")}</span></div>`).join("") || `<div class="target-option"><span class="small muted">No targets selected.</span></div>`}</div></div>

    ${intrusive.length ? `<div class="banner banner-warn mt-16">${icon("alert")}<div class="banner-body"><div class="banner-title">Intrusive tools enabled: ${intrusive.map((tool) => esc(tool.label || tool.name)).join(", ")}</div><div class="banner-text">Review the target scope and confirm permission for these checks.</div></div></div>` : ""}

    <div class="auth-box mt-24">
      <div class="auth-title">${icon("shield")}Authorization confirmation</div>
      <p class="hint mt-8">Assay records this confirmation and the note below in the audit trail. Only scan systems you own or have written permission to assess, within the agreed time window.</p>
      <label class="check auth-check" for="auth-confirm">
        <input type="checkbox" id="auth-confirm" ${state.auth.confirmed ? "checked" : ""}>
        <span>I confirm that I am authorized to perform vulnerability assessment against all selected targets, within the agreed scope and time window.</span>
      </label>
      <div class="field mt-12">
        <label for="auth-note">Authorization reference / note</label>
        <textarea class="textarea" id="auth-note" rows="3" placeholder="e.g. SOW #2026-014, approved by J. Smith on 2026-12-01">${esc(state.auth.note)}</textarea>
        <span class="hint">Stored with the scan and shown on the scan detail page. Include a ticket, SOW or approval reference.</span>
      </div>
    </div>
  </div>
  <div class="wizard-foot">
    <span class="hint">${state.auth.confirmed ? "Authorization confirmed." : "Required — confirm authorization to launch."}</span>
    <button class="btn btn-ghost" type="button" data-action="back" ${state.submitting ? "disabled" : ""}>${icon("arrowLeft")}Back</button>
    <button class="btn btn-primary" type="button" data-action="launch" ${state.auth.confirmed && !state.submitting ? "" : "disabled"}>
      ${state.submitting ? '<span class="spinner" style="width:12px;height:12px"></span>Launching…' : `${icon("play")}Launch scan`}
    </button>
  </div>`;
}

/* ------------------------------------------------------------------ actions */

function render({ preserveScroll = false } = {}) {
  const card = document.getElementById("wizard-card");
  if (!card) return;
  const top = preserveScroll ? window.scrollY : null;
  card.innerHTML = state.step === 1 ? stepScope() : state.step === 2 ? stepConfigure() : stepAuthorize();
  const stepperEl = document.getElementById("wizard-stepper");
  if (stepperEl) stepperEl.innerHTML = stepper(state.step);
  if (preserveScroll && top !== null) window.scrollTo(0, top);
}

async function loadProject(projectId) {
  state.projectId = projectId;
  state.project = state.projects.find((project) => project.id === projectId) || null;
  state.selected.clear();
  state.targets = [];
  state.credentials = [];
  state.credentialsError = "";
  state.options.credential_id = "";
  state.options.credential_ids = [];
  state.error = "";
  if (!projectId) {
    state.loadingTargets = false;
    render();
    return;
  }
  state.loadingTargets = true;
  render();
  const [targetsResult, credentialsResult] = await Promise.allSettled([
    api.targets(projectId),
    api.credentials(projectId),
  ]);
  if (state.projectId !== projectId) return;
  if (targetsResult.status === "fulfilled") {
    state.targets = targetsResult.value?.items || [];
    state.targets.forEach((target) => state.selected.add(target.id));
  } else {
    state.error = `Could not load targets: ${targetsResult.reason?.message || "unknown error"}`;
  }
  if (credentialsResult.status === "fulfilled") {
    const payload = credentialsResult.value;
    state.credentials = Array.isArray(payload?.items) ? payload.items : Array.isArray(payload) ? payload : [];
  } else {
    const error = credentialsResult.reason;
    state.credentialsError = error?.status === 404 || error?.status === 405
      ? "Credential storage is not available on this build yet."
      : `Could not load credentials: ${error?.message || "unknown error"}`;
  }
  state.loadingTargets = false;
  render();
}

function setStep(next) {
  state.auth.confirmed = false;
  state.error = "";
  if (next === 2) {
    if (!state.projectId) state.error = "Select a project.";
    else if (state.scanType==="cloud" && !state.options.credential_id) state.error="Select a cloud credential.";
    else if (!azureScope() && !state.selected.size) state.error = "Select at least one target.";
    if (state.error) { render(); return; }
  }
  if (next === 3) {
    const zap = state.catalog.find(tool => tool.name === "zap");
    if (state.tools.has("zap") && zap?.baseline_available === false &&
        (["quick", "standard"].includes(state.profile) || state.options.zap_mode !== "active")) {
      state.error = zap.baseline_note + " Deselect ZAP to proceed without this check.";
      state.step = 2;
      render();
      return;
    }
    if (!state.tools.size) { state.error = "Select at least one tool."; state.step = 2; render(); return; }
  }
  state.step = next;
  writeQuery({ step: next === 1 ? null : next }, { replace: true });
  render();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function buildOptions() {
  // Canonical option names only: the backend contract is derived from the
  // adapters (see app/core/scanning.py:known_options), so aliases such as
  // `threads`/`tags` are rejected. Keep this map in step with the adapters'
  // default_options -- tests/test_options_contract.py guards the backend side.
  const o = state.options;
  return {
    ports: o.ports,
    nmap_ports: o.ports,
    rate_limit: Number(o.rate_limit) || 150,
    max_hosts: Number(o.max_hosts) || 512,
    tool_timeout: Number(o.tool_timeout) || 900,
    ffuf_threads: Number(o.ffuf_threads) || 40,
    ffuf_extensions: o.ffuf_extensions,
    ffuf_autocalibrate: Boolean(o.ffuf_autocalibrate),
    ffuf_recursion: Boolean(o.ffuf_recursion),
    nuclei_tags: o.nuclei_tags.trim(),
    nuclei_exclude_tags: o.nuclei_exclude_tags.trim(),
    nuclei_severity: o.nuclei_severity,
    nuclei_dast: Boolean(o.nuclei_dast),
    nmap_min_rate: Number(o.min_rate) || 0,
    nmap_max_retries: Number(o.max_retries) || 1,
    nmap_version_intensity: Number(o.version_intensity) || 5,
    nmap_host_timeout: Number(o.host_timeout) || 0,
    nmap_discovery: Boolean(o.discovery),
    nmap_discovery_probes: o.discovery_probes,
    nmap_discovery_timeout: Number(o.discovery_timeout) || 90,
    nmap_discovery_fallback: Boolean(o.discovery_fallback),
    nmap_pn: Boolean(o.pn),
    sqlmap_level: Number(o.sqlmap_level) || 1,
    sqlmap_risk: Number(o.sqlmap_risk) || 1,
    sqlmap_forms: Boolean(o.sqlmap_forms),
    zap_mode: ["quick", "standard"].includes(state.profile) ? "baseline" : o.zap_mode,
    credential_ids: Array.isArray(o.credential_ids) ? o.credential_ids : [],
    credential_id: (Array.isArray(o.credential_ids) && o.credential_ids[0]) || o.credential_id || "",
    linpeas_allow_peass: Boolean(o.allow_peass),
    linpeas_script: String(o.linpeas_script || "").trim(),
    winpeas_allow_peass: Boolean(o.allow_peass),
    winpeas_script: String(o.winpeas_script || "").trim(),
  };
}

async function launchScan() {
  if (state.submitting) return;
  if (!state.auth.confirmed) { state.error = "Authorization confirmation is required."; render(); return; }
  if (!azureScope() && !state.selected.size) { state.error = "Select at least one target."; state.step = 1; render(); return; }
  if (!state.tools.size) { state.error = "Select at least one tool."; state.step = 2; render(); return; }
  state.submitting = true;
  state.error = "";
  render();
  try {
    const scan = await api.createScan({
      project_id: state.projectId,
      name: state.name.trim() || undefined,
      profile: state.profile,
      scan_type: state.scanType,
      target_ids: azureScope() ? [] : [...state.selected],
      credential_ids: state.options.credential_ids,
      tools: [...state.tools],
      options: state.scanType === "cloud" ? {} : buildOptions(),
      authorization: { confirmed: true, note: state.auth.note.trim() },
    });
    toast(`Scan queued${scan?.name ? `: ${scan.name}` : ""}`, "success");
    window.location.hash = `#/scans/${scan.id}`;
  } catch (error) {
    state.submitting = false;
    state.error = error.message;
    render();
    toast(error.message, "error");
  }
}

/* --------------------------------------------------------------------- view */

export async function wizardView(ctx) {
  const { outlet } = ctx;
  ctx.setTitle("New scan");
  ctx.setCrumb([{ label: "Scans", href: "#/scans" }, { label: "New scan" }]);
  outlet.innerHTML = `<div class="wizard"><div class="skeleton sk-title"></div><div class="skeleton" style="height:48px;margin-bottom:20px"></div><div class="skeleton" style="height:420px;border-radius:14px"></div></div>`;

  let system = null;
  let projectsData = null;
  try {
    [system, projectsData] = await Promise.all([
      api.system({ signal: ctx.signal }),
      api.projects({ limit: 200 }, { signal: ctx.signal }),
    ]);
  } catch (error) {
    if (ctx.signal.aborted) return;
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">New scan</h1><p class="page-sub">Configure an authorized assessment.</p></div></div>${errorCard(error.message, { title: "Could not initialize the wizard" })}`;
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  if (ctx.signal.aborted) return;

  state = initialState();
  state.projects = projectsData?.items || [];
  state.catalog = (system?.tools || []).length ? system.tools : FALLBACK_TOOLS;
  state.projectsLoaded = true;
  const requestedProject = ctx.query.get("project") || "";
  if (requestedProject && state.projects.some((project) => project.id === requestedProject)) {
    state.projectId = requestedProject;
  } else if (state.projects.length) {
    state.projectId = state.projects[0].id;
  }
  state.project = state.projects.find((project) => project.id === state.projectId) || null;
  state.profile = "standard";
  state.tools = new Set(defaultToolsForType());

  outlet.innerHTML = `<div class="page-head">
    <div class="page-head-main">
      <div class="page-kicker">${icon("shield")}Authorized assessment</div>
      <h1 class="page-title">New scan</h1>
      <p class="page-sub">Scope → configuration → authorization. Every scan stores its written authorization reference.</p>
    </div>
    <div class="page-actions"><a class="btn btn-ghost" href="#/scans">${icon("arrowLeft")}All scans</a></div>
  </div>
  <div class="wizard">
    <div id="wizard-stepper">${stepper(1)}</div>
    <div class="wizard-card" id="wizard-card"></div>
  </div>`;

  if (!state.projects.length) {
    outlet.querySelector("#wizard-card").innerHTML = `<div class="card-body">${emptyState({
      title: "No projects yet",
      text: "Create a project and add authorized targets before launching a scan.",
      iconName: "folder",
      actions: `<a class="btn btn-primary" href="#/projects?new=1">${icon("plus")}New project</a>`,
    })}</div>`;
    return;
  }

  render();
  if (state.projectId) await loadProject(state.projectId);
  if (ctx.signal.aborted) return;

  const requestedStep = Number(ctx.query.get("step"));
  if ([2, 3].includes(requestedStep)) {
    if (state.selected.size && (requestedStep === 2 || state.tools.size)) state.step = requestedStep;
    render();
  }

  const root = outlet.querySelector(".wizard");
  const advanced = root.querySelector("#advanced-options");
  if (advanced) advanced.addEventListener("toggle", () => { state.advancedOpen = advanced.open; });

  root.addEventListener("click", (event) => {
    const provider = event.target.closest("[data-cloud]");
    if (provider) {
      state.tools = new Set([provider.dataset.cloud + "_audit"]);
      state.options.credential_id = "";
      state.options.credential_ids = [];
      state.auth.confirmed = false;
      render({preserveScroll:true});
      return;
    }
    if (event.target.closest("[data-reload-cloud]")) { loadProject(state.projectId); return; }
    const action = event.target.closest("[data-action]");
    if (action) {
      const kind = action.dataset.action;
      if (kind === "next") setStep(state.step + 1);
      else if (kind === "back") setStep(Math.max(1, state.step - 1));
      else if (kind === "launch" && !state.submitting) launchScan();
      return;
    }
    const profile = event.target.closest("[data-profile]");
    if (profile) {
      state.profile = profile.dataset.profile;
      if (state.profile !== "custom") {
        const names = new Set(PROFILES[state.profile].tools);
        const allowed = typeToolNames();
        state.tools = new Set(state.catalog.filter((tool) =>
          availableByDefault(tool) && names.has(tool.name) && allowed.has(tool.name))
          .map((tool) => tool.name));
      }
      render({ preserveScroll: true });
    }
  });

  root.addEventListener("change", (event) => {
    const target = event.target;
    if (target.id === "cloud-credential") {
      state.options.credential_id = target.value;
      state.options.credential_ids = target.value ? [target.value] : [];
      state.auth.confirmed = false;
      render({preserveScroll:true});
      return;
    }
    if (target.id === "wz-type") {
      state.options.credential_id = "";
      state.options.credential_ids = [];
      state.auth.confirmed = false;
      state.scanType = SCAN_TYPES[target.value] ? target.value : "vulnerability";
      state.tools = new Set(state.scanType === "cloud" ? ["aws_audit"] : defaultToolsForType());
      state.profile = profileFor(state.tools);
      render({ preserveScroll: true });
      return;
    }
    if (target.id === "wz-project") {
      loadProject(target.value);
      return;
    }
    if (target.classList.contains("target-check")) {
      if (target.checked) state.selected.add(target.value);
      else state.selected.delete(target.value);
      target.closest(".target-option")?.classList.toggle("checked", target.checked);
      const selectAll = root.querySelector("#select-all");
      if (selectAll) {
        selectAll.checked = state.targets.length > 0 && state.selected.size === state.targets.length;
        selectAll.indeterminate = state.selected.size > 0 && state.selected.size < state.targets.length;
      }
      const next = root.querySelector('[data-action="next"]');
      if (next) next.disabled = state.selected.size === 0;
      const hint = root.querySelector(".wizard-foot .hint");
      if (hint) hint.textContent = `${fmtNumber(state.selected.size)} targets selected`;
      return;
    }
    if (target.id === "select-all") {
      state.selected.clear();
      if (target.checked) state.targets.forEach((item) => state.selected.add(item.id));
      root.querySelectorAll(".target-check").forEach((box) => {
        box.checked = target.checked;
        box.closest(".target-option")?.classList.toggle("checked", target.checked);
      });
      const next = root.querySelector('[data-action="next"]');
      if (next) next.disabled = state.selected.size === 0;
      const hint = root.querySelector(".wizard-foot .hint");
      if (hint) hint.textContent = `${fmtNumber(state.selected.size)} targets selected`;
      return;
    }
    if (target.classList.contains("tool-check")) {
      const name = target.dataset.tool;
      if (target.checked) state.tools.add(name);
      else state.tools.delete(name);
      state.profile = profileFor(state.tools);
      render({ preserveScroll: true });
      return;
    }
    if (target.id === "auth-confirm") {
      state.auth.confirmed = target.checked;
      const launch = root.querySelector('[data-action="launch"]');
      if (launch) launch.disabled = !state.auth.confirmed || state.submitting;
      const hint = root.querySelector(".wizard-foot .hint");
      if (hint) hint.textContent = state.auth.confirmed ? "Authorization confirmed." : "Required — confirm authorization to launch.";
      return;
    }
    if (target.id === "opt-credentials") {
      // Never infer tools from a credential: a cloud scan must not gain
      // ssh_inventory (or a web scan gain a shell collector).
      state.options.credential_ids = [...target.selectedOptions].map((option) => option.value);
      state.options.credential_id = state.options.credential_ids[0] || "";
      render({ preserveScroll: true });
      return;
    }
    if (target.dataset.opt) {
      const key = target.dataset.opt;
      state.options[key] = target.type === "checkbox" ? target.checked
        : target.type === "number" ? Number(target.value) : target.value;
      if (key === "sqlmap_level" || key === "sqlmap_risk") {
        state.options[key] = Number(target.value);
      }
    }
  });

  root.addEventListener("input", (event) => {
    const target = event.target;
    if (target.id === "wz-name") state.name = target.value;
    else if (target.id === "auth-note") state.auth.note = target.value;
    else if (target.id === "target-filter") {
      const query = target.value.trim().toLowerCase();
      root.querySelectorAll("[data-target-row]").forEach((row) => {
        row.style.display = !query || row.dataset.search.includes(query) ? "" : "none";
      });
    } else if (target.dataset.opt && target.type !== "checkbox") {
      const key = target.dataset.opt;
      state.options[key] = target.type === "number" ? Number(target.value) : target.value;
    }
  });

  return () => {};
}
