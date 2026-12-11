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
    tools: ["nmap", "nmap_vuln", "subfinder", "whatweb", "ffuf", "ssh_inventory", "nuclei", "nikto", "searchsploit", "zap"],
  },
  deep: {
    label: "Deep",
    description: "Everything, including credential checks. Intrusive — authorized targets only.",
    tools: ["nmap", "nmap_vuln", "subfinder", "amass", "dnsx", "naabu", "whatweb", "ffuf", "ssh_inventory", "nuclei", "nikto", "searchsploit", "zap", "param_fuzz", "wapiti", "sqlmap", "hydra"],
  },
  custom: { label: "Custom", description: "Pick exactly the tools you need from the catalog.", tools: [] },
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
  { name: "hydra", label: "Hydra", phase: "verification-exploitation", available: true, binary: "hydra", description: "Credential-strength checks. Requires double opt-in.", intrusive: true },
];

const NMAP_SCRIPTS = [
  ["vulners", "vulners", "CVE lookup from service versions (safe, needs network)"],
  ["smb-vuln-ms17-010", "smb-vuln-ms17-010", "SMBv1 EternalBlue check"],
  ["smb-vuln-*", "smb-vuln-*", "All SMB vulnerability scripts"],
  ["ssl-enum-ciphers", "ssl-enum-ciphers", "TLS protocol and cipher inventory"],
  ["http-headers", "http-headers", "HTTP response header audit"],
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
  ffuf_wordlist: "",
  ffuf_verify: true,
  ffuf_autocalibrate: true,
  ffuf_threads: 40,
  ffuf_extensions: ".php,.bak,.old,.zip",
  ffuf_recursion: false,
  nmap_scripts: ["vulners"],
  os_detection: false,
  nuclei_tags: "",
  nuclei_exclude_tags: "",
  nuclei_severity: "critical,high,medium,low",
  nuclei_dast: false,
  zap_mode: "baseline",
  sqlmap_level: 1,
  sqlmap_risk: 1,
  sqlmap_forms: true,
  hydra_allow_bruteforce: false,
  hydra_acknowledge: false,
  credential_id: "",
  headersText: "",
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

function toolByPhase(phase) {
  return state.catalog.filter((tool) => (tool.phase || "vulnerability-analysis") === phase);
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

function credentialLabel(credential) {
  const target = credential.target ? `${credential.username || "user"}@${credential.target}` : credential.username;
  return `${credential.name || "credential"} — ${target}${credential.port ? `:${credential.port}` : ""} (${credential.auth_type || "password"})`;
}

function errorBanner(title) {
  if (!state.error) return "";
  return `<div class="banner mb-16">${icon("alert")}<div class="banner-body"><div class="banner-title">${esc(title)}</div><div class="banner-text">${esc(state.error)}</div></div></div>`;
}

/* ------------------------------------------------------------------- step 1 */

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
      <div class="field">
        <label for="wz-name">Scan name <span class="hint" style="font-weight:400">optional</span></label>
        <input class="input" id="wz-name" maxlength="120" placeholder="${esc(state.project ? `${state.project.name} — ${PROFILES[state.profile].label} scan` : "Auto-generated from project & profile")}" value="${esc(state.name)}">
      </div>
    </div>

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
    </div>
  </div>
  <div class="wizard-foot">
    <span class="hint">${state.selected.size ? `${fmtNumber(state.selected.size)} targets selected` : "At least one target is required."}</span>
    <a class="btn btn-ghost" href="#/scans">Cancel</a>
    <button class="btn btn-primary" type="button" data-action="next" ${state.selected.size ? "" : "disabled"}>Continue ${icon("arrowRight")}</button>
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
      </div>
    </div>
  </div>`;
}

function stepConfigure() {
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
    ${intrusive.length ? `<div class="banner banner-warn mt-16">${icon("alert")}<div class="banner-body"><div class="banner-title">Intrusive tooling enabled</div><div class="banner-text">${intrusive.map((tool) => esc(tool.label || tool.name)).join(" and ")} ${intrusive.length === 1 ? "is" : "are"} intrusive and can attempt exploitation or credential checks. Confirm written authorization covers this activity.</div></div></div>` : ""}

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
          <div class="field full"><label for="opt-wordlist">Wordlist path</label><input class="input mono" id="opt-wordlist" data-opt="ffuf_wordlist" value="${esc(options.ffuf_wordlist)}" placeholder="Leave empty for the bundled common-content list"><span class="hint">Optional path on the executor. Empty uses Assay' bundled, soft-404-safe list.</span></div>
          <div class="field"><label for="opt-ffuf-threads">Threads</label><input class="input" id="opt-ffuf-threads" type="number" min="1" max="200" data-opt="ffuf_threads" value="${esc(options.ffuf_threads)}"></div>
          <div class="field"><label for="opt-ffuf-ext">Extensions</label><input class="input mono" id="opt-ffuf-ext" data-opt="ffuf_extensions" value="${esc(options.ffuf_extensions)}" placeholder=".php,.bak,.old,.zip"><span class="hint">Comma-separated suffixes tried for every word. Empty disables.</span></div>
          <div class="field" style="justify-content:flex-end;gap:8px">
            <label class="check"><input type="checkbox" data-opt="ffuf_verify" ${options.ffuf_verify ? "checked" : ""}> Verify candidate content with a real GET</label>
            <label class="check"><input type="checkbox" data-opt="ffuf_autocalibrate" ${options.ffuf_autocalibrate ? "checked" : ""}> Auto-calibrate against soft-404 baselines</label>
            <label class="check"><input type="checkbox" data-opt="ffuf_recursion" ${options.ffuf_recursion ? "checked" : ""}> Recurse into discovered directories (slower)</label>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Web application · ZAP</p>
        <div class="form-grid">
          <div class="field"><label for="opt-zap-mode">ZAP mode</label>
            <select class="select" id="opt-zap-mode" data-opt="zap_mode">
              <option value="baseline" ${options.zap_mode !== "active" ? "selected" : ""}>Baseline — passive alerts (recommended)</option>
              <option value="baseline+active" ${options.zap_mode === "baseline+active" ? "selected" : ""}>Baseline + active — 90s baseline, then full scan (intrusive)</option>
              <option value="active" ${options.zap_mode === "active" ? "selected" : ""}>Active — full scan only (intrusive, authorized targets only)</option>
            </select>
            <span class="hint">Active passes require <span class="mono">zap-full-scan.py</span>; the current container can always run the baseline. Leave baseline for routine assessment.</span>
          </div>
          <div class="field"></div>
        </div>

        <p class="detail-label">Infrastructure · nmap</p>
        <div class="form-grid">
          <div class="field full">
            <span class="field-label">NSE scripts</span>
            <div class="row wrap" style="gap:8px 16px">
              ${NMAP_SCRIPTS.map(([value, label, hint]) => `<label class="check" title="${esc(hint)}"><input type="checkbox" data-nmap-script value="${esc(value)}" ${options.nmap_scripts.includes(value) ? "checked" : ""}> <span class="mono">${esc(label)}</span></label>`).join("")}
            </div>
            <span class="hint">NSE output is parsed for CVEs and missing-patch evidence. Only run scripts you are authorized to use.</span>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" data-opt="os_detection" ${options.os_detection ? "checked" : ""}> OS detection (<span class="mono">-O</span>)</label>
            <span class="hint">Requires elevated privileges; adds OS family/version to the asset inventory.</span>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Templates · nuclei</p>
        <div class="form-grid">
          <div class="field"><label for="opt-nuclei-tags">Include tags</label><input class="input mono" id="opt-nuclei-tags" data-opt="nuclei_tags" value="${esc(options.nuclei_tags)}" placeholder="cve,exposure,misconfig"><span class="hint">Comma separated. Empty uses safe defaults.</span></div>
          <div class="field"><label for="opt-nuclei-exclude">Exclude tags</label><input class="input mono" id="opt-nuclei-exclude" data-opt="nuclei_exclude_tags" value="${esc(options.nuclei_exclude_tags)}" placeholder="dos,fuzz,brute-force"></div>
          <div class="field"><label for="opt-nuclei-severity">Severity</label><select class="select" id="opt-nuclei-severity" data-opt="nuclei_severity">${NUCLEI_SEVERITIES.map(([value, label]) => `<option value="${esc(value)}" ${value === options.nuclei_severity ? "selected" : ""}>${esc(label)}</option>`).join("")}</select></div>
          <div class="field full"><label class="check"><input type="checkbox" data-opt="nuclei_dast" ${options.nuclei_dast ? "checked" : ""}> Enable DAST/fuzzing templates (authorized targets only; slower)</label><span class="hint">Uses nuclei's fuzzing template set for parameter-level checks. Leave off for detection-only baselines.</span></div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">SQL injection · sqlmap</p>
        <div class="form-grid">
          <div class="field"><label for="opt-sqlmap-level">Level</label><select class="select" id="opt-sqlmap-level" data-opt="sqlmap_level">${[1, 2, 3, 4, 5].map((n) => `<option value="${n}" ${Number(options.sqlmap_level) === n ? "selected" : ""}>${n}${n === 1 ? " — minimal" : n === 5 ? " — exhaustive" : ""}</option>`).join("")}</select></div>
          <div class="field"><label for="opt-sqlmap-risk">Risk</label><select class="select" id="opt-sqlmap-risk" data-opt="sqlmap_risk">${[1, 2, 3].map((n) => `<option value="${n}" ${Number(options.sqlmap_risk) === n ? "selected" : ""}>${n}${n === 1 ? " — safe" : n === 3 ? " — dangerous" : ""}</option>`).join("")}</select></div>
          <div class="field full"><label class="check"><input type="checkbox" data-opt="sqlmap_forms" ${options.sqlmap_forms ? "checked" : ""}> Parse and test HTML forms</label></div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Credentialed inventory · read-only SSH</p>
        <div class="form-grid">
          <div class="field full">
            <label for="opt-credential">SSH credential</label>
            <select class="select" id="opt-credential" data-opt="credential_id" ${state.credentialsError ? "disabled" : ""}>
              <option value="">No credential — unauthenticated scan</option>
              ${state.credentials.map((credential) => `<option value="${esc(credential.id)}" ${credential.id === options.credential_id ? "selected" : ""}>${esc(credentialLabel(credential))}</option>`).join("")}
            </select>
            <span class="hint">${state.credentialsError
              ? esc(state.credentialsError)
              : state.credentials.length
                ? "Secrets are write-only and never shown. Selecting a credential enables read-only SSH inventory."
                : `No credentials stored for this project. <a href="#/projects/${esc(state.projectId)}?tab=credentials">Add an SSH credential</a> to inventory packages and missing patches.`}</span>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Credential testing · hydra</p>
        <div class="banner banner-warn">
          ${icon("lock")}
          <div class="banner-body">
            <div class="banner-title">Double opt-in required</div>
            <div class="banner-text">Credential attempts are intrusive and can lock out accounts. Both confirmations must be enabled, and hydra must be selected above.</div>
            <label class="check mt-8"><input type="checkbox" data-opt="hydra_allow_bruteforce" ${options.hydra_allow_bruteforce ? "checked" : ""}> Allow hydra to attempt credentials on authorized targets</label>
            <label class="check mt-8"><input type="checkbox" data-opt="hydra_acknowledge" ${options.hydra_acknowledge ? "checked" : ""}> I explicitly acknowledge account-lockout and availability risk</label>
          </div>
        </div>

        <div class="divider mt-16 mb-16"></div>
        <p class="detail-label">Custom HTTP headers</p>
        <div class="field">
          <label for="opt-headers">Headers <span class="hint" style="font-weight:400">one per line, <span class="mono">Name: value</span></span></label>
          <textarea class="textarea mono" id="opt-headers" rows="3" data-opt="headersText" placeholder="Authorization: Bearer ***&#10;X-Scope: assessment">${esc(options.headersText)}</textarea>
          <span class="hint">Applied to web tools. Never paste production secrets into shared notes.</span>
        </div>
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
  const o = state.options;
  const chips = [
    `${fmtNumber(o.max_hosts)} max hosts`,
    `${fmtNumber(o.rate_limit)} req/s`,
    `timeout ${fmtNumber(o.tool_timeout)}s`,
    `ports ${o.ports}`,
    `nmap: ${o.nmap_scripts.length ? o.nmap_scripts.join(", ") : "service scan"}`,
    o.os_detection ? "OS detection" : "",
    `nuclei: ${o.nuclei_severity || "default"}`,
    o.nuclei_tags ? `tags ${o.nuclei_tags}` : "",
    `ffuf: ${o.ffuf_autocalibrate ? "auto-calibrated" : "raw"}${o.ffuf_verify ? " · verified" : ""}`,
    `sqlmap L${o.sqlmap_level}/R${o.sqlmap_risk}${o.sqlmap_forms ? " · forms" : ""}`,
    o.credential_id ? "SSH credential" : "",
  ].filter(Boolean);
  return chips.map((chip) => `<span class="chip">${esc(chip)}</span>`).join("");
}

function stepAuthorize() {
  const targets = selectedTargets();
  const tools = availableTools();
  const intrusive = intrusiveTools();
  const credential = state.credentials.find((item) => item.id === state.options.credential_id);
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
      <div class="summary-block"><div class="summary-label">Credential</div><div class="summary-value" style="font-size:12px">${credential ? esc(credential.name || "SSH credential") : "Unauthenticated"}</div><div class="hint">${credential ? esc(`${credential.username || ""}@${credential.target || "target"}${credential.port ? `:${credential.port}` : ""}`) : "No credential selected"}</div></div>
    </div>

    <div class="row-between mt-24 mb-8"><h2 class="card-title">Execution options</h2><span class="hint">Applied to this run only</span></div>
    <div class="row wrap" style="gap:5px">${optionChips()}</div>

    <div class="row-between mt-24 mb-8"><h2 class="card-title">Target list</h2><span class="hint">${fmtNumber(targets.length)} authorized assets</span></div>
    <div class="target-picker"><div class="target-list" style="max-height:190px">${targets.map((target) => `
      <div class="target-option"><span class="sev-dot info"></span>${kindBadge(target.kind)}<span class="mono">${esc(target.value)}</span><span class="target-label">${esc(target.label || "")}</span></div>`).join("") || `<div class="target-option"><span class="small muted">No targets selected.</span></div>`}</div></div>

    ${intrusive.length ? `<div class="banner banner-warn mt-16">${icon("alert")}<div class="banner-body"><div class="banner-title">Intrusive tools enabled: ${intrusive.map((tool) => esc(tool.label || tool.name)).join(", ")}</div><div class="banner-text">These tools may attempt exploitation or credential checks. ${state.options.hydra_allow_bruteforce && state.options.hydra_acknowledge ? "Hydra credential attempts are fully acknowledged." : "Hydra will be skipped unless both opt-ins are enabled."}</div></div></div>` : ""}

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
  state.error = "";
  if (next === 2) {
    if (!state.projectId) state.error = "Select a project.";
    else if (!state.selected.size) state.error = "Select at least one target.";
    if (state.error) { render(); return; }
  }
  if (next === 3) {
    if (!state.tools.size) { state.error = "Select at least one tool."; state.step = 2; render(); return; }
  }
  state.step = next;
  writeQuery({ step: next === 1 ? null : next }, { replace: true });
  render();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function buildOptions() {
  const headers = state.options.headersText
    .split("\n").map((line) => line.trim()).filter(Boolean)
    .filter((line) => /^[A-Za-z0-9!#$%&'*+.^_`|~-]+:\s*\S/.test(line) || /^[A-Za-z0-9-]+:\s*\S/.test(line));
  const scripts = state.options.nmap_scripts;
  const options = {
    ports: state.options.ports,
    nmap_ports: state.options.ports,
    rate_limit: Number(state.options.rate_limit) || 150,
    rate: Number(state.options.rate_limit) || 150,
    max_hosts: Number(state.options.max_hosts) || 512,
    tool_timeout: Number(state.options.tool_timeout) || 900,
    wordlist: state.options.ffuf_wordlist,
    ffuf_wordlist: state.options.ffuf_wordlist,
    ffuf_verify: Boolean(state.options.ffuf_verify),
    verify: Boolean(state.options.ffuf_verify),
    autocalibrate: Boolean(state.options.ffuf_autocalibrate),
    threads: Number(state.options.ffuf_threads) || 40,
    scripts: scripts.join(","),
    nmap_scripts: scripts,
    os_detection: Boolean(state.options.os_detection),
    args: state.options.os_detection ? "-O --osscan-limit" : "",
    tags: state.options.nuclei_tags.trim(),
    exclude_tags: state.options.nuclei_exclude_tags.trim(),
    nuclei_tags: state.options.nuclei_tags.trim(),
    nuclei_exclude_tags: state.options.nuclei_exclude_tags.trim(),
    nuclei_severity: state.options.nuclei_severity,
    severity: state.options.nuclei_severity,
    level: Number(state.options.sqlmap_level) || 1,
    risk: Number(state.options.sqlmap_risk) || 1,
    forms: Boolean(state.options.sqlmap_forms),
    sqlmap_level: Number(state.options.sqlmap_level) || 1,
    sqlmap_risk: Number(state.options.sqlmap_risk) || 1,
    sqlmap_forms: Boolean(state.options.sqlmap_forms),
    allow_credential_attacks: Boolean(state.options.hydra_allow_bruteforce && state.options.hydra_acknowledge),
    hydra_acknowledge: Boolean(state.options.hydra_acknowledge),
    credential_id: state.options.credential_id || "",
    extra_headers: headers,
  };
  return options;
}

async function launchScan() {
  if (!state.auth.confirmed) { state.error = "Authorization confirmation is required."; render(); return; }
  if (!state.selected.size) { state.error = "Select at least one target."; state.step = 1; render(); return; }
  if (!state.tools.size) { state.error = "Select at least one tool."; state.step = 2; render(); return; }
  state.submitting = true;
  state.error = "";
  render();
  try {
    const scan = await api.createScan({
      project_id: state.projectId,
      name: state.name.trim() || undefined,
      profile: state.profile,
      target_ids: [...state.selected],
      tools: [...state.tools],
      options: buildOptions(),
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
  const profileNames = new Set(PROFILES.standard.tools);
  state.tools = new Set(state.catalog.filter((tool) => tool.available !== false && profileNames.has(tool.name)).map((tool) => tool.name));
  state.profile = "standard";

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
        state.tools = new Set(state.catalog.filter((tool) => tool.available !== false && names.has(tool.name)).map((tool) => tool.name));
      }
      render({ preserveScroll: true });
    }
  });

  root.addEventListener("change", (event) => {
    const target = event.target;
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
    if (target.dataset.nmapScript !== undefined) {
      const value = target.value;
      if (target.checked) state.options.nmap_scripts = [...new Set([...state.options.nmap_scripts, value])];
      else state.options.nmap_scripts = state.options.nmap_scripts.filter((item) => item !== value);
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
    if (target.id === "opt-credential") {
      state.options.credential_id = target.value;
      if (target.value && state.catalog.some((tool) => tool.name === "ssh_inventory" && tool.available !== false)) {
        state.tools.add("ssh_inventory");
      }
      render({ preserveScroll: true });
      return;
    }
    if (target.dataset.opt) {
      const key = target.dataset.opt;
      if (key === "nmap_scripts") return;
      state.options[key] = target.type === "checkbox" ? target.checked
        : target.type === "number" ? Number(target.value) : target.value;
      if ((key === "hydra_allow_bruteforce" || key === "hydra_acknowledge") && target.checked) {
        const both = state.options.hydra_allow_bruteforce && state.options.hydra_acknowledge;
        if (both && state.catalog.some((tool) => tool.name === "hydra" && tool.available !== false)) state.tools.add("hydra");
      }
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
