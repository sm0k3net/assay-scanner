/* Settings — executor, tool health, feeds, scheduler, API and system counts. */

import { defaults, preferences, savePreferences } from "../preferences.js";
import { api } from "../api.js";
import {
  esc, icon, fmtNumber, fmtBytes, fmtDateTime, timeAgo, emptyState, errorCard,
  skeletonPage, toast, statusBadge,
} from "../ui.js";

const PHASE_LABEL = {
  "pre-engagement": "Pre-engagement", discovery: "Discovery", enumeration: "Enumeration",
  "vulnerability-analysis": "Vulnerability analysis", "verification-exploitation": "Verification & exploitation",
  "post-exploitation": "Post-exploitation", reporting: "Reporting",
};

function pickData(status, legacy) {
  const data = status || {};
  const old = legacy || {};
  const executor = data.executor || old.executor || {};
  const docker = executor.docker;
  const tools = Array.isArray(data.tools) ? data.tools
    : (Array.isArray(old.tools) ? old.tools : []);
  const db = data.db || { ok: true, counts: old.counts || {} };
  const feeds = data.feeds || {};
  const scheduler = data.scheduler || null;
  const disk = data.disk || { free: old.disk_free, total: null };
  return {
    version: data.version || old.version || "—",
    executor: {
      mode: executor.mode || "auto",
      container: executor.container || "—",
      dockerAvailable: typeof docker === "object" ? Boolean(docker?.available) : Boolean(docker),
      tools_ready: tools.filter((t) => t.available).length,
      tools_total: tools.length,
    },
    tools,
    db,
    feeds,
    scheduler,
    disk,
    counts: db.counts || old.counts || {},
    activeScans: Number(old.active_scans || 0),
    queuedScans: Number(old.queued_scans || 0),
    legacy: !status,
    readonly: Boolean(old.settings_readonly),
  };
}

function countsGrid(counts) {
  const entries = Object.entries(counts || {});
  if (!entries.length) return '<p class="hint">No counters reported.</p>';
  return `<div class="count-grid two">${entries.map(([key, value]) => `
    <div class="count-cell"><div class="v">${fmtNumber(value)}</div><div class="l">${esc(key.replace(/_/g, " "))}</div></div>`).join("")}</div>`;
}

function toolRows(tools) {
  if (!tools.length) {
    return `<div class="card-body">${emptyState({ title: "Tool catalog unavailable", text: "The executor did not report any tools.", iconName: "terminal" })}</div>`;
  }
  const sorted = [...tools].sort((a, b) => String(a.phase || "").localeCompare(String(b.phase || ""))
    || String(a.name || "").localeCompare(String(b.name || "")));
  return `<div class="table-wrap"><table class="data table-stack">
    <thead><tr><th>Tool</th><th style="width:160px">Phase</th><th style="width:110px">Backend</th><th style="width:110px">Version</th><th style="width:110px">Status</th></tr></thead>
    <tbody>${sorted.map((tool) => {
      const available = tool.available !== false && tool.available !== 0;
      return `<tr>
        <td data-label="Tool"><div class="cell-main">${esc(tool.label || tool.name || "—")}</div><div class="cell-sub mono">${esc(tool.name || tool.binary || "")}${tool.intrusive ? " · intrusive" : ""}</div></td>
        <td data-label="Phase" class="muted">${esc(PHASE_LABEL[tool.phase] || tool.phase || "—")}</td>
        <td data-label="Backend"><span class="chip chip-mono">${esc(tool.backend || "—")}</span></td>
        <td data-label="Version" class="mono muted">${esc(tool.version || "—")}</td>
        <td data-label="Status"><span class="avail-badge ${available ? "on" : "off"}">${available ? "Available" : "Unavailable"}</span></td>
      </tr>`;
    }).join("")}</tbody>
  </table></div>`;
}

function feedList(feeds) {
  const kev = feeds.kev || {};
  const epss = feeds.epss || {};
  const cves = Array.isArray(kev.cves) ? kev.cves.length : Number(kev.cves || 0);
  return `<div class="intel-grid single">
    <div class="intel-item"><span class="k">CISA KEV</span><span class="v">${kev.present ? "Cached" : "Not cached"}</span></div>
    <div class="intel-item"><span class="k">KEV entries</span><span class="v">${fmtNumber(cves)}</span></div>
    <div class="intel-item"><span class="k">KEV updated</span><span class="v">${kev.updated ? esc(timeAgo(kev.updated)) : "—"}</span></div>
    <div class="intel-item"><span class="k">EPSS mode</span><span class="v" style="text-transform:capitalize">${esc(epss.mode || "disabled")}</span></div>
    <div class="intel-item"><span class="k">EPSS cache</span><span class="v">${epss.cache ? `${fmtNumber(epss.cache)} scores` : "—"}</span></div>
    <div class="intel-item"><span class="k">Risk model</span><span class="v">CVSS + KEV + EPSS</span></div>
  </div>`;
}

export async function settingsView(ctx) {
  const { outlet } = ctx;
  ctx.setTitle("Settings");
  ctx.setCrumb([{ label: "Settings" }]);
  outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Settings</h1><p class="page-sub">Executor, tooling and runtime configuration.</p></div></div>${skeletonPage({ kpis: 0, cards: 2, rows: 6 })}`;

  const [statusResult, legacyResult, healthResult, mcpResult] = await Promise.allSettled([
    api.status({ signal: ctx.signal }),
    api.system({ signal: ctx.signal }),
    api.health({ signal: ctx.signal }),
    api.request("/mcp/reference",{signal:ctx.signal}),
  ]);
  if (ctx.signal.aborted) return;
  if (statusResult.status === "rejected" && legacyResult.status === "rejected") {
    const error = legacyResult.reason;
    if (error?.name === "AbortError") return;
    outlet.innerHTML = errorCard(error?.message || "The system API did not respond.", { title: "Could not load settings" });
    outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    return;
  }
  const status = statusResult.status === "fulfilled" ? statusResult.value : null;
  const legacy = legacyResult.status === "fulfilled" ? legacyResult.value : null;
  const health = healthResult.status === "fulfilled" ? healthResult.value : null;
  const mcp = mcpResult.value;
  const data = pickData(status, legacy);
  const tools = data.tools;
  const available = data.executor.tools_ready;
  const diskTotal = Number(data.disk.total || 0);
  const diskFree = Number(data.disk.free || 0);
  const diskPct = diskTotal > 0 ? Math.round(((diskTotal - diskFree) / diskTotal) * 100) : 0;
  const kev = data.feeds.kev || {};
  const scheduler = data.scheduler;

  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("settings")}Administration</div>
      <h1 class="page-title">Settings</h1>
      <p class="page-sub">Assay <span class="mono">v${esc(data.version)}</span> · ${fmtNumber(available)}/${fmtNumber(tools.length)} tools ready · ${esc(data.executor.mode)} executor.</p>
    </div>
    <div class="page-actions">
      <a class="btn btn-ghost" href="#/status">${icon("activity")}System status</a>
      <button class="btn btn-ghost" type="button" id="set-refresh">${icon("refresh")}Refresh</button>
      <a class="btn btn-primary" href="/api/docs" target="_blank" rel="noopener">${icon("external")}API docs</a>
    </div>
  </div>

  ${data.legacy ? `<div class="banner banner-info mb-16">${icon("info")}<div class="banner-body"><div class="banner-title">Legacy runtime endpoint</div><div class="banner-text">Feeds and scheduler details come from the legacy system endpoint. They appear once the v3 <span class="mono">/api/status</span> endpoint is available.</div></div></div>` : ""}

  <nav class="review-shortcuts settings-nav" aria-label="Settings categories">
    <button data-section="display">Console</button><button data-section="runtime">Execution &amp; scheduling</button>
    <button data-section="security">Security &amp; data</button><button data-section="integrations">Tools &amp; API</button>
  </nav>
  <div class="settings-context" role="status"></div>
  <section class="card" data-settings="display">
    <div class="card-head"><div><h2 class="card-title">Console preferences</h2><p class="card-sub">Saved in this browser. These controls only change how you view the workspace.</p></div></div>
    <form class="card-body" id="display-form">
      <div class="display-grid">
        ${[
          ["density","Table density","Adjust spacing in list views.",[["comfortable","Comfortable"],["compact","Compact"]]],
          ["motion","Animations","System follows your device’s reduced motion setting.",[["system","System"],["reduced","Reduce motion"]]],
          ["days","Dashboard window","A date range in a shared link takes priority.",["7","30","90","365"].map(d=>[d,d+" days"])],
          ["refresh","Scan list refresh","Updates pause while the tab is hidden.",[["0","Manual"],["15","15 seconds"],["30","30 seconds"],["60","1 minute"]]]
        ].map(([name,title,help,options])=>`<label class="display-field"><strong>${title}</strong><span>${help}</span>
          <select name="${name}" class="select" aria-label="${title}">${options.map(([v,l])=>`<option value="${v}">${l}</option>`).join("")}</select></label>`).join("")}
      </div>
      <div class="row wrap mt-16"><button class="btn btn-primary">Save preferences</button>
      <button type="button" class="btn btn-ghost" id="display-reset">Restore defaults</button>
      <span class="muted small" role="status" id="display-state"></span></div>
    </form>
  </section>
  <div class="asset-detail-grid settings-content">
    <div class="stack">
      <section class="card" data-settings="runtime">
        <div class="card-head"><div><h2 class="card-title">Executor</h2><p class="card-sub">Where external tools run</p></div><span class="status-dot" data-state="${data.executor.dockerAvailable || data.executor.mode === "host" ? "ok" : "warn"}" style="margin-right:4px"></span></div>
        <div class="executor-card">
          <span class="executor-icon">${icon("server")}</span>
          <div style="flex:1;min-width:0">
            <div class="executor-name">${esc(data.executor.mode === "docker" ? "Kali container" : data.executor.mode === "host" ? "Host execution" : "Auto-select executor")}</div>
            <div class="executor-sub">Docker ${data.executor.dockerAvailable ? "available" : "unavailable"} · container <span class="mono">${esc(data.executor.container)}</span></div>
          </div>
          <span class="chip chip-mono">${fmtNumber(available)}/${fmtNumber(tools.length)} tools</span>
        </div>
        <div class="card-body" style="border-top:1px solid var(--border)">
          <form id="executor-form">
            <div class="form-grid">
              <div class="field">
                <label for="executor-mode">Execution mode</label>
                <select class="select" id="executor-mode" name="executor_mode">
                  <option value="auto" ${data.executor.mode === "auto" ? "selected" : ""}>Auto — prefer Docker, fall back to host</option>
                  <option value="docker" ${data.executor.mode === "docker" ? "selected" : ""}>Docker container</option>
                  <option value="host" ${data.executor.mode === "host" ? "selected" : ""}>Host binaries</option>
                </select>
              </div>
              <div class="field">
                <label for="executor-container">Docker container</label>
                <input class="input mono" id="executor-container" name="docker_container" value="${esc(data.executor.container === "—" ? "" : data.executor.container)}" placeholder="dsh-redteam-kali">
              </div>
            </div>
            <div class="row mt-16">
              <button class="btn btn-primary btn-sm" type="submit" id="save-executor">${icon("check")}Save executor</button>
              <span class="hint" id="executor-note">Takes effect for new scans.</span>
            </div>
            <div id="executor-error" class="mt-12" hidden></div>
          </form>
        </div>
      </section>

      <section class="card review-panel" data-settings="integrations">
        <div class="case-heading"><strong>Agent access</strong><a href="#/mcp">MCP reference →</a></div>
        <div class="case-metrics">
          <div><span>Dedicated read key</span><strong>${mcp ? mcp.read_configured ? "Configured" : "Unset" : "Unknown"}</strong></div>
          <div><span>Scan proposals</span><strong>${mcp ? mcp.write_enabled ? "Enabled" : "Disabled" : "Unknown"}</strong></div>
        </div>
        <p class="muted">Configure keys in the server environment. Proposals require an operator’s approval.</p>
        <a class="btn btn-ghost btn-sm" href="#/scans?status=pending_approval">Review pending requests</a>
      </section>
      <section class="card" data-settings="integrations">
        <div class="card-head"><div><h2 class="card-title">Tool health</h2><p class="card-sub">Detected by the executor; versions are sanitized</p></div><span class="chip chip-mono">${fmtNumber(available)}/${fmtNumber(tools.length)} ready</span></div>
        ${toolRows(tools)}
      </section>
    </div>

    <div class="stack">
      <section class="card" data-settings="integrations">
        <div class="card-head"><div><h2 class="card-title">Feeds &amp; intel</h2><p class="card-sub">Risk enrichment sources</p></div><span class="avail-badge ${kev.present ? "on" : "off"}">${kev.present ? "KEV cached" : "KEV missing"}</span></div>
        <div class="card-body">
          ${feedList(data.feeds)}
          <div class="row mt-12" style="gap:6px">
            <button class="btn btn-ghost btn-sm" type="button" id="set-intel">${icon("refresh")}Refresh intel</button>
            <a class="btn btn-subtle btn-sm" href="#/status">${icon("activity")}Details</a>
          </div>
          <p class="hint mt-12">Outbound HTTPS only to CISA KEV and FIRST EPSS. Failures are non-fatal; CVSS and confidence are always retained.</p>
        </div>
      </section>

      <section class="card" data-settings="runtime">
        <div class="card-head"><div><h2 class="card-title">Scheduler</h2><p class="card-sub">Recurring assessments</p></div>${scheduler ? `<span class="avail-badge ${scheduler.enabled ? "on" : "off"}">${scheduler.enabled ? "Enabled" : "Paused"}</span>` : ""}</div>
        <div class="card-body">
          ${scheduler ? `
            <div class="kv"><span class="k">Status</span><span class="v">${scheduler.enabled ? "Enabled" : "Paused"}</span></div>
            <div class="kv"><span class="k">Due now</span><span class="v">${fmtNumber(scheduler.due || 0)}</span></div>
            <div class="kv"><span class="k">Next run</span><span class="v">${scheduler.next_run ? esc(fmtDateTime(scheduler.next_run)) : "—"}</span></div>
            <div class="kv"><span class="k">Check interval</span><span class="v">${fmtNumber(scheduler.interval_s)} seconds</span></div>
            <a class="btn btn-ghost btn-sm btn-block mt-12" href="#/schedules">${icon("calendar")}Manage schedules</a>`
            : `<p class="small muted" style="line-height:1.6">Scheduler details are not reported by this build.</p><a class="btn btn-ghost btn-sm btn-block mt-12" href="#/schedules">${icon("calendar")}Schedules</a>`}
        </div>
      </section>

      <section class="card" data-settings="security">
        <div class="card-head"><div><h2 class="card-title">System counts</h2><p class="card-sub">Persisted records</p></div></div>
        <div class="card-body">${countsGrid(data.counts)}</div>
      </section>

      <section class="card" data-settings="security">
        <div class="card-head"><div><h2 class="card-title">Storage</h2></div></div>
        <div class="card-body">
          <div class="kv"><span class="k">Database size</span><span class="v">${data.db.size_bytes ? fmtBytes(data.db.size_bytes) : "—"}</span></div>
          <div class="kv"><span class="k">WAL size</span><span class="v">${data.db.wal_bytes ? fmtBytes(data.db.wal_bytes) : "—"}</span></div>
          <div class="kv"><span class="k">Disk free</span><span class="v">${diskFree ? fmtBytes(diskFree) : "—"}</span></div>
          <div class="kv"><span class="k">Disk used</span><span class="v">${diskTotal ? `${diskPct}%` : "—"}</span></div>
          ${diskTotal ? `<div class="disk-bar ${diskPct >= 92 ? "bad" : diskPct >= 78 ? "warn" : ""}"><span style="width:${diskPct}%"></span></div>` : ""}
        </div>
      </section>

      <section class="card" data-settings="security">
        <div class="card-head"><div><h2 class="card-title">Security &amp; tenancy</h2><p class="card-sub">Access model and data handling</p></div><span class="chip">Single tenant</span></div>
        <div class="card-body">
          <div class="kv"><span class="k">Authentication</span><span class="v">Instance key · 8-hour session</span></div>
          <div class="kv"><span class="k">RBAC / SSO</span><span class="v">Roadmap (R11)</span></div>
          <div class="kv"><span class="k">Credentials</span><span class="v">Encrypted at rest · write-only API</span></div>
          <div class="kv"><span class="k">Audit trail</span><span class="v">Local SQLite log</span></div>
          <p class="hint mt-12" style="line-height:1.65">Keep Assay bound to 127.0.0.1 or put it behind an authenticating reverse proxy/VPN. Tenant isolation and RBAC are not enforced in this build; see the requirements matrix.</p>
          <a class="btn btn-ghost btn-sm btn-block mt-12" href="#/api">${icon("shield")}Security model &amp; API</a>
        </div>
      </section>

      <section class="card" data-settings="security">
        <div class="card-head"><div><h2 class="card-title">Data, retention &amp; backup</h2><p class="card-sub">Local-first storage</p></div></div>
        <div class="card-body">
          <div class="kv"><span class="k">Data directory</span><span class="v mono">data/</span></div>
          <div class="kv"><span class="k">Artifacts</span><span class="v">scans, reports, logs</span></div>
          <div class="kv"><span class="k">Automatic retention</span><span class="v">Not configured</span></div>
          <div class="kv"><span class="k">Backup</span><span class="v">SQLite + data/ consistency snapshot</span></div>
          <p class="hint mt-12" style="line-height:1.65">Stop writes (or use a SQLite backup) before copying the database. Reports and scan logs live under <span class="mono">data/</span>; back them up together with the database and encryption key.</p>
        </div>
      </section>

      <section class="card" data-settings="integrations">
        <div class="card-head"><div><h2 class="card-title">API &amp; health</h2><span class="avail-badge ${health ? "on" : "off"}">${health ? "Reachable" : "Unknown"}</span></div></div>
        <div class="card-body">
          <div class="kv"><span class="k">Version</span><span class="v mono">${esc(data.version)}</span></div>
          <div class="kv"><span class="k">Health</span><span class="v">${esc(health?.status || "—")}</span></div>
          <div class="kv"><span class="k">Server time</span><span class="v">${health?.time ? esc(fmtDateTime(health.time)) : "—"}</span></div>
          <div class="kv"><span class="k">Base URL</span><span class="v mono">${esc(location.origin)}/api</span></div>
          <div class="stack-sm mt-12">
            <a class="btn btn-ghost btn-sm btn-block" href="/api/docs" target="_blank" rel="noopener">${icon("external")}Open /api/docs</a>
            <a class="btn btn-subtle btn-sm btn-block" href="#/api">${icon("book")}API reference</a>
          </div>
        </div>
      </section>
    </div>
  </div>`;

  const display = outlet.querySelector("#display-form");
  const message = outlet.querySelector("#display-state");
  function showValues(values) {
    for(const [k,v] of Object.entries(values)) display.elements.namedItem(k).value=v;
  }
  showValues(preferences());
  const saveDisplay=display.querySelector(".btn-primary");
  saveDisplay.disabled=true;
  display.onchange=()=>{
    const current=preferences();
    saveDisplay.disabled=Object.entries(Object.fromEntries(new FormData(display))).every(([k,v])=>String(current[k])===v);
    message.textContent=saveDisplay.disabled?"No pending changes":"Unsaved preferences";
  };
  outlet.querySelector("#display-reset").onclick=()=>{showValues(defaults);display.onchange();};
  display.onsubmit=e=>{
    e.preventDefault();
    try {savePreferences(Object.fromEntries(new FormData(display)));message.textContent="Preferences saved";saveDisplay.disabled=true;}
    catch {message.textContent="Browser storage is unavailable.";}
  };
  const groups=outlet.querySelectorAll("[data-section]");
  const panels=outlet.querySelectorAll("[data-settings]");
  const help = {
    display:"Local to this browser · Save to apply your preferences.",
    runtime:"Instance settings · Executor changes apply to future assessments.",
    security:"Read-only · Review safeguards, storage and access requirements.",
    integrations:"Instance integrations · Check agent access, adapters and intelligence feeds."
  };
  function selectSection(name) {
    if (!Object.hasOwn(help,name)) name="display";
    outlet.querySelector(".settings-context").textContent=help[name];
    const url = new URL(location.href);
    url.hash = "/settings?section=" + name;
    history.replaceState(history.state,"",url);
    for(const button of groups) button.setAttribute("aria-pressed",String(button.dataset.section===name));
    for(const panel of panels) panel.hidden=panel.dataset.settings!==name;
    outlet.querySelector(".settings-content").hidden=name==="display";
  }
  for(const btn of groups) btn.onclick=()=>selectSection(btn.dataset.section);
  selectSection(ctx.query.get("section"));

  const form = outlet.querySelector("#executor-form");
  const modeSelect = outlet.querySelector("#executor-mode");
  const containerInput = outlet.querySelector("#executor-container");
  const note = outlet.querySelector("#executor-note");
  const errorBox = outlet.querySelector("#executor-error");
  const saveButton = outlet.querySelector("#save-executor");
  let readOnly = data.readonly;

  const setReadOnly = (message) => {
    readOnly = true;
    modeSelect.disabled = true;
    containerInput.disabled = true;
    saveButton.disabled = true;
    note.textContent = message || "Runtime settings are read-only on this build.";
  };
  containerInput.required=true;
  containerInput.maxLength=120;
  const undo = document.createElement("button");
  undo.type="button";undo.textContent="Discard changes";undo.className="btn btn-ghost btn-sm";
  saveButton.after(undo);
  function updateDirty() {
    const changed=modeSelect.value!==data.executor.mode || containerInput.value.trim()!==containerInput.defaultValue;
    saveButton.disabled=readOnly || !changed || !containerInput.value.trim();
    undo.disabled=readOnly || !changed;
    if(!readOnly) note.textContent=changed?"Unsaved changes apply to future scans.":"No pending changes.";
  }
  undo.onclick=()=>{form.reset();errorBox.hidden=true;updateDirty();};
  form.oninput=updateDirty;
  updateDirty();
  if (readOnly) setReadOnly();

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (readOnly) return;
    errorBox.hidden = true;
    saveButton.disabled = true;
    saveButton.innerHTML = `<span class="spinner" style="width:12px;height:12px"></span>Saving…`;
    try {
      await api.settings({
        executor_mode: modeSelect.value,
        docker_container: containerInput.value.trim(),
      });
      toast("Executor settings saved", "success");
      ctx.reload();
    } catch (error) {
      if (error.status === 404 || error.status === 405) {
        errorBox.hidden = false;
        errorBox.innerHTML = `<div class="banner banner-warn">${icon("lock")}<div class="banner-body"><div class="banner-title">Read-only runtime settings</div><div class="banner-text">This build does not expose <span class="mono">PATCH /api/settings</span>. Configure the executor with <span class="mono">ASSAY_EXECUTOR</span> and <span class="mono">ASSAY_DOCKER_CONTAINER</span> environment variables.</div></div></div>`;
        setReadOnly("Read-only — configure via environment variables.");
      } else {
        errorBox.hidden = false;
        errorBox.innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Could not save settings</div><div class="banner-text">${esc(error.message)}</div></div></div>`;
      }
    } finally {
      updateDirty();
      saveButton.innerHTML = `${icon("check")}Save executor`;
    }
  });

  outlet.querySelector("#set-refresh").addEventListener("click", () => ctx.reload());
  outlet.querySelector("#set-intel").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    try {
      await api.intelRefresh();
      toast("Threat feeds refreshed", "success");
      setTimeout(() => ctx.reload(), 500);
    } catch (error) {
      btn.disabled = false;
      toast(error.status === 404 ? "Intel refresh is not available on this build." : error.message, "error");
    }
  });
}
