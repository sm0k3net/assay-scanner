/* System status — database, executor/tools, scheduler, feeds, disk. */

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

function uptime(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s <= 0) return "—";
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function normalise(status, legacy) {
  const data = status || {};
  const old = legacy || {};
  const executor = data.executor || old.executor || {};
  const docker = executor.docker;
  const dockerAvailable = typeof docker === "object" ? Boolean(docker?.available) : Boolean(docker);
  const tools = Array.isArray(data.tools) ? data.tools : (Array.isArray(old.tools) ? old.tools : []);
  const db = data.db || {
    ok: null,
    path: "",
    size_bytes: null,
    wal_bytes: null,
    counts: old.counts || {},
  };
  const disk = data.disk || { free: old.disk_free, total: null };
  const feeds = data.feeds || {};
  const scheduler = data.scheduler || null;
  const available = tools.filter((tool) => Boolean(tool.available)).length;
  return {
    version: data.version || old.version || "—",
    time: data.time || null,
    uptime_s: data.uptime_s,
    db,
    executor: {
      ...executor,
      mode: executor.mode || "auto",
      container: executor.container || "—",
      dockerAvailable,
      tools_ready: Number(data.executor?.tools_ready ?? available),
      tools_total: Number(data.executor?.tools_total ?? tools.length),
    },
    tools,
    available,
    scheduler,
    feeds,
    disk,
    counts: (db && db.counts) || old.counts || {},
    oldCounts: old.counts || {},
    legacy: !status,
    activeScans: Number(data.active_scans ?? old.active_scans ?? 0),
    queuedScans: Number(data.queued_scans ?? old.queued_scans ?? 0),
  };
}

function healthCard({ iconName, tone = "", name, state, stateTone = "ok", value, sub = "", extra = "" }) {
  return `<article class="health-card">
    <div class="health-head">
      <span class="health-icon ${tone}">${icon(iconName)}</span>
      <div style="min-width:0"><div class="health-name">${esc(name)}</div><div class="health-state ${stateTone}">${esc(state)}</div></div>
    </div>
    <div class="health-value">${value}</div>
    <div class="health-sub">${sub}</div>
    ${extra}
  </article>`;
}

function feedDetails(feeds) {
  const kev = feeds.kev || {};
  const epss = feeds.epss || {};
  const kevPresent = Boolean(kev.present);
  const kevCves = Number(kev.cves || 0);
  const epssMode = epss.mode || "disabled";
  return `<div class="intel-grid">
    <div class="intel-item"><span class="k">KEV feed</span><span class="v">${kevPresent ? "Present" : "Missing"}</span></div>
    <div class="intel-item"><span class="k">KEV CVEs</span><span class="v">${fmtNumber(kevCves)}</span></div>
    <div class="intel-item"><span class="k">KEV updated</span><span class="v">${kev.updated ? timeAgo(kev.updated) : "—"}</span></div>
    <div class="intel-item"><span class="k">EPSS mode</span><span class="v" style="text-transform:capitalize">${esc(epssMode)}</span></div>
    <div class="intel-item"><span class="k">EPSS cache</span><span class="v">${epss.cache ? `${fmtNumber(epss.cache)} scores` : "—"}</span></div>
    <div class="intel-item"><span class="k">Feed destinations</span><span class="v">CISA / EPSS only</span></div>
  </div>`;
}

function toolsTable(tools) {
  if (!tools.length) {
    return `<div class="card-body">${emptyState({ title: "No tool catalog reported", text: "The executor did not return a tool list.", iconName: "terminal" })}</div>`;
  }
  const rows = [...tools].sort((a, b) => String(a.phase || "").localeCompare(String(b.phase || "")) || String(a.name || "").localeCompare(String(b.name || "")));
  return `<div class="table-wrap"><table class="data table-stack tool-health-table">
    <thead><tr><th>Tool &amp; phase</th><th>Backend</th><th>Version</th><th>Status</th></tr></thead>
    <tbody>${rows.map((tool) => {
      const available = Boolean(tool.available);
      return `<tr>
        <td data-label="Tool"><div class="cell-main">${esc(tool.label || tool.name || "—")}</div><div class="cell-sub">${esc(PHASE_LABEL[tool.phase] || tool.phase || "—")}${tool.intrusive ? " · intrusive" : ""}</div></td>
        <td data-label="Backend" class="muted">${esc(tool.backend || "—")}</td>
        <td data-label="Version" class="mono muted">${esc(tool.version || "—")}</td>
        <td data-label="Status"><span class="avail-badge ${available ? "on" : "off"}">${available ? "Available" : "Unavailable"}</span></td>
      </tr>`;
    }).join("")}</tbody>
  </table></div>`;
}

function countGrid(counts) {
  const entries = Object.entries(counts || {});
  if (!entries.length) return `<p class="hint">No counters reported.</p>`;
  return `<div class="count-grid">${entries.map(([key, value]) => `
    <div class="count-cell"><div class="v">${fmtNumber(value)}</div><div class="l">${esc(key.replace(/_/g, " "))}</div></div>`).join("")}</div>`;
}

export async function statusView(ctx) {
  const { outlet } = ctx;
  ctx.setTitle("System status");
  ctx.setCrumb([{ label: "System status" }]);
  outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">System status</h1><p class="page-sub">Runtime health for the Assay control plane.</p></div></div>${skeletonPage({ kpis: 0, cards: 2, rows: 6 })}`;

  let status = null;
  let legacy = null;
  let statusError = null;
  try {
    status = await api.status({ signal: ctx.signal });
  } catch (error) {
    if (error?.name === "AbortError") return;
    statusError = error;
  }
  try {
    legacy = await api.system({ signal: ctx.signal });
  } catch (error) {
    if (error?.name === "AbortError") return;
    if (!status) {
      outlet.innerHTML = errorCard(error.message, { title: "Could not load system status" });
      outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
      return;
    }
  }
  if (ctx.signal.aborted) return;
  if (!status && !legacy) return;

  const data = normalise(status, legacy);
  const dbOk = Boolean(data.db.ok);
  const diskTotal = Number(data.disk.total || 0);
  const diskFree = Number(data.disk.free || 0);
  const diskUsedPct = diskTotal > 0 ? Math.max(0, Math.min(100, Math.round(((diskTotal - diskFree) / diskTotal) * 100))) : 0;
  const diskTone = diskUsedPct >= 92 ? "bad" : diskUsedPct >= 78 ? "warn" : "";
  const scheduler = data.scheduler;
  const kev = data.feeds.kev || {};
  const schedulerEnabled = scheduler ? Boolean(scheduler.enabled) : null;
  const due = scheduler ? Number(scheduler.due || 0) : 0;

  const alerts=[];
  if(!diskTotal) alerts.push("Storage capacity unavailable");
  if (!dbOk) alerts.push(data.db.ok==null?"Database status unavailable":"Database check failed");
  if (diskUsedPct>=78) alerts.push("Disk usage is "+diskUsedPct+"%");
  if (schedulerEnabled && !scheduler.running) alerts.push("Scheduler enabled but stopped");
  if (!scheduler) alerts.push("Scheduler state unavailable");
  if (!kev.present) alerts.push("KEV cache unavailable");
  if (!data.tools.length) alerts.push("No tool catalog");
  if (data.tools.length>data.available) alerts.push((data.tools.length-data.available)+" tools unavailable");
  if (data.executor.mode==="docker" && !data.executor.dockerAvailable) alerts.push("Docker unavailable");
  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("activity")}Control plane</div>
      <h1 class="page-title">System status</h1>
      <p class="page-sub">Assay <span class="mono">v${esc(data.version)}</span>${data.time ? ` · server time ${esc(fmtDateTime(data.time))}` : ""}${data.uptime_s ? ` · up ${esc(uptime(data.uptime_s))}` : ""}.</p>
    </div>
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="st-intel">${icon("zap")}Refresh intel</button>
      <button class="btn btn-ghost" type="button" id="st-refresh">${icon("refresh")}Refresh</button>
      <a class="btn btn-primary" href="#/api">${icon("book")}API reference</a>
    </div>
  </div>

  ${data.legacy ? `<div class="banner banner-info mb-16">${icon("info")}<div class="banner-body"><div class="banner-title">Legacy status endpoint</div><div class="banner-text">This build does not expose <span class="mono">GET /api/status</span> yet; values below come from <span class="mono">/api/system/status</span>. Feeds and scheduler details may be incomplete.</div></div></div>` : ""}

  <section class="service-overview mb-16" aria-label="Health summary">
    <div><strong>${alerts.length ? "Review "+alerts.length+" system notice"+(alerts.length===1?"":"s") : "No system notices"}</strong>
    <p>${alerts.length ? "Choose a notice to review its source." : "All reported checks are clear."}</p>
    <div class="notice-actions">${alerts.map(msg=>{
      const target = msg.includes("tool") ? "tools" : msg.includes("KEV") ? "feeds" : msg.includes("Scheduler") ? "runtime" : msg.includes("Docker") ? "runtime" : "security";
      return ["tools","feeds"].includes(target) ? `<button data-notice="${target}">${esc(msg)} →</button>`
        : `<a href="#/settings?section=${target}">${esc(msg)} →</a>`;
    }).join("")}</div></div>
    <div><span>Disk usage</span><progress max="100" value="${diskUsedPct}"></progress><span>${diskTotal?diskUsedPct+"% used":"Unknown"}</span></div>
    <div><span>Tool readiness</span><progress max="${data.tools.length||1}" value="${data.available}"></progress><span>${data.available} of ${data.tools.length} ready</span></div>
  </section>
  <div class="health-grid mb-16">
    ${healthCard({
      iconName: "database", name: "Database", state: dbOk ? "Healthy" : data.db.ok==null?"Unknown":"Attention",
      stateTone: dbOk ? "ok" : "bad", tone: dbOk ? "" : "bad",
      value: dbOk ? "Online" : data.db.ok==null?"—":"Degraded",
      sub: `${data.db.path ? `<span class="mono">${esc(data.db.path.split("/").pop() || data.db.path)}</span> · ` : ""}${data.db.size_bytes ? fmtBytes(data.db.size_bytes) : "size n/a"}${data.db.wal_bytes ? ` · WAL ${fmtBytes(data.db.wal_bytes)}` : ""}`,
    })}
    ${healthCard({
      iconName: "server", name: "Executor", state: data.executor.mode,
      stateTone: "ok", tone: "info",
      value: `${fmtNumber(data.executor.tools_ready)}<small class="muted" style="font-size:12px"> / ${fmtNumber(data.executor.tools_total)} tools</small>`,
      sub: `${esc(data.executor.mode)} mode · Docker ${data.executor.dockerAvailable ? "available" : "unavailable"}${data.executor.container && data.executor.container !== "—" ? ` · <span class="mono">${esc(data.executor.container)}</span>` : ""}`,
    })}
    ${healthCard({
      iconName: "calendar", name: "Scheduler", state: scheduler ? (schedulerEnabled ? scheduler.running ? "Running" : "Stopped" : "Paused") : "Unavailable",
      stateTone: scheduler ? (schedulerEnabled && scheduler.running ? "ok" : "warn") : "warn", tone: scheduler ? (schedulerEnabled ? "" : "warn") : "warn",
      value: due ? `${fmtNumber(due)} due` : "Idle",
      sub: scheduler ? `${scheduler.next_run ? `next ${fmtDateTime(scheduler.next_run)}` : "no upcoming run"} · check every ${fmtNumber(scheduler.interval_s)}s` : "Scheduling API not reported by this build.",
    })}
    ${healthCard({
      iconName: "zap", name: "Threat feeds", state: kev.present ? "KEV cached" : "Not cached",
      stateTone: kev.present ? "ok" : "warn", tone: kev.present ? "" : "warn",
      value: kev.present ? fmtNumber(kev.cves) : "—",
      sub: `CISA KEV${kev.updated ? ` · updated ${esc(timeAgo(kev.updated))}` : ""} · EPSS <span style="text-transform:capitalize">${esc(data.feeds.epss?.mode || "disabled")}</span>`,
    })}
    ${healthCard({
      iconName: "layers", name: "Disk", state: diskTotal ? `${diskUsedPct}% used` : "Free space",
      stateTone: diskUsedPct >= 92 ? "bad" : diskUsedPct >= 78 ? "warn" : "ok", tone: diskTone,
      value: fmtBytes(diskFree),
      sub: diskTotal ? `free of ${fmtBytes(diskTotal)}` : "total capacity not reported",
      extra: diskTotal ? `<div class="disk-bar ${diskTone}"><span style="width:${diskUsedPct}%"></span></div>` : "",
    })}
  </div>

  <div class="split-main">
    <div class="stack">
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">Tool health</h2><p class="card-sub">Executor detection at startup and on refresh</p></div><span class="chip chip-mono">${fmtNumber(data.available)}/${fmtNumber(data.tools.length)} ready</span></div>
        <div class="tool-search"><input class="input" type="search" id="tool-q" aria-label="Search tool health" placeholder="Search by tool, phase or backend">
          <select class="select" id="tool-phase" aria-label="Filter by phase"><option value="">All phases</option></select>
          <select class="select" id="tool-state" aria-label="Tool availability"><option value="all">All tools</option><option value="off">Unavailable</option><option value="on">Available</option></select>
          <span class="small muted" id="tool-count" role="status"></span></div>
        <div id="tool-list"></div>
      </section>

      <section class="card">
        <div class="card-head"><div><h2 class="card-title">Threat intelligence</h2><p class="card-sub">Cached enrichment used for risk scoring</p></div><span class="avail-badge ${kev.present ? "on" : "off"}">${kev.present ? "KEV present" : "KEV missing"}</span></div>
        <div class="card-body">
          ${feedDetails(data.feeds)}
          <p class="section-note mt-12">KEV and EPSS are fetched over HTTPS from CISA and FIRST. Failures are non-fatal: findings keep their CVSS and confidence. No telemetry is sent.</p>
          <div class="row mt-12"><button class="btn btn-ghost btn-sm" type="button" id="st-intel-inline">${icon("refresh")}Refresh KEV &amp; EPSS</button><a class="btn btn-subtle btn-sm" href="/api/docs" target="_blank" rel="noopener">${icon("external")}OpenAPI</a></div>
        </div>
      </section>
    </div>

    <div class="stack">
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">System counts</h2><p class="card-sub">Persisted workspace records</p></div></div>
        <div class="card-body">${countGrid(data.counts)}</div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">Scans</h2></div></div>
        <div class="card-body">
          <div class="kv"><span class="k">Active scans</span><span class="v">${fmtNumber(data.activeScans)}</span></div>
          <div class="kv"><span class="k">Queued scans</span><span class="v">${fmtNumber(data.queuedScans)}</span></div>
          <div class="kv"><span class="k">Scheduler due</span><span class="v">${scheduler ? fmtNumber(due) : "—"}</span></div>
          <div class="kv"><span class="k">Next run</span><span class="v">${scheduler?.next_run ? esc(fmtDateTime(scheduler.next_run)) : "—"}</span></div>
          <div class="kv"><span class="k">Version</span><span class="v mono">${esc(data.version)}</span></div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2 class="card-title">API &amp; docs</h2></div></div>
        <div class="card-body">
          <p class="section-note">Interactive OpenAPI documentation is served by the backend at <a href="/api/docs" target="_blank" rel="noopener">/api/docs</a>. The in-app reference summarises every endpoint with copyable URLs.</p>
          <div class="stack-sm mt-12">
            <a class="btn btn-ghost btn-sm btn-block" href="#/api">${icon("book")}API reference</a>
            <a class="btn btn-subtle btn-sm btn-block" href="/api/docs" target="_blank" rel="noopener">${icon("external")}Open /api/docs</a>
            <a class="btn btn-subtle btn-sm btn-block" href="/api/openapi.json" target="_blank" rel="noopener">${icon("fileText")}OpenAPI JSON</a>
          </div>
        </div>
      </section>
    </div>
  </div>`;

  const search=outlet.querySelector("#tool-q"), state=outlet.querySelector("#tool-state");
  function filterTools() {
    const q=search.value.trim().toLowerCase();
    const tools=data.tools.filter(t=>(!phase.value || phase.value===t.phase) && (state.value==="all" || Boolean(t.available)===(state.value==="on")) &&
      [t.name,t.label,t.binary,t.phase,PHASE_LABEL[t.phase],t.backend,t.version].join(" ").toLowerCase().includes(q));
    outlet.querySelector("#tool-list").innerHTML=tools.length || !data.tools.length ? toolsTable(tools) :
      '<p class="card-body muted">No tools match these filters.</p>';
    outlet.querySelector("#tool-count").textContent=tools.length+" shown";
  }
  const phase=outlet.querySelector("#tool-phase");
  for (const value of [...new Set(data.tools.map(t=>t.phase).filter(Boolean))].sort())
    phase.add(new Option(PHASE_LABEL[value] || value,value));
  search.oninput=state.onchange=phase.onchange=filterTools;
  outlet.querySelectorAll("[data-notice]").forEach(btn=>btn.onclick=()=>{
    if (btn.dataset.notice==="feeds") {
      outlet.querySelector("#st-intel-inline").focus();
      return;
    }
    state.value="off"; phase.value=""; search.value=""; filterTools();
    state.focus(); state.scrollIntoView({block:"center"});
  });
  filterTools();
  async function refreshIntel(btn) {
    if (!btn) return;
    btn.disabled = true;
    try {
      await api.intelRefresh();
      toast("Threat feeds refreshed", "success");
      setTimeout(() => ctx.reload(), 500);
    } catch (error) {
      toast(error.status === 404 ? "Intel refresh is not available on this build." : error.message, "error");
      btn.disabled = false;
    }
  }
  outlet.querySelector("#st-intel")?.addEventListener("click", (e) => refreshIntel(e.currentTarget));
  outlet.querySelector("#st-intel-inline")?.addEventListener("click", (e) => refreshIntel(e.currentTarget));
  outlet.querySelector("#st-refresh").onclick=async e=>{
    const button=e.currentTarget;
    button.disabled=true;
    try {
      await api.request("/status?refresh=true",{signal:ctx.signal});
      if(!ctx.signal.aborted) ctx.reload();
    } catch(err) {if(!ctx.signal.aborted) toast(err.message,"error");}
    finally {button.disabled=false;}
  };
  if (statusError && !data.legacy) {
    toast(statusError.message, "warn");
  }
}
