/* Dashboard — posture KPIs, severity mix, trend, scan activity, assets, activity. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtCompact, fmtDate, fmtDateTime, timeAgo, pctOf, deltaChip, severityChip,
  confidenceChip, statusBadge, progressBar, severityMini, donut, severityLegend, emptyState,
  skeletonPage, errorCard, toast, writeQuery, deltaChip as delta, SEVERITIES, SEVERITY_LABEL,
  SEVERITY_COLOR, CONFIDENCES, CONFIDENCE_LABEL, CONFIDENCE_COLOR,
  riskPill, kevBadge, eolBadge,
} from "../ui.js";

const RANGES = [7, 30, 90, 365];

function normalise(raw) {
  const data = raw || {};
  const legacySeverity = data.severity || {};
  const totals = data.totals || {
    findings: Number(data.all_findings ?? data.findings ?? 0),
    open: Number(data.findings ?? 0),
    critical: Number(legacySeverity.critical || 0),
    high: Number(legacySeverity.high || 0),
    medium: Number(legacySeverity.medium || 0),
    low: Number(legacySeverity.low || 0),
    info: Number(legacySeverity.info || 0),
    projects: Number(data.projects || 0),
    targets: Number(data.targets || 0),
    scans: Number(data.scans || 0),
    confirmed: Number(data.confirmed || 0),
    likely: Number(data.likely || 0),
    informational: Number(data.informational || 0),
  };
  const severity = data.severity || {
    critical: totals.critical, high: totals.high, medium: totals.medium,
    low: totals.low, info: totals.info,
  };
  const confidence = data.confidence || (
    (totals.confirmed || totals.likely || totals.informational)
      ? { confirmed: totals.confirmed, likely: totals.likely, informational: totals.informational }
      : null
  );
  const rawTotals = data.totals || {};
  const has = (key) => Object.prototype.hasOwnProperty.call(rawTotals, key) && rawTotals[key] !== null;
  return {
    ...data,
    totals,
    v3: {
      assets: has("assets") ? Number(rawTotals.assets) : (data.totals ? null : null),
      kev: has("kev") ? Number(rawTotals.kev) : null,
      eol: has("eol") ? Number(rawTotals.eol) : null,
      patchable: has("patchable") ? Number(rawTotals.patchable) : null,
      verifiedFixed: has("verified_fixed") ? Number(rawTotals.verified_fixed) : null,
      patchBacklog: data.patch_backlog === undefined || data.patch_backlog === null ? (has("patch_backlog") ? Number(rawTotals.patch_backlog) : null) : Number(data.patch_backlog),
      topRisks: Array.isArray(data.top_risks) ? data.top_risks : [],
      eolAssets: Array.isArray(data.eol_assets) ? data.eol_assets : [],
      schedules: data.schedules && typeof data.schedules === "object" ? data.schedules : null,
      hasAny: ["assets", "kev", "eol", "patchable", "verified_fixed"].some((key) => has(key))
        || Array.isArray(data.top_risks) || Array.isArray(data.eol_assets) || Boolean(data.schedules),
    },
    severity,
    confidence,
    statuses: data.statuses || null,
    deltas: data.deltas || {},
    trend: Array.isArray(data.trend) ? data.trend : null,
    scanTrend: Array.isArray(data.scan_trend) ? data.scan_trend : null,
    scanStatus: data.scan_status || null,
    topAssets: Array.isArray(data.top_assets) ? data.top_assets : [],
    toolActivity: Array.isArray(data.tool_activity) ? data.tool_activity
      : (data.top_tools || []).map((t) => ({ tool: t.tool, findings: t.count, scans: null })),
    recentFindings: data.recent_findings || [],
    recentScans: data.recent_scans || [],
    activeScans: Number(data.active_scans || 0),
    toolsAvailable: Number(data.tools_available || 0),
    version: data.version || "",
  };
}

function niceMax(value) {
  if (value <= 0) return 4;
  const exp = 10 ** Math.floor(Math.log10(value));
  const n = value / exp;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 4 ? 4 : n <= 5 ? 5 : 10;
  return step * exp;
}

function trendChart(trend) {
  if (!trend || !trend.length) {
    return `<div class="chart-empty">${icon("barChart")}<span style="margin-left:8px">Trend data is not available from this API version.</span></div>`;
  }
  const total = trend.reduce((sum, d) => sum + Number(d.total || 0), 0);
  if (!total) {
    return `<div class="chart-empty">${icon("activity")}<span style="margin-left:8px">No findings recorded in this window.</span></div>`;
  }
  const width = 780, height = 224;
  const pad = { l: 30, r: 6, t: 10, b: 26 };
  const plotW = width - pad.l - pad.r, plotH = height - pad.t - pad.b;
  const maxRaw = Math.max(...trend.map((d) => Number(d.total || 0)), 1);
  const max = niceMax(maxRaw);
  const step = plotW / trend.length;
  const barW = Math.max(3.5, Math.min(13, step * 0.58));
  const yOf = (v) => pad.t + plotH - (v / max) * plotH;
  const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => {
    const y = pad.t + plotH - f * plotH;
    return `<line class="chart-grid" x1="${pad.l}" y1="${y.toFixed(1)}" x2="${width - pad.r}" y2="${y.toFixed(1)}"/>
      <text class="chart-axis" x="${pad.l - 7}" y="${(y + 3).toFixed(1)}" text-anchor="end">${fmtNumber(Math.round(max * f))}</text>`;
  }).join("");
  const every = Math.max(1, Math.ceil(trend.length / 6));
  const xLabels = trend.map((d, i) => {
    if (i % every !== 0 && i !== trend.length - 1) return "";
    const dt = new Date(`${d.date}T00:00:00`);
    const label = Number.isNaN(dt.getTime()) ? d.date : dt.toLocaleDateString("en-US", { month: "short", day: "numeric" });
    return `<text class="chart-axis" x="${(pad.l + i * step + step / 2).toFixed(1)}" y="${height - 7}" text-anchor="middle">${esc(label)}</text>`;
  }).join("");
  const bars = trend.map((d, i) => {
    const x = pad.l + i * step + (step - barW) / 2;
    let y = pad.t + plotH;
    const parts = [];
    let stacked = 0;
    for (const sev of [...SEVERITIES].reverse()) {
      const n = Number(d[sev] || 0);
      if (!n) continue;
      const h = (n / max) * plotH;
      y -= h;
      parts.push(`<rect class="chart-bar" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(h, 0.8).toFixed(1)}" fill="${SEVERITY_COLOR[sev]}" rx="1"><title>${esc(fmtDate(d.date))} — ${esc(SEVERITY_LABEL[sev])}: ${n}</title></rect>`);
      stacked += n;
    }
    return `<g>${parts.join("")}<rect x="${x.toFixed(1)}" y="${pad.t}" width="${barW.toFixed(1)}" height="${plotH}" fill="transparent"><title>${esc(fmtDate(d.date))} — ${stacked} finding${stacked === 1 ? "" : "s"}</title></rect></g>`;
  }).join("");
  return `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="New findings per day by severity">
    ${grid}${bars}${xLabels}
  </svg>`;
}

function scanSpark(scanTrend) {
  if (!scanTrend || !scanTrend.length) return "";
  const rows = scanTrend.slice(-16);
  const width = 300, height = 48, gap = 3;
  const bw = (width - gap * (rows.length - 1)) / rows.length;
  const max = Math.max(...rows.map((r) => Number(r.total || 0)), 1);
  const bars = rows.map((r, i) => {
    const total = Number(r.total || 0);
    const h = total ? Math.max(4, (total / max) * 38) : 2;
    const x = i * (bw + gap);
    const color = Number(r.failed) ? "#dc2626" : Number(r.completed) ? "#0d9488" : total ? "#2563eb" : "#e5e9f0";
    return `<rect x="${x.toFixed(1)}" y="${(44 - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="${color}"><title>${esc(r.date)} — ${total} scan${total === 1 ? "" : "s"}${r.failed ? ` · ${r.failed} failed` : ""}</title></rect>`;
  }).join("");
  return `<svg viewBox="0 0 ${width} ${height}" class="chart-svg" aria-hidden="true" style="height:48px">${bars}</svg>`;
}

function kpiCard({ label, value, iconName, tone = "", deltaHtml = "", foot = "" }) {
  return `<article class="kpi">
    <div class="kpi-top">
      <span class="kpi-label">${esc(label)}</span>
      <span class="kpi-icon ${tone}">${icon(iconName)}</span>
    </div>
    <div class="kpi-value">${value}</div>
    <div class="kpi-foot">${deltaHtml}${foot ? `<span>${foot}</span>` : ""}</div>
  </article>`;
}

function chartLegend(severity) {
  return `<div class="chart-legend">${SEVERITIES.map((sev) => `
    <span class="legend-row"><span class="legend-dot" style="background:${SEVERITY_COLOR[sev]}"></span>
    <span class="legend-label">${SEVERITY_LABEL[sev]}</span><span class="legend-value">${fmtNumber(severity[sev] || 0)}</span></span>`).join("")}
  </div>`;
}

function statusBars(statuses) {
  const rows = [
    ["open", "Open", "#0284c7"],
    ["confirmed", "Confirmed", "#16a34a"],
    ["false_positive", "False positive", "#94a3b8"],
    ["accepted", "Accepted", "#0d9488"],
  ];
  const total = rows.reduce((sum, [key]) => sum + Number(statuses?.[key] || 0), 0);
  const body = total ? rows.map(([key, label, color]) => {
    const n = Number(statuses[key] || 0);
    return `<div class="barrow">
      <div class="barrow-head"><span class="legend-label">${esc(label)}</span><span class="legend-value">${fmtNumber(n)}</span><span class="legend-pct">${pctOf(n, total)}%</span></div>
      <div class="bar-track"><span class="bar-fill" style="width:${pctOf(n, total)}%;background:${color}"></span></div>
    </div>`;
  }).join("") : `<p class="small muted" style="padding:2px 0">No triage data in this window.</p>`;
  return `<div class="barlist">${body}</div>`;
}

function confidenceBars(confidence) {
  const total = CONFIDENCES.reduce((sum, key) => sum + Number(confidence?.[key] || 0), 0);
  if (!confidence) {
    return `<p class="small muted" style="padding:2px 0">Confidence scoring is not reported by this API version.</p>`;
  }
  if (!total) {
    return `<p class="small muted" style="padding:2px 0">No findings in this window.</p>`;
  }
  return `<div class="barlist">${CONFIDENCES.map((key) => {
    const n = Number(confidence[key] || 0);
    return `<div class="barrow">
      <div class="barrow-head"><span class="legend-label">${esc(CONFIDENCE_LABEL[key])}</span><span class="legend-value">${fmtNumber(n)}</span><span class="legend-pct">${pctOf(n, total)}%</span></div>
      <div class="bar-track"><span class="bar-fill" style="width:${pctOf(n, total)}%;background:${CONFIDENCE_COLOR[key]}"></span></div>
    </div>`;
  }).join("")}</div>`;
}

function topRisksCard(data) {
  const risks = data.v3.topRisks.slice(0, 5);
  return `<section class="card span-4">
    <div class="card-head"><div><h2 class="card-title">Top risks</h2><p class="card-sub">By composite risk score</p></div><a class="card-link" href="#/findings?sort=risk">All ${icon("arrowRight")}</a></div>
    ${risks.length ? `<div class="asset-list">${risks.map((risk, index) => `
      <a class="top-risk-item" href="#/findings?q=${encodeURIComponent(risk.name || risk.cve || "")}" style="color:inherit">
        <span class="asset-rank">${index + 1}</span>
        <div class="top-risk-main">
          <div class="top-risk-name">${esc(risk.name || risk.cve || "Unnamed risk")}</div>
          <div class="top-risk-meta">
            <span class="mono">${esc(risk.host || "—")}</span>
            ${risk.cve ? `<span class="cve-chip">${esc(risk.cve)}</span>` : ""}
            ${risk.kev ? kevBadge(true) : ""}
            ${risk.epss !== null && risk.epss !== undefined ? `<span class="epss">EPSS ${(Number(risk.epss) * 100).toFixed(1)}%</span>` : ""}
          </div>
        </div>
        <div class="risk"><div class="risk-value">${risk.risk_score !== undefined && risk.risk_score !== null ? fmtNumber(risk.risk_score) : "—"}</div><div class="risk-label">risk</div></div>
      </a>`).join("")}</div>`
      : `<p class="small muted" style="padding:16px 18px;line-height:1.6">No risk-scored findings in this range. Risk scoring appears after KEV/EPSS enrichment.</p>`}
  </section>`;
}

function eolCard(data) {
  const assets = data.v3.eolAssets.slice(0, 5);
  const backlog = data.v3.patchBacklog;
  return `<section class="card span-4">
    <div class="card-head"><div><h2 class="card-title">End-of-life &amp; patching</h2><p class="card-sub">Unsupported software in scope</p></div><span class="eol-badge">EOL</span></div>
    ${assets.length ? `<div class="asset-list">${assets.map((asset) => {
      const host = asset.host || asset.asset_host || "Unknown host";
      const product = asset.product || asset.os_name || asset.name || "Unsupported software";
      const version = asset.version || asset.os_version || "";
      const href = asset.asset_id || asset.id ? `#/assets/${encodeURIComponent(asset.asset_id || asset.id)}` : `#/findings?q=${encodeURIComponent(host)}`;
      return `<a class="eol-item" href="${href}" style="color:inherit">
        <span class="asset-glyph network">${icon("server")}</span>
        <div class="eol-main"><div class="eol-host">${esc(host)}</div><div class="eol-product">${esc(product)} ${esc(version)}${asset.eol_date ? ` · EOL ${esc(fmtDate(asset.eol_date))}` : ""}</div></div>
        <div class="risk"><div class="risk-value" style="font-size:11px;color:var(--amber-text)">${asset.finding_count !== undefined ? `${fmtNumber(asset.finding_count)} findings` : "EOL"}</div></div>
      </a>`;
    }).join("")}</div>`
      : `<p class="small muted" style="padding:16px 18px;line-height:1.6">No end-of-life assets detected in this range.</p>`}
    <div class="card-foot"><span class="muted small">${backlog === null ? "Patch backlog not reported" : `<strong>${fmtNumber(backlog)}</strong> patch backlog`}</span><a class="card-link" href="#/assets?os=">Assets ${icon("arrowRight")}</a></div>
  </section>`;
}

function schedulesCard(data) {
  const schedules = data.v3.schedules;
  const enabled = schedules ? Number(schedules.enabled || 0) : null;
  const dueSoon = schedules ? Number(schedules.due_soon || 0) : null;
  return `<section class="card span-4">
    <div class="card-head"><div><h2 class="card-title">Schedules</h2><p class="card-sub">Continuous assessment</p></div><a class="card-link" href="#/schedules">Manage ${icon("arrowRight")}</a></div>
    <div class="card-body">
      ${schedules ? `<div class="row" style="gap:22px">
        <div><div class="kpi-label">Enabled</div><div class="kpi-value" style="font-size:22px;margin-top:4px">${fmtNumber(enabled)}</div></div>
        <div><div class="kpi-label">Due soon</div><div class="kpi-value" style="font-size:22px;margin-top:4px">${fmtNumber(dueSoon)}</div></div>
      </div>
      <p class="hint mt-12">${schedules.next_run ? `Next run ${esc(fmtDateTime(schedules.next_run))}.` : "The scheduler checks for due scans every 30 seconds."}</p>`
        : `<p class="small muted" style="line-height:1.6">Schedules are not reported by this API version.</p>`}
      <div class="row mt-12" style="gap:6px"><a class="btn btn-ghost btn-sm" href="#/schedules">${icon("calendar")}Schedules</a><a class="btn btn-subtle btn-sm" href="#/scans/new">${icon("plus")}New scan</a></div>
    </div>
  </section>`;
}

function content(data, projectId, days) {
  const t = data.totals;
  const critHigh = Number(t.critical || 0) + Number(t.high || 0);
  const activeScans = data.activeScans;
  const scanStatus = data.scanStatus || {};
  const completed = Number(scanStatus.completed || 0);
  const failed = Number(scanStatus.failed || 0);
  const incomplete = failed + Number(scanStatus.partial || 0) + Number(scanStatus.cancelled || 0);
  const outcomes = [
    ["completed", "Completed"], ["partial", "Partial"], ["failed", "Failed"], ["cancelled", "Cancelled"],
  ];
  const rangeScans = data.scanTrend
    ? data.scanTrend.reduce((sum, r) => sum + Number(r.total || 0), 0)
    : Number(t.scans || 0);
  const topAssets = data.topAssets.slice(0, 5);
  const toolActivity = data.toolActivity.slice(0, 5);
  const maxTool = Math.max(...toolActivity.map((row) => Number(row.findings || 0)), 1);

  return `
  <section class="coverage-strip" aria-label="Assessment outcomes">
    <div class="coverage-copy">
      <strong>${incomplete ? "Review incomplete assessments" : completed ? "Assessment outcomes" : "No completed assessments"}</strong>
      <p>${incomplete ? "Skipped or failed checks can leave findings untested." :
        completed ? "Select a result to inspect the corresponding runs." :
        "Zero findings do not establish that the selected scope is clear."}</p>
    </div>
    <div class="coverage-outcomes">
      ${outcomes.map(([key, label]) => {
        const query = new URLSearchParams({ status: key, date: String(days) });
        if (projectId) query.set("project", projectId);
        return `<a href="#/scans?${esc(query.toString())}" data-outcome="${key}">
          <strong>${fmtNumber(scanStatus[key] || 0)}</strong><span>${label}</span></a>`;
      }).join("")}
    </div>
  </section>
  <div class="kpi-grid">
    ${kpiCard({
      label: "Open findings", iconName: "shieldAlert", tone: "crit",
      value: fmtNumber(t.open ?? t.findings),
      deltaHtml: delta(data.deltas.findings_pct, { goodWhen: "down" }),
      foot: `vs previous ${data.range_days || 30} days`,
    })}
    ${kpiCard({
      label: "Critical & high", iconName: "bug", tone: "amber",
      value: fmtNumber(critHigh),
      deltaHtml: delta(data.deltas.critical_pct, { goodWhen: "down" }),
      foot: `${fmtNumber(t.critical)} critical · ${fmtNumber(t.high)} high`,
    })}
    ${kpiCard({
      label: "Active scans", iconName: "activity",
      value: fmtNumber(activeScans),
      deltaHtml: delta(data.deltas.scans_pct, { goodWhen: "up" }),
      foot: `${fmtNumber(completed)} completed · ${fmtNumber(failed)} failed`,
    })}
    ${kpiCard({
      label: "Asset inventory", iconName: "target", tone: "teal",
      value: fmtNumber(data.v3.assets !== null ? data.v3.assets : t.targets),
      deltaHtml: `<span class="delta flat">${fmtNumber(t.projects)} projects</span>`,
      foot: `${fmtNumber(rangeScans)} scans · ${fmtNumber(data.toolsAvailable)} tools ready`,
    })}
  </div>

  <div class="kpi-grid secondary">
    ${kpiCard({
      label: "CISA KEV", iconName: "zap", tone: "crit",
      value: data.v3.kev === null ? "—" : fmtNumber(data.v3.kev),
      deltaHtml: `<span class="delta flat">known exploited</span>`,
      foot: data.v3.kev === null ? "not reported by this API" : "findings with active exploitation",
    })}
    ${kpiCard({
      label: "EOL assets", iconName: "alert", tone: "amber",
      value: data.v3.eol === null ? "—" : fmtNumber(data.v3.eol),
      deltaHtml: `<span class="delta flat">unsupported</span>`,
      foot: data.v3.eol === null ? "not reported by this API" : "no vendor security updates",
    })}
    ${kpiCard({
      label: "Patch backlog", iconName: "layers", tone: "teal",
      value: data.v3.patchBacklog === null ? "—" : fmtNumber(data.v3.patchBacklog),
      deltaHtml: `<span class="delta flat">${data.v3.patchable === null ? "open" : `${fmtNumber(data.v3.patchable)} patchable`}</span>`,
      foot: "missing updates with a fixed version",
    })}
    ${kpiCard({
      label: "Verified fixed", iconName: "checkCircle", tone: "teal",
      value: data.v3.verifiedFixed === null ? "—" : fmtNumber(data.v3.verifiedFixed),
      deltaHtml: `<span class="delta down">${data.v3.verifiedFixed === null ? "—" : "validated"}</span>`,
      foot: "remediated & retested",
    })}
  </div>

  <div class="dash-grid mt-16">
    ${topRisksCard(data)}
    ${eolCard(data)}
    ${schedulesCard(data)}

    <section class="card span-8">
      <div class="card-head">
        <div><h2 class="card-title">Finding trend</h2><p class="card-sub">New findings by severity · last ${data.range_days || 30} days</p></div>
        <button class="icon-btn sm" type="button" data-refresh title="Refresh" aria-label="Refresh dashboard">${icon("refresh")}</button>
      </div>
      <div class="card-body" style="padding-top:14px">
        ${chartLegend(data.severity)}
        <div class="chart-wrap mt-12">${trendChart(data.trend)}</div>
      </div>
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Severity mix</h2><p class="card-sub">Findings in range</p></div>
        <a class="card-link" href="#/findings">View all ${icon("arrowRight")}</a>
      </div>
      <div class="card-body">
        <div class="donut-wrap">
          ${donut(data.severity)}
          ${severityLegend(data.severity)}
        </div>
        <div class="divider mt-16" style="margin-bottom:12px"></div>
        <div class="row-between small">
          <span class="muted">Confirmed by validation</span>
          <span class="strong">${data.confidence ? fmtNumber(data.confidence.confirmed || 0) : "—"}</span>
        </div>
      </div>
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Confidence & triage</h2><p class="card-sub">Validation depth · false positives excluded from KPIs</p></div>
      </div>
      <div class="card-body">
        <p class="detail-label">Confidence</p>
        ${confidenceBars(data.confidence)}
        <div class="divider mt-16" style="margin-bottom:12px"></div>
        <p class="detail-label">Triage status</p>
        ${statusBars(data.statuses)}
      </div>
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Scan activity</h2><p class="card-sub">${fmtNumber(rangeScans)} runs in this window</p></div>
        <a class="card-link" href="#/scans">Scans ${icon("arrowRight")}</a>
      </div>
      <div class="card-body" style="padding-top:14px">
        <div class="row-between mb-12">
          <div><span class="strong" style="font-size:22px">${fmtNumber(data.activeScans)}</span><span class="muted small" style="margin-left:6px">running now</span></div>
          <span class="status ${incomplete ? "status-partial" : ""}">${incomplete ? `${incomplete} incomplete` : `${completed} completed`}</span>
        </div>
        ${scanSpark(data.scanTrend)}
        <div class="barlist mt-16" style="gap:8px">
          ${[
            ["Completed", scanStatus.completed, "#16a34a"],
            ["Running", scanStatus.running, "#2563eb"],
            ["Partial", scanStatus.partial, "#d97706"],
            ["Failed", scanStatus.failed, "#dc2626"],
            ["Queued", scanStatus.queued, "#64748b"],
            ["Cancelled", scanStatus.cancelled, "#94a3b8"],
          ].map(([label, value, color]) => {
            const n = Number(value || 0);
            return `<div class="row-between" style="font-size:11.5px">
              <span class="row" style="gap:6px"><span class="legend-dot" style="background:${color}"></span><span class="muted">${label}</span></span>
              <span class="strong num">${fmtNumber(n)}</span>
            </div>`;
          }).join("")}
        </div>
      </div>
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Top vulnerable assets</h2><p class="card-sub">Ranked by weighted risk score</p></div>
      </div>
      ${topAssets.length ? `<div class="asset-list">${topAssets.map((asset, index) => `
        <div class="asset-row">
          <span class="asset-rank">${index + 1}</span>
          <div class="asset-main">
            <a class="asset-host" href="#/findings?q=${encodeURIComponent(asset.host)}" title="${esc(asset.host)}">${esc(asset.host)}</a>
            <div class="asset-meta">${severityMini({ critical: asset.critical, high: asset.high, medium: asset.medium, low: asset.low, info: asset.info })}</div>
          </div>
          <div class="risk"><div class="risk-value">${fmtNumber(asset.risk_score)}</div><div class="risk-label">risk</div></div>
        </div>`).join("")}</div>`
        : emptyState({ title: "No assets at risk", text: "Findings will rank assets here once scans complete.", iconName: "target" })}
      <div class="card-foot"><span class="muted small">score = critical×10 + high×5 + medium×2 + low</span></div>
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Tool activity</h2><p class="card-sub">Findings attributed by scanner</p></div>
      </div>
      ${toolActivity.length ? `<div class="card-body" style="padding-top:14px"><div class="col" style="gap:12px">
        ${toolActivity.map((row) => `
          <div>
            <div class="tool-row">
              <span class="tool-name">${esc(row.tool || "unknown")}</span>
              <span class="tool-meter"><span style="width:${pctOf(row.findings, maxTool)}%"></span></span>
              <span class="tool-count">${fmtNumber(row.findings)}</span>
            </div>
            <div class="tiny faint" style="margin-left:0;margin-top:3px">${row.scans ? `${fmtNumber(row.scans)} scans · ` : ""}${row.last_run ? `last ${timeAgo(row.last_run)}` : "in range"}</div>
          </div>`).join("")}
      </div></div>` : emptyState({ title: "No tool activity", text: "Completed scans populate this panel.", iconName: "terminal" })}
    </section>

    <section class="card span-8">
      <div class="card-head">
        <div><h2 class="card-title">Recent findings</h2><p class="card-sub">Highest severity discovered in this window</p></div>
        <a class="card-link" href="#/findings">All findings ${icon("arrowRight")}</a>
      </div>
      ${data.recentFindings.length ? `<div class="table-wrap">
        <table class="data">
          <thead><tr><th style="width:92px">Severity</th><th>Finding</th><th style="width:150px">Asset</th><th style="width:112px">Confidence</th><th style="width:78px">Age</th></tr></thead>
          <tbody>${data.recentFindings.slice(0, 6).map((f) => `
            <tr class="clickable" data-href="#/scans/${esc(f.scan_id)}?tab=findings">
              <td>${severityChip(f.severity)}</td>
              <td><div class="cell-main truncate" style="max-width:360px">${esc(f.name)}</div><div class="cell-sub">${esc(f.project_name || "")}</div></td>
              <td class="mono truncate" style="max-width:150px">${esc(f.host || f.target || "—")}</td>
              <td>${confidenceChip(f.confidence, f.confidence_score)}</td>
              <td class="muted">${timeAgo(f.created_at)}</td>
            </tr>`).join("")}</tbody>
        </table></div>`
        : emptyState({ title: "No recent findings", text: "Run an assessment to populate this list.", iconName: "shield", actions: `<a class="btn btn-primary btn-sm" href="#/scans/new">${icon("plus")}New scan</a>` })}
    </section>

    <section class="card span-4">
      <div class="card-head">
        <div><h2 class="card-title">Recent scans</h2><p class="card-sub">Latest assessment runs</p></div>
        <a class="card-link" href="#/scans">All ${icon("arrowRight")}</a>
      </div>
      ${data.recentScans.length ? `<div class="mini-list">${data.recentScans.slice(0, 4).map((scan) => `
        <a class="mini-item" href="#/scans/${esc(scan.id)}">
          <span class="mini-icon">${icon(scan.status === "running" ? "activity" : scan.status === "failed" ? "alert" : "shield")}</span>
          <div class="mini-main">
            <div class="mini-title">${esc(scan.name)}</div>
            <div class="mini-sub">${esc(scan.project_name || "")} · ${esc(scan.profile || "")} · ${timeAgo(scan.created_at)}</div>
          </div>
          <div class="mini-meta">${statusBadge(scan.status)}</div>
        </a>`).join("")}</div>`
        : emptyState({ title: "No scans yet", iconName: "activity" })}
      <div class="card-foot" style="display:block">
        <p class="detail-label" style="margin-bottom:8px">Quick actions</p>
        <div class="quick-grid">
          <a class="quick-action" href="#/scans/new">${icon("plus")}New scan</a>
          <a class="quick-action" href="#/projects?new=1">${icon("folder")}New project</a>
          <a class="quick-action" href="${api.findingsExportUrl({})}" download>${icon("download")}Export findings</a>
          <a class="quick-action" href="#/reports">${icon("report")}Reports</a>
        </div>
      </div>
    </section>
  </div>`;
}

export async function dashboardView(ctx) {
  const { outlet } = ctx;
  ctx.setTitle("Dashboard");
  ctx.setCrumb([{ label: "Dashboard" }]);

  let projects = [];
  try {
    const data = await store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000);
    projects = data?.items || [];
  } catch (error) {
    if (error?.name === "AbortError") return;
  }

  let days = Number(ctx.query.get("days")) || 30;
  if (!RANGES.includes(days)) days = 30;
  let projectId = ctx.query.get("project") || "";

  outlet.innerHTML = `<div class="page-head">
    <div class="page-head-main">
      <div class="page-kicker">${icon("sparkle")}Security posture</div>
      <h1 class="page-title">Security overview</h1>
      <p class="page-sub" id="dash-sub">Posture across <strong>${fmtNumber(projects.length)} projects</strong> · last ${days} days</p>
    </div>
    <div class="page-actions">
      <div class="segmented" role="group" aria-label="Date range">
        ${RANGES.map((r) => `<button type="button" data-range="${r}" class="${r === days ? "active" : ""}" aria-pressed="${r === days}">${r}d</button>`).join("")}
      </div>
      <select class="select select-sm" id="dash-project" aria-label="Project filter" style="width:190px">
        <option value="">All projects</option>
        ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === projectId ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
      </select>
      <button class="icon-btn" type="button" id="dash-refresh" title="Refresh" aria-label="Refresh dashboard">${icon("refresh")}</button>
    </div>
  </div>
  <div id="dash-content">${skeletonPage({ kpis: 4, cards: 2, rows: 4 })}</div>`;

  const container = outlet.querySelector("#dash-content");
  const projectSelect = outlet.querySelector("#dash-project");
  let controller = null;

  async function load() {
    if (controller) controller.abort();
    controller = new AbortController();
    container.setAttribute("aria-busy", "true");
    try {
      const raw = await api.dashboard({ days, project_id: projectId || undefined }, { signal: controller.signal });
      if (!container.isConnected) return;
      const data = normalise(raw);
      container.innerHTML = content(data, projectId, days);
      const sub = outlet.querySelector("#dash-sub");
      if (sub) {
        const projectName = projects.find((p) => p.id === projectId)?.name;
        sub.innerHTML = projectName
          ? `Posture for <strong>${esc(projectName)}</strong> · last ${days} days`
          : `Posture across <strong>${fmtNumber(data.totals.projects)} projects</strong> · last ${days} days`;
      }
      container.removeAttribute("aria-busy");
      bindContent();
    } catch (error) {
      if (error?.name === "AbortError") return;
      container.removeAttribute("aria-busy");
      container.innerHTML = errorCard(error.message, { title: "Dashboard could not load" });
      container.querySelector("[data-retry]")?.addEventListener("click", load);
    }
  }

  function bindContent() {
    container.querySelectorAll("[data-href]").forEach((row) => {
      row.addEventListener("click", (event) => {
        if (event.target.closest("a, button")) return;
        ctx.navigate(row.dataset.href.replace(/^#/, ""));
      });
    });
    container.querySelectorAll("[data-refresh]").forEach((btn) => btn.addEventListener("click", load));
    container.querySelectorAll("a.mini-item").forEach((link) => {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        ctx.navigate(link.getAttribute("href").replace(/^#/, ""));
      });
    });
    container.querySelectorAll("a.asset-host, a.quick-action").forEach((link) => {
      link.addEventListener("click", (event) => {
        const href = link.getAttribute("href") || "";
        if (href.startsWith("#")) {
          event.preventDefault();
          ctx.navigate(href.replace(/^#/, ""));
        }
      });
    });
  }

  function updateUrl() {
    writeQuery({ days: days === 30 ? null : days, project: projectId || null }, { keep: true });
  }

  outlet.querySelectorAll("[data-range]").forEach((btn) => {
    btn.addEventListener("click", () => {
      days = Number(btn.dataset.range) || 30;
      outlet.querySelectorAll("[data-range]").forEach((b) => {
        b.classList.toggle("active", Number(b.dataset.range) === days);
        b.setAttribute("aria-pressed", String(Number(b.dataset.range) === days));
      });
      updateUrl();
      load();
    });
  });

  projectSelect.addEventListener("change", () => {
    projectId = projectSelect.value;
    updateUrl();
    load();
  });

  outlet.querySelector("#dash-refresh").addEventListener("click", () => {
    store.invalidate("projects:all");
    load();
    toast("Dashboard refreshed", "success", { timeout: 1800 });
  });

  await load();

  return () => { if (controller) controller.abort(); };
}
