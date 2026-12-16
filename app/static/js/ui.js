/* Assay UI kit — escaping, icons, formatters, charts, filters, toasts, modals. */

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };

/** Escape any server-provided value for HTML text or quoted attributes. */
export function esc(value) {
  return String(value ?? "").replace(/[&<>"'`]/g, (ch) => ESCAPES[ch]);
}

export function safeUrl(value) {
  const url = String(value ?? "").trim();
  if (!url) return "#";
  if (/^(https?:\/\/|\/)/i.test(url) && !/^javascript:/i.test(url)) return esc(url);
  return "#";
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
export const SEVERITY_COLOR = {
  critical: "#dc2626", high: "#ea580c", medium: "#d97706", low: "#0284c7", info: "#64748b",
};
export const CONFIDENCES = ["confirmed", "likely", "informational"];
export const CONFIDENCE_LABEL = { confirmed: "Confirmed", likely: "Likely", informational: "Informational" };
export const CONFIDENCE_COLOR = { confirmed: "#16a34a", likely: "#d97706", informational: "#64748b" };
export const STATUS_LABEL = {
  pending_approval: "Awaiting approval", queued: "Queued", running: "Running", completed: "Completed", done: "Done",
  failed: "Failed", error: "Error", cancelled: "Cancelled", pending: "Pending",
  skipped: "Skipped", paused: "Paused", active: "Active", archived: "Archived",
  open: "Open", confirmed: "Confirmed", false_positive: "False positive", accepted: "Accepted",
  partial: "Partial", triaged: "Triaged", assigned: "Assigned", accepted_risk: "Risk accepted",
  mitigated: "Mitigated", verified_fixed: "Verified fixed", in_progress: "In progress",
  fixed: "Fixed", reopened: "Reopened",
};

/** Full v3 finding lifecycle. `accepted` is the legacy alias for risk accepted. */
export const FINDING_STATUSES = ["open", "triaged", "assigned", "accepted_risk",
  "mitigated", "verified_fixed", "false_positive"];

export const PATCH_STATUSES = ["unpatched", "patch_available", "patched", "unknown"];
export const PROFILE_LABEL = { quick: "Quick", standard: "Standard", deep: "Deep", custom: "Custom" };

/* ------------------------------------------------------------------ icons */

const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  folder: '<path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.2h7.5A2.5 2.5 0 0 1 21 9.7v7.8a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5z"/>',
  target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.2"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  bug: '<path d="M9 8a3 3 0 0 1 6 0"/><rect x="7" y="9" width="10" height="11" rx="5"/><path d="M12 9v11M7 12H4M17 12h3M7 16H4M17 16h3M8 19l-2 2M16 19l2 2"/>',
  report: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/>',
  settings: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v2.3M12 19.2v2.3M4.6 4.6l1.65 1.65M17.75 17.75l1.65 1.65M2.5 12h2.3M19.2 12h2.3M4.6 19.4l1.65-1.65M17.75 6.25l1.65-1.65"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  check: '<path d="m5 12 5 5L20 7"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.5 12 2.4 2.4 4.8-5"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
  chevronUp: '<path d="m18 15-6-6-6 6"/>',
  chevronRight: '<path d="m9 6 6 6-6 6"/>',
  arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  arrowLeft: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  arrowUp: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  arrowDown: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5"/>',
  play: '<path d="M8 5.5v13l10-6.5z" fill="currentColor" stroke="none"/>',
  stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="2" fill="currentColor" stroke="none"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14.6-4.2L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.6 4.2L20 16"/><path d="M20 20v-4h-4"/>',
  download: '<path d="M12 4v11M7 11l5 5 5-5"/><path d="M5 20h14"/>',
  trash: '<path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12"/><path d="M10 11v6M14 11v6"/>',
  edit: '<path d="M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17v3z"/><path d="m13.5 6.5 4 4"/>',
  alert: '<path d="M10.3 4.2 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 16.5h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  shield: '<path d="M12 3 20 6v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6z"/><path d="m8.8 12 2.2 2.2 4.2-4.4"/>',
  shieldAlert: '<path d="M12 3 20 6v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6z"/><path d="M12 8v5M12 16.5h.01"/>',
  filter: '<path d="M4 5h16l-6 7v6l-4 2v-8z"/>',
  activity: '<path d="M3 12h4l2.5-7 5 14 2.5-7h4"/>',
  database: '<ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/><path d="M4 11.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
  lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  unlock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 7.5-2"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  fileText: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
  sliders: '<path d="M4 6h9M18 6h2M4 12h4M13 12h7M4 18h11M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
  more: '<circle cx="5" cy="12" r="1.4" fill="currentColor"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/><circle cx="19" cy="12" r="1.4" fill="currentColor"/>',
  rotate: '<path d="M21 12a9 9 0 1 1-3.2-6.9"/><path d="M21 3v6h-6"/>',
  calendar: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/>',
  barChart: '<path d="M5 20V10M12 20V4M19 20v-7"/>',
  pie: '<path d="M21 12a9 9 0 1 1-9-9v9z"/><path d="M21 8.5A9 9 0 0 0 15.5 3V8.5z"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  sort: '<path d="M7 4v16M3 8l4-4 4 4M17 20V4M13 16l4 4 4-4"/>',
  users: '<circle cx="9" cy="8" r="3.2"/><path d="M3 20a6 6 0 0 1 12 0"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  map: '<path d="m3 6 6-3 6 3 6-3v15l-6 3-6-3-6 3z"/><path d="M9 3v15M15 6v15"/>',
  sparkle: '<path d="M12 3v4M12 17v4M3 12h4M17 12h4"/><path d="m6.3 6.3 2.8 2.8M14.9 14.9l2.8 2.8M17.7 6.3l-2.8 2.8M9.1 14.9l-2.8 2.8"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.2 9a3 3 0 0 1 5.6 1.5c0 2-3 2.2-3 4"/><path d="M12 17.5h.01"/>',
  network: '<circle cx="5" cy="12" r="2.4"/><circle cx="19" cy="5" r="2.4"/><circle cx="19" cy="19" r="2.4"/><path d="M7.2 10.9 16.7 6.1M7.2 13.1l9.5 4.8"/>',
  radar: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 17 7"/><circle cx="12" cy="12" r="1.2" fill="currentColor"/>',
  spinner: '',
};

export function icon(name, className = "") {
  const body = ICONS[name] ?? ICONS.info;
  return `<svg${className ? ` class="${className}"` : ""} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

/* -------------------------------------------------------------- formatters */

export function fmtNumber(value) {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return "0";
  return n.toLocaleString("en-US");
}

export function fmtCompact(value) {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return "0";
  if (Math.abs(n) >= 1000000) return `${(n / 1000000).toFixed(1).replace(/\.0$/, "")}M`;
  if (Math.abs(n) >= 10000) return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
  return fmtNumber(n);
}

export function fmtBytes(bytes) {
  const n = Number(bytes ?? 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function parseDate(value) {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function fmtDate(value) {
  const d = parseDate(value);
  if (!d) return "—";
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

export function fmtDateTime(value) {
  const d = parseDate(value);
  if (!d) return "—";
  return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function fmtTime(value) {
  const d = parseDate(value);
  if (!d) return "—";
  return d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function timeAgo(value) {
  const d = parseDate(value);
  if (!d) return "—";
  const delta = Math.round((Date.now() - d.getTime()) / 1000);
  if (delta < 0) {
    const abs = Math.abs(delta);
    if (abs < 60) return "in a moment";
    if (abs < 3600) return `in ${Math.round(abs / 60)}m`;
    if (abs < 86400) return `in ${Math.round(abs / 3600)}h`;
    return fmtDate(value);
  }
  if (delta < 20) return "just now";
  if (delta < 60) return `${delta}s ago`;
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`;
  if (delta < 604800) return `${Math.floor(delta / 86400)}d ago`;
  return fmtDate(value);
}

export function fmtDuration(start, end) {
  const a = parseDate(start);
  if (!a) return "—";
  const b = parseDate(end) || new Date();
  const secs = Math.max(0, Math.round((b.getTime() - a.getTime()) / 1000));
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60), s = secs % 60;
  if (m < 60) return `${m}m ${String(s).padStart(2, "0")}s`;
  const h = Math.floor(m / 60), mm = m % 60;
  if (h < 24) return `${h}h ${String(mm).padStart(2, "0")}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export function fmtElapsed(started, finished) {
  if (!started) return "—";
  return fmtDuration(started, finished);
}

export function fmtPct(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return "—";
  return `${n > 0 ? "+" : ""}${n}%`;
}

export function clampPct(value) {
  const n = Number(value ?? 0);
  return Math.max(0, Math.min(100, Number.isFinite(n) ? n : 0));
}

export function pctOf(part, total) {
  const p = Number(part ?? 0), t = Number(total ?? 0);
  return t > 0 ? Math.round((p / t) * 100) : 0;
}

export function truncate(text, length = 64) {
  const s = String(text ?? "");
  return s.length > length ? `${s.slice(0, length - 1)}…` : s;
}

export function initials(name) {
  return String(name || "?")
    .replace(/[^A-Za-z0-9 ]/g, " ")
    .trim().split(/\s+/).slice(0, 2)
    .map((part) => part[0] || "").join("").toUpperCase() || "?";
}

export function debounce(fn, wait = 250) {
  let timer;
  const debounced = (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
  debounced.cancel = () => clearTimeout(timer);
  return debounced;
}

/* -------------------------------------------------------------- components */

export function severityChip(severity) {
  const sev = String(severity ?? "info").toLowerCase();
  const key = SEVERITIES.includes(sev) ? sev : "info";
  return `<span class="sev sev-${key}">${esc(SEVERITY_LABEL[key])}</span>`;
}

export function severityDot(severity) {
  const key = SEVERITIES.includes(String(severity)) ? severity : "info";
  return `<span class="sev-dot ${key}" aria-hidden="true"></span>`;
}

export function confidenceChip(confidence, score = null) {
  const key = String(confidence ?? "likely").toLowerCase();
  const conf = CONFIDENCES.includes(key) ? key : "likely";
  const glyph = conf === "confirmed" ? "checkCircle" : conf === "informational" ? "info" : "alert";
  const pct = Number.isFinite(Number(score)) && score !== null && score !== "" ? ` · ${Math.round(Number(score))}%` : "";
  const hint = conf === "confirmed"
    ? "Confirmed: direct evidence or validated content; still not a proof of exploitability."
    : conf === "likely"
      ? "Likely: version, banner, template or passive correlation; validate before treating as confirmed."
      : "Informational: observation or context, not a vulnerability.";
  return `<span class="conf conf-${conf}" title="${esc(hint)}">${icon(glyph)}${esc(CONFIDENCE_LABEL[conf])}${pct}</span>`;
}

export function statusBadge(status) {
  const raw = String(status ?? "unknown").toLowerCase();
  const cls = raw.replace(/[^a-z_]/g, "");
  const label = STATUS_LABEL[raw] || raw.replace(/_/g, " ");
  return `<span class="status status-${esc(cls)}">${esc(label)}</span>`;
}

export function profileChip(profile) {
  const key = String(profile ?? "").toLowerCase();
  const label = PROFILE_LABEL[key] || profile || "—";
  return `<span class="chip">${esc(label)}</span>`;
}

export function kindBadge(kind) {
  const key = String(kind ?? "unknown").toLowerCase();
  return `<span class="kind-badge kind-${esc(key)}">${esc(key)}</span>`;
}

export function deltaChip(value, { goodWhen = "down", period = "vs prev." } = {}) {
  const n = Number(value);
  if (value === null || value === undefined || !Number.isFinite(n)) {
    return `<span class="delta flat" title="No baseline data for the previous period">—</span>`;
  }
  const up = n > 0;
  const flat = n === 0;
  let cls = flat ? "flat" : up ? "up" : "down";
  if (!flat && goodWhen) {
    const good = goodWhen === "up" ? up : !up;
    cls = good ? "good-up" : "good-down";
  }
  const glyph = flat ? "" : icon(up ? "arrowUp" : "arrowDown");
  return `<span class="delta ${cls}" title="${esc(period)}">${glyph}${fmtPct(n)}</span>`;
}

export function severityMini(counts, { showZero = false } = {}) {
  const data = counts || {};
  const parts = SEVERITIES.map((sev) => {
    const n = Number(data[sev] || 0);
    if (!n && !showZero) return "";
    return `<span class="chip chip-mono" title="${esc(SEVERITY_LABEL[sev])}: ${fmtNumber(n)}">${severityDot(sev)}${fmtNumber(n)}</span>`;
  }).join("");
  return parts || `<span class="chip">No findings</span>`;
}

export function riskClass(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return "";
  if (n >= 70) return "critical";
  if (n >= 45) return "high";
  if (n >= 25) return "medium";
  if (n > 0) return "low";
  return "";
}

/** Risk score chip. Never invents a score: renders a dash when the API omits it. */
export function riskPill(score, { meter = false } = {}) {
  if (score === null || score === undefined || score === "") {
    return `<span class="faint">—</span>`;
  }
  const n = Number(score);
  if (!Number.isFinite(n)) return `<span class="faint">—</span>`;
  const value = Math.max(0, Math.min(100, n));
  const cls = riskClass(value);
  if (!meter) {
    return `<span class="risk-pill ${cls}" title="Priority score ${value.toFixed(0)}/100 — CVSS×7 + KEV 18 + EPSS×15 + asset criticality/exposure + confidence calibration">${value.toFixed(0)}</span>`;
  }
  return `<span class="row" style="gap:6px;justify-content:flex-end"><span class="risk-meter ${cls}"><span style="width:${value}%"></span></span><span class="num strong">${value.toFixed(0)}</span></span>`;
}

export function kevBadge(on, label = "KEV") {
  if (!on) return "";
  return `<span class="kev-badge" title="Listed in the CISA Known Exploited Vulnerabilities catalog">${icon("zap")}${esc(label)}</span>`;
}

export function eolBadge(on, label = "EOL") {
  if (!on) return "";
  return `<span class="eol-badge" title="End-of-life software — no vendor security updates">${esc(label)}</span>`;
}

export function exposureChip(exposure) {
  const key = String(exposure || "unknown").toLowerCase();
  const safe = ["external", "internal", "partner"].includes(key) ? key : "unknown";
  return `<span class="exposure-chip ${safe}">${esc(key)}</span>`;
}

export function patchChip(status) {
  const key = String(status || "").toLowerCase();
  if (!key) return `<span class="faint">—</span>`;
  const label = { unpatched: "Unpatched", patch_available: "Patch available", patched: "Patched", unknown: "Unknown" }[key] || key.replace(/_/g, " ");
  const cls = key === "unpatched" ? "status-failed" : key === "patch_available" ? "status-partial" : key === "patched" ? "status-completed" : "status-pending";
  return `<span class="status ${cls}">${esc(label)}</span>`;
}

export function progressBar(value, status = "", extra = "") {
  const pct = clampPct(value);
  const st = String(status || "").toLowerCase();
  let cls = "";
  if (st === "running" || st === "queued") cls = "running";
  else if (st === "completed" || st === "done" || st === "success") cls = "done";
  else if (st === "failed" || st === "error") cls = "failed";
  return `<div class="progress ${cls} ${extra}" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span class="bar" style="width:${pct}%"></span></div>`;
}

export function progressRow(value, status = "") {
  const pct = clampPct(value);
  return `<div class="progress-row">${progressBar(pct, status)}<span class="progress-pct">${pct}%</span></div>`;
}

export function emptyState({ title, text = "", iconName = "info", actions = "" }) {
  return `<div class="empty">
    <div class="empty-icon">${icon(iconName)}</div>
    <p class="empty-title">${esc(title)}</p>
    ${text ? `<p class="empty-text">${esc(text)}</p>` : ""}
    ${actions ? `<div class="empty-actions">${actions}</div>` : ""}
  </div>`;
}

export function skeletonPage({ kpis = 4, cards = 2, rows = 6 } = {}) {
  const kpiHtml = kpis
    ? `<div class="kpi-grid" style="margin-bottom:16px">${Array.from({ length: kpis }, () => '<div class="skeleton sk-card"></div>').join("")}</div>`
    : "";
  const cardsHtml = Array.from({ length: cards }, () => `<div class="skeleton" style="height:250px;border-radius:12px"></div>`).join("");
  const rowsHtml = Array.from({ length: rows }, () => '<div class="skeleton sk-row"></div>').join("");
  return `<div class="skeleton sk-title"></div><div class="skeleton" style="height:36px;width:120px;margin-bottom:18px"></div>${kpiHtml}<div class="grid-2 mb-16">${cardsHtml}</div><div class="card"><div class="card-body">${rowsHtml}</div></div>`;
}

export function skeletonTable(rows = 7) {
  return `<div class="card"><div class="card-head"><div class="skeleton sk-line w25"></div><div class="skeleton sk-line" style="width:120px"></div></div><div style="padding-top:8px">${Array.from({ length: rows }, () => '<div class="skeleton sk-row"></div>').join("")}</div></div>`;
}

export function donut(severity, size = 132, stroke = 13) {
  const counts = severity || {};
  const total = SEVERITIES.reduce((sum, s) => sum + Number(counts[s] || 0), 0);
  const radius = (size - stroke) / 2;
  const circ = 2 * Math.PI * radius;
  let offset = 0;
  const segments = SEVERITIES.map((sev) => {
    const n = Number(counts[sev] || 0);
    if (!n || !total) return "";
    const len = (n / total) * circ;
    const gap = Math.min(2, len * 0.18);
    const seg = `<circle class="donut-circle" cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="${SEVERITY_COLOR[sev]}" stroke-width="${stroke}" stroke-dasharray="${Math.max(len - gap, 0.5)} ${circ - Math.max(len - gap, 0.5)}" stroke-dashoffset="${-offset}"/>`;
    offset += len;
    return seg;
  }).join("");
  return `<div class="donut" style="width:${size}px;height:${size}px" role="img" aria-label="Severity distribution: ${SEVERITIES.map((s) => `${counts[s] || 0} ${s}`).join(", ")}">
    <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
      <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="#eef2f7" stroke-width="${stroke}"/>
      ${segments}
    </svg>
    <div class="donut-center"><span class="donut-value">${fmtNumber(total)}</span><span class="donut-label">findings</span></div>
  </div>`;
}

export function severityLegend(severity, total = null) {
  const counts = severity || {};
  const sum = total ?? SEVERITIES.reduce((acc, sev) => acc + Number(counts[sev] || 0), 0);
  return `<div class="legend">${SEVERITIES.map((sev) => {
    const n = Number(counts[sev] || 0);
    return `<div class="legend-row">
      <span class="legend-dot" style="background:${SEVERITY_COLOR[sev]}"></span>
      <span class="legend-label">${SEVERITY_LABEL[sev]}</span>
      <span class="legend-value">${fmtNumber(n)}</span>
      <span class="legend-pct">${sum ? Math.round((n / sum) * 100) : 0}%</span>
    </div>`;
  }).join("")}</div>`;
}

/* ------------------------------------------------------------- URL state */

/** Read the current hash query as a plain object (arrays stay comma strings). */
export function readQuery() {
  const raw = location.hash.replace(/^#/, "");
  const idx = raw.indexOf("?");
  return new URLSearchParams(idx >= 0 ? raw.slice(idx + 1) : "");
}

/** Merge params into the hash without triggering a hashchange/re-render. */
export function writeQuery(params, { replace = true, keep = null } = {}) {
  const raw = location.hash.replace(/^#/, "") || "/dashboard";
  const idx = raw.indexOf("?");
  const path = idx >= 0 ? raw.slice(0, idx) : raw;
  const current = new URLSearchParams(idx >= 0 ? raw.slice(idx + 1) : "");
  const next = new URLSearchParams();
  const base = keep ? new URLSearchParams(current) : new URLSearchParams();
  if (keep) base.forEach((v, k) => next.set(k, v));
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) next.delete(key);
    else if (Array.isArray(value)) {
      if (value.length) next.set(key, value.join(","));
      else next.delete(key);
    } else if (value === true) next.set(key, "1");
    else next.set(key, String(value));
  }
  const qs = next.toString();
  const target = `#${path}${qs ? `?${qs}` : ""}`;
  if (target === location.hash) return;
  try { history.replaceState(null, "", target); }
  catch { location.hash = target; }
}

export function filterChip(label, value, key) {
  return `<span class="chip-filter"><b>${esc(label)}:</b> ${esc(value)}<button type="button" data-remove-filter="${esc(key)}" aria-label="Remove ${esc(label)} filter">${icon("x")}</button></span>`;
}

/* ------------------------------------------------------------------ toasts */

const TOAST_ICONS = { success: "checkCircle", error: "alert", warn: "alert", info: "info" };
const TOAST_TITLES = { success: "Success", error: "Request failed", warn: "Warning", info: "Notice" };

export function toast(message, type = "info", { title = "", timeout = 5200 } = {}) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const kind = TOAST_ICONS[type] ? type : "info";
  const el = document.createElement("div");
  el.className = `toast toast-${kind}`;
  el.setAttribute("role", kind === "error" ? "alert" : "status");
  el.innerHTML = `${icon(TOAST_ICONS[kind], "toast-icon")}
    <div class="toast-body">
      <div class="toast-title">${esc(title || TOAST_TITLES[kind])}</div>
      <div class="toast-msg">${esc(message)}</div>
    </div>
    <button type="button" class="toast-close" aria-label="Dismiss notification">${icon("x")}</button>`;
  const remove = () => {
    if (!el.isConnected) return;
    el.classList.add("leaving");
    setTimeout(() => el.remove(), 190);
  };
  el.querySelector(".toast-close").addEventListener("click", remove);
  root.appendChild(el);
  while (root.children.length > 4) root.firstElementChild.remove();
  if (timeout) setTimeout(remove, timeout);
  return remove;
}

/* ------------------------------------------------------------------ modals */

let modalSeq = 0;
let activeModal = null;

function trapFocus(container, event) {
  if (event.key !== "Tab") return;
  const items = [...container.querySelectorAll(
    'a[href], button:not([disabled]), textarea, input, select, [tabindex]:not([tabindex="-1"])'
  )].filter((el) => el.offsetParent !== null);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

export function openModal({ title, subtitle = "", body = "", footer = "", size = "", onMount = null, onClose = null }) {
  closeModal();
  const id = `modal-title-${++modalSeq}`;
  const root = document.getElementById("modal-root");
  const returnFocus = document.activeElement;
  root.innerHTML = `<div class="modal-overlay" data-modal-overlay>
    <section class="modal ${size}" role="dialog" aria-modal="true" aria-labelledby="${id}" tabindex="-1">
      <header class="modal-head">
        <div><h2 class="modal-title" id="${id}">${esc(title)}</h2>${subtitle ? `<p class="modal-sub">${esc(subtitle)}</p>` : ""}</div>
        <button type="button" class="icon-btn modal-close" data-modal-close aria-label="Close dialog">${icon("x")}</button>
      </header>
      <div class="modal-body">${body}</div>
      ${footer ? `<footer class="modal-foot">${footer}</footer>` : ""}
    </section>
  </div>`;
  const overlay = root.querySelector("[data-modal-overlay]");
  const panel = overlay.querySelector(".modal");
  document.body.classList.add("modal-open");

  let closed = false;
  const close = (reason = "dismiss") => {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey);
    document.body.classList.remove("modal-open");
    root.innerHTML = "";
    activeModal = null;
    if (returnFocus && returnFocus.focus && document.contains(returnFocus)) returnFocus.focus();
    if (onClose) onClose(reason);
  };
  const onKey = (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      close("escape");
    } else {
      trapFocus(panel, event);
    }
  };
  overlay.addEventListener("mousedown", (event) => { if (event.target === overlay) close("backdrop"); });
  overlay.addEventListener("click", (event) => {
    if (event.target.closest("[data-modal-close]")) close("close");
  });
  document.addEventListener("keydown", onKey);
  activeModal = { close };
  if (onMount) onMount(panel, close);
  requestAnimationFrame(() => {
    const first = panel.querySelector("input:not([type=hidden]):not([type=checkbox]), select, textarea, .btn-primary, button");
    (first || panel).focus({ preventScroll: true });
  });
  return { el: panel, close };
}

export function closeModal() {
  if (activeModal) activeModal.close("replaced");
}

export function confirmDialog({ title, message, confirmLabel = "Confirm", cancelLabel = "Cancel", danger = true }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    openModal({
      title,
      size: "modal-sm",
      body: `<p class="small muted" style="line-height:1.65">${esc(message)}</p>`,
      footer: `<button type="button" class="btn btn-ghost" data-modal-close>${esc(cancelLabel)}</button>
        <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" data-confirm>${esc(confirmLabel)}</button>`,
      onMount(panel, close) {
        panel.querySelector("[data-confirm]").addEventListener("click", () => { finish(true); close("confirm"); });
        panel.addEventListener("click", (event) => {
          if (event.target.closest("[data-modal-close]")) finish(false);
        });
      },
      onClose() { finish(false); },
    });
  });
}

/* ------------------------------------------------------------------ drawer */

let activeDrawer = null;

export function openDrawer({ title, subtitle = "", body = "", footer = "", wide = false, onMount = null, onClose = null }) {
  closeDrawer();
  const id = `drawer-title-${++modalSeq}`;
  const root = document.getElementById("drawer-root");
  const returnFocus = document.activeElement;
  root.innerHTML = `<div class="drawer-overlay" data-drawer-overlay>
    <section class="drawer ${wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="${id}" tabindex="-1">
      <header class="drawer-head">
        <div style="min-width:0"><h2 class="drawer-title" id="${id}">${esc(title)}</h2>${subtitle ? `<div class="drawer-sub">${esc(subtitle)}</div>` : ""}</div>
        <button type="button" class="icon-btn" data-drawer-close aria-label="Close panel" style="margin-left:auto">${icon("x")}</button>
      </header>
      <div class="drawer-body">${body}</div>
      ${footer ? `<footer class="drawer-foot">${footer}</footer>` : ""}
    </section>
  </div>`;
  const overlay = root.querySelector("[data-drawer-overlay]");
  const panel = overlay.querySelector(".drawer");
  document.body.classList.add("drawer-open");
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey);
    document.body.classList.remove("drawer-open");
    root.innerHTML = "";
    activeDrawer = null;
    if (returnFocus && returnFocus.focus && document.contains(returnFocus)) returnFocus.focus();
    if (onClose) onClose();
  };
  const onKey = (event) => {
    if (event.key === "Escape") { event.preventDefault(); close(); }
    else trapFocus(panel, event);
  };
  overlay.addEventListener("mousedown", (event) => { if (event.target === overlay) close(); });
  overlay.addEventListener("click", (event) => { if (event.target.closest("[data-drawer-close]")) close(); });
  document.addEventListener("keydown", onKey);
  activeDrawer = { close, panel };
  if (onMount) onMount(panel, close);
  requestAnimationFrame(() => panel.focus({ preventScroll: true }));
  return { el: panel, close };
}

export function closeDrawer() {
  if (activeDrawer) activeDrawer.close();
}

/* ----------------------------------------------------------------- helpers */

export function on(root, eventName, selector, handler) {
  const listener = (event) => {
    const target = event.target.closest(selector);
    if (target && root.contains(target)) handler(event, target);
  };
  root.addEventListener(eventName, listener);
  return () => root.removeEventListener(eventName, listener);
}

export function fill(selector, value) {
  const el = document.querySelector(selector);
  if (el) el.textContent = value;
}

export function setButtonBusy(button, busy, label = "Working…") {
  if (!button) return;
  if (busy) {
    button.dataset.label = button.innerHTML;
    button.disabled = true;
    button.innerHTML = `<span class="spinner" style="width:12px;height:12px"></span>${esc(label)}`;
  } else {
    button.disabled = false;
    if (button.dataset.label) button.innerHTML = button.dataset.label;
  }
}

export function readForm(form) {
  const out = {};
  for (const [key, value] of new FormData(form).entries()) out[key] = value;
  return out;
}

export function copyText(text) {
  const write = navigator.clipboard?.writeText
    ? navigator.clipboard.writeText(text)
    : Promise.reject(new Error("Clipboard unavailable"));
  return write.then(() => toast("Copied to clipboard", "success")).catch(() => {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); toast("Copied to clipboard", "success"); }
    catch { toast("Unable to copy", "error"); }
    area.remove();
  });
}

/* ------------------------------------------------------------ filter sheet */

/**
 * Turn a filter bar into a bottom sheet on mobile. The bar keeps its search
 * field visible and opens the remaining controls from a Filters button.
 */
export function initFilterSheet(root, { toggleSelector = "[data-filter-open]" } = {}) {
  const filters = root.querySelector(".filters");
  const toggle = root.querySelector(toggleSelector);
  if (!filters || !toggle) return () => {};
  if (!filters.querySelector(".filter-sheet-head")) {
    const head = document.createElement("div");
    head.className = "filter-sheet-head";
    head.innerHTML = `<strong>Filters</strong><button class="btn btn-ghost btn-sm" type="button" data-filter-done>Done</button>`;
    filters.prepend(head);
  }
  let backdrop = root.querySelector(".filter-sheet-backdrop");
  if (!backdrop) {
    backdrop = document.createElement("div");
    backdrop.className = "filter-sheet-backdrop";
    root.appendChild(backdrop);
  }
  let open = false;
  let lastCount = -1;
  const setCount = () => {
    const count = root.querySelectorAll(".chip-filter").length;
    if (count === lastCount) return;
    lastCount = count;
    const badge = toggle.querySelector("[data-filter-count]");
    if (badge) {
      badge.textContent = String(count);
      badge.hidden = !count;
    }
    const label = toggle.querySelector("[data-filter-label]");
    if (label) label.textContent = count ? `Filters · ${count}` : "Filters";
  };
  const show = () => {
    open = true;
    filters.classList.add("sheet-open");
    backdrop.classList.add("show");
    document.body.classList.add("filters-open");
    toggle.setAttribute("aria-expanded", "true");
    setCount();
    const first = filters.querySelector("select, input, button");
    if (first) setTimeout(() => first.focus({ preventScroll: true }), 60);
  };
  const hide = () => {
    open = false;
    filters.classList.remove("sheet-open");
    backdrop.classList.remove("show");
    document.body.classList.remove("filters-open");
    toggle.setAttribute("aria-expanded", "false");
  };
  const onToggle = (event) => { event.preventDefault(); if (open) hide(); else show(); };
  const onDone = (event) => { if (event.target.closest("[data-filter-done]")) hide(); };
  const onBackdrop = () => hide();
  const onKey = (event) => { if (event.key === "Escape" && open) { event.preventDefault(); hide(); } };
  const onResize = () => { if (window.innerWidth > 640 && open) hide(); };
  toggle.addEventListener("click", onToggle);
  filters.addEventListener("click", onDone);
  backdrop.addEventListener("click", onBackdrop);
  document.addEventListener("keydown", onKey);
  window.addEventListener("resize", onResize);
  const observer = new MutationObserver(setCount);
  observer.observe(root.querySelector(".filter-chips") || root, { childList: true, subtree: true });
  setCount();
  return () => {
    toggle.removeEventListener("click", onToggle);
    filters.removeEventListener("click", onDone);
    backdrop.removeEventListener("click", onBackdrop);
    document.removeEventListener("keydown", onKey);
    window.removeEventListener("resize", onResize);
    observer.disconnect();
    hide();
  };
}

export function errorCard(message, { title = "Could not load this data", retry = true } = {}) {
  return `<div class="card"><div class="card-body">
    <div class="banner">${icon("alert")}
      <div class="banner-body">
        <div class="banner-title">${esc(title)}</div>
        <div class="banner-text">${esc(message || "The request failed. Check the backend and try again.")}</div>
      </div>
    </div>
    ${retry ? `<div class="row mt-16"><button class="btn btn-ghost" type="button" data-retry>${icon("refresh")}Retry</button></div>` : ""}
  </div></div>`;
}

export function loadingRow(label = "Loading…") {
  return `<div class="loading-inline"><span class="spinner" aria-hidden="true"></span>${esc(label)}</div>`;
}
