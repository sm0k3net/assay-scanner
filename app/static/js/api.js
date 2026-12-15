/* Assay API client — fetch wrapper with timeout, error normalization, offline events. */

const BASE = "/api";
const DEFAULT_TIMEOUT = 15000;

export class ApiError extends Error {
  constructor(message, { status = 0, detail = "", url = "" } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.url = url;
    this.offline = status === 0;
  }
}

function normaliseDetail(data, fallback) {
  if (!data) return fallback;
  const detail = data.detail ?? data.message ?? data.error;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((item) => item?.msg || item?.message || String(item)).join("; ") || fallback;
  }
  if (detail && typeof detail === "object") return JSON.stringify(detail);
  return fallback;
}

function emitStatus(online, error = null) {
  window.dispatchEvent(new CustomEvent("aegis:api-status", { detail: { online, error } }));
}

/**
 * request('/scans?limit=10', { method:'POST', body:{}, timeout: 8000, signal })
 */
export async function request(path, { method = "GET", body, timeout = DEFAULT_TIMEOUT, signal } = {}) {
  const url = `${BASE}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new DOMException("Request timed out", "TimeoutError")), timeout);
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener("abort", () => controller.abort(), { once: true });
  }
  const init = {
    method,
    signal: controller.signal,
    headers: { Accept: "application/json" },
    cache: "no-store",
  };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(url, init);
  } catch (error) {
    clearTimeout(timer);
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
    const timedOut = error?.name === "AbortError" || error?.name === "TimeoutError";
    const message = timedOut ? "Request timed out. The Assay API is not responding." : "Network error — cannot reach the Assay API.";
    const apiError = new ApiError(message, { status: 0, detail: message, url });
    emitStatus(false, apiError);
    throw apiError;
  }
  clearTimeout(timer);
  if (response.status === 401) window.location.reload();
  emitStatus(true);

  let data = null;
  const text = await response.text().catch(() => "");
  if (text) {
    try { data = JSON.parse(text); } catch { data = text; }
  }
  if (!response.ok) {
    const message = normaliseDetail(data, `${response.status} ${response.statusText || "Request failed"}`);
    throw new ApiError(message, { status: response.status, detail: message, url });
  }
  return data;
}

export function query(params = {}) {
  const usp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) continue;
    if (Array.isArray(value)) {
      if (!value.length) continue;
      usp.set(key, value.join(","));
      continue;
    }
    usp.set(key, String(value));
  }
  const qs = usp.toString();
  return qs ? `?${qs}` : "";
}

const enc = encodeURIComponent;

export const api = {
  request,

  health: (opts) => request("/health", opts),

  system: (opts) => request("/system/status", opts),

  dashboard: (params = {}, opts) => request(`/dashboard${query(params)}`, opts),

  projects: (params = {}, opts) => {
    if (typeof params === "string") params = { q: params };
    return request(`/projects${query(params)}`, opts);
  },
  project: (id, opts) => request(`/projects/${enc(id)}`, opts),
  createProject: (payload) => request("/projects", { method: "POST", body: payload }),
  updateProject: (id, payload) => request(`/projects/${enc(id)}`, { method: "PATCH", body: payload }),
  deleteProject: (id) => request(`/projects/${enc(id)}`, { method: "DELETE" }),

  targets: (projectId, opts) => request(`/projects/${enc(projectId)}/targets`, opts),
  addTargets: (projectId, payload) => request(`/projects/${enc(projectId)}/targets`, { method: "POST", body: payload }),
  deleteTarget: (targetId) => request(`/targets/${enc(targetId)}`, { method: "DELETE" }),
  validateTargets: (projectId, values, opts) =>
    request(`/projects/${enc(projectId)}/targets/validate`, { method: "POST", body: { values }, ...(opts || {}) }),

  scans: (params = {}, opts) => request(`/scans${query(params)}`, opts),
  scan: (id, opts) => request(`/scans/${enc(id)}`, opts),
  createScan: (payload) => request("/scans", { method: "POST", body: payload }),
  cancelScan: (id) => request(`/scans/${enc(id)}/cancel`, { method: "POST", body: {} }),
  deleteScan: (id) => request(`/scans/${enc(id)}`, { method: "DELETE" }),
  scanSteps: (id, opts) => request(`/scans/${enc(id)}/steps`, opts),
  scanProgress: (id, opts) => request(`/scans/${enc(id)}/progress`, opts),
  scanFindings: (id, params = {}, opts) => request(`/scans/${enc(id)}/findings${query(params)}`, opts),
  scanLog: (id, stepId, opts) => request(`/scans/${enc(id)}/log/${enc(stepId)}`, opts),
  scanReports: (id, opts) => request(`/scans/${enc(id)}/reports`, opts),
  scanDiscovered: (id, opts) => request(`/scans/${enc(id)}/discovered`, opts),
  createReport: (id, format) => request(`/scans/${enc(id)}/reports`, { method: "POST", body: { format } }),

  topologyProject: (projectId, opts) => request(`/projects/${enc(projectId)}/topology`, { timeout: 45000, ...opts }),
  topologyScan: (scanId, opts) => request(`/scans/${enc(scanId)}/topology`, { timeout: 45000, ...opts }),

  findings: (params = {}, opts) => request(`/findings${query(params)}`, opts),
  findingsExportUrl: (params = {}) => `${BASE}/findings/export${query(params)}`,
  updateFinding: (id, payload) => request(`/findings/${enc(id)}`, { method: "PATCH", body: payload }),

  reports: (params = {}, opts) => request(`/reports${query(params)}`, opts),
  report: (id, opts) => request(`/reports/${enc(id)}`, opts),
  deleteReport: (id) => request(`/reports/${enc(id)}`, { method: "DELETE" }),

  audit: (limit = 50, opts) => request(`/audit${query({ limit })}`, opts),

  /* ---------------------------------------------------------------- v3 -- */

  status: (opts) => request("/status", opts),
  openapi: (opts) => request("/openapi.json", opts),
  intelRefresh: () => request("/intel/refresh", { method: "POST", body: {} }),

  assets: (params = {}, opts) => request(`/assets${query(params)}`, opts),
  asset: (id, opts) => request(`/assets/${enc(id)}`, opts),
  updateAsset: (id, payload) => request(`/assets/${enc(id)}`, { method: "PATCH", body: payload }),
  scanAssets: (id, opts) => request(`/scans/${enc(id)}/assets`, opts),
  scanDelta: (id, opts) => request(`/scans/${enc(id)}/delta`, opts),
  scanEnrich: (id) => request(`/scans/${enc(id)}/enrich`, { method: "POST", body: {} }),

  credentials: (projectId, opts) => request(`/projects/${enc(projectId)}/credentials`, opts),
  createCredential: (projectId, payload) =>
    request(`/projects/${enc(projectId)}/credentials`, { method: "POST", body: payload }),
  updateCredential: (id, payload) =>
    request(`/credentials/${enc(id)}`, { method: "PATCH", body: payload }),
  deleteCredential: (id) => request(`/credentials/${enc(id)}`, { method: "DELETE" }),

  schedules: (params = {}, opts) => request(`/schedules${query(params)}`, opts),
  schedule: (id, opts) => request(`/schedules/${enc(id)}`, opts),
  createSchedule: (payload) => request("/schedules", { method: "POST", body: payload }),
  updateSchedule: (id, payload) => request(`/schedules/${enc(id)}`, { method: "PATCH", body: payload }),
  deleteSchedule: (id) => request(`/schedules/${enc(id)}`, { method: "DELETE" }),
  runSchedule: (id) => request(`/schedules/${enc(id)}/run`, { method: "POST", body: {} }),

  settings: (payload) => request("/settings", { method: "PATCH", body: payload }),
};

export function reportDownloadUrl(report) {
  if (report?.url) return report.url;
  if (report?.id) return `${BASE}/reports/${enc(report.id)}/download`;
  return "#";
}
