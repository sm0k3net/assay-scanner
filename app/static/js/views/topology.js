/* Network topology — layered Mermaid-style graph of project or scan assets. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, emptyState, errorCard, skeletonPage, toast, writeQuery,
} from "../ui.js";

const COLUMN = { project: 0, network: 1, domain: 1, dns: 1, ip: 2, asset: 2, service: 3 };
const COL_X = [30, 210, 420, 700];
const NODE_W = 170;
const NODE_H = 62;

function short(text, n = 26) {
  const value = String(text || "");
  return value.length > n ? `${value.slice(0, n - 1)}…` : value;
}

function severityOf(node) {
  const sev = node.severity || {};
  for (const key of ["critical", "high", "medium", "low", "info"]) {
    if (Number(sev[key] || 0) > 0) return key;
  }
  return "";
}

function nodeStyle(type, severity) {
  if (type === "service") return { fill: "#f0fdfa", stroke: "#0d9488", dot: "#0d9488" };
  if (type === "project") return { fill: "#eff6ff", stroke: "#2563eb", dot: "#2563eb" };
  if (type === "network") return { fill: "#f8fafc", stroke: "#cbd5e1", dot: "#94a3b8" };
  if (type === "domain") return { fill: "#ecfeff", stroke: "#0891b2", dot: "#0891b2" };
  if (type === "dns") return { fill: "#f0fdfa", stroke: "#0d9488", dot: "#0d9488" };
  if (type === "ip") return { fill: "#f8fafc", stroke: "#64748b", dot: "#64748b" };
  const colors = {
    critical: ["#fef2f2", "#dc2626"], high: ["#fff7ed", "#ea580c"],
    medium: ["#fffbeb", "#d97706"], low: ["#f0f9ff", "#0284c7"],
    info: ["#f8fafc", "#64748b"],
  };
  const [fill, stroke] = colors[severity] || ["#eff6ff", "#2563eb"];
  return { fill, stroke, dot: stroke };
}

function layout(nodes, edges) {
  const domains = nodes.filter((node) => ["domain", "dns"].includes(node.type));
  if (domains.length > 6) {
    // Public estates can have many subdomains; fan them into a compact grid
    // instead of one unreadable vertical column.
    const positions = new Map();
    const perColumn = 4;
    const gapX = 205;
    const gapY = 82;
    const startX = 150;
    const startY = 42;
    domains.forEach((node, index) => {
      positions.set(node.id, {
        x: startX + Math.floor(index / perColumn) * gapX,
        y: startY + (index % perColumn) * gapY,
        node,
      });
    });
    const others = nodes.filter((node) => !domains.includes(node));
    const otherX = startX + Math.max(1, Math.ceil(domains.length / perColumn)) * gapX + 40;
    const project = others.find((node) => node.type === "project");
    if (project) positions.set(project.id, { x: 24, y: 180, node: project });
    let row = 0;
    others.filter((node) => node.type !== "project").forEach((node) => {
      const x = node.type === "service" ? otherX + 200 : otherX;
      positions.set(node.id, { x, y: 50 + row * 78, node });
      row += 1;
    });
    const height = Math.max(520, 90 + Math.max(4, row) * 78);
    return { positions, height, width: otherX + 430 };
  }
  const byColumn = { 0: [], 1: [], 2: [], 3: [] };
  nodes.forEach((node) => { (byColumn[COLUMN[node.type] ?? 2] || byColumn[2]).push(node); });
  const positions = new Map();
  let maxRows = 1;
  Object.values(byColumn).forEach((list) => { maxRows = Math.max(maxRows, list.length); });
  const gap = 90;
  const height = Math.max(420, 110 + maxRows * gap);
  Object.entries(byColumn).forEach(([col, list]) => {
    const x = COL_X[Number(col)] ?? 420;
    const total = list.length;
    const startY = 55 + ((maxRows - total) * gap) / 2;
    list.forEach((node, index) => {
      positions.set(node.id, { x, y: startY + index * gap, node });
    });
  });
  return { positions, height, width: 1020 };
}

function edgePath(a, b) {
  const x1 = a.x + NODE_W;
  const y1 = a.y + NODE_H / 2;
  const x2 = b.x;
  const y2 = b.y + NODE_H / 2;
  const mid = Math.max(40, (x2 - x1) * 0.52);
  return `M ${x1} ${y1} C ${x1 + mid} ${y1}, ${x2 - mid} ${y2}, ${x2} ${y2}`;
}

function graphSvg(payload) {
  const nodes = payload.nodes || [];
  const edges = payload.edges || [];
  const { positions, height, width } = layout(nodes, edges);
  const edgeMarkup = edges.map((edge) => {
    const source = positions.get(edge.source);
    const target = positions.get(edge.target);
    if (!source || !target) return "";
    const mx = (source.x + NODE_W + target.x) / 2;
    const my = (source.y + target.y + NODE_H) / 2;
    return `<g class="topo-edge">
      <path d="${edgePath(source, target)}" fill="none" stroke="#cbd5e1" stroke-width="1.4"/>
      <rect x="${mx - 20}" y="${my - 9}" width="40" height="17" rx="5" fill="#ffffff" stroke="#e5e9f0"/>
      <text x="${mx}" y="${my + 3}" text-anchor="middle" font-size="9" fill="#64748b" font-family="ui-monospace, Menlo, monospace">${esc(short(edge.label || "", 10))}</text>
    </g>`;
  }).join("");
  const nodeMarkup = nodes.map((node) => {
    const pos = positions.get(node.id);
    if (!pos) return "";
    const sev = severityOf(node);
    const style = nodeStyle(node.type, sev);
    const assetId = node.type === "asset" ? String(node.id || "").replace(/^asset:/, "") : "";
    const href = assetId ? `#/assets/${encodeURIComponent(assetId)}` : "";
    const sub = node.sublabel || node.os || node.host || "";
    const meta = node.type === "service"
      ? `${node.port ? `${node.port}/` : ""}${node.service || ""}`
      : node.type === "asset" ? `${node.criticality || ""}${node.kev ? " · KEV" : ""}${node.eol ? " · EOL" : ""}`
      : node.type === "domain" ? (node.sublabel || "domain")
      : node.type === "dns" ? (node.sublabel || "DNS record")
      : node.type === "ip" ? (node.sublabel || "IP address") : "";
    return `<g class="topo-node" data-node="${esc(node.id)}" transform="translate(${pos.x},${pos.y})" ${href ? `data-href="${esc(href)}" tabindex="0" role="link"` : ""}>
      <rect width="${NODE_W}" height="${NODE_H}" rx="10" fill="${style.fill}" stroke="${style.stroke}" stroke-width="1.2"/>
      <circle cx="14" cy="16" r="4" fill="${style.dot}"/>
      <text x="25" y="19" font-size="11.5" font-weight="700" fill="#0f172a">${esc(short(node.label, 23))}</text>
      <text x="12" y="36" font-size="9.5" fill="#64748b">${esc(short(sub, 30))}</text>
      <text x="12" y="51" font-size="9" fill="${style.stroke}" font-weight="600">${esc(short(meta, 32))}</text>
    </g>`;
  }).join("");
  return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Network topology" xmlns="http://www.w3.org/2000/svg">
    <g>${edgeMarkup}</g><g>${nodeMarkup}</g>
  </svg>`;
}

export async function topologyView(ctx) {
  const { outlet } = ctx;
  const params = ctx.query;
  let projectId = params.get("project") || "";
  let scanId = params.get("scan") || "";
  ctx.setTitle("Topology");
  ctx.setCrumb([{ label: "Topology" }]);

  outlet.innerHTML = `<div class="page-head"><div><div class="page-kicker">${icon("network")}Attack surface</div><h1 class="page-title">Network topology</h1><p class="page-sub">Automated asset and service map for a project or a single scan.</p></div></div>${skeletonPage({ kpis: 0, cards: 1, rows: 1 })}`;

  let projects = [];
  let scans = [];
  let payload = null;
  let error = null;
  try {
    const [projectData, scanData] = await Promise.all([
      store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000),
      api.scans({ limit: 100 }, { signal: ctx.signal }).catch(() => ({ items: [] })),
    ]);
    projects = projectData?.items || [];
    scans = scanData?.items || [];
    if (!projectId && projects[0]) projectId = projects[0].id;
    if (scanId) {
      const scan = scans.find((s) => s.id === scanId);
      if (scan) projectId = scan.project_id;
      payload = await api.topologyScan(scanId, { signal: ctx.signal });
    } else if (projectId) {
      payload = await api.topologyProject(projectId, { signal: ctx.signal });
    }
  } catch (err) {
    if (err?.name === "AbortError") return;
    error = err;
  }
  if (ctx.signal.aborted) return;
  if (error && !payload) {
    outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Network topology</h1></div></div>${errorCard(error.message || "Topology unavailable", { title: "Could not build topology" })}
      <p class="hint mt-12">Topology is generated after a scan populates asset inventory.</p>`;
    return;
  }
  const projectScans = scans.filter((s) => s.project_id === projectId);
  const stats = payload?.stats || {};
  const domainCount = (payload?.nodes || []).filter((node) => node.type === "domain").length;
  const dnsCount = (payload?.nodes || []).filter((node) => node.type === "dns").length;
  const mermaid = payload?.mermaid || "";
  outlet.innerHTML = `
    <div class="page-head">
      <div><div class="page-kicker">${icon("network")}Attack surface</div>
        <h1 class="page-title">Network topology</h1>
        <p class="page-sub">Automated asset and service map. Generated from the asset inventory and scan findings.</p></div>
      <div class="row" style="gap:8px">
        <a class="btn btn-ghost btn-sm" href="#/assets">${icon("server")}Assets</a>
        <a class="btn btn-primary btn-sm" href="#/scans/new">${icon("play")}New scan</a>
      </div>
    </div>
    <section class="card">
      <div class="card-body">
        <div class="topo-toolbar">
          <div class="field" style="min-width:220px;margin:0"><label for="tp-project">Project</label>
            <select class="select" id="tp-project">${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === projectId ? "selected" : ""}>${esc(p.name)}</option>`).join("") || `<option value="">No projects</option>`}</select></div>
          <div class="field" style="min-width:220px;margin:0"><label for="tp-scan">Scope</label>
            <select class="select" id="tp-scan">
              <option value="">Whole project</option>
              ${projectScans.map((s) => `<option value="${esc(s.id)}" ${s.id === scanId ? "selected" : ""}>${esc(s.name)} (${esc(s.status)})</option>`).join("")}
            </select></div>
          <div class="topo-stat" style="margin-left:auto"><b>${fmtNumber(domainCount)}</b>domains</div>
          <div class="topo-stat"><b>${fmtNumber(dnsCount)}</b>DNS records</div>
          <div class="topo-stat"><b>${fmtNumber(stats.assets || 0)}</b>assets</div>
          <div class="topo-stat"><b>${fmtNumber(stats.services || 0)}</b>services</div>
          <div class="topo-stat"><b>${fmtNumber(stats.findings || 0)}</b>findings</div>
        </div>
      </div>
    </section>
    <section class="card mt-16">
      <div class="card-head"><div><h2 class="card-title">Asset graph</h2><p class="card-sub">Project or scan scope; click an asset to open its inventory record</p></div>
        <div class="row" style="gap:6px">
          <button class="btn btn-ghost btn-sm" type="button" id="tp-zoom-out" aria-label="Zoom out">−</button>
          <button class="btn btn-ghost btn-sm" type="button" id="tp-fit">Fit</button>
          <button class="btn btn-ghost btn-sm" type="button" id="tp-zoom-in" aria-label="Zoom in">+</button>
        </div></div>
      <div class="card-body">
        ${payload && (payload.nodes || []).length ? `
          <div class="topo-legend mb-12">
            <span><i style="background:#2563eb"></i>Project</span><span><i style="background:#94a3b8"></i>Network</span>
            <span><i style="background:#0891b2"></i>Domain</span><span><i style="background:#0d9488"></i>DNS / service</span>
            <span><i style="background:#64748b"></i>IP</span><span><i style="background:#dc2626"></i>Critical</span>
            <span><i style="background:#ea580c"></i>High</span>
          </div>
          <div class="topo-viewport" id="tp-viewport" aria-label="Interactive asset graph. Drag to pan, scroll to zoom.">
            <div class="topo-stage" id="tp-stage">${graphSvg(payload)}</div>
          </div>
          <div class="topo-hint">Drag to pan · Scroll or use + / − to zoom · Fit resets the view</div>
          ${(() => {
            const rows = (payload.nodes || []).filter((node) => ["domain", "dns"].includes(node.type));
            if (!rows.length) return "";
            return `<div class="topo-domain-list"><div class="topo-domain-head"><span class="detail-label">DNS &amp; discovered names</span><span class="hint">${rows.length} records · not all are in scan scope</span></div>
              <div class="topo-domain-grid">${rows.slice(0, 40).map((node) => `<div class="topo-domain-row"><span class="topo-domain-type">${esc(node.type === "dns" ? "DNS" : "DOMAIN")}</span><span class="mono">${esc(node.label)}</span><span class="muted">${esc(node.sublabel || "")}</span></div>`).join("")}</div></div>`;
          })()}
          <div class="row-between mt-12" style="gap:10px;flex-wrap:wrap">
            <span class="hint">${fmtNumber((payload.nodes || []).length)} nodes · ${fmtNumber((payload.edges || []).length)} edges · generated ${esc(payload.generated_at || "")}</span>
            <div class="row" style="gap:6px"><button class="btn btn-ghost btn-sm" type="button" id="tp-copy">${icon("copy")}Copy Mermaid</button>
              <button class="btn btn-ghost btn-sm" type="button" id="tp-download">${icon("download")}Download .mmd</button></div>
          </div>` : `<div class="topo-empty">${emptyState({ title: "No assets in this scope yet", text: "Run a scan with nmap or credentialed SSH inventory to generate the topology.", iconName: "network", actions: `<a class="btn btn-primary btn-sm" href="#/scans/new?project=${esc(projectId)}">${icon("play")}Run a scan</a>` })}</div>`}
      </div>
    </section>`;

  const projectSelect = outlet.querySelector("#tp-project");
  const scanSelect = outlet.querySelector("#tp-scan");
  const navigate = () => {
    const q = new URLSearchParams();
    if (projectSelect.value) q.set("project", projectSelect.value);
    if (scanSelect.value) q.set("scan", scanSelect.value);
    routerNavigate(`/topology?${q.toString()}`);
  };
  projectSelect?.addEventListener("change", () => {
    scanSelect.value = "";
    routerNavigate(`/topology?project=${encodeURIComponent(projectSelect.value)}`);
  });
  scanSelect?.addEventListener("change", navigate);

  const viewport = outlet.querySelector("#tp-viewport");
  const stage = outlet.querySelector("#tp-stage");
  const graph = stage?.querySelector("svg");
  let scale = 1;
  let tx = 0;
  let ty = 0;
  let dragging = false;
  let moved = false;
  let suppressClick = false;
  let startX = 0;
  let startY = 0;
  let originX = 0;
  let originY = 0;

  function applyTransform() {
    if (stage) stage.style.transform = `translate(${tx}px, ${ty}px) scale(${scale})`;
  }

  function fitGraph() {
    if (!viewport || !stage || !graph) return;
    const rect = viewport.getBoundingClientRect();
    const box = graph.viewBox.baseVal;
    const width = box?.width || 1020;
    const height = box?.height || 520;
    // The SVG must use its natural viewBox width; CSS otherwise forces 1020px
    // and compresses wide DNS graphs into an unreadable thumbnail.
    graph.style.width = `${width}px`;
    graph.style.height = "auto";
    const pad = 26;
    scale = Math.max(0.5, Math.min((rect.width - pad * 2) / width,
                                   (rect.height - pad * 2) / height, 1.35));
    tx = Math.max(12, (rect.width - width * scale) / 2);
    ty = Math.max(12, (rect.height - height * scale) / 2);
    applyTransform();
  }

  function zoomAt(clientX, clientY, factor) {
    if (!viewport) return;
    const rect = viewport.getBoundingClientRect();
    const next = Math.max(0.35, Math.min(2.8, scale * factor));
    if (next === scale) return;
    const px = (clientX - rect.left - tx) / scale;
    const py = (clientY - rect.top - ty) / scale;
    scale = next;
    tx = clientX - rect.left - px * scale;
    ty = clientY - rect.top - py * scale;
    applyTransform();
  }

  outlet.querySelector("#tp-zoom-in")?.addEventListener("click", () => {
    const rect = viewport.getBoundingClientRect();
    zoomAt(rect.left + rect.width / 2, rect.top + rect.height / 2, 1.2);
  });
  outlet.querySelector("#tp-zoom-out")?.addEventListener("click", () => {
    const rect = viewport.getBoundingClientRect();
    zoomAt(rect.left + rect.width / 2, rect.top + rect.height / 2, 1 / 1.2);
  });
  outlet.querySelector("#tp-fit")?.addEventListener("click", fitGraph);

  viewport?.addEventListener("wheel", (event) => {
    event.preventDefault();
    zoomAt(event.clientX, event.clientY, event.deltaY < 0 ? 1.12 : 1 / 1.12);
  }, { passive: false });

  viewport?.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    dragging = true;
    moved = false;
    startX = event.clientX;
    startY = event.clientY;
    originX = tx;
    originY = ty;
    viewport.classList.add("is-panning");
    viewport.setPointerCapture(event.pointerId);
  });
  viewport?.addEventListener("pointermove", (event) => {
    if (!dragging) return;
    const dx = event.clientX - startX;
    const dy = event.clientY - startY;
    if (Math.abs(dx) + Math.abs(dy) > 5) moved = true;
    tx = originX + dx;
    ty = originY + dy;
    applyTransform();
  });
  function endPan() {
    if (!dragging) return;
    dragging = false;
    suppressClick = moved;
    viewport.classList.remove("is-panning");
    setTimeout(() => { suppressClick = false; }, 80);
  }
  viewport?.addEventListener("pointerup", endPan);
  viewport?.addEventListener("pointercancel", endPan);
  viewport?.addEventListener("click", (event) => {
    if (suppressClick) { event.preventDefault(); event.stopPropagation(); }
  }, true);

  outlet.querySelectorAll(".topo-node[data-href]").forEach((node) => {
    const go = () => { if (!suppressClick) routerNavigate(node.dataset.href.replace(/^#/, "")); };
    node.addEventListener("click", go);
    node.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); go(); } });
  });

  requestAnimationFrame(fitGraph);
  outlet.querySelector("#tp-copy")?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(mermaid); toast("Mermaid copied", "success", { timeout: 1800 }); }
    catch { toast("Clipboard unavailable", "error"); }
  });
  outlet.querySelector("#tp-download")?.addEventListener("click", () => {
    const blob = new Blob([mermaid], { type: "text/plain" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `aegis-topology-${scanId || projectId}.mmd`;
    link.click();
    URL.revokeObjectURL(link.href);
  });
}

/* Router import is injected as a callback to avoid a circular module import. */
let routerNavigate = (path) => { window.location.hash = `#${path}`; };
export function setTopologyRouter(fn) { routerNavigate = fn; }
