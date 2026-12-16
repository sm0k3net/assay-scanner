/* Network topology — layered Mermaid-style graph of project or scan assets. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, emptyState, errorCard, skeletonPage, toast, writeQuery,
} from "../ui.js";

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

function layout(nodes) {
  const layers = ["project","network","domain","dns","ip","asset","service"];
  const columns = layers.map(type=>nodes.filter(n=>n.type===type)).filter(c=>c.length);
  const other = nodes.filter(n=>!layers.includes(n.type));
  if (other.length) columns.push(other);
  const height = Math.max(380, 48 + Math.max(1,...columns.map(c=>c.length))*84);
  const positions = new Map();
  columns.forEach((column,i)=>column.forEach((node,j)=>{
    positions.set(node.id,{x:28+i*254,y:(height-column.length*84)/2+10+j*84});
  }));
  return {positions,height,width:56+NODE_W+254*(columns.length-1)};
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
    return `<g class="topo-edge" data-from="${esc(edge.source)}" data-to="${esc(edge.target)}">
      <title>${esc(edge.label)}</title><path d="${edgePath(source,target)}" fill="none" stroke="#b2c4d3" stroke-width="1.5"/>
    </g>`;
  }).join("");
  const nodeMarkup = nodes.map((node) => {
    const pos = positions.get(node.id);
    if (!pos) return "";
    const sev = severityOf(node);
    const style = nodeStyle(node.type, sev);
    const sub = node.sublabel || node.os || node.host || "";
    const meta = node.type === "service"
      ? `${node.port ? `${node.port}/` : ""}${node.service || ""}`
      : node.type === "asset" ? `${node.criticality || ""}${node.kev ? " · KEV" : ""}${node.eol ? " · EOL" : ""}`
      : node.type === "domain" ? (node.sublabel || "domain")
      : node.type === "dns" ? (node.sublabel || "DNS record")
      : node.type === "ip" ? (node.sublabel || "IP address") : "";
    return `<g class="topo-node" data-node="${esc(node.id)}" transform="translate(${pos.x},${pos.y})" tabindex="0" role="button" aria-label="${esc(node.type+" "+node.label)}">
      <title>${esc(node.label)}</title>
      <rect width="${NODE_W}" height="${NODE_H}" rx="10" fill="${style.fill}" stroke="${style.stroke}" stroke-width="1.2"/>
      <circle cx="14" cy="16" r="4" fill="${style.dot}"/>
      <text x="25" y="19" font-size="11.5" font-weight="700" fill="#0f172a">${esc(short(node.label, 23))}</text>
      <text x="12" y="36" font-size="9.5" fill="#64748b">${esc(short(sub, 30))}</text>
      <text x="12" y="51" font-size="9" fill="${style.stroke}" font-weight="600">${esc(short(meta, 32))}</text>
    </g>`;
  }).join("");
  return `<svg viewBox="0 0 ${width} ${height}" role="group" aria-label="Network topology" xmlns="http://www.w3.org/2000/svg">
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
        <a class="btn btn-ghost btn-sm" href="#/assets?project=${encodeURIComponent(projectId)}">${icon("server")}Assets</a>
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
      <div class="card-head"><div><h2 class="card-title">Asset graph</h2><p class="card-sub">Select a node to inspect its evidence and connections</p></div>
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
          <div class="row wrap mb-12" style="gap:8px">
            <input type="search" class="input" id="tp-search" aria-label="Find graph nodes" placeholder="Find host, service or network…">
            <select class="select" id="tp-type" aria-label="Node type"><option value="">All node types</option></select>
            <select class="select" id="tp-jump" aria-label="Inspect graph node"></select>
          </div>
          <details class="node-directory"><summary>Browse matching nodes <span id="node-count"></span></summary><div id="node-list"></div></details>
          <aside id="tp-card" hidden aria-live="polite"></aside>
          <div class="topo-viewport" id="tp-viewport" aria-label="Interactive asset graph. Drag to pan, scroll to zoom.">
            <div class="topo-stage" id="tp-stage">${graphSvg(payload)}</div>
          </div>
          <div class="topo-hint">Drag to pan · Ctrl / ⌘ + scroll or use + / − to zoom · Fit resets the view</div>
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
    scale = Math.max(0.001, Math.min((rect.width - pad * 2) / width,
                                   (rect.height - pad * 2) / height, 1.35));
    tx = Math.max(12, (rect.width - width * scale) / 2);
    ty = Math.max(12, (rect.height - height * scale) / 2);
    applyTransform();
  }

  function zoomAt(clientX, clientY, factor) {
    if (!viewport) return;
    const rect = viewport.getBoundingClientRect();
    const next = Math.max(0.001, Math.min(2.8, scale * factor));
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
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    zoomAt(event.clientX, event.clientY, event.deltaY < 0 ? 1.12 : 1 / 1.12);
  }, { passive: false });

  viewport?.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || event.target.closest(".topo-node")) return;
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

  if (graph) {
    const nodes=new Map(payload.nodes.map(n=>[n.id,n]));
    const elements=new Map([...graph.querySelectorAll(".topo-node")].map(el=>[el.dataset.node,el]));
    const card=outlet.querySelector("#tp-card"), search=outlet.querySelector("#tp-search"), jump=outlet.querySelector("#tp-jump");
    const directory=outlet.querySelector("#node-list"), type=outlet.querySelector("#tp-type");
    const degree=new Map();
    for(const edge of payload.edges) for(const key of [edge.source,edge.target]) degree.set(key,(degree.get(key)||0)+1);
    for(const key of [...new Set(payload.nodes.map(n=>n.type))].sort()) type.add(new Option(key,key));
    directory.onclick=e=>{const item=e.target.closest("[data-inspect]");if(item) inspect(item.dataset.inspect);};
    function inspect(id) {
      const node=nodes.get(id);
      const links=payload.edges.filter(e=>e.source===id || e.target===id);
      const neighbor=e=>e.source===id?e.target:e.source;
      const related=new Set(links.map(neighbor));
      for(const [key,el] of elements){
        el.classList.toggle("selected",key===id);
        el.classList.toggle("dim",!!node && key!==id && !related.has(key));
        el.setAttribute("aria-pressed",String(key===id));
      }
      graph.querySelectorAll(".topo-edge").forEach(el=>{
        const active=[el.dataset.from,el.dataset.to].includes(id);
        el.classList.toggle("selected",active);
        el.classList.toggle("dim",!!node && !active);
      });
      card.hidden=!node;
      jump.value=id || "";
      const locationParams = new URLSearchParams(params);
      if(node) locationParams.set("node",id); else locationParams.delete("node");
      history.replaceState(history.state,"","#/topology?"+locationParams);
      if(!node){fitGraph();return;}
      const asset=node.type==="asset"?node:node.type==="service"?nodes.get([...related].find(k=>nodes.get(k)?.type==="asset")):null;
      const aid=asset?.id.slice(6);
      const filters=new URLSearchParams({project:payload.scope.project_id,status:"all"});
      if(aid) filters.set("asset",aid);
      if(scanId) filters.set("scan",scanId);
      card.innerHTML=`<div class="row wrap" style="gap:10px"><span class="chip">${esc(node.type)}</span>
        <strong>${esc(node.label)}</strong><span class="muted">${esc([node.sublabel,node.source,node.exposure].filter(Boolean).join(" · "))}</span>
        <div class="spacer"></div>
        ${aid?`<a class="btn btn-subtle btn-sm" href="#/assets/${encodeURIComponent(aid)}">Open asset</a>`:""}
        ${aid||node.type==="project"?`<a class="btn btn-subtle btn-sm" href="#/findings?${esc(filters.toString())}">${aid?"Asset":"Project"} findings</a>`:""}
        <button class="btn btn-ghost btn-sm" data-close>Close</button></div>
        <p>${links.length} connections ${asset?` · Asset findings · ${Object.entries(asset.severity || {}).map(([k,v])=>esc(v+" "+k)).join(" · ")} · ${Number(asset.kev||0)} KEV · ${Number(asset.eol||0)} EOL`:""}</p>
        <div class="row wrap tp-links">${links.map(e=>`<button class="btn btn-ghost btn-sm" data-next="${esc(neighbor(e))}">${e.source===id?"→":"←"} ${esc(e.label)} · ${esc(nodes.get(neighbor(e))?.label)}</button>`).join("")}</div>`;
      const pos=elements.get(id).transform.baseVal.getItem(0).matrix;
      scale=Math.max(1,scale);
      tx=viewport.clientWidth/2-(pos.e+NODE_W/2)*scale;
      ty=viewport.clientHeight/2-(pos.f+NODE_H/2)*scale;
      applyTransform();
    }
    card.onclick=e=>{
      if(e.target.hasAttribute("data-close")) inspect(null);
      if(e.target.dataset.next) inspect(e.target.dataset.next);
    };
    search.oninput=()=>{
      const q=search.value.trim().toLowerCase();
      const matches=payload.nodes.filter(n=>(!type.value || n.type===type.value) && [n.label,n.type,n.sublabel,n.host,n.ip,n.port].join(" ").toLowerCase().includes(q));
      outlet.querySelector("#node-count").textContent="· "+matches.length;
      directory.innerHTML=matches.map(n=>`<button data-inspect="${esc(n.id)}"><span>${esc(n.type)}</span><b>${esc(n.label)}</b><span>${degree.get(n.id)||0} links</span></button>`).join("") || "<p>No matching nodes</p>";
      jump.innerHTML=`<option value="">${matches.length} matching nodes</option>`+matches.map(n=>`<option value="${esc(n.id)}">${esc(n.type+" · "+n.label+" "+(n.host||""))}</option>`).join("");
    };
    type.onchange=search.oninput;
    search.oninput();
    search.onkeydown=e=>{if(e.key==="Enter" && jump.options[1]) inspect(jump.options[1].value);};
    jump.onchange=()=>inspect(jump.value);
    for(const [id,el] of elements){
      el.onclick=()=>{if(!suppressClick) inspect(id);};
      el.onkeydown=e=>{if(["Enter"," "].includes(e.key)){e.preventDefault();inspect(id);}};
    }
    outlet.addEventListener("keydown",e=>{if(e.key==="Escape") inspect(null);},{signal:ctx.signal});
    requestAnimationFrame(()=>{fitGraph();if(nodes.has(params.get("node"))) inspect(params.get("node"));});
  }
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
