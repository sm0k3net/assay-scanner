import { request } from "../api.js";
import { esc, icon, copyText, errorCard, skeletonPage } from "../ui.js";

function example(tool) {
  const args = Object.fromEntries((tool.inputSchema.required || []).map(key =>
    [key, key === "target_ids" ? ["<target_id>"] : `<${key}>`]));
  return JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: tool.name, arguments: args } }, null, 2);
}

export async function mcpView(ctx) {
  const { outlet, signal } = ctx;
  ctx.setTitle("MCP reference");
  ctx.setCrumb([{ label: "MCP reference" }]);
  outlet.innerHTML = skeletonPage({ kpis: 0, cards: 2, rows: 5 });
  let data;
  try {
    data = await request("/mcp/reference", { signal });
  } catch (err) {
    if (!signal.aborted) {
      outlet.innerHTML = errorCard(err.message, { title: "Cannot load the tool catalogue" });
      outlet.querySelector("[data-retry]")?.addEventListener("click", () => ctx.reload());
    }
    return;
  }
  if (signal.aborted) return;
  const url = location.origin + "/mcp";
  const tools = data.tools;
  outlet.innerHTML = `<header class="page-head">
    <div><h1 class="page-title">MCP reference</h1>
    <p class="page-sub">Model Context Protocol · JSON-RPC 2.0 over HTTP · ${esc(data.protocol)}</p></div>
    <a class="btn btn-ghost" href="#/api">REST API ${icon("arrowRight")}</a></header>
    <section class="card review-panel mb-16">
      <div class="reference-head"><div><span class="chip">POST</span> <code>${esc(url)}</code></div>
        <button class="btn btn-primary btn-sm" id="copy-mcp">${icon("copy")}Copy endpoint</button></div>
      <p>Send a dedicated key in <code>Authorization: Bearer &lt;key&gt;</code> or <code>X-API-Key</code>.
      Start with <code>initialize</code>, then <code>notifications/initialized</code> and <code>tools/list</code>.</p>
      <div class="reference-grid">
        <div><b>Read access</b><p>ASSAY_MCP_READ_KEY · ${data.read_configured ? "Configured" : "Not configured"}</p>Reads span all projects. Keep the instance key out of agent clients.</div>
        <div><b>Proposal access</b><p>ASSAY_MCP_WRITE_KEY · ${data.write_enabled ? "Configured" : "Disabled"}</p>Only an operator can approve a pending request. <a href="#/scans?status=pending_approval">Review requests</a></div>
      </div>
      <p class="muted">${esc(data.notice)} Successful results contain JSON in <code>content[0].text</code>. Check <code>isError</code> first.</p>
    </section>
    <div class="reference-head mb-16"><input class="input" type="search" id="mcp-search" aria-label="Search MCP tools" placeholder="Search tools or parameters">
      <span role="status" class="muted" id="mcp-count"></span></div>
    <section class="card mcp-list">${tools.map((tool, i) => {
      const schema = tool.inputSchema;
      const params = Object.entries(schema.properties).map(([key, spec]) =>
        `<li><code>${esc(key)}</code> · ${esc(spec.type)} · ${schema.required?.includes(key) ? "required" : "optional"}${spec.default !== undefined ? " · default " + esc(spec.default) : ""}</li>`).join("");
      return `<details><summary><span class="chip">${tool.name === "create_scan" ? "Proposal" : "Read"}</span>
        <code>${esc(tool.name)}</code><span class="muted">${esc(tool.description)}</span></summary>
        <div class="mcp-example"><div><b>Arguments</b>${params ? `<ul>${params}</ul>` : "<p>None</p>"}
        <button class="btn btn-ghost btn-sm" data-example="${i}">${icon("copy")}Copy JSON</button></div>
        <pre>${esc(example(tool))}</pre></div></details>`;
    }).join("")}</section>`;
  outlet.querySelector("#copy-mcp").onclick = () => copyText(url);
  outlet.querySelectorAll("[data-example]").forEach(btn => {
    btn.onclick = () => copyText(example(tools[Number(btn.dataset.example)]));
  });
  const search = outlet.querySelector("#mcp-search");
  function filter() {
    const q = search.value.trim().toLowerCase();
    let count = 0;
    outlet.querySelectorAll(".mcp-list details").forEach((row, i) => {
      const tool = tools[i];
      row.hidden = ![tool.name, tool.description, ...Object.keys(tool.inputSchema.properties)]
        .join(" ").toLowerCase().includes(q);
      if (!row.hidden) count++;
    });
    outlet.querySelector("#mcp-count").textContent = count ? `${count} of ${tools.length} tools` : "No matching tools";
  }
  search.oninput = filter;
  filter();
}
