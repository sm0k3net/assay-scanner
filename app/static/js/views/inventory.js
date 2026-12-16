import { request } from "../api.js";
import { esc } from "../ui.js";

export function monitorInventory(el, project, signal) {
  const refresh = async () => {
    try {
      const {counts, items} = await request("/projects/" + encodeURIComponent(project) + "/inventory", {signal});
      if (signal.aborted) return;
      const alert = items.filter(i => i.state !== "recent");
      el.innerHTML = `<details class="card mb-16" style="padding:14px" ${el.querySelector("details")?.open ? "open" : ""}>
        <summary>Project software inventory · ${counts.recent} recent · ${counts.stale} stale · ${counts.missing} missing</summary>
        <p class="muted">Refreshes every minute. Records seven days or older are stale. Partial lists count as observations.</p>
        ${alert.map(i => `<div><a href="#/assets/${encodeURIComponent(i.id)}">${esc(i.host)}</a> · ${i.age_days == null ? "No package observation" : i.age_days+" days old"}</div>`).join("")}
      </details>`;
    } catch { if (!signal.aborted) el.textContent = "Inventory freshness unavailable"; }
  };
  el.replaceChildren();
  if (!project || signal.aborted) return;
  refresh();
  const timer = setInterval(() => { if (!document.hidden) refresh(); }, 60000);
  signal.addEventListener("abort", () => clearInterval(timer), {once:true});
}

export function mountInventory(el, asset, signal) {
  const path = "/assets/" + encodeURIComponent(asset.id) + "/inventory";
  const size = 25;
  let offset = 0, sequence = 0;
  el.innerHTML = `<div class="card mb-16" style="padding:18px">
    <h2 class="card-title">Software &amp; configuration</h2>
    <p class="card-sub">Review installed packages, support dates and policy checks for <strong>${esc(asset.host)}</strong>. Each source shows its latest snapshot.</p>
    <div class="inventory-actions">
    <label>Evidence source
    <select class="select" aria-label="Inventory source"><option value="management">Management export</option><option value="ssh">SSH inventory</option><option value="xccdf">XCCDF audit</option><option value="oval">OVAL compliance</option></select></label>
    <label class="btn btn-primary btn-sm" data-import>Import evidence<input class="sr-only" type="file" accept=".json,.xml,application/json,application/xml"></label>
    <a hidden class="btn btn-subtle btn-sm" download>Download review</a></div>
    <div class="inventory-guide">
      <strong data-guide-title></strong><p data-guide></p>
      <details><summary>How to review the results</summary>
        <p>Start with failed configuration checks and packages past support. Confirm advisory matches against vendor guidance. Unknown results need more evidence.</p>
        <p>Package changes require two complete snapshots from the same source and platform. Download review includes the full snapshot, even when filters are active.</p>
        <p>Remove secrets and personal data before importing. Files must be 4 MiB or smaller. Importing evidence does not start a scan.</p>
        <a href="https://github.com/sm0k3net/assay-scanner/blob/main/docs/INVENTORY.md" target="_blank" rel="noopener">Import guide and sample JSON ↗</a>
      </details>
    </div>
    <p role="alert"></p><div data-receipt role="status"></div><div aria-live="polite"></div>
    <form class="row wrap" style="gap:8px;margin:12px 0">
      <input class="input" type="search" aria-label="Search packages" placeholder="Package, version or advisory" maxlength="200">
      <select class="select" aria-label="Software filter"><option value="all">All packages</option><option value="updates">Updates</option><option value="advisories">Advisories</option><option value="expired">Past support</option><option value="changes">Changes</option><option value="unmapped">Outside package policy</option><option value="mismatch">Version mismatch</option></select>
      <button class="btn btn-subtle btn-sm">Search</button>
    </form><div data-list></div></div>`;
  const find = selector => el.querySelector(selector);
  const source = find("select"), view = find("form select"), search = find("[type=search]");
  const info = find("[aria-live]"), list = find("[data-list]"), error = find("[role=alert]");
  async function load(start=0) {
    const [title, hint] = {
      management: ["Import a management export", "Use a normalized Windows or Linux JSON export. Match the host above and include the observation time and package versions."],
      ssh: ["Review Linux package evidence", "This view reads partial observations from completed SSH inventory runs. Check the asset and scan history if evidence is missing."],
      xccdf: ["Review benchmark checks", "Import an XCCDF 1.2 result or an ARF file for this host. Use the benchmark summary to compare expected and observed settings."],
      oval: ["Review compliance definitions", "Import OVAL 5 compliance results in XML or ARF. A matching project profile is required to interpret the definitions."]
    }[source.value];
    find("[data-guide-title]").textContent = title;
    find("[data-guide]").textContent = hint;
    find("[data-import]").hidden = source.value === "ssh";
    find("[type=file]").accept = source.value === "management" ? ".json,application/json" : ".xml,application/xml";
    const token = ++sequence;
    offset = start;
    error.textContent = "";
    info.textContent = "Loading inventory…";
    list.replaceChildren();
    find("a").hidden = true;
    try {
      const params = new URLSearchParams({source:source.value, view:view.value, q:search.value, offset, limit:size});
      const {snapshot:s, items, total} = await request(path+"?"+params, {signal});
      if (signal.aborted || token !== sequence) return;
      find("form").style.display = s && !["oval", "xccdf"].includes(s.source) ? "" : "none";
      if (!s) {
        info.textContent = "No " + source.selectedOptions[0].textContent.toLowerCase() + " evidence yet for " + asset.host + ".";
        return;
      }
      find("a").hidden = false;
      find("a").href = "/api"+path+"/report?source="+source.value;
      const t = s.totals;
      info.innerHTML = ["oval","xccdf"].includes(s.source)
        ? `<p>${esc(s.product)} ${esc(s.release)} · ${s.age_days} days old · Imported ${esc(s.source.toUpperCase())} results</p>`
        : `<p>${esc(s.product)} ${esc(s.release)} · ${s.age_days} days old · ${s.complete ? "Complete" : "Partial"} · ${s.count} packages · OS support ${esc(s.os_support.state)} ${esc(s.os_support.end || "")}</p>
        <p class="muted">${t.updates} updates · ${t.advisory_matches} with advisories · ${t.past_support} past support · ${t.unknown_support} support dates unknown</p>
        `;
      for (const b of [s.configuration,s.baseline].filter(Boolean)) {
        const rows=b.checks.slice().sort((a,b)=>["fail","unknown","pass","excluded"].indexOf(a.result)-["fail","unknown","pass","excluded"].indexOf(b.result));
        info.insertAdjacentHTML("beforeend",`<details class="audit-checks"><summary>${esc(b.benchmark)} ${esc(b.revision)} / ${esc(b.profile)} · ${esc(b.basis)} · ${b.passed} passed · ${b.failed} failed · ${b.unknown} unknown · ${b.excluded} excluded</summary>
          ${b.coverage?`<p>${b.coverage.matched_packages} of ${b.coverage.packages} package builds matched a rule · ${b.coverage.version_checks} version comparisons · ${b.coverage.matched_settings} of ${b.coverage.settings} settings mapped</p>
            ${b.coverage.unmapped_settings.length?`<details><summary>Unmapped settings (${b.coverage.unmapped_settings.length})</summary>${b.coverage.unmapped_settings.map(f=>`<div>${esc(f.service||"System")} / ${esc(f.name)}</div>`).join("")}</details>`:""}`:""}
          ${b.compared_at?`<p>Compared with ${esc(b.compared_at)}</p>`:""}
          <select class="select" aria-label="Filter checks"><option value="">All checks</option><option>fail</option><option>unknown</option><option>pass</option><option>excluded</option><option>changed</option></select>
          ${rows.map(c=>`<p data-result="${esc(c.result)}" data-changed="${!!c.prior&&c.prior!==c.result}">
            <b>${c.prior&&c.prior!==c.result?esc(c.prior)+" → ":""}${esc(c.result)} · ${esc(c.rule)} ${esc(c.title)}</b><br>
            ${esc(c.subject||"")} · Expected ${esc(c.comparison || "eq")} ${esc(String(c.expected ?? "—"))} · Observed ${esc(String(c.actual ?? "—"))} · ${esc(c.evidence || "Missing evidence")}
            ${c.result==="fail" && c.remediation?`<br>Suggested action · ${esc(c.remediation)}`:""}</p>`).join("")}</details>`);
        const details=info.lastElementChild;
        details.querySelector("select").onchange=({target:{value}})=>{
          for(const row of details.querySelectorAll("[data-result]")) row.hidden=value==="changed"?row.dataset.changed!=="true":!!value&&row.dataset.result!==value;
        };
        if (b?.controls?.length) {
        info.insertAdjacentHTML("beforeend",`<details><summary>Control evidence · ${b.controls.length} mapped controls</summary>
          <p>Project mappings alone cannot establish compliance.</p>
          <div class="table-wrap"><table class="data"><thead><tr><th>Framework</th><th>Control</th><th>Result</th><th>Checks</th></tr></thead>
          <tbody>${b.controls.map(c=>`<tr><td>${esc(c.framework)}</td><td>${esc(c.control)}</td><td>${esc(c.result)}</td><td>${esc(c.rules.join(", "))}</td></tr>`).join("")}</tbody></table></div></details>`);
        }
      }
      if (["oval","xccdf"].includes(s.source)) {
        find("form").style.display = "none";
        return;
      }
      if (view.value === "changes" && !s.previous) {
        list.textContent = "Changes require two consecutive complete lists from this source and platform.";
        return;
      }
      list.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Software</th><th>Version</th><th>Update</th><th>Advisories</th><th>Support end</th><th>Change</th></tr></thead><tbody>
        ${items.map(p=>`<tr><td>${esc(p.name)}<div class="cell-sub">${esc(p.architecture)}</div></td><td>${esc(p.version)}<div class="cell-sub">${esc(p.policy||"")}</div></td><td>${esc(p.update_version || "—")}</td><td>${esc(p.advisories.join(", ") || "—")}</td><td>${esc(p.support_end || p.support?.state || "Unknown")}</td><td>${esc(p.change)} ${p.change==="changed" ? "from "+esc(p.previous_version) : ""}</td></tr>`).join("")}
        </tbody></table></div><div class="row wrap" style="gap:12px;margin-top:10px">
        <button class="btn btn-ghost btn-sm" ${offset ? "" : "disabled"}>Previous</button>
        ${total ? (offset+1)+"–"+(offset+items.length)+" of "+total : "No matching packages"}
        <button class="btn btn-ghost btn-sm" ${offset+size >= total ? "disabled" : ""}>Next</button></div>`;
      list.querySelector("button").onclick = () => load(offset-size);
      list.querySelector("button:last-child").onclick = () => load(offset+size);
    } catch (e) { if (!signal.aborted && token === sequence) info.textContent = e.message; }
  }
  source.onchange = () => { view.value="all"; search.value=""; load(); };
  view.onchange = () => load();
  find("form").onsubmit = e => { e.preventDefault(); load(); };
  find("[type=file]").onchange = async e => {
    const file = e.target.files[0];
    if (!file) return;
    e.target.value = "";
    try {
      if (file.size > 4*1024*1024) throw new Error("Choose a JSON or XML file up to 4 MiB.");
      const xml = file.name.toLowerCase().endsWith(".xml");
      const text = await file.text();
      const receipt=find("[data-receipt]");
      receipt.replaceChildren();
      const result=await request(path+(xml ? "/scap" : ""), {method:"POST", body:xml ? {xml:text} : JSON.parse(text), signal});
      source.value = xml ? Object.keys(result.sources)[0] : "management";
      if(xml) for(const [kind,stats] of Object.entries(result.sources)){
        const button=document.createElement("button");
        button.className="btn btn-subtle btn-sm";
        button.textContent=kind.toUpperCase()+" · "+stats.matched+" matched · "+stats.unmapped+" outside profile";
        button.onclick=()=>{source.value=kind;source.onchange();};
        receipt.append(button);
      }
      source.onchange();
    } catch (err) { error.textContent = err.message; }
  };
  load();
}
