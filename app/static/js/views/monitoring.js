import { request } from "../api.js";
import { esc } from "../ui.js";

function support(s) {
  if (!s || s.state === "unknown") return "Support unknown";
  return `<span title="${esc(s.source || "")}">${esc(s.state)} · ${esc(s.end)}</span>`;
}

function feedTable(f) {
  return `<section style="margin-top:18px">
    <b>${esc(f.name)}</b> · ${esc(f.zone)} · ${f.complete ? "Complete" : "Partial"} · ${esc(new Date(f.observed).toLocaleString())}
    ${f.overdue ? '<strong role="status"> · Feed overdue</strong>' : ""}
    <div class="table-wrap"><table class="data"><thead><tr><th>Host</th><th>Presence</th><th>Last seen</th><th>System</th><th>Services last reported</th></tr></thead>
    <tbody>${f.devices.map(d=>`<tr>
    <td>${d.asset_id ? `<a href="#/assets/${encodeURIComponent(d.asset_id)}">${esc(d.host)}</a>` : esc(d.host)}</td>
    <td>${esc(d.status.replaceAll("_"," "))}</td><td>${esc(new Date(d.last_seen).toLocaleString())}</td>
    <td>${esc(d.product || "—")} ${esc(d.release || "")}<div class="cell-sub">${support(d.support)}</div></td>
    <td>${d.services?.map(s=>`<div>${s.port}/${esc(s.protocol)} · ${esc(s.product)} ${esc(s.release || "")}
      <div class="cell-sub">${support(s.support)}</div></div>`).join("") || "—"}</td></tr>`).join("")}</tbody></table></div>
    </section>`;
}

export function mountMonitoring(el, project, signal, reload) {
  el.replaceChildren();
  if (!project || signal.aborted) return;
  const base = "/projects/"+encodeURIComponent(project)+"/monitoring";
  el.innerHTML = `<div class="card mb-16" style="padding:16px">
    <div class="row wrap" style="gap:10px">
      <strong>Inventory monitoring</strong>
      <span class="muted" aria-live="polite">Loading…</span>
      <label class="btn btn-subtle btn-sm">Import feed<input type="file" class="sr-only" accept=".json" data-kind="feeds"></label>
      <label class="btn btn-ghost btn-sm">Replace policy<input type="file" class="sr-only" accept=".json" data-kind="policy"></label>
    </div><div role="alert"></div>
    <details style="margin-top:12px"><summary>Import CSV inventory</summary>
      <p class="muted">One row per service. Only host is required for a system. Include port and service together. Partial imports preserve absent hosts.</p>
      <code>host,product,release,port,protocol,service,version</code>
      <form data-csv class="row wrap mt-16" style="gap:10px">
        <label>Feed name<input class="input" name="feed" required pattern="[a-zA-Z0-9_.\\-]{1,64}" value="inventory-csv"></label>
        <label>Zone<select class="select" name="zone"><option>internal</option><option>external</option></select></label>
        <label>Observed locally<input type="datetime-local" class="input" name="stamp" required></label>
        <input aria-label="Inventory CSV" type="file" accept=".csv" required>
        <button class="btn btn-subtle">Preview import</button>
      </form><div data-preview role="status"></div>
    </details>
    <details style="margin-top:12px"><summary>Review changes and feeds</summary>
      <p class="muted">A missing host requires two complete inventories. Out-of-scope hosts stay outside project targets.</p>
      <label><input type="checkbox"> Include acknowledged changes</label>
      <div data-events></div><div data-feeds></div>
    </details><details data-lifecycle style="margin-top:12px"></details></div>`;
  const get = s => el.querySelector(s);
  mountLifecycle(get("[data-lifecycle]"),base,signal);
  const report = e => { if (!signal.aborted) get("[role=alert]").textContent = e.message; };
  let version = 0, before;
  async function refresh() {
    const seq=++version;
    const all=get("[type=checkbox]").checked;
    try {
      const [data,events]=await Promise.all([
        request(base,{signal}),request(base+"/events?open_only="+(!all)+(before ? "&before="+before : ""),{signal})]);
      if (seq!==version || signal.aborted) return;
      const overdue=data.feeds.filter(f=>f.overdue).length;
      get("[aria-live]").textContent = data.unacknowledged+" open · "+data.feeds.length+" feeds · "+overdue+" overdue · "+(data.policy_revision || "No project policy");
      get("[data-feeds]").innerHTML=data.feeds.map(feedTable).join("");
      get("[data-events]").innerHTML=events.items.map(e=>`<div style="border-bottom:1px solid var(--border);padding:12px 0;overflow-wrap:anywhere">
        <strong>${esc(e.kind.replaceAll("_"," "))} · ${esc(e.host)}</strong>
        <div class="cell-sub">${esc(e.zone)} / ${esc(e.name)} · ${esc(new Date(e.observed).toLocaleString())}</div>
        ${esc(e.detail)} ${e.acknowledged ? " · Acknowledged" : `<button class="btn btn-ghost btn-sm" data-ack="${e.id}">Acknowledge</button>`}</div>`).join("")+
        (events.items.length ? "" : "<p>No changes to review.</p>")+
        (before ? '<button class="btn btn-ghost btn-sm" data-page="">Latest</button>' : "")+
        (events.next ? `<button class="btn btn-ghost btn-sm" data-page="${events.next}">Older</button>` : "");
    } catch (e) { report(e); }
  }
  get("[type=checkbox]").onchange=()=>{before=null;refresh();};
  get("[data-events]").onclick=async e=>{
    if (e.target.dataset.page!==undefined) { before=e.target.dataset.page; refresh(); }
    if (e.target.dataset.ack) {
      try {
        await request(base+"/events/"+e.target.dataset.ack+"/acknowledge",{method:"POST",signal});
        refresh();
      } catch(err) { report(err); }
    }
  };
  const csv=get("[data-csv]"), preview=get("[data-preview]");
  csv.oninput=()=>preview.replaceChildren();
  csv.onsubmit=async event=>{
    event.preventDefault();
    const file=csv.querySelector("input[type=file]").files[0];
    const fields=new FormData(csv);
    const send=body=>request(base+"/csv",{signal,method:"POST",body});
    const submit=csv.querySelector("button");
    submit.disabled=true;
    preview.replaceChildren();
    try {
      if(file.size>4194304) throw Error("Choose a CSV up to 4 MiB.");
      const body={name:fields.get("feed"),zone:fields.get("zone"),observed_at:new Date(fields.get("stamp")).toISOString(),text:await file.text()};
      const result=await send(body);
      preview.textContent=`${result.hosts} hosts · ${result.matched} in scope · ${result.services} services · ${result.outside.length} outside scope ${result.outside.slice(0,5).join(", ")} `;
      const save=document.createElement("button");
      save.className="btn btn-primary btn-sm";
      save.textContent="Import into "+body.zone+" / "+body.name;
      save.onclick=async()=>{
        save.disabled=true;
        try { await send({...body,commit:true}); if(!signal.aborted) await reload(); }
        catch(e){ report(e);save.disabled=false; }
      };
      preview.append(save);
    } catch(e){preview.textContent=e.message;}
    finally {submit.disabled=false;}
  };
  for (const input of el.querySelectorAll("[data-kind]")) input.onchange=async ()=>{
    const file=input.files[0];
    input.value="";
    if (!file) return;
    try {
      if (file.size>8*1024*1024) throw new Error("Choose a JSON file up to 8 MiB.");
      const policy=input.dataset.kind==="policy";
      const body=JSON.parse(await file.text());
      if (policy && !confirm("Replace all support records and benchmark profiles for this project?")) return;
      await request(base+"/"+input.dataset.kind,{signal,method:policy?"PUT":"POST",body});
      if (!signal.aborted) await reload();
    } catch(e) { report(e); }
  };
  refresh();
  const timer=setInterval(()=>{if(!document.hidden && !el.contains(document.activeElement)) refresh();},60000);
  signal.addEventListener("abort",()=>clearInterval(timer),{once:true});
}

function mountLifecycle(el,base,signal) {
  el.innerHTML=`<summary>Lifecycle review</summary>
    <p class="muted">Counts refer to observations. Different sources may describe the same system. Verify vendor support and backports before remediation.</p>
    <form class="row wrap" style="gap:8px">
      <input type="search" maxlength="128" class="input" placeholder="Host, product or release" aria-label="Lifecycle search">
      <select class="select" aria-label="Support status">
        <option value="all">All dates</option><option value="review">At or past end</option>
        <option value="ending">Ending in 90 days</option><option value="stale">Overdue review</option>
        <option value="conflict">Conflicting dates</option><option value="unknown">Unknown</option><option value="listed">Later dates</option>
      </select><button class="btn btn-subtle btn-sm">Search</button>
    </form><div aria-live="polite"></div>`;
  const result=el.querySelector("div"), select=el.querySelector("select");
  let version=0;
  async function load(offset=0) {
    const seq=++version;
    const params=new URLSearchParams({state:select.value,q:el.querySelector("input").value,offset,limit:25});
    result.textContent="Loading dates…";
    try {
      const {items,counts:c,total}=await request(base+"/lifecycle?"+params,{signal});
      if (signal.aborted || seq!==version) return;
      result.innerHTML=`<p>${c.review} at or past end · ${c.ending} ending soon · ${c.stale} overdue reviews · ${c.conflict} conflicts · ${c.unknown} unknown · ${c.listed} later dates</p>
      <div class="table-wrap"><table class="data"><thead><tr><th>Host</th><th>Evidence</th><th>Product</th><th>Support</th></tr></thead><tbody>
      ${items.map(i=>`<tr><td><a href="#/assets/${encodeURIComponent(i.asset_id)}">${esc(i.host)}</a><div class="cell-sub">${esc(i.presence||"")}</div></td>
      <td>${esc(i.source)}<div class="cell-sub">${esc(i.observed?.slice(0,10)||"—")}</div></td>
      <td>${esc(i.product||"—")} ${esc(i.release||"")}<div class="cell-sub">${esc(i.kind)} ${esc(i.architecture||"")} ${i.port ? esc(i.port+"/"+i.protocol) : ""}</div></td>
      <td>${support(i.support)}<div class="cell-sub" style="overflow-wrap:anywhere;max-width:320px">${esc(i.support.source||"")}</div></td></tr>`).join("")}</tbody></table></div>
      <button class="btn btn-ghost btn-sm" ${offset ? "" : "disabled"}>Previous</button>
      ${total ? (offset+1)+"–"+(offset+items.length)+" of "+total : "No matching observations"}
      <button class="btn btn-ghost btn-sm" ${offset+25>=total?"disabled":""}>Next</button>`;
      result.querySelector("button").onclick=()=>load(offset-25);
      result.querySelector("button:last-child").onclick=()=>load(offset+25);
    } catch(e) { if (!signal.aborted && seq===version) result.textContent=e.message; }
  }
  el.ontoggle=()=>{if(el.open) load();};
  select.onchange=()=>load();
  el.querySelector("form").onsubmit=e=>{e.preventDefault(); load();};
}
