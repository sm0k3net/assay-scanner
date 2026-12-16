import {esc, fmtNumber} from "./ui.js";
import {query} from "./api.js";

const states = ["completed","partial","failed","running","queued","pending_approval","cancelled"];
const dayLabel = key => new Date(key+"T00:00:00Z").toLocaleDateString(undefined,{month:"short",day:"numeric",timeZone:"UTC"});

// A page of at most 30 UTC days keeps individual bars usable on narrow screens.
export function activity(el, points, {days, params, selected="", onDay, page=0, onPage}) {
  const map = new Map(points.map(p=>[p.date,p]));
  const count = Math.min(days-page*30,30);
  const today=new Date();
  const series=Array.from({length:count},(_,i)=>{
    const d=new Date(today);
    d.setUTCDate(today.getUTCDate()-page*30-count+i+1);
    const date=d.toISOString().slice(0,10);
    return map.get(date) || {date,total:0};
  });
  const total = series.reduce((sum,p)=>sum+p.total,0);
  const max = Math.max(1,...series.map(p=>p.total));
  const sum = key=>series.reduce((n,p)=>n+(p[key]||0),0);
  const desc = p=>p.date+" UTC · "+p.total+" runs"+states.filter(k=>p[k]).map(k=>" · "+p[k]+" "+k.replace("_"," ")).join("");
  const summary = total ? "Select a day to inspect its runs" : "No runs in this interval";
  el.innerHTML=`<div class="pulse-head">
    <div><h2 class="card-title">Scan activity</h2><p class="card-sub">${fmtNumber(total)} runs · ${series[0].date} – ${series.at(-1).date} UTC</p></div>
    <div class="row">${days>30 ? `<button class="btn btn-ghost btn-sm" data-page="1" ${(page+1)*30>=days?"disabled":""}>Earlier</button><button class="btn btn-ghost btn-sm" data-page="-1" ${page?"":"disabled"}>Later</button>`:""}
    ${onDay ? (selected ? '<button class="btn btn-subtle btn-sm" data-day="">Clear day</button>' : "") : `<a class="card-link" href="#/scans${esc(query(params))}">View runs →</a>`}</div>
    </div>
    <div class="pulse-legend">${states.map(k=>`<a href="#/scans${esc(query({...params,status:k}))}" class="tone-${k}"><i></i>${k === "pending_approval" ? "Awaiting approval" : k} <b>${sum(k)}</b></a>`).join("")}</div>
    <div class="pulse-plot">${series.map((p,i)=>{
      const attrs=onDay ? `data-day="${p.date}" aria-pressed="${selected===p.date}"` : `href="#/scans${esc(query({...params,day:p.date}))}"`;
      const tag=onDay?"button":"a";
      return `<${tag} class="pulse-col" ${attrs} aria-label="${esc(desc(p))}" ${p.total?"":onDay?"disabled":'aria-disabled="true" tabindex="-1"'}>
        <span class="pulse-stack" style="height:${p.total/max*100}%">${states.filter(k=>p[k]).map(k=>`<i class="tone-${k}" style="flex:${p[k]}"></i>`).join("")}</span>
      </${tag}>`;
    }).join("")}</div>
    <div class="pulse-axis">${[0,Math.floor(count/2),count-1].map(i=>`<span>${esc(dayLabel(series[i].date))}</span>`).join("")}</div>
    <div class="pulse-description">${summary}</div>`;
  const line=el.querySelector(".pulse-description");
  for(const bar of el.querySelectorAll(".pulse-col")) {
    if(bar.getAttribute("aria-disabled")) bar.removeAttribute("href");
    bar.onmouseenter=bar.onfocus=()=>{line.textContent=bar.getAttribute("aria-label");};
    bar.onmouseleave=bar.onblur=()=>{line.textContent=summary;};
  }
  for(const btn of el.querySelectorAll("[data-day]")) btn.onclick=()=>onDay(btn.dataset.day===selected?"":btn.dataset.day);
  for(const btn of el.querySelectorAll("[data-page]")) btn.onclick=()=>{
    const next=page+Number(btn.dataset.page);
    onPage?.(next);
    activity(el,points,{days,params,selected,onDay,page:next,onPage});
    el.querySelector("[data-page]:not(:disabled)")?.focus();
  };
}
