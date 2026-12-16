/* Schedules — recurring assessments with create/edit, run-now and toggles. */

import { api } from "../api.js";
import { store } from "../store.js";
import {
  esc, icon, fmtNumber, fmtDateTime, timeAgo, statusBadge, profileChip, emptyState,
  errorCard, skeletonTable, toast, openModal, confirmDialog, writeQuery, filterChip,
  initFilterSheet, setButtonBusy, safeUrl,
} from "../ui.js";

const INTERVALS = [
  [6, "Every 6 hours"],
  [12, "Every 12 hours"],
  [24, "Daily"],
  [48, "Every 2 days"],
  [72, "Every 3 days"],
  [168, "Weekly"],
  [336, "Every 2 weeks"],
  [720, "Monthly (30 days)"],
];
const PROFILES = [
  ["quick", "Quick"],
  ["standard", "Standard"],
  ["deep", "Deep"],
  ["custom", "Custom"],
];
const FALLBACK_TOOLS = ["nmap", "subfinder", "whatweb", "ffuf", "nuclei", "nikto", "searchsploit", "zap", "sqlmap"];

function intervalLabel(hours) {
  const n = Number(hours || 24);
  return INTERVALS.find(([h]) => h === n)?.[1] || `Every ${n}h`;
}

function normalize(schedule) {
  return {
    ...schedule,
    id: String(schedule?.id || ""),
    name: String(schedule?.name || "Scheduled assessment"),
    profile: String(schedule?.profile || "standard"),
    interval_hours: Number(schedule?.interval_hours || 24),
    enabled: schedule?.enabled === undefined ? true : Boolean(Number(schedule.enabled) || schedule.enabled === true),
    tools: Array.isArray(schedule?.tools) ? schedule.tools
      : (typeof schedule?.tools === "string" ? schedule.tools.split(",").filter(Boolean) : []),
    target_ids: Array.isArray(schedule?.target_ids) ? schedule.target_ids : [],
  };
}

const DAYS=["Mon","Tue","Wed","Thu","Fri","Sat","Sun"];

export async function schedulesView(ctx) {
  const { outlet } = ctx;
  const state = { project: ctx.query.get("project") || "" };
  ctx.setTitle("Schedules");
  ctx.setCrumb([{ label: "Schedules" }]);
  outlet.innerHTML = `<div class="page-head"><div><h1 class="page-title">Schedules</h1><p class="page-sub">Recurring assessments that run on a fixed cadence.</p></div></div>${skeletonTable(6)}`;

  let projects = [];
  let tools = FALLBACK_TOOLS;
  try {
    const [projectData, system] = await Promise.all([
      store.load("projects:all", () => api.projects({ limit: 200 }, { signal: ctx.signal }), 30000),
      api.system({ signal: ctx.signal }).catch(() => null),
    ]);
    projects = (projectData?.items || []).slice().sort((a, b) => String(a.name).localeCompare(String(b.name)));
    if (system?.tools?.length) tools = system.tools.map((t) => t.name).filter(name => name && name !== "hydra");
  } catch (error) {
    if (error?.name === "AbortError") return;
  }
  if (!tools.length) tools = FALLBACK_TOOLS;

  outlet.innerHTML = `<div class="page-head">
    <div>
      <div class="page-kicker">${icon("calendar")}Automation</div>
      <h1 class="page-title">Schedules</h1>
      <p class="page-sub">Recurring authorized assessments. The scheduler checks due runs every 30 seconds.</p>
    </div>
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="sc-refresh">${icon("refresh")}Refresh</button>
      <button class="btn btn-primary" type="button" id="sc-new">${icon("plus")}New schedule</button>
    </div>
  </div>

  <div class="filters">
    <div class="filter-search">
      <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>
      <input id="sc-q" type="search" placeholder="Search schedules…" aria-label="Search schedules" autocomplete="off">
    </div>
    <select class="select" id="sc-project" aria-label="Project">
      <option value="">All projects</option>
      ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === state.project ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
    </select>
    <div class="spacer"></div>
    <button class="btn btn-subtle btn-sm" type="button" id="sc-clear">Clear</button>
  </div>
  <div class="filters-meta">
    <div class="filter-chips" id="sc-chips"></div>
    <div class="row" style="gap:8px">
      <span class="result-count" id="sc-count">Loading schedules…</span>
      <button class="btn btn-ghost btn-sm filter-toggle" type="button" data-filter-open aria-expanded="false" aria-label="Open schedule filters">${icon("filter")}<span data-filter-label>Filters</span><span class="count-pill" data-filter-count hidden></span></button>
    </div>
  </div>
  <div id="sc-list">${skeletonTable(6)}</div>`;

  const listEl = outlet.querySelector("#sc-list");
  const countEl = outlet.querySelector("#sc-count");
  let schedules = [];
  let unavailable = "";
  let query = "";
  let controller = null;
  const cleanupSheet = initFilterSheet(outlet);

  function projectName(id) {
    return projects.find((p) => p.id === id)?.name || id;
  }

  function filtered() {
    return schedules.filter((schedule) => {
      if (state.project && schedule.project_id !== state.project) return false;
      if (query) {
        const hay = `${schedule.name} ${projectName(schedule.project_id)} ${schedule.profile}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });
  }

  function persist() {
    writeQuery({ project: state.project || null }, { replace: true });
  }

  function renderChips() {
    const chips = [];
    if (state.project) chips.push(filterChip("Project", projectName(state.project), "project"));
    if (query) chips.push(filterChip("Search", query, "q"));
    const el = outlet.querySelector("#sc-chips");
    el.innerHTML = chips.length
      ? `${chips.join("")}<button class="chip-clear" type="button" id="sc-clear-inline">Clear all</button>`
      : `<span class="small muted">All schedules</span>`;
    el.querySelector("#sc-clear-inline")?.addEventListener("click", clear);
  }

  function render() {
    const rows = filtered();
    countEl.innerHTML = `<strong>${fmtNumber(rows.length)}</strong> schedule${rows.length === 1 ? "" : "s"}`;
    if (!rows.length) {
      listEl.innerHTML = `<div class="card">${emptyState({
        title: unavailable ? "Scheduling is not available yet" : schedules.length ? "No schedules match these filters" : "No schedules yet",
        text: unavailable || (schedules.length ? "Try a different project or clear the search." : "Create a recurring assessment so posture is measured continuously, not once."),
        iconName: "calendar",
        actions: unavailable ? `<a class="btn btn-ghost btn-sm" href="#/status">${icon("activity")}System status</a>` : `<button class="btn btn-primary btn-sm" type="button" data-new-inline>${icon("plus")}New schedule</button>`,
      })}</div>`;
      listEl.querySelector("[data-new-inline]")?.addEventListener("click", () => openScheduleModal());
      return;
    }
    listEl.innerHTML = `<div class="card">
      <div class="table-wrap">
        <table class="data table-stack">
          <thead><tr>
            <th>Schedule</th><th style="width:150px">Project</th><th style="width:96px">Profile</th>
            <th style="width:118px">Interval</th><th style="width:150px">Next run</th>
            <th style="width:140px">Last run</th><th style="width:84px">Enabled</th><th style="width:150px"></th>
          </tr></thead>
          <tbody>${rows.map((schedule) => {
            const next = schedule.enabled && schedule.next_run_at;
            const nextDate = next ? new Date(next) : null;
            const dueSoon = nextDate && !Number.isNaN(nextDate.getTime()) && nextDate.getTime() - Date.now() < 3600 * 1000 && nextDate.getTime() > Date.now();
            return `<tr data-schedule="${esc(schedule.id)}">
              <td data-label="Schedule">
                <div class="sched-name-cell">
                  <span class="sched-glyph ${schedule.enabled ? "" : "off"}">${icon("calendar")}</span>
                  <div style="min-width:0">
                    <div class="cell-main truncate">${esc(schedule.name)}</div>
                    <div class="cell-sub">${schedule.tools.length ? `${esc(schedule.tools.slice(0, 4).join(", "))}${schedule.tools.length > 4 ? " …" : ""}` : "Profile tools"}</div>
                  </div>
                </div>
              </td>
              <td data-label="Project"><a href="#/projects/${esc(schedule.project_id)}">${esc(schedule.project_name || projectName(schedule.project_id))}</a></td>
              <td data-label="Profile">${profileChip(schedule.profile)}</td>
              <td data-label="Interval"><span class="interval-pill">${icon("clock")}${esc(intervalLabel(schedule.interval_hours))}</span>
                <div class="cell-sub">${schedule.weekdays?.length===7?"Every day":(schedule.weekdays||[]).map(i=>DAYS[i]).join(" ")} UTC</div>
                ${schedule.expires_at?`<div class="cell-sub">Ends ${esc(fmtDateTime(schedule.expires_at))}</div>`:""}</td>
              <td data-label="Next run"><div class="sched-time">${nextDate && !Number.isNaN(nextDate.getTime()) ? fmtDateTime(nextDate) : "—"}${dueSoon ? `<small style="color:var(--amber-text);font-weight:600">due soon</small>` : `<small>${nextDate ? timeAgo(nextDate) : ""}</small>`}</div></td>
              <td data-label="Last run"><div class="sched-time">${schedule.last_run_at ? timeAgo(schedule.last_run_at) : "Never"}${schedule.last_scan_id ? `<small><a href="#/scans/${esc(schedule.last_scan_id)}">View scan ${icon("external")}</a></small>` : ""}</div></td>
              <td data-label="Enabled">
                <label class="switch" title="${schedule.enabled ? "Pause schedule" : "Enable schedule"}">
                  <input type="checkbox" data-toggle="${esc(schedule.id)}" ${schedule.enabled ? "checked" : ""} aria-label="Enable ${esc(schedule.name)}">
                  <span class="track"></span>
                </label>
              </td>
              <td class="stack-actions" data-label="">
                <div class="row-actions sched-mobile-actions">
                  <button class="btn btn-subtle btn-sm" type="button" data-run="${esc(schedule.id)}" title="Run now">${icon("play")}Run</button>
                  <button class="icon-btn sm" type="button" data-edit="${esc(schedule.id)}" title="Edit schedule" aria-label="Edit ${esc(schedule.name)}">${icon("edit")}</button>
                  <button class="icon-btn sm" type="button" data-delete="${esc(schedule.id)}" title="Delete schedule" aria-label="Delete ${esc(schedule.name)}">${icon("trash")}</button>
                </div>
              </td>
            </tr>`;
          }).join("")}</tbody>
        </table>
      </div>
      <div class="card-foot"><span class="muted small">${fmtNumber(rows.length)} of ${fmtNumber(schedules.length)} schedules</span><span class="muted small">${fmtNumber(rows.filter((s) => s.enabled).length)} enabled</span></div>
    </div>`;
    listEl.querySelectorAll("[data-run]").forEach((btn) => btn.addEventListener("click", () => runNow(btn.dataset.run, btn)));
    listEl.querySelectorAll("[data-edit]").forEach((btn) => btn.addEventListener("click", () => {
      const schedule = schedules.find((s) => s.id === btn.dataset.edit);
      if (schedule) openScheduleModal(schedule);
    }));
    listEl.querySelectorAll("[data-delete]").forEach((btn) => btn.addEventListener("click", () => remove(btn.dataset.delete)));
    listEl.querySelectorAll("[data-toggle]").forEach((box) => box.addEventListener("change", () => toggle(box)));
  }

  async function load() {
    if (controller) controller.abort();
    controller = new AbortController();
    listEl.innerHTML = skeletonTable(6);
    try {
      const data = await api.schedules({ project_id: state.project || undefined, limit: 200 }, { signal: controller.signal });
      schedules = (data?.items || []).map(normalize);
      unavailable = "";
      render();
    } catch (error) {
      if (error?.name === "AbortError") return;
      if (error.status === 404 || error.status === 405) {
        unavailable = "This Assay build does not expose the schedules API yet. Scans can still be launched manually.";
        schedules = [];
        render();
      } else {
        listEl.innerHTML = errorCard(error.message, { title: "Schedules could not load" });
        listEl.querySelector("[data-retry]")?.addEventListener("click", load);
      }
    }
    renderChips();
  }

  async function runNow(id, btn) {
    const schedule = schedules.find((s) => s.id === id);
    const ok = await confirmDialog({
      title: "Run schedule now?",
      message: `Start “${schedule?.name || "this schedule"}” immediately. The recorded authorization for the schedule is reused.`,
      confirmLabel: "Run now",
      danger: false,
    });
    if (!ok) return;
    setButtonBusy(btn, true, "Starting…");
    try {
      const result = await api.runSchedule(id);
      toast(result?.scan_id ? "Scan queued — opening it now" : "Scheduled scan queued", "success");
      store.invalidate("scans:all");
      if (result?.scan_id) {
        ctx.navigate(`/scans/${result.scan_id}`);
        return;
      }
      await load();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function toggle(box) {
    const id = box.dataset.toggle;
    const schedule = schedules.find((s) => s.id === id);
    const next = box.checked;
    box.disabled = true;
    try {
      Object.assign(schedule,normalize(await api.updateSchedule(id,{enabled:next})));
      toast(next ? "Schedule enabled" : "Schedule paused", "success", { timeout: 2400 });
      render();
    } catch (error) {
      box.checked = !next;
      box.disabled = false;
      toast(error.message, "error");
    }
  }

  async function remove(id) {
    const schedule = schedules.find((s) => s.id === id);
    const ok = await confirmDialog({
      title: "Delete schedule?",
      message: `“${schedule?.name || "This schedule"}” will stop running. Scans it already created are kept.`,
      confirmLabel: "Delete schedule",
    });
    if (!ok) return;
    try {
      await api.deleteSchedule(id);
      toast("Schedule deleted", "success");
      await load();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function openScheduleModal(schedule = null) {
    const editing = Boolean(schedule);
    const selectedProject = schedule?.project_id || state.project || projects[0]?.id || "";
    const selectedTools = new Set(schedule?.tools?.length ? schedule.tools : []);
    let targets = [];
    let targetsLoadedFor = "";
    const body = `<form id="schedule-form" class="schedule-form-grid">
      <div class="field full"><label for="sf-name">Schedule name <span class="req">*</span></label>
        <input class="input" id="sf-name" maxlength="120" required value="${esc(schedule?.name || "")}" placeholder="e.g. Weekly external perimeter"></div>
      <div class="field"><label for="sf-project">Project <span class="req">*</span></label>
        <select class="select" id="sf-project" ${editing ? "disabled" : ""}>
          ${projects.map((p) => `<option value="${esc(p.id)}" ${p.id === selectedProject ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
        </select></div>
      <div class="field"><label for="sf-profile">Profile</label>
        <select class="select" id="sf-profile">
          ${PROFILES.map(([value, label]) => `<option value="${value}" ${value === (schedule?.profile || "standard") ? "selected" : ""}>${esc(label)}</option>`).join("")}
        </select></div>
      <div class="field"><label for="sf-interval">Interval</label>
        <select class="select" id="sf-interval">
          ${INTERVALS.map(([value, label]) => `<option value="${value}" ${value === Number(schedule?.interval_hours || 24) ? "selected" : ""}>${esc(label)}</option>`).join("")}
        </select></div>
      <div class="field"><label for="sf-enabled">Status</label>
        <div class="row" style="gap:8px;margin-top:2px"><label class="switch"><input type="checkbox" id="sf-enabled" ${schedule?.enabled === false ? "" : "checked"}><span class="track"></span></label><span class="small">Enabled</span></div>
        <span class="hint">Enabled schedules run automatically when due.</span></div>
      <div class="field full"><label>Permitted start days · UTC</label>
        <div class="row wrap" style="gap:12px">${DAYS.map((day,i)=>`<label class="check"><input type="checkbox" data-day="${i}" ${!schedule?.weekdays||schedule.weekdays.includes(i)?"checked":""}>${day}</label>`).join("")}</div>
        <span class="hint">Blocked dates defer the next start to the same UTC time on an allowed day. Limits also apply to Run now.</span></div>
      <div class="field full"><label for="sf-end">Authorization expires · UTC (optional)</label>
        <input class="input" type="datetime-local" step="1" id="sf-end" value="${schedule?.expires_at?new Date(schedule.expires_at).toISOString().slice(0,19):""}">
        <span id="sf-preview" class="hint" aria-live="polite"></span></div>
      <div class="field"><label for="sf-credential">SSH credential</label>
        <select class="select" id="sf-credential"><option value="">Unauthenticated scan</option></select>
        <span class="hint">Optional read-only credentialed inventory.</span></div>
      <div class="field"><label for="sf-ports">Ports</label>
        <input class="input" id="sf-ports" placeholder="e.g. 22,80,443,2224" value="${esc(schedule?.options?.nmap_ports || schedule?.options?.ports || "")}"></div>
      <div class="field"><label for="sf-rate">Rate limit (req/s)</label>
        <input class="input" id="sf-rate" type="number" min="1" max="500" value="${esc(schedule?.options?.rate_limit || 150)}"></div>
      <div class="field full"><label>Targets</label>
        <div class="target-picker" id="sf-targets"><div class="target-picker-head"><span class="count">All targets unless selected</span><span class="hint">Optional</span></div><div class="loading-inline" style="padding:10px"><span class="spinner"></span>Loading targets…</div></div>
        <span class="hint">All targets includes only the targets listed when you save.</span></div>
      <div class="field full"><label>Tools</label>
        <div class="schedule-tools">${tools.map((name) => `<label class="check"><input type="checkbox" data-tool="${esc(name)}" ${selectedTools.has(name) ? "checked" : ""}>${esc(name)}</label>`).join("")}</div>
        <span class="hint">Leave all unchecked to use the profile defaults.</span></div>
      <label class="check full"><input type="checkbox" id="sf-authorize"> I have permission to run recurring assessments on the selected targets with these settings.</label>
      <div id="sf-error" class="full" hidden></div>
    </form>`;

    openModal({
      title: editing ? "Edit schedule" : "New schedule",
      subtitle: "Recurring runs reuse the project scope and recorded authorization.",
      size: "modal-lg",
      body,
      footer: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button><button class="btn btn-primary" type="button" data-save>${editing ? "Save schedule" : "Create schedule"}</button>`,
      onMount(panel, close) {
        const permitted=()=>[...panel.querySelectorAll("[data-day]:checked")].map(box=>Number(box.dataset.day));
        const expiration=()=>panel.querySelector("#sf-end").value ? panel.querySelector("#sf-end").value+"Z" : null;
        function preview(){
          const list=[], days=permitted(), end=expiration();
          const duration=Number(panel.querySelector("#sf-interval").value)*3600000;
          let start=Date.now();
          if(schedule?.enabled && schedule.next_run_at && duration===schedule.interval_hours*3600000 &&
            String(days)===String(schedule.weekdays) && (Date.parse(end)||0)===(Date.parse(schedule.expires_at)||0)){
            start=Date.parse(schedule.next_run_at)-duration;
          }
          for(let i=0;days.length && i<3;i++){
            start+=duration;
            while(!days.includes((new Date(start).getUTCDay()+6)%7)) start+=86400000;
            if(end && start>=Date.parse(end)) break;
            list.push(new Date(start).toISOString().slice(0,16).replace("T"," "));
          }
          panel.querySelector("#sf-preview").textContent=!panel.querySelector("#sf-enabled").checked?"Paused":list.length?"Estimated starts (UTC) · "+list.join(" / "):"No permitted start";
        }
        panel.addEventListener("change",preview);
        preview();
        const projectSelect = panel.querySelector("#sf-project");
        const targetsBox = panel.querySelector("#sf-targets");
        const loadTargets = async (projectId) => {
          if (!projectId || targetsLoadedFor === projectId) return;
          targetsLoadedFor = projectId;
          targetsBox.innerHTML = `<div class="target-picker-head"><span class="count">Loading…</span></div><div class="loading-inline" style="padding:10px"><span class="spinner"></span>Loading targets…</div>`;
          try {
            const [data, credentialData] = await Promise.all([
              api.targets(projectId),
              api.credentials(projectId).catch(() => ({ items: [] })),
            ]);
            if (projectId !== projectSelect.value) return;
            targets = data?.items || [];
            const credentialSelect = panel.querySelector("#sf-credential");
            const credentials = credentialData?.items || [];
            const wanted = schedule?.options?.credential_id || "";
            credentialSelect.innerHTML = `<option value="">Unauthenticated scan</option>` + credentials.map((credential) =>
              `<option value="${esc(credential.id)}" ${credential.id === wanted ? "selected" : ""}>${esc(credential.name || "SSH credential")} — ${esc(credential.username || "")}@${esc(credential.target || "target")}</option>`).join("");
            const chosen = new Set(schedule?.target_ids || []);
            targetsBox.innerHTML = `<div class="target-picker-head"><label class="check" style="font-size:11.5px"><input type="checkbox" id="sf-all-targets" ${!chosen.size ? "checked" : ""}> All targets</label><span class="count">${targets.length} available</span></div>
              <div class="target-list" style="max-height:150px">${targets.map((target) => `<label class="target-option"><input type="checkbox" class="sf-target" value="${esc(target.id)}" ${chosen.has(target.id) ? "checked" : ""}><span class="mono">${esc(target.value)}</span></label>`).join("") || `<div class="card-body"><p class="small muted">This project has no targets yet.</p></div>`}</div>`;
            const all = targetsBox.querySelector("#sf-all-targets");
            all?.addEventListener("change", () => {
              targetsBox.querySelectorAll(".sf-target").forEach((box) => { box.checked = false; });
            });
            targetsBox.querySelectorAll(".sf-target").forEach((box) => box.addEventListener("change", () => {
              if (box.checked && all) all.checked = false;
            }));
          } catch (error) {
            targetsBox.innerHTML = `<div class="card-body"><p class="small error-text">${esc(error.message)}</p></div>`;
          }
        };
        projectSelect?.addEventListener("change", () => loadTargets(projectSelect.value));
        loadTargets(selectedProject);
        panel.querySelector("#schedule-form").addEventListener("input", event => {
          if (event.target.id !== "sf-authorize") panel.querySelector("#sf-authorize").checked = false;
        });

        panel.querySelector("[data-save]").addEventListener("click", async (event) => {
          const btn = event.currentTarget;
          const name = panel.querySelector("#sf-name").value.trim();
          const projectId = projectSelect.value;
          const confirmed = panel.querySelector("#sf-authorize").checked;
          if (!confirmed) { toast("Confirm recurring authorization first.", "error"); return; }
          if (!name) { panel.querySelector("#sf-name").focus(); return; }
          if (!projectId) { toast("Select a project", "error"); return; }
          const chosen = [...panel.querySelectorAll(".sf-target:checked")].map((box) => box.value);
          if (panel.querySelector("#sf-all-targets")?.checked) chosen.push(...targets.map(t => t.id));
          if (!chosen.length) { toast("Select one or more targets.", "error"); return; }
          const chosenTools = [...panel.querySelectorAll("[data-tool]:checked")].map((box) => box.dataset.tool);
          const options = { ...(schedule?.options || {}) };
          const credentialId = panel.querySelector("#sf-credential").value;
          if (credentialId) options.credential_id = credentialId; else delete options.credential_id;
          const ports = panel.querySelector("#sf-ports").value.trim();
          if (ports) { options.nmap_ports = ports; options.ports = ports; } else { delete options.nmap_ports; delete options.ports; }
          const rate = Number(panel.querySelector("#sf-rate").value);
          if (rate > 0) options.rate_limit = rate;
          const payload = {
            project_id: projectId,
            authorization: { confirmed },
            name,
            profile: panel.querySelector("#sf-profile").value,
            weekdays:permitted(), expires_at:expiration(),
            interval_hours: Number(panel.querySelector("#sf-interval").value),
            enabled: panel.querySelector("#sf-enabled").checked,
            target_ids: chosen,
            tools: chosenTools,
            options,
          };
          setButtonBusy(btn, true, editing ? "Saving…" : "Creating…");
          const errorBox = panel.querySelector("#sf-error");
          errorBox.hidden = true;
          try {
            if (editing) await api.updateSchedule(schedule.id, payload);
            else await api.createSchedule(payload);
            toast(editing ? "Schedule saved" : "Schedule created", "success");
            close();
            await load();
          } catch (error) {
            setButtonBusy(btn, false);
            errorBox.hidden = false;
            errorBox.innerHTML = `<div class="banner">${icon("alert")}<div class="banner-body"><div class="banner-title">Could not save schedule</div><div class="banner-text">${esc(error.status === 404 ? "The schedules API is not available on this build yet." : error.message)}</div></div></div>`;
          }
        });
      },
    });
  }

  function clear() {
    state.project = "";
    query = "";
    outlet.querySelector("#sc-project").value = "";
    outlet.querySelector("#sc-q").value = "";
    persist();
    renderChips();
    render();
  }

  outlet.querySelector("#sc-project").addEventListener("change", (event) => {
    state.project = event.target.value;
    persist();
    renderChips();
    load();
  });
  let debounceTimer = null;
  outlet.querySelector("#sc-q").addEventListener("input", (event) => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      query = event.target.value.trim().toLowerCase();
      renderChips();
      render();
    }, 240);
  });
  outlet.querySelector("#sc-clear").addEventListener("click", clear);
  outlet.querySelector("#sc-new").addEventListener("click", () => openScheduleModal());
  outlet.querySelector("#sc-refresh").addEventListener("click", async () => {
    await load();
    toast("Schedules refreshed", "success", { timeout: 1600 });
  });
  outlet.addEventListener("click", (event) => {
    const removeChip = event.target.closest("[data-remove-filter]");
    if (!removeChip) return;
    if (removeChip.dataset.removeFilter === "project") {
      state.project = "";
      outlet.querySelector("#sc-project").value = "";
      persist();
      load();
    } else {
      query = "";
      outlet.querySelector("#sc-q").value = "";
      renderChips();
      render();
    }
  });

  await load();
  return () => {
    if (controller) controller.abort();
    clearTimeout(debounceTimer);
    cleanupSheet();
  };
}
