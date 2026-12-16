import { mcpView } from "./views/mcp.js";
import "./preferences.js";
/* Assay SPA shell — navigation, global search, sidebar status, API health. */

import { Router } from "./router.js";
import { api } from "./api.js";
import { store } from "./store.js";
import { esc, icon } from "./ui.js";
import { dashboardView } from "./views/dashboard.js";
import { projectsView, projectView } from "./views/projects.js";
import { scansView, scanView } from "./views/scans.js";
import { wizardView } from "./views/wizard.js";
import { findingsView } from "./views/findings.js";
import { reportsView } from "./views/reports.js";
import { settingsView } from "./views/settings.js";
import { topologyView, setTopologyRouter } from "./views/topology.js";
import { assetsView, assetView } from "./views/assets.js";
import { schedulesView } from "./views/schedules.js";
import { statusView } from "./views/status.js";
import { apiReferenceView } from "./views/api.js";

const outlet = document.getElementById("main");
const searchForm = document.getElementById("global-search");
const searchInput = document.getElementById("global-search-input");
const banner = document.getElementById("global-banner");
const retryButton = document.getElementById("banner-retry");
const statusDot = document.getElementById("sys-dot");
const statusMode = document.getElementById("sys-mode");
const statusVersion = document.getElementById("sys-version");
const statusTools = document.getElementById("sys-tools");

const router = new Router({
  outlet,
  onNavigate(path) {
    setActiveNav(path);
    closeSidebar();
  },
});

router
  .add("/dashboard", dashboardView, { title: "Dashboard" })
  .add("/projects", projectsView, { title: "Projects" })
  .add("/projects/:id", projectView, { title: "Project" })
  .add("/scans", scansView, { title: "Scans" })
  .add("/scans/new", wizardView, { title: "New scan" })
  .add("/scans/:id", scanView, { title: "Scan" })
  .add("/findings", findingsView, { title: "Findings" })
  .add("/assets", assetsView, { title: "Assets" })
  .add("/topology", topologyView, { title: "Topology" })
  .add("/assets/:id", assetView, { title: "Asset" })
  .add("/schedules", schedulesView, { title: "Schedules" })
  .add("/reports", reportsView, { title: "Reports" })
  .add("/settings", settingsView, { title: "Settings" })
  .add("/status", statusView, { title: "System status" })
  .add("/mcp", mcpView, { title: "MCP reference" })
  .add("/api", apiReferenceView, { title: "API reference" });

function setActiveNav(path) {
  const section = path.startsWith("/projects") ? "projects"
    : path.startsWith("/scans") ? "scans"
    : path.startsWith("/findings") ? "findings"
    : path.startsWith("/assets") ? "assets"
    : path.startsWith("/topology") ? "topology"
    : path.startsWith("/schedules") ? "schedules"
    : path.startsWith("/reports") ? "reports"
    : path.startsWith("/settings") ? "settings"
    : path.startsWith("/status") ? "status"
    : path.startsWith("/mcp") ? "mcp"
    : path.startsWith("/api") ? "api"
    : "dashboard";
  document.querySelectorAll(".nav-item").forEach((item) => {
    const active = item.dataset.nav === section;
    item.classList.toggle("active", active);
    if (active) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
  document.querySelectorAll("[data-mobile-nav]").forEach((item) => {
    const active = item.dataset.mobileNav === section;
    item.classList.toggle("active", active);
    if (active) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
}

/* ------------------------------------------------------------ mobile nav */

const sidebar = document.getElementById("sidebar");
const backdrop = document.getElementById("sidebar-backdrop");
const menuButton = document.getElementById("menu-btn");
const mobileMore = document.getElementById("mobile-more");

function openSidebar() {
  document.body.classList.add("sidebar-open");
  backdrop.hidden = false;
  menuButton.setAttribute("aria-expanded", "true");
  mobileMore?.setAttribute("aria-expanded", "true");
  sidebar.querySelector(".nav-item.active")?.focus({ preventScroll: true });
}

function closeSidebar() {
  if (!document.body.classList.contains("sidebar-open")) return;
  document.body.classList.remove("sidebar-open");
  backdrop.hidden = true;
  menuButton.setAttribute("aria-expanded", "false");
  mobileMore?.setAttribute("aria-expanded", "false");
}

menuButton.addEventListener("click", () => {
  if (document.body.classList.contains("sidebar-open")) closeSidebar();
  else openSidebar();
});
backdrop.addEventListener("click", closeSidebar);
if (mobileMore) mobileMore.addEventListener("click", () => openSidebar());
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && document.body.classList.contains("sidebar-open")) closeSidebar();
});
window.addEventListener("resize", () => { if (window.innerWidth > 900) closeSidebar(); });

/* --------------------------------------------------------- global search */

const suggest = document.getElementById("search-suggest");
let suggestIndex = -1;

function quickItems(query) {
  const q = query.trim();
  const qs = encodeURIComponent(q);
  if (!q) {
    return [
      { label: "New scan", hint: "Create an assessment", href: "/scans/new", icon: "plus" },
      { label: "Topology", hint: "Asset and service graph", href: "/topology", icon: "network" },
      { label: "Assets", hint: "Inventory and ownership", href: "/assets", icon: "server" },
      { label: "System status", hint: "DB, executor, feeds", href: "/status", icon: "activity" },
    ];
  }
  const sections = [...sidebar.querySelectorAll("[data-nav]")]
    .filter(link => link.querySelector("span").textContent.toLowerCase().includes(q.toLowerCase()))
    .map(link => ({ label: link.querySelector("span").textContent, hint: "Go to section",
                    href: link.hash.slice(1), icon: "arrowRight" }));
  return [
    ...sections,
    { label: `Findings matching “${q}”`, hint: "Name, host, CVE, evidence", href: `/findings?q=${qs}`, icon: "bug" },
    { label: `Assets matching “${q}”`, hint: "Host, OS, service", href: `/assets?q=${qs}`, icon: "server" },
    { label: `Scans matching “${q}”`, hint: "Name and project", href: `/scans?q=${qs}`, icon: "radar" },
    { label: `CVE ${q.toUpperCase()}`, hint: "Filter findings by CVE", href: `/findings?q=${qs}`, icon: "shield" },
  ];
}

function renderSuggest(query) {
  if (!suggest) return;
  const items = quickItems(query);
  suggestIndex = -1;
  suggest.innerHTML = `<div class="suggest-label">${query.trim() ? "Search" : "Quick actions"}</div>` +
    items.map((item, index) => `<button type="button" class="suggest-item" role="option" data-index="${index}" data-href="${esc(item.href)}">
      ${icon(item.icon)}<span>${esc(item.label)}</span><span class="mono">${esc(item.hint)}</span></button>`).join("");
  suggest.hidden = false;
  suggest.querySelectorAll(".suggest-item").forEach((button) => {
    button.addEventListener("mousedown", (event) => event.preventDefault());
    button.addEventListener("click", () => {
      const target = button.dataset.href;
      closeSuggest();
      searchInput.blur();
      router.navigate(target);
    });
  });
}

function closeSuggest() {
  if (suggest) suggest.hidden = true;
  suggestIndex = -1;
}

function moveSuggest(delta) {
  if (!suggest || suggest.hidden) return;
  const items = [...suggest.querySelectorAll(".suggest-item")];
  if (!items.length) return;
  suggestIndex = (suggestIndex + delta + items.length) % items.length;
  items.forEach((item, index) => item.classList.toggle("active", index === suggestIndex));
  items[suggestIndex].scrollIntoView({ block: "nearest" });
}

searchInput.addEventListener("focus", () => renderSuggest(searchInput.value));
searchInput.addEventListener("input", () => renderSuggest(searchInput.value));
searchInput.addEventListener("blur", () => setTimeout(closeSuggest, 120));
searchInput.addEventListener("keydown", (event) => {
  if (event.key === "ArrowDown") { event.preventDefault(); moveSuggest(1); }
  else if (event.key === "ArrowUp") { event.preventDefault(); moveSuggest(-1); }
  else if (event.key === "Enter" && suggestIndex >= 0) {
    event.preventDefault();
    suggest.querySelectorAll(".suggest-item")[suggestIndex]?.click();
  } else if (event.key === "Escape") {
    closeSuggest();
    searchInput.value = "";
    searchInput.blur();
  }
});

searchForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const query = searchInput.value.trim();
  if (!query) { searchInput.focus(); return; }
  closeSuggest();
  router.navigate(`/findings?q=${encodeURIComponent(query)}`);
  searchInput.blur();
});

document.addEventListener("keydown", (event) => {
  const shortcut = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k";
  if (!shortcut && (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey)) return;
  if (!shortcut && document.querySelector("#f-q")) return;
  if (!searchInput.getClientRects().length) return;
  const active = document.activeElement;
  const tag = active?.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || active?.isContentEditable) return;
  if (document.querySelector(".modal, .drawer")) return;
  event.preventDefault();
  searchInput.focus();
  searchInput.select();
});

searchInput.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    searchInput.value = "";
    searchInput.blur();
  }
});

/* ---------------------------------------------------------- API status UI */

let wasOffline = false;

function showBanner() {
  banner.hidden = false;
  if (!wasOffline) {
    wasOffline = true;
    document.body.classList.add("api-offline");
  }
}

function hideBanner() {
  if (!banner.hidden) banner.hidden = true;
  wasOffline = false;
  document.body.classList.remove("api-offline");
}

window.addEventListener("aegis:api-status", (event) => {
  if (event.detail?.online) hideBanner();
  else showBanner();
});

function setSystemCard({ title, version, tools, state }) {
  statusMode.textContent = title;
  statusVersion.textContent = version;
  statusTools.textContent = tools;
  statusDot.dataset.state = state;
}

async function loadSystemCard() {
  try {
    const cached = store.get("system-status", 15000);
    const system = cached || await api.system();
    if (!cached) store.set("system-status", system);
    const executor = system.executor || {};
    const docker = executor.docker;
    const dockerAvailable = typeof docker === "object" ? Boolean(docker?.available) : Boolean(docker);
    const available = (system.tools || []).filter((tool) => tool.available).length;
    const total = (system.tools || []).length;
    const active = Number(system.active_scans || 0);
    const label = executor.mode === "docker" ? "Docker executor"
      : executor.mode === "host" ? "Host executor"
      : dockerAvailable ? "Docker · auto" : "Host · auto";
    const state = active > 0 ? "busy" : available > 0 ? "ok" : "warn";
    setSystemCard({
      title: active > 0 ? `${label} · ${active} running` : label,
      version: system.version ? `v${system.version}` : "Assay",
      tools: `${available}/${total} tools`,
      state,
    });
    const count = system.counts?.open_findings ?? system.counts?.findings;
    const badgeValue = Number(count) > 999 ? "999+" : String(count || "");
    for (const id of ["nav-findings-count", "mobile-nav-findings-count"]) {
      const badge = document.getElementById(id);
      if (badge && Number(count) > 0) {
        badge.textContent = badgeValue;
        badge.hidden = false;
      }
    }
  } catch (error) {
    if (error?.name === "AbortError") return;
    setSystemCard({ title: "API unreachable", version: "Assay", tools: "— tools", state: "error" });
  }
}

retryButton.addEventListener("click", () => {
  store.invalidate("system-status");
  router.reload();
  loadSystemCard();
});

window.addEventListener("online", () => { store.invalidate("system-status"); loadSystemCard(); });
window.addEventListener("offline", showBanner);

setInterval(() => {
  if (document.hidden) return;
  if (document.body.classList.contains("api-offline")) return;
  store.invalidate("system-status");
  loadSystemCard();
}, 45000);

/* ------------------------------------------------------------------ boot */

setTopologyRouter((path) => router.navigate(path));
router.start();
setActiveNav(location.hash.replace(/^#/, "").split("?")[0] || "/dashboard");
loadSystemCard();
