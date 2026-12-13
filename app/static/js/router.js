/* Hash router with per-view AbortController and cleanup. */

import { esc, emptyState, icon } from "./ui.js";

const DEFAULT_ROUTE = "/dashboard";

function matchPattern(pattern, path) {
  const patternParts = pattern.split("/").filter(Boolean);
  const pathParts = path.split("/").filter(Boolean);
  if (patternParts.length !== pathParts.length) return null;
  const params = {};
  for (let i = 0; i < patternParts.length; i += 1) {
    const part = patternParts[i];
    if (part.startsWith(":")) {
      try { params[part.slice(1)] = decodeURIComponent(pathParts[i]); }
      catch { params[part.slice(1)] = pathParts[i]; }
    } else if (part !== pathParts[i]) {
      return null;
    }
  }
  return params;
}

export class Router {
  constructor({ outlet, onNavigate = null }) {
    this.outlet = outlet;
    this.onNavigate = onNavigate;
    this.routes = [];
    this.cleanup = null;
    this.controller = null;
    this.lastPath = null;
    this.title = "Dashboard";
    this.handle = () => this.resolve();
  }

  add(pattern, handler, meta = {}) {
    this.routes.push({ pattern, handler, meta });
    return this;
  }

  start() {
    if (!location.hash || location.hash === "#") {
      history.replaceState(null, "", `#${DEFAULT_ROUTE}`);
    }
    window.addEventListener("hashchange", this.handle);
    this.resolve();
  }

  parse() {
    const raw = location.hash.replace(/^#/, "") || DEFAULT_ROUTE;
    const [pathPart, search = ""] = raw.split("?");
    const path = pathPart.startsWith("/") ? pathPart : `/${pathPart}`;
    return { path, query: new URLSearchParams(search), hash: raw };
  }

  navigate(path, { replace = false } = {}) {
    const target = `#${path.startsWith("/") ? path : `/${path}`}`;
    if (location.hash === target) { this.resolve(); return; }
    if (replace) location.replace(target);
    else location.hash = target;
  }

  reload() {
    this.resolve();
  }

  setTitle(title) {
    this.title = title || "Assay";
    document.title = `${this.title} · Assay`;
  }

  setCrumb(items) {
    const el = document.getElementById("breadcrumb");
    if (!el) return;
    const parts = Array.isArray(items) ? items : [{ label: String(items) }];
    el.innerHTML = parts.map((item, index) => {
      const isLast = index === parts.length - 1;
      const label = `<span class="${isLast ? "crumb-current" : ""}">${esc(item.label)}</span>`;
      const node = item.href && !isLast ? `<a href="${esc(item.href)}">${esc(item.label)}</a>` : label;
      return `${index ? '<span class="sep" aria-hidden="true">/</span>' : ""}${node}`;
    }).join("");
  }

  async resolve() {
    const { path, query } = this.parse();
    let matched = null;
    let params = {};
    for (const route of this.routes) {
      const result = matchPattern(route.pattern, path);
      if (result) { matched = route; params = result; break; }
    }

    if (this.cleanup) {
      try { this.cleanup(); } catch (error) { console.warn("View cleanup failed", error); }
      this.cleanup = null;
    }
    if (this.controller) this.controller.abort();
    this.controller = new AbortController();
    const { signal } = this.controller;

    if (path !== this.lastPath) {
      window.scrollTo(0, 0);
    }
    this.lastPath = path;
    this.outlet.innerHTML = "";
    const viewRoot = document.createElement("div");
    viewRoot.className = "view-root";
    this.outlet.appendChild(viewRoot);

    if (!matched) {
      this.setTitle("Not found");
      this.setCrumb([{ label: "Not found" }]);
      viewRoot.innerHTML = `<div class="card" style="margin-top:40px">${emptyState({
        title: "Page not found",
        text: `No Assay screen matches “${path}”.`,
        iconName: "search",
        actions: `<a class="btn btn-primary" href="#/dashboard">Back to dashboard</a>`,
      })}</div>`;
      return;
    }

    const context = {
      path,
      params,
      query,
      signal,
      outlet: viewRoot,
      navigate: (to, options) => this.navigate(to, options),
      reload: () => this.reload(),
      setTitle: (title) => this.setTitle(title),
      setCrumb: (items) => this.setCrumb(items),
      meta: matched.meta,
    };
    this.setTitle(matched.meta.title || "Dashboard");
    this.setCrumb(matched.meta.crumb || [{ label: matched.meta.title || "Dashboard" }]);
    if (this.onNavigate) this.onNavigate(path, matched);

    try {
      const result = await matched.handler(context);
      if (signal.aborted) return;
      if (typeof result === "function") this.cleanup = result;
      else if (result && typeof result.cleanup === "function") this.cleanup = result.cleanup;
    } catch (error) {
      if (signal.aborted || error?.name === "AbortError") return;
      console.error("View failed", error);
      viewRoot.innerHTML = `<div class="card"><div class="card-body">
        <div class="banner"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 4.2 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 16.5h.01"/></svg>
          <div class="banner-body"><div class="banner-title">This page could not be rendered</div>
          <div class="banner-text">${esc(error?.message || "Unexpected error")}</div></div>
        </div>
        <div class="row mt-16"><button class="btn btn-ghost" type="button" data-retry>${icon("refresh")}Retry</button>
        <a class="btn btn-ghost" href="#/dashboard">Back to dashboard</a></div>
      </div></div>`;
      viewRoot.querySelector("[data-retry]")?.addEventListener("click", () => this.reload());
    }
  }
}
