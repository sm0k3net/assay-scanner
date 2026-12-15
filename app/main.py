"""Assay web application entrypoint."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders

from . import config, db
from .access import Access
from .api import (assets, credentials, evidence, findings, mcp, monitoring, projects, reports,
                  scans, schedules, status, system, topology)
from .core import scanning, scheduler

DESCRIPTION = """
Automated Vulnerability Assessment Platform (Assay v3).

Except for health, API calls require an instance key via X-API-Key or Bearer,
or an authenticated browser session. Session writes require a same-origin Origin.
Schedules require explicit recurring approval at creation and after scope changes.

**Capabilities**
* Infrastructure scanning with nmap/NSE: services, OS inventory, CVEs, missing patches and EOL.
* Asset inventory with OS/owner/criticality/exposure and per-asset findings.
* Read-only credentialed SSH assessment (secrets encrypted at rest, write-only API).
* Risk and triage: CVSS, CISA KEV, EPSS, confidence, lifecycle, owner and due dates.
* Scheduled scans with new / recurring / resolved / untested deltas.
* Status page, dashboard, HTML/CSV reports and mobile-friendly UI.

**Safety**
Scans require explicit authorization at creation, credentials never leave the
server (only `has_secret` metadata is returned) and credentialed mode is
read-only. Scheduled scans record the schedule name in the authorization note.
"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.ensure_dirs()
    config.API_KEY = config.load_api_key()
    db.init_db()
    scanning.recover_incomplete()
    scheduler.start_scheduler()
    print(f"[assay] {config.APP_NAME} {config.VERSION} ready — "
          f"executor={config.EXECUTOR_MODE} container={config.DOCKER_CONTAINER} "
          f"db={config.DB_PATH} scheduler={config.SCHEDULER_ENABLED}")
    try:
        yield
    finally:
        scheduler.stop_scheduler()
        scanning.manager.pool.shutdown(wait=False, cancel_futures=True)


app = FastAPI(
    title="Assay API",
    version=config.VERSION,
    description=DESCRIPTION,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
    openapi_tags=[
        {"name": "projects", "description": "Projects, targets and project scope."},
        {"name": "scans", "description": "Scan lifecycle, steps, assets, delta and enrichment."},
        {"name": "findings", "description": "Finding explorer, filters, facets, CSV and triage."},
        {"name": "assets", "description": "Asset inventory, services and ownership."},
        {"name": "credentials", "description": "Project-scoped SSH credentials (secrets write-only)."},
        {"name": "schedules", "description": "Recurring scans and run-now."},
        {"name": "status", "description": "Health, database, executor, scheduler and feeds."},
        {"name": "system", "description": "Dashboard, settings and audit trail."},
        {"name": "reports", "description": "HTML/CSV/PDF report generation."},
    ],
)

class SecurityHeadersMiddleware:
    """Pure ASGI middleware (avoids BaseHTTPMiddleware streaming pitfalls)."""

    HEADERS = (
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
        (b"x-frame-options", b"DENY"),
        (b"cache-control", b"no-store"),
    )

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                policy = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
                          "frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; "
                          "style-src 'self' 'unsafe-inline'; script-src 'self'")
                if scope["path"] == "/api/docs":
                    policy = policy.replace("style-src", "style-src https://cdn.jsdelivr.net")
                    policy += " 'unsafe-inline' https://cdn.jsdelivr.net"
                headers["Content-Security-Policy"] = policy
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                if scope["scheme"] == "https":
                    headers["Strict-Transport-Security"] = "max-age=31536000"
                for key, value in self.HEADERS:
                    if key.decode() not in headers:
                        headers.append(key.decode(), value.decode())
            await send(message)

        await self.app(scope, receive, send_wrapper)


app.add_middleware(Access)
app.add_middleware(SecurityHeadersMiddleware)


app.include_router(status.router, prefix="/api")
app.include_router(system.router, prefix="/api")
app.include_router(projects.router, prefix="/api")
app.include_router(scans.router, prefix="/api")
app.include_router(findings.router, prefix="/api")
app.include_router(assets.router, prefix="/api")
app.include_router(monitoring.router, prefix="/api")
app.include_router(topology.router, prefix="/api")
app.include_router(credentials.router, prefix="/api")
app.include_router(schedules.router, prefix="/api")
app.include_router(reports.router, prefix="/api")
app.include_router(evidence.router, prefix="/api")
app.include_router(mcp.router)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    logo = config.BASE_DIR / "app" / "static" / "img" / "logo.svg"
    if logo.exists():
        return FileResponse(str(logo), media_type="image/svg+xml")
    return RedirectResponse("/static/img/logo.svg")


# Static SPA is mounted last so /api routes always win.
_static = config.BASE_DIR / "app" / "static"
if _static.exists():
    app.mount("/", StaticFiles(directory=str(_static), html=True), name="static")
