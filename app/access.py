"""Same-origin browser sessions and explicit API credentials."""
import hmac
import re
import secrets
import time

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import config

SESSION_SECONDS = 8 * 3600
COOKIE = "assay_session"
# Hard ceiling for any request body. Applied to every method that can carry one
# so a large JSON payload is refused before the framework buffers it.
MAX_BODY_BYTES = 8 * 1024 * 1024


class Access:
    def __init__(self, app):
        self.app = app
        self.sessions: dict[str, float] = {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope, receive)
        headers = request.headers

        async def reject(status, detail):
            return await JSONResponse({"detail": detail}, status)(scope, receive, send)

        host = headers.get("host", "").lower()
        match = re.fullmatch(r"(\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?", host)
        if len(headers.getlist("host")) != 1 or not match or match[1] not in config.ALLOWED_HOSTS:
            return await reject(400, "Invalid host")
        origin = headers.get("origin")
        if origin is not None and (len(headers.getlist("origin")) != 1 or
                                   origin != f"{scope['scheme']}://{host}"):
            return await reject(403, "Cross-origin requests are disabled")
        path = scope["path"]
        if path != "/mcp" and (not path.startswith("/api") or path == "/api/health"):
            return await self.app(scope, receive, send)

        supplied = headers.get("x-api-key", "")
        auth = headers.get("authorization", "")
        if not supplied and auth.lower().startswith("bearer "):
            supplied = auth[7:]
        explicit = bool(config.API_KEY) and hmac.compare_digest(
            supplied.encode("latin1"), config.API_KEY.encode())
        token = request.cookies.get(COOKIE, "")
        now = time.monotonic()
        login = path == "/api/session" and request.method == "POST"
        if not explicit and (login or self.sessions.get(token, 0) <= now):
            return await reject(401, "Authentication required")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not explicit and not origin:
            return await reject(403, "Session writes require a same-origin request")

        if request.method in ("POST", "PUT", "PATCH"):
            # Bound every body, not only inventory/XML: a large JSON payload must
            # be refused before the framework buffers and validates it.
            declared = headers.get("content-length", "")
            if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
                return await reject(413, "Request body exceeds 8 MiB")
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    return await reject(413, "Request body exceeds 8 MiB")
                body.extend(chunk)
            upstream = receive
            payload = bytes(body)

            async def buffered():
                nonlocal payload
                if payload is None:
                    return await upstream()
                data, payload = payload, None
                return {"type": "http.request", "body": data, "more_body": False}

            receive = buffered

        if login:
            self.sessions = {k: v for k, v in self.sessions.items() if v > now and k != token}
            if len(self.sessions) >= 256:
                return await reject(429, "Session limit reached")
            token = secrets.token_urlsafe(32)
            self.sessions[token] = now + SESSION_SECONDS
            response = Response(status_code=204)
            response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
                                secure=scope["scheme"] == "https", samesite="strict", path="/api")
            return await response(scope, receive, send)
        if path == "/api/session":
            if request.method not in ("GET", "DELETE"):
                return await reject(405, "Unsupported session method")
            response = Response(status_code=204)
            if request.method == "DELETE":
                self.sessions.pop(token, None)
                response.delete_cookie(COOKIE, path="/api")
            return await response(scope, receive, send)
        return await self.app(scope, receive, send)
