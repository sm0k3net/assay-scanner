"""Deliberately vulnerable local web app used to exercise Aegis end-to-end.

Runs on 127.0.0.1:9090. Intentionally contains SQL injection, reflected XSS,
missing security headers, exposed .git/backup files and an open redirect.
NEVER expose this outside localhost.
"""
from __future__ import annotations

import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, description TEXT)")
DB.executemany("INSERT INTO items (id, name, description) VALUES (?,?,?)", [
    (1, "alpha widget", "A sturdy widget"),
    (2, "beta gadget", "A shiny gadget"),
    (3, "gamma sprocket", "Industrial sprocket"),
])
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
DB.executemany("INSERT INTO users (id, username, password, role) VALUES (?,?,?,?)", [
    (1, "admin", "s3cr3t-admin", "admin"),
    (2, "alice", "wonderland", "user"),
])
DB.commit()
LOCK = threading.Lock()

PAGE = """<!doctype html><html><head><title>{title}</title></head>
<body style="font-family:sans-serif;max-width:800px;margin:40px auto">
<h1>{title}</h1>{body}</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = "(Unix)"

    def log_message(self, fmt, *args):  # keep the lab quiet
        pass

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8",
              extra: dict | None = None):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/":
            self._send(200, PAGE.format(
                title="Acme Portal",
                body="""<form action="/search"><input name="q" placeholder="Search">
                <button>Search</button></form>
                <p><a href="/login">Sign in</a> | <a href="/admin">Admin</a></p>"""))
        elif path == "/search":
            q = query.get("q", [""])[0]
            try:
                with LOCK:
                    rows = DB.execute(
                        f"SELECT id, name, description FROM items WHERE name LIKE '%{q}%'"
                    ).fetchall()
                body = "<p>Results for: %s</p><ul>%s</ul>" % (
                    q, "".join(f"<li>{r[0]} — {html.escape(r[1])}: {r[2]}</li>" for r in rows))
                self._send(200, PAGE.format(title="Search", body=body))
            except sqlite3.Error as exc:
                self._send(500, PAGE.format(
                    title="Database error",
                    body=f"<p>SQL error: {html.escape(str(exc))}</p><p>Query: "
                         f"{html.escape(f'SELECT ... LIKE ' + repr(q))}</p>"))
        elif path == "/item":
            item_id = query.get("id", ["1"])[0]
            try:
                with LOCK:
                    row = DB.execute(
                        f"SELECT id, name, description FROM items WHERE id = {item_id}"
                    ).fetchone()
                if row:
                    self._send(200, PAGE.format(
                        title=f"Item {row[0]}", body=f"<p>{html.escape(row[1])}</p>"))
                else:
                    self._send(404, PAGE.format(title="Not found", body="<p>No item</p>"))
            except sqlite3.Error as exc:
                self._send(500, PAGE.format(title="Database error",
                                            body=f"<p>{html.escape(str(exc))}</p>"))
        elif path == "/login":
            self._send(200, PAGE.format(
                title="Sign in",
                body="""<form method="post" action="/login">
                <input name="username" placeholder="username">
                <input name="password" type="password" placeholder="password">
                <button>Sign in</button></form>"""))
        elif path == "/admin":
            self._send(403, PAGE.format(title="Forbidden", body="<p>Administrators only</p>"))
        elif path == "/api/users":
            with LOCK:
                rows = DB.execute("SELECT id, username, role FROM users").fetchall()
            import json
            self._send(200, json.dumps([{"id": r[0], "username": r[1], "role": r[2]}
                                        for r in rows]), "application/json")
        elif path == "/.git/config":
            self._send(200, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                            "[remote \"origin\"]\n\turl = https://github.com/acme/portal.git\n",
                       "text/plain")
        elif path == "/backup.zip":
            self._send(200, "PK\x03\x04 fake backup of the customer database",
                       "application/zip")
        elif path == "/redirect":
            target = query.get("url", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n",
                       "text/plain")
        else:
            self._send(404, PAGE.format(title="Not found", body="<p>Nothing here</p>"))

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(body)
        if parsed.path == "/login":
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            try:
                with LOCK:
                    row = DB.execute(
                        f"SELECT username, role FROM users WHERE username = '{username}' "
                        f"AND password = '{password}'"
                    ).fetchone()
                if row:
                    self._send(200, PAGE.format(
                        title="Welcome", body=f"<p>Logged in as {html.escape(row[0])} "
                                              f"({html.escape(row[1])})</p>"))
                else:
                    self._send(401, PAGE.format(title="Denied", body="<p>Invalid login</p>"))
            except sqlite3.Error as exc:
                self._send(500, PAGE.format(title="Database error",
                                            body=f"<p>{html.escape(str(exc))}</p>"))
        else:
            self._send(404, "not found", "text/plain")


def main(port: int = 9090):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[vuln-lab] http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    import sys
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 9090)
