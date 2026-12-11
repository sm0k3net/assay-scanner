"""Helpers for Aegis integration tests.

Only loopback targets are ever used. `ensure_lab` reuses an already-running
vulnerable lab instead of starting a duplicate, and only stops a lab that this
process started.
"""
from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAB_PY = ROOT / "tests" / "fixtures" / "vuln_site.py"


def port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def http_ok(url: str, timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            resp.read(64)
        return True
    except Exception:
        return False


def wait_until(predicate, timeout: float = 30.0, interval: float = 0.25,
               description: str = "condition"):
    """Poll `predicate` until truthy or raise TimeoutError."""
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return True
        except Exception as exc:  # keep polling transient errors
            last_error = exc
        time.sleep(interval)
    detail = f" (last error: {last_error})" if last_error else ""
    raise TimeoutError(f"timed out after {timeout}s waiting for {description}{detail}")


def python_executable() -> str:
    venv_python = ROOT / ".venv" / "bin" / "python"
    return str(venv_python) if venv_python.exists() else sys.executable


@contextlib.contextmanager
def ensure_lab(port: int = 9090, host: str = "127.0.0.1"):
    """Yield the lab URL, starting the fixture only when nothing listens.

    Yields ``(url, started_here)``. The fixture is terminated on exit only when
    this context manager started it.
    """
    url = f"http://{host}:{port}/"
    started = False
    proc: subprocess.Popen | None = None
    if not port_open(host, port):
        log_path = Path(f"/tmp/aegis-vuln-lab-test-{port}.log")
        log = log_path.open("ab")
        proc = subprocess.Popen(
            [python_executable(), str(LAB_PY), str(port)],
            cwd=str(ROOT), stdout=log, stderr=log, start_new_session=True,
        )
        log.close()
        started = True
        try:
            wait_until(lambda: http_ok(url), timeout=20,
                       description=f"vulnerable lab on {url}")
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            raise
    try:
        yield url, started
    finally:
        if started and proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def stop_process(proc: subprocess.Popen | None, timeout: float = 5.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=timeout)


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}
