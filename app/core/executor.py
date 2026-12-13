"""Command execution backends: host binaries or a Kali Docker container."""
from __future__ import annotations

import os
from collections import deque
import queue
import re
import signal
import secrets
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from .. import config

LineCallback = Callable[[str], bool | None]


@dataclass
class ExecResult:
    exit_code: int = -1
    output: str = ""
    duration: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    error: str = ""
    stderr: str = ""
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.cancelled


def _drain(stream, sink, channel, stopped):
    def publish(value):
        while not stopped.is_set():
            try:
                sink.put((channel, value), timeout=0.2)
                return
            except queue.Full:
                continue

    try:
        with stream:
            while not stopped.is_set() and (chunk := stream.readline(65536)):
                publish(chunk)
    finally:
        publish(None)


class BaseBackend:
    name = "base"

    def available(self, binary: str) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def run(self, argv: Sequence[str], timeout: int, on_line: LineCallback | None = None,
            stdin: bytes | None = None, env: dict | None = None,
            cwd: str | None = None) -> ExecResult:  # pragma: no cover - interface
        raise NotImplementedError

    def write_bytes(self, path: str, data: bytes) -> None:  # pragma: no cover
        raise NotImplementedError

    def read_bytes(self, path: str) -> bytes | None:  # pragma: no cover
        raise NotImplementedError

    def copy_out(self, remote: str, local: Path) -> bool:  # pragma: no cover
        raise NotImplementedError

    def read_text(self, path: str, limit: int = 2_000_000) -> str:
        data = self.read_bytes(path) or b""
        return data[:limit].decode("utf-8", "replace")


class HostBackend(BaseBackend):
    name = "host"

    def available(self, binary: str) -> bool:
        return shutil.which(binary) is not None

    def run(self, argv, timeout, on_line=None, stdin=None, env=None, cwd=None,
            should_cancel=None) -> ExecResult:
        started = time.monotonic()
        allowed = {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"}
        run_env = {k: v for k, v in os.environ.items() if k in allowed}
        run_env.update(env or {})
        try:
            proc = subprocess.Popen(
                list(argv), stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
                errors="replace", env=run_env, cwd=cwd, start_new_session=True,
            )
        except FileNotFoundError as exc:
            return ExecResult(exit_code=127, error=f"binary not found: {argv[0]} ({exc})")
        except Exception as exc:  # pragma: no cover - defensive
            return ExecResult(exit_code=1, error=str(exc))

        if stdin is not None:
            try:
                proc.stdin.write(stdin.decode("utf-8", "replace"))
                proc.stdin.close()
            except Exception:
                pass
        return _pump(proc, started, timeout, on_line, should_cancel)

    def write_bytes(self, path: str, data: bytes) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def read_bytes(self, path: str) -> bytes | None:
        try:
            return Path(path).read_bytes()
        except OSError:
            return None

    def copy_out(self, remote: str, local: Path) -> bool:
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(remote, local)
            return True
        except OSError:
            return False


# Executed inside the container. Only signal a group led by our tagged
# timeout process. Re-check membership before escalation to avoid PID reuse.
_STOP_JOB = r"""
import os, pathlib, signal, sys, time
tag = sys.argv[1].encode()
for sig in (signal.SIGTERM, signal.SIGKILL):
    for path in pathlib.Path("/proc").glob("[0-9]*/environ"):
        pid = int(path.parent.name)
        try:
            if pid > 1 and os.getpgid(pid) == pid and tag in path.read_bytes().split(b"\0"):
                os.killpg(pid, sig)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    if sig == signal.SIGTERM:
        time.sleep(0.5)
"""


class DockerBackend(BaseBackend):
    name = "docker"

    def __init__(self, container: str | None = None):
        self.container = container or config.DOCKER_CONTAINER
        self._bin_cache: dict[str, bool] = {}
        self._running: bool | None = None
        self._checked = 0.0

    def _docker(self) -> str | None:
        return shutil.which("docker")

    def running(self) -> bool:
        now = time.monotonic()
        if self._running is not None and now - self._checked < 5:
            return self._running
        self._checked = now
        self._bin_cache.clear()
        docker = self._docker()
        if not docker:
            self._running = False
            return False
        try:
            res = subprocess.run(
                [docker, "inspect", "-f", "{{.State.Running}}", self.container],
                capture_output=True, text=True, timeout=10,
            )
            self._running = res.returncode == 0 and "true" in res.stdout.lower()
        except Exception:
            self._running = False
        return self._running

    def available(self, binary: str) -> bool:
        if not self.running():
            return False
        if binary in self._bin_cache:
            return self._bin_cache[binary]
        docker = self._docker()
        try:
            res = subprocess.run(
                [docker, "exec", self.container, "/bin/sh", "-c",
                 f"command -v {shlex.quote(binary)}"],
                capture_output=True, text=True, timeout=15,
            )
            ok = res.returncode == 0 and bool(res.stdout.strip())
        except Exception:
            ok = False
        self._bin_cache[binary] = ok
        return ok

    def run(self, argv, timeout, on_line=None, stdin=None, env=None, cwd=None,
            should_cancel=None) -> ExecResult:
        started = time.monotonic()
        docker = self._docker()
        if not docker or not self.running():
            return ExecResult(exit_code=127, error="docker container is not running")
        # Give every execution its own process group and independent deadline.
        # Cancellation can then address this job without stopping a shared container.
        tag = "ASSAY_JOB=" + secrets.token_hex(24)
        cmd = [docker, "exec", "-i", "-e", tag]
        if cwd:
            cmd.extend(["-w", cwd])
        for key, value in (env or {}).items():
            cmd.extend(["-e", f"{key}={value}"])
        cmd.extend([self.container, "timeout", "--kill-after=3s", f"{max(1, timeout)}s", *argv])
        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
                errors="replace", start_new_session=True,
            )
        except Exception as exc:  # pragma: no cover - defensive
            return ExecResult(exit_code=1, error=str(exc))
        if stdin is not None:
            try:
                proc.stdin.write(stdin.decode("utf-8", "replace"))
                proc.stdin.close()
            except Exception:
                pass
        result = _pump(proc, started, timeout, on_line, should_cancel)
        if result.exit_code == 124:
            result.timed_out = True
        if result.cancelled or result.timed_out:
            try:
                cleanup = subprocess.run(
                    [docker, "exec", self.container, "python3", "-c", _STOP_JOB, tag],
                    capture_output=True, timeout=8)
                if cleanup.returncode:
                    result.error = "Container cleanup failed; check running processes"
            except (OSError, subprocess.TimeoutExpired):
                result.error = "Container cleanup unconfirmed"
        return result

    def write_bytes(self, path: str, data: bytes) -> None:
        docker = self._docker()
        if not docker:
            raise RuntimeError("docker unavailable")
        parent = os.path.dirname(path) or "/tmp"
        script = f"mkdir -p {shlex.quote(parent)} && cat > {shlex.quote(path)}"
        res = subprocess.run([docker, "exec", "-i", self.container, "/bin/sh", "-c", script],
                             input=data, capture_output=True, timeout=120)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", "replace")[:300])

    def read_bytes(self, path: str) -> bytes | None:
        docker = self._docker()
        if not docker:
            return None
        try:
            res = subprocess.run([docker, "exec", self.container, "cat", path],
                                 capture_output=True, timeout=120)
            return res.stdout if res.returncode == 0 else None
        except Exception:
            return None

    def copy_out(self, remote: str, local: Path) -> bool:
        docker = self._docker()
        if not docker:
            return False
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                [docker, "cp", f"{self.container}:{remote}", str(local)],
                capture_output=True, text=True, timeout=120,
            )
            return res.returncode == 0 and local.exists()
        except Exception:
            return False

    def map_host(self, host: str) -> str:
        """Loopback inside a container must point at the Docker host."""
        if host in {"127.0.0.1", "localhost", "::1", "0.0.0.0"}:
            return "host.docker.internal"
        return host


class ExecutorManager:
    """Resolves the right backend per tool and exposes helpers."""

    def __init__(self, mode: str | None = None, container: str | None = None):
        self.mode = (mode or config.EXECUTOR_MODE).lower()
        self.container = container or config.DOCKER_CONTAINER
        self.host = HostBackend()
        self.docker = DockerBackend(self.container)
        self._versions: dict[str, tuple[float, str]] = {}

    # ------------------------------------------------------------------ status
    def docker_status(self) -> dict:
        return {"available": self.docker.running(), "container": self.container,
                "image_hint": "Kali rolling"}

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def backend_for(self, tool: str) -> BaseBackend | None:
        if self.mode == "host":
            return self.host if self.host.available(tool) else None
        if self.mode == "docker":
            if self.docker.running() and self.docker.available(tool):
                return self.docker
            # Explicit backend selection is a safety and reproducibility
            # boundary: never run a Docker-requested scan on the host.
            return None
        # auto
        if self.docker.running() and self.docker.available(tool):
            return self.docker
        if self.host.available(tool):
            return self.host
        return None

    def available(self, tool: str) -> bool:
        return self.backend_for(tool) is not None

    def map_host(self, host: str) -> str:
        """Map a loopback host only when the selected runtime is Docker."""
        return host

    def run(self, tool: str, argv: Sequence[str], timeout: int = 300,
            on_line: LineCallback | None = None, stdin: bytes | None = None,
            env: dict | None = None, cwd: str | None = None,
            should_cancel=None) -> ExecResult:
        backend = self.backend_for(tool)
        if backend is None:
            return ExecResult(exit_code=127, error=f"{tool} is not installed")
        return backend.run(argv, timeout, on_line=on_line, stdin=stdin, env=env, cwd=cwd,
                           should_cancel=should_cancel)

    def version(self, tool: str) -> str:
        cached = self._versions.get(tool)
        if cached and time.monotonic() - cached[0] < 300:
            return cached[1]
        backend = self.backend_for(tool)
        if backend is None:
            return ""
        out = ""
        noise = re.compile(r"(unknown option|flag provided but not defined|invalid option|"
                           r"illegal option|usage:|not defined|command not found)", re.I)
        for flag in ("--version", "-version", "-Version", "-V"):
            res = backend.run([tool, flag], timeout=12)
            text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", res.output or "")
            lines = [re.sub(r"^\[(?:INF|WRN|ERR|FTL|DBG)\]\s*", "", line.strip())
                     for line in text.splitlines() if line.strip()]
            if not lines or any(noise.search(line) for line in lines[:2]):
                continue
            version_line = re.compile(r"\d+\.\d+")
            named = [line for line in lines
                     if version_line.search(line) and tool.split(".")[0].lower() in line.lower()]
            candidate = (named or [line for line in lines if version_line.search(line)] or [""])[0]
            if candidate:
                out = candidate[:160]
                zap_match = re.search(r"\bZAP\s+(\d+\.\d+(?:\.\d+)?)", out)
                if zap_match:
                    out = f"ZAP {zap_match.group(1)}"
                elif " - " in out or " (c)" in out:
                    out = re.split(r"\s+-\s+| \(c\)", out)[0].strip()
                out = out[:120]
                break
        if tool == "searchsploit":
            out = "Exploit-DB mirror"
        self._versions[tool] = (time.monotonic(), out)
        return out

    def write_bytes(self, tool: str, path: str, data: bytes) -> None:
        backend = self.backend_for(tool) or self.host
        backend.write_bytes(path, data)

    def read_bytes(self, tool: str, path: str) -> bytes | None:
        backend = self.backend_for(tool) or self.host
        return backend.read_bytes(path)

    def read_text(self, tool: str, path: str) -> str:
        backend = self.backend_for(tool) or self.host
        return backend.read_text(path)

    def copy_out(self, tool: str, remote: str, local: Path) -> bool:
        backend = self.backend_for(tool) or self.host
        return backend.copy_out(remote, local)

    def remote_tmp(self, scan_id: str) -> str:
        return f"/tmp/aegis/{scan_id}"


def _pump(proc: subprocess.Popen, started: float, timeout: int,
          on_line: LineCallback | None, should_cancel=None) -> ExecResult:
    sink = queue.Queue(maxsize=128)
    stopped = threading.Event()
    for channel, stream in enumerate((proc.stdout, proc.stderr)):
        threading.Thread(target=_drain, args=(stream, sink, channel, stopped), daemon=True).start()
    pending = 2
    chunks = []
    tail = deque()
    tail_size = 0
    diagnostic = ""
    size = 0
    truncated = False
    timed_out = False
    cancelled = False
    try:
        while True:
            try:
                channel, line = sink.get(timeout=0.2)
            except queue.Empty:
                channel, line = 0, ""
            if line is None:
                pending -= 1
            elif line:
                if channel:
                    diagnostic = (diagnostic + line)[-64000:]
                elif not truncated:
                    size += len(line)
                    if size > 4_000_000:
                        output = "".join(chunks) + line
                        chunks = [output[:2_000_000]]
                        tail.extend(output[i:i + 65536] for i in range(len(output) - 2_000_000, len(output), 65536))
                        tail_size = 2_000_000
                        truncated = True
                    else:
                        chunks.append(line)
                else:
                    tail.append(line)
                    tail_size += len(line)
                    while tail_size - len(tail[0]) >= 2_000_000:
                        tail_size -= len(tail.popleft())
                if on_line is not None:
                    try:
                        if on_line(line.rstrip("\n")) is False:
                            cancelled = True
                            break
                    except Exception:
                        pass
            if should_cancel is not None:
                try:
                    if should_cancel():
                        cancelled = True
                        break
                except Exception:
                    pass
            if time.monotonic() - started > timeout:
                timed_out = True
                break
            if not pending and proc.poll() is not None:
                break
    finally:
        stopped.set()
        if timed_out or cancelled:
            _terminate(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            _terminate(proc)
    duration = time.monotonic() - started
    if truncated:
        output = chunks[0] + "\n[output truncated]\n" + "".join(tail)[-2_000_000:]
    else:
        output = "".join(chunks)
    return ExecResult(exit_code=proc.returncode if proc.returncode is not None else -1,
                      output=output, duration=duration, timed_out=timed_out,
                      cancelled=cancelled, stderr=diagnostic, truncated=truncated)


def _terminate(proc: subprocess.Popen) -> None:
    try:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (AttributeError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (AttributeError, OSError):
                    proc.kill()
    except Exception:
        pass
