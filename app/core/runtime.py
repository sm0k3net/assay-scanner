"""Runtime settings that can be changed from the UI (executor selection)."""
from __future__ import annotations

import threading
import time

from .. import config, db
from .executor import ExecutorManager

_lock = threading.Lock()
_catalog_cache: dict[str, tuple[float, list[dict]]] = {}
_executor_cache: dict[str, ExecutorManager] = {}


def get_setting(key: str, default: str | None = None) -> str | None:
    row = db.query_one("SELECT value FROM settings WHERE key = ?", (key,))
    if row and row["value"] not in (None, ""):
        return row["value"]
    return default


def set_setting(key: str, value: str) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def executor_mode() -> str:
    return (get_setting("executor_mode", config.EXECUTOR_MODE) or "auto").lower()


def docker_container() -> str:
    return get_setting("docker_container", config.DOCKER_CONTAINER) or config.DOCKER_CONTAINER


def get_executor() -> ExecutorManager:
    mode, container = executor_mode(), docker_container()
    key = f"{mode}:{container}"
    executor = _executor_cache.get(key)
    if executor is None:
        executor = ExecutorManager(mode=mode, container=container)
        _executor_cache[key] = executor
    return executor


def tool_catalog(executor: ExecutorManager | None = None) -> list[dict]:
    from .tools.registry import tool_catalog as _catalog
    executor = executor or get_executor()
    key = f"{executor.mode}:{executor.container}"
    with _lock:
        cached = _catalog_cache.get(key)
        if cached and time.monotonic() - cached[0] < 120:
            return cached[1]
    catalog = _catalog(executor)
    with _lock:
        _catalog_cache[key] = (time.monotonic(), catalog)
    return catalog


def invalidate_catalog() -> None:
    with _lock:
        _catalog_cache.clear()
        _executor_cache.clear()
