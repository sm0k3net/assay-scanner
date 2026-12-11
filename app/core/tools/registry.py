"""Tool registry: discovers every adapter module in this package."""
from __future__ import annotations

import importlib
import pkgutil
from typing import Iterable

from .base import BaseTool

_CLASSES: dict[str, type[BaseTool]] = {}
_LOADED = False
_SKIP = {"base", "registry"}
ERRORS: dict[str, str] = {}


def register(cls: type[BaseTool]) -> type[BaseTool]:
    if not getattr(cls, "name", ""):
        raise ValueError(f"{cls.__name__} has no name")
    _CLASSES[cls.name] = cls
    return cls


def load_all() -> None:
    global _LOADED
    if _LOADED:
        return
    package = importlib.import_module(__name__.rsplit(".", 1)[0])
    for mod in pkgutil.iter_modules(package.__path__):
        if mod.name in _SKIP or mod.name.startswith("_"):
            continue
        try:
            importlib.import_module(f"{package.__name__}.{mod.name}")
        except Exception as exc:  # keep the app usable while an adapter is broken
            ERRORS[mod.name] = f"{type(exc).__name__}: {exc}"
            print(f"[assay] tool adapter {mod.name} failed to load: {exc}")
    _LOADED = True


def all_tools() -> list[BaseTool]:
    load_all()
    classes = sorted(_CLASSES.values(), key=lambda c: (c.phase, c.name))
    return [cls() for cls in classes]


def get_tool(name: str) -> BaseTool | None:
    load_all()
    cls = _CLASSES.get(name)
    return cls() if cls else None


def tool_names() -> list[str]:
    load_all()
    return sorted(_CLASSES)


def tool_catalog(executor) -> list[dict]:
    """Probe tools in parallel: availability and versions are independent."""
    from concurrent.futures import ThreadPoolExecutor

    tools = all_tools()
    if not tools:
        return []
    with ThreadPoolExecutor(max_workers=min(10, len(tools))) as pool:
        return list(pool.map(lambda tool: tool.as_catalog(executor), tools))


def tools_for_phase(phase: str) -> Iterable[BaseTool]:
    return (t for t in all_tools() if t.phase == phase)
