"""Tiny in-memory log ring shared by the engine and the CMD dashboard."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Deque

_LEVELS = {"debug": 10, "info": 20, "ok": 20, "warn": 30, "error": 40}

_lock = threading.Lock()
_ring: Deque[tuple[float, str, str]] = deque(maxlen=240)
_sinks: list[Callable[[float, str, str], None]] = []
_level = 20
_file_path: str = ""


def configure(level: str = "info", file_path: str = "") -> None:
    """Set the minimum level and optional JSON-free text log file."""
    global _level, _file_path
    with _lock:
        _level = _LEVELS.get(str(level).lower(), 20)
        _file_path = str(file_path or "")


def add_sink(fn: Callable[[float, str, str], None]) -> None:
    with _lock:
        if fn not in _sinks:
            _sinks.append(fn)


def remove_sink(fn: Callable[[float, str, str], None]) -> None:
    with _lock:
        if fn in _sinks:
            _sinks.remove(fn)


def log(level: str, message: str) -> None:
    level = str(level).lower()
    if _LEVELS.get(level, 20) < _level:
        return
    ts = time.time()
    entry = (ts, level, message)
    with _lock:
        _ring.append(entry)
        sinks = list(_sinks)
        path = _file_path
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
                fh.write(f"{stamp} [{level.upper():5}] {message}\n")
        except OSError:
            pass
    for sink in sinks:
        try:
            sink(ts, level, message)
        except Exception:  # noqa: BLE001 - a broken sink must never break the relay
            pass


def recent(count: int = 12) -> list[tuple[float, str, str]]:
    with _lock:
        items = list(_ring)
    return items[-count:] if count > 0 else items


def clear() -> None:
    with _lock:
        _ring.clear()
