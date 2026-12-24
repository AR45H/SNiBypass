"""Target IP pool: parsing, Cloudflare filtering, probing and smart failover."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from . import log as logmod
from .config import CLOUDFLARE_V4, norm_endpoint

CF_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in CLOUDFLARE_V4)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")


@dataclass(slots=True)
class Target:
    ip: str
    port: int = 443

    @property
    def key(self) -> str:
        return f"{self.ip}:{self.port}"

    @property
    def endpoint(self) -> str:
        return self.key

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.key


def is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in CF_NETWORKS)


def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def target_from_text(text: str, default_port: int = 443) -> Target | None:
    ep = norm_endpoint(text, default_port)
    if not ep:
        return None
    host, _, port_s = ep.partition(":")
    return Target(host, int(port_s))


def make_targets(endpoints: list[tuple[str, int]] | list[str], default_port: int = 443) -> list[Target]:
    out: list[Target] = []
    seen: set[str] = set()
    for item in endpoints or []:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            t = Target(str(item[0]), int(item[1]))
        else:
            t = target_from_text(str(item), default_port)
        if t is None:
            continue
        if t.key not in seen:
            seen.add(t.key)
            out.append(t)
    return out


# --------------------------------------------------------------------------- probing
def probe_target(ip: str, port: int = 443, timeout: float = 2.5) -> tuple[bool, float | None]:
    """TCP connect probe. Returns (alive, latency_ms)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(float(timeout))
    start = time.perf_counter()
    try:
        sock.connect((ip, int(port)))
        ms = (time.perf_counter() - start) * 1000.0
        return True, round(ms, 1)
    except OSError:
        return False, None
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- parsing remote lists
def _extract_json_items(data: object, depth: int = 0) -> list[object]:
    """Find IP-like entries anywhere in a decoded JSON document."""
    if depth > 6 or data is None:
        return []
    if isinstance(data, str):
        return [data]
    if isinstance(data, (int, float)):
        return []
    if isinstance(data, list):
        out: list[object] = []
        for item in data:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                picked = False
                for key in ("ip", "address", "server", "host", "addr", "endpoint"):
                    value = item.get(key)
                    if isinstance(value, str) and value.strip():
                        port = item.get("port")
                        out.append(f"{value.strip()}:{port}" if port not in (None, "") and ":" not in value else value.strip())
                        picked = True
                        break
                if not picked:
                    out.extend(_extract_json_items(item, depth + 1))
            else:
                out.extend(_extract_json_items(item, depth + 1))
        return out
    if isinstance(data, dict):
        # Prefer well-known list keys; otherwise walk every value.
        for key in ("TARGET_IPS", "target_ips", "ips", "IPs", "servers", "proxies", "list", "data", "results", "nodes"):
            if key in data and isinstance(data[key], (list, dict)):
                found = _extract_json_items(data[key], depth + 1)
                if found:
                    return found
        out: list[object] = []
        for key, value in data.items():
            if isinstance(value, str) and _IPV4_RE.search(value):
                out.append(value)
            elif isinstance(value, (list, dict)):
                out.extend(_extract_json_items(value, depth + 1))
        return out
    return []


def _entries_from_text(text: str) -> list[str]:
    """Return raw candidate strings from plain-text / JSON content."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[:1] in "[{":
        try:
            decoded = json.loads(stripped)
            return [str(item) for item in _extract_json_items(decoded)]
        except ValueError:
            pass
    entries: list[str] = []
    for line in stripped.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        # JSON-lines entry
        if line.startswith("{"):
            try:
                decoded = json.loads(line)
                entries.extend(str(item) for item in _extract_json_items(decoded))
                continue
            except ValueError:
                pass
        if _IPV4_RE.search(line):
            entries.extend(m.group(0) for m in _IPV4_RE.finditer(line))
        else:
            entries.append(line)
    return entries


@dataclass
class ParseStats:
    raw: int = 0
    valid: int = 0
    excluded_cloudflare: int = 0
    excluded_private: int = 0
    excluded_invalid: int = 0
    duplicates: int = 0


def parse_entries(
    text: str,
    *,
    default_port: int = 443,
    exclude_cloudflare: bool = True,
    allow_private: bool = False,
    max_items: int = 0,
) -> tuple[list[Target], ParseStats]:
    """Parse arbitrary IP list content into validated, filtered targets."""
    stats = ParseStats()
    targets: list[Target] = []
    seen: set[str] = set()

    for raw in _entries_from_text(text):
        stats.raw += 1
        raw = str(raw).strip().strip("\"'")
        if not raw:
            stats.excluded_invalid += 1
            continue
        # Grab the first endpoint-looking token from loosely formatted text.
        endpoint_text = raw
        if "://" in endpoint_text:
            endpoint_text = endpoint_text.split("://", 1)[1].split("/", 1)[0]
        t = target_from_text(endpoint_text, default_port)
        if t is None:
            match = _IPV4_RE.search(raw)
            if not match:
                stats.excluded_invalid += 1
                continue
            t = target_from_text(match.group(0), default_port)
            if t is None:
                stats.excluded_invalid += 1
                continue
        if not is_public_ipv4(t.ip) and not allow_private:
            stats.excluded_private += 1
            continue
        if exclude_cloudflare and is_cloudflare_ip(t.ip):
            stats.excluded_cloudflare += 1
            continue
        if t.key in seen:
            stats.duplicates += 1
            continue
        seen.add(t.key)
        targets.append(t)
        stats.valid += 1
        if max_items and len(targets) >= max_items:
            break
    return targets, stats


# --------------------------------------------------------------------------- live pool
@dataclass
class TargetState:
    latency_ms: float | None = None
    last_ok: float = 0.0
    last_fail: float = 0.0
    last_used: float = 0.0
    fails: int = 0
    cooldown_until: float = 0.0
    tested: bool = False

    def status(self, now: float) -> str:
        if self.cooldown_until > now:
            return f"cool {int(self.cooldown_until - now)}s"
        if not self.tested:
            return "untested"
        if self.last_ok <= 0 and self.last_fail > 0:
            return "offline"
        return "online"


class TargetPool:
    """Thread-safe target list with health state, cooldowns and smart ordering."""

    def __init__(self, targets: list[Target] | None = None):
        self._lock = threading.RLock()
        self._targets: list[Target] = list(targets or [])
        self._state: dict[str, TargetState] = {}
        self._rr = 0

    # ------------------------------------------------------------------ basics
    def set_targets(self, targets: list[Target]) -> None:
        with self._lock:
            self._targets = list(targets)
            old = self._state
            self._state = {t.key: old.get(t.key, TargetState()) for t in self._targets}
            self._rr = 0

    def targets(self) -> list[Target]:
        with self._lock:
            return list(self._targets)

    def __len__(self) -> int:
        with self._lock:
            return len(self._targets)

    def _state_for(self, target: Target) -> TargetState:
        st = self._state.get(target.key)
        if st is None:
            st = TargetState()
            self._state[target.key] = st
        return st

    # ------------------------------------------------------------------ health
    def mark_ok(self, target: Target, latency_ms: float | None = None) -> None:
        with self._lock:
            st = self._state_for(target)
            st.last_ok = time.time()
            st.fails = 0
            st.cooldown_until = 0.0
            st.tested = True
            if latency_ms is not None:
                st.latency_ms = latency_ms

    def mark_fail(self, target: Target, cooldown: float | None = None, *, probe: bool = False) -> None:
        with self._lock:
            st = self._state_for(target)
            now = time.time()
            st.last_fail = now
            st.fails += 1
            st.tested = True
            if not probe:
                st.cooldown_until = now + (float(cooldown) if cooldown is not None else 45.0)

    def apply_probe(self, target: Target, ok: bool, latency_ms: float | None) -> None:
        with self._lock:
            st = self._state_for(target)
            now = time.time()
            st.tested = True
            if ok:
                st.last_ok = now
                st.fails = 0
                st.cooldown_until = 0.0
                st.latency_ms = latency_ms
            else:
                st.last_fail = now
                st.fails += 1

    def probe_all(self, timeout: float = 2.5, workers: int = 12, only_untested: bool = False) -> list[dict]:
        targets = self.targets()
        if only_untested:
            with self._lock:
                now = time.time()
                targets = [t for t in targets if not self._state_for(t).tested or self._state_for(t).cooldown_until > now]
        if not targets:
            return self.rows()
        results: dict[str, tuple[bool, float | None]] = {}
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
            futures = {pool.submit(probe_target, t.ip, t.port, timeout): t for t in targets}
            for fut in as_completed(futures):
                t = futures[fut]
                try:
                    results[t.key] = fut.result()
                except Exception:  # noqa: BLE001
                    results[t.key] = (False, None)
        for t in targets:
            ok, ms = results.get(t.key, (False, None))
            self.apply_probe(t, ok, ms)
        return self.rows()

    # ------------------------------------------------------------------ selection
    def candidates(self, limit: int = 3) -> list[Target]:
        """Ordered targets to try for a new connection.

        healthy (not cooling) first by (fails, latency), then cooling ones as a
        last resort, rotated so repeated connections spread across the pool.
        """
        with self._lock:
            now = time.time()
            items = list(self._targets)
            if not items:
                return []
            alive: list[tuple[tuple, int, Target]] = []
            cooling: list[tuple[tuple, int, Target]] = []
            for idx, t in enumerate(items):
                st = self._state_for(t)
                if st.cooldown_until > now:
                    cooling.append(((st.cooldown_until, st.fails, idx), idx, t))
                else:
                    lat = st.latency_ms if st.latency_ms is not None else 9999.0
                    alive.append(((st.fails, lat, st.last_used, idx), idx, t))
            alive.sort(key=lambda x: x[0])
            cooling.sort(key=lambda x: x[0])
            ordered = [t for _, _, t in alive] + [t for _, _, t in cooling]
            if len(ordered) > 1:
                # Rotate only the healthy head so traffic is spread, keep failed last.
                n_head = len(alive)
                if n_head > 1:
                    start = self._rr % n_head
                    self._rr = (start + 1) % n_head
                    head = ordered[:n_head]
                    ordered = head[start:] + head[:start] + ordered[n_head:]
            limit = max(1, int(limit))
            chosen = ordered[:limit]
            for t in chosen:
                self._state_for(t).last_used = now
            return chosen

    # ------------------------------------------------------------------ reporting
    def rows(self) -> list[dict]:
        with self._lock:
            now = time.time()
            rows: list[dict] = []
            for t in self._targets:
                st = self._state_for(t)
                rows.append(
                    {
                        "target": t.key,
                        "latency_ms": st.latency_ms,
                        "status": st.status(now),
                        "fails": st.fails,
                        "tested": st.tested,
                        "cooldown": max(0.0, st.cooldown_until - now),
                    }
                )
            return rows

    def healthy_count(self) -> int:
        now = time.time()
        with self._lock:
            count = 0
            for t in self._targets:
                st = self._state_for(t)
                if st.cooldown_until <= now and not (st.tested and st.last_ok <= 0 and st.last_fail > 0):
                    count += 1
            return count

    def tested_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._targets if self._state_for(t).tested)

    def sort_by_latency(self) -> None:
        """Move online targets first (fastest first); keep untested/offline at the end."""
        with self._lock:
            now = time.time()

            def key(item: tuple[int, Target]) -> tuple:
                idx, t = item
                st = self._state_for(t)
                online = st.cooldown_until <= now and not (st.tested and st.last_ok <= 0 and st.last_fail > 0)
                if online and st.latency_ms is not None:
                    return (0, st.latency_ms, idx)
                if online:
                    return (1, 0.0, idx)
                return (2, idx, 0.0)

            ordered = [t for _, t in sorted(enumerate(self._targets), key=key)]
            self._targets = ordered
            self._state = {t.key: self._state[t.key] for t in ordered if t.key in self._state}


def log_pool(pool: TargetPool, prefix: str = "pool") -> None:
    rows = pool.rows()
    ok = sum(1 for r in rows if r["status"] == "online")
    logmod.log("info", f"{prefix}: {ok}/{len(rows)} targets online")
