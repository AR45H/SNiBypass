"""Pull fresh target IPs from GitHub (or any URL / local file), filter them and save.

The user keeps the IP list on GitHub; this module lets the CMD UI refresh the
list in one step:

    fetch -> parse (txt / json / json-lines) -> drop Cloudflare & invalid
          -> optional TCP health-check -> sort by latency -> atomic config save

Nothing is written when the update fails or produces zero usable IPs, so the
existing working list is never destroyed by a bad fetch.
"""

from __future__ import annotations

import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import log as logmod
from .config import Config
from .ips import ParseStats, Target, TargetPool, parse_entries, probe_target

ProgressFn = Callable[[str], None]

MAX_SOURCE_BYTES = 2 * 1024 * 1024  # 2 MB is plenty for an IP list
USER_AGENT = "SNiBypass/1.0 (+https://t.me/DevMado3ein)"


@dataclass
class SourceResult:
    source: str
    ok: bool
    bytes: int = 0
    error: str = ""


@dataclass
class UpdateReport:
    ok: bool = False
    verified: bool = False
    sources: list[SourceResult] = field(default_factory=list)
    stats: ParseStats = field(default_factory=ParseStats)
    candidates: int = 0
    alive: int = 0
    targets: list[Target] = field(default_factory=list)
    latencies: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    elapsed: float = 0.0
    saved: bool = False

    @property
    def sources_ok(self) -> int:
        return sum(1 for s in self.sources if s.ok)


def normalize_source_url(source: str) -> str:
    """Turn GitHub blob links into raw links; leave everything else untouched."""
    text = str(source or "").strip().strip("\"'")
    if not text:
        return ""
    text = text.replace(" ", "%20")
    m = re.match(r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/blob/(.+)$", text, re.I)
    if m:
        user, repo, rest = m.groups()
        return f"https://raw.githubusercontent.com/{user}/{repo}/{rest}"
    m = re.match(r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/?$", text, re.I)
    if m:
        user, repo = m.groups()
        return f"https://raw.githubusercontent.com/{user}/{repo}/HEAD/README.md"
    m = re.match(r"^https?://gist\.github\.com/([^/]+)/([^/]+)/?$", text, re.I)
    if m:
        user, gid = m.groups()
        return f"https://gist.githubusercontent.com/{user}/{gid}/raw"
    if text.startswith("github.com/"):
        return normalize_source_url("https://" + text)
    return text


def fresh_fetch_url(url: str) -> str:
    """Add a cache-buster to GitHub raw URLs so a new commit is seen immediately."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if parts.hostname not in ("raw.githubusercontent.com", "gist.githubusercontent.com"):
        return url
    stamp = f"t={int(time.time() * 1000)}"
    query = f"{parts.query}&{stamp}" if parts.query else stamp
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def read_source_text(source: str, timeout: float = 10.0) -> tuple[str | None, SourceResult]:
    """Fetch and decode one source (http/https URL or local file); returns (text, result)."""
    url = normalize_source_url(source)
    if not url:
        return None, SourceResult(source, False, error="empty source")

    # Local file support (handy for tests and manual lists).
    local_path: Path | None = None
    if url.lower().startswith("file://"):
        local_path = Path(url[7:])
    elif not re.match(r"^https?://", url, re.I):
        local_path = Path(url)
    if local_path is not None:
        try:
            data = local_path.read_bytes()[: MAX_SOURCE_BYTES + 1]
        except OSError as exc:
            return None, SourceResult(source, False, error=f"cannot read local file: {exc}")
        if len(data) > MAX_SOURCE_BYTES:
            return None, SourceResult(source, False, error="source is larger than 2 MB")
        return data.decode("utf-8-sig", errors="replace"), SourceResult(source, True, bytes=len(data))

    request = urllib.request.Request(
        fresh_fetch_url(url),
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
            "Cache-Control": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=float(timeout)) as resp:
            data = resp.read(MAX_SOURCE_BYTES + 1)
        if len(data) > MAX_SOURCE_BYTES:
            return None, SourceResult(source, False, error="source is larger than 2 MB")
        return data.decode("utf-8-sig", errors="replace"), SourceResult(source, True, bytes=len(data))
    except urllib.error.HTTPError as exc:
        return None, SourceResult(source, False, error=f"HTTP {exc.code}")
    except urllib.error.URLError as exc:
        return None, SourceResult(source, False, error=f"network error: {exc.reason}")
    except Exception as exc:  # noqa: BLE001 - timeout, TLS, DNS...
        return None, SourceResult(source, False, error=f"{type(exc).__name__}: {exc}")


def fetch_source(source: str, timeout: float = 10.0) -> SourceResult:
    """Fetch one source and return only its result metadata."""
    _, result = read_source_text(source, timeout)
    return result


def run_update(
    cfg: Config,
    pool: TargetPool | None = None,
    *,
    sources: list[str] | None = None,
    verify: bool | None = None,
    max_targets: int | None = None,
    timeout: float | None = None,
    save: bool = True,
    progress: ProgressFn | None = None,
) -> UpdateReport:
    """Fetch IP lists, filter, optionally verify, pick the final set and save."""
    started = time.perf_counter()
    report = UpdateReport()

    def say(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:  # noqa: BLE001
                pass

    srcs = [normalize_source_url(s) for s in (sources if sources is not None else cfg.UPDATE_SOURCES)]
    srcs = [s for s in srcs if s]
    do_verify = cfg.UPDATE_VERIFY if verify is None else bool(verify)
    limit = int(cfg.UPDATE_MAX if max_targets is None else max_targets)
    limit = max(1, min(64, limit))
    fetch_timeout = float(cfg.UPDATE_TIMEOUT if timeout is None else timeout)
    report.verified = do_verify

    if not srcs:
        report.errors.append("no UPDATE_SOURCES configured (add a GitHub raw URL in Settings)")
        report.elapsed = time.perf_counter() - started
        return report

    say(f"Fetching {len(srcs)} source(s)...")
    combined: list[Target] = []
    seen: set[str] = set()
    for source in srcs:
        text, result = read_source_text(source, fetch_timeout)
        report.sources.append(result)
        if not result.ok or text is None:
            say(f"  [fail] {source} -> {result.error}")
            report.errors.append(f"{source}: {result.error}")
            continue
        targets, stats = parse_entries(
            text,
            default_port=cfg.TARGET_PORT,
            exclude_cloudflare=cfg.EXCLUDE_CLOUDFLARE,
            allow_private=False,
            max_items=5000,
        )
        report.stats.raw += stats.raw
        report.stats.valid += stats.valid
        report.stats.excluded_cloudflare += stats.excluded_cloudflare
        report.stats.excluded_private += stats.excluded_private
        report.stats.excluded_invalid += stats.excluded_invalid
        report.stats.duplicates += stats.duplicates
        added = 0
        for t in targets:
            if t.key not in seen:
                seen.add(t.key)
                combined.append(t)
                added += 1
        say(
            f"  [ok]   {source} -> {result.bytes} B, {added} new"
            f" (cf-filtered {stats.excluded_cloudflare}, invalid {stats.excluded_invalid + stats.excluded_private})"
        )

    report.candidates = len(combined)
    if not combined:
        report.errors.append("no usable non-Cloudflare IPv4 targets found in the sources")
        report.elapsed = time.perf_counter() - started
        return report

    final: list[Target] = []
    latencies: dict[str, float] = {}
    if do_verify:
        say(f"Probing {len(combined)} candidate(s) (timeout {cfg.PROBE_TIMEOUT}s)...")
        workers = max(1, min(16, len(combined)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(probe_target, t.ip, t.port, cfg.PROBE_TIMEOUT): t for t in combined}
            for fut in as_completed(futures):
                t = futures[fut]
                try:
                    ok, ms = fut.result()
                except Exception:  # noqa: BLE001
                    ok, ms = False, None
                if ok and ms is not None:
                    latencies[t.key] = ms
        alive = sorted((t for t in combined if t.key in latencies), key=lambda t: latencies[t.key])
        report.alive = len(alive)
        final = alive[:limit]
        say(f"  alive: {len(alive)}/{len(combined)} -> keeping {len(final)}")
        if not final:
            report.errors.append("none of the fetched IPs answered TCP; existing list kept")
            report.elapsed = time.perf_counter() - started
            return report
    else:
        final = combined[:limit]
        say(f"  skipping probe (fast mode) -> keeping first {len(final)}")

    report.targets = final
    report.latencies = latencies
    report.ok = True

    if save:
        cfg.TARGET_IPS = [t.key for t in final]
        cfg.TARGET_IP = final[0].ip
        cfg.TARGET_PORT = final[0].port
        cfg.LAST_UPDATE = time.strftime("%Y-%m-%d %H:%M:%S")
        cfg.save()
        report.saved = True
        if pool is not None:
            pool.set_targets(final)
            # The probe we just did is real health data; carry it into the pool.
            for t in final:
                if t.key in latencies:
                    pool.apply_probe(t, True, latencies[t.key])
    report.elapsed = time.perf_counter() - started
    logmod.log("ok", f"update: saved {len(final)} target(s) from {report.sources_ok}/{len(report.sources)} source(s) in {report.elapsed:.1f}s")
    return report


def maybe_auto_update(cfg: Config, pool: TargetPool | None = None, progress: ProgressFn | None = None) -> UpdateReport | None:
    """Run the GitHub update on start when enabled and the list is stale."""
    if not cfg.AUTO_UPDATE_ON_START or not cfg.UPDATE_SOURCES:
        return None
    age = cfg.update_age_hours()
    if age is not None and cfg.UPDATE_MAX_AGE_HOURS > 0 and age < cfg.UPDATE_MAX_AGE_HOURS:
        return None
    return run_update(cfg, pool, progress=progress)
