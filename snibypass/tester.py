"""End-to-end relay test: real TLS handshake + HTTP request through SNiBypass."""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.request
from dataclasses import dataclass

from .config import Config, METHODS
from .ips import TargetPool, make_targets
from .proxy import RelayService


@dataclass
class TestResult:
    ok: bool
    method: str
    domain: str
    target: str
    latency_ms: float | None = None
    http_status: str = ""
    error: str = ""
    decoys: int = 0

    def line(self) -> str:
        state = "PASS" if self.ok else "FAIL"
        extra = self.http_status or self.error or ""
        ms = f"{self.latency_ms:.0f} ms" if self.latency_ms is not None else "-"
        return f"{state:4}  {self.method:5}  {ms:>8}  {extra}"


def doh_resolve(domain: str, timeout: float = 5.0) -> tuple[str | None, str]:
    """Resolve an A record over DoH (immune to poisoned local DNS)."""
    errors: list[str] = []
    for endpoint in ("https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"):
        url = f"{endpoint}?name={domain}&type=A"
        request = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "SNiBypass/1.0"})
        try:
            ctx = ssl.create_default_context()
            with urllib.request.urlopen(request, timeout=timeout, context=ctx) as resp:
                payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            answers = [a for a in payload.get("Answer", []) if isinstance(a, dict) and a.get("type") == 1]
            if answers:
                return str(answers[0].get("data")), endpoint
            errors.append(f"{endpoint}: no A record")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{endpoint}: {type(exc).__name__}")
    # Fallback: system resolver
    try:
        infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0], "system-dns"
    except OSError as exc:
        errors.append(f"system-dns: {exc}")
    return None, "; ".join(errors)


def _test_config(cfg: Config, method: str, ip: str, port: int, timeout: float) -> Config:
    data = cfg.to_dict()
    data.update(
        {
            "METHOD": method,
            "LISTEN_HOST": "127.0.0.1",
            "LISTEN_PORT": 0,
            "TARGET_IPS": [f"{ip}:{port}"],
            "TARGET_IP": ip,
            "TARGET_PORT": port,
            "CONNECT_RETRIES": 1,
            "CONNECT_TIMEOUT": min(float(cfg.CONNECT_TIMEOUT), max(1.0, timeout / 2)),
            "HEALTH_INTERVAL": 0,
            "PROBE_TIMEOUT": 1.5,
            "AUTO_UPDATE_ON_START": False,
        }
    )
    return Config(data, cfg.path)


def test_method(
    cfg: Config,
    method: str,
    domain: str,
    ip: str,
    *,
    port: int = 443,
    timeout: float = 8.0,
    path: str = "/",
) -> TestResult:
    """Start a temporary relay with *method* and try a real HTTPS request through it."""
    method = method.lower()
    result = TestResult(ok=False, method=method, domain=domain, target=f"{ip}:{port}")
    if method not in METHODS:
        result.error = f"unknown method {method!r}"
        return result

    temp_cfg = _test_config(cfg, method, ip, port, timeout)
    pool = TargetPool(make_targets([(ip, port)]))
    service = RelayService(temp_cfg, pool)
    tls_sock: socket.socket | None = None
    started = time.perf_counter()
    try:
        service.start()
        local_port = service.local_port
        if not local_port:
            raise RuntimeError("test relay did not open a local port")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        raw = socket.create_connection(("127.0.0.1", local_port), timeout=timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.settimeout(timeout)
        tls_started = time.perf_counter()
        tls_sock = ctx.wrap_socket(raw, server_hostname=domain)
        handshake_ms = (time.perf_counter() - tls_started) * 1000.0
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            "User-Agent: SNiBypass-Test/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(request)
        data = b""
        while len(data) < 8192:
            try:
                chunk = tls_sock.recv(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            data += chunk
        result.latency_ms = round(handshake_ms, 1)
        if data.startswith(b"HTTP/"):
            result.http_status = data.split(b"\r\n", 1)[0].decode("latin-1", errors="replace").strip()
            result.ok = True
        elif data:
            result.http_status = f"{len(data)} bytes (non-HTTP reply)"
            result.ok = True
        else:
            result.error = "TLS handshake ok but empty reply (DPI reset or server closed)"
    except ssl.SSLError as exc:
        result.error = f"TLS handshake failed: {str(exc)[:120]}"
    except (socket.timeout, TimeoutError):
        result.error = f"timeout after {timeout:.0f}s"
    except ConnectionResetError as exc:
        result.error = f"connection reset: {exc}"
    except ConnectionRefusedError as exc:
        result.error = f"connection refused: {exc}"
    except Exception as exc:  # noqa: BLE001 - DecoyError, ServiceError, OSError...
        result.error = str(exc)[:160]
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
        try:
            if service.injector is not None:
                result.decoys = service.injector.stats.decoys
        finally:
            service.stop()
        if result.latency_ms is None and result.ok:
            result.latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
    return result


def auto_test(
    cfg: Config,
    domain: str,
    ip: str | None = None,
    *,
    port: int = 443,
    methods: tuple[str, ...] = ("mask", "ghost", "off"),
    timeout: float = 8.0,
    progress=None,
) -> tuple[str | None, list[TestResult]]:
    """Try several methods against one domain; returns (ip, results)."""
    resolved = ip
    resolve_note = "manual --ip"
    if not resolved:
        resolved, resolve_note = doh_resolve(domain, timeout=min(6.0, timeout))
    results: list[TestResult] = []
    if not resolved:
        results.append(TestResult(False, "dns", domain, "-", error=f"cannot resolve {domain}: {resolve_note}"))
        return None, results
    for method in methods:
        if progress:
            try:
                progress(f"testing {method} via {resolved}:{port} (SNI {domain}) ...")
            except Exception:  # noqa: BLE001
                pass
        results.append(test_method(cfg, method, domain, resolved, port=port, timeout=timeout))
    return resolved, results
