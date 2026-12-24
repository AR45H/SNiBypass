"""Local TCP relay with smart multi-IP failover, health monitor and decoy injector."""

from __future__ import annotations

import socket
import threading
import time

from . import log as logmod
from .config import Config
from .injector import DecoyInjector
from .ips import Target, TargetPool, make_targets

BUFFER_SIZE = 65536


class ServiceError(RuntimeError):
    """Raised when the relay cannot start (port busy, WinDivert failure...)."""


def _tune_socket(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    if hasattr(socket, "SIO_KEEPALIVE_VALS"):
        try:
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 30000, 10000))
        except (OSError, ValueError):
            pass


class RelayService:
    """Owns the listener, the target pool, the health thread and the injector."""

    def __init__(self, cfg: Config, pool: TargetPool | None = None):
        self.cfg = cfg
        self.pool = pool if pool is not None else TargetPool(make_targets(cfg.endpoints()))
        self.injector: DecoyInjector | None = None
        if cfg.METHOD != "off":
            self.injector = DecoyInjector(cfg, [(t.ip, t.port) for t in self.pool.targets()], cfg.METHOD)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._health_thread: threading.Thread | None = None
        self._conn_threads: set[threading.Thread] = set()
        self._sockets: set[socket.socket] = set()
        self._stats = self._fresh_stats()
        self.local_port: int | None = None
        self.running = False
        self.last_error = ""

    @staticmethod
    def _fresh_stats() -> dict:
        return {
            "connections": 0,
            "active": 0,
            "failed_conns": 0,
            "failovers": 0,
            "bytes_up": 0,
            "bytes_down": 0,
            "started_at": 0.0,
        }

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self.running:
            return
        cfg = self.cfg
        self._stop.clear()
        self.last_error = ""

        # 1) Bind the local listener first, so a busy port never leaves WinDivert open.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if exclusive is not None:
                listener.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        except OSError:
            pass
        try:
            listener.bind((cfg.LISTEN_HOST, int(cfg.LISTEN_PORT)))
            listener.listen(256)
            listener.settimeout(0.4)
        except OSError as exc:
            try:
                listener.close()
            except OSError:
                pass
            raise ServiceError(
                f"cannot listen on {cfg.LISTEN_HOST}:{cfg.LISTEN_PORT} - {exc}. "
                "Change LISTEN_PORT in Settings or close the program using that port."
            ) from exc
        self._listener = listener
        self.local_port = listener.getsockname()[1]

        # 2) Arm the decoy injector (raises DecoyError with a clear message).
        if self.injector is not None:
            try:
                self.injector.start()
            except Exception:
                try:
                    listener.close()
                except OSError:
                    pass
                self._listener = None
                raise

        # 3) Go live.
        with self._lock:
            self._stats = self._fresh_stats()
            self._stats["started_at"] = time.time()
        self.running = True
        logmod.log(
            "ok",
            f"relay listening on {cfg.LISTEN_HOST}:{self.local_port} | method={cfg.METHOD} | "
            f"targets={len(self.pool)} | fake SNI={cfg.FAKE_SNI}",
        )

        self._accept_thread = threading.Thread(target=self._accept_loop, name="snibypass-accept", daemon=True)
        self._accept_thread.start()
        self._health_thread = threading.Thread(target=self._health_loop, name="snibypass-health", daemon=True)
        self._health_thread.start()

    def stop(self) -> None:
        self._stop.set()
        listener = self._listener
        self._listener = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            sockets = list(self._sockets)
            threads = list(self._conn_threads)
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(timeout=1.0)
        if self._accept_thread is not None and self._accept_thread is not threading.current_thread():
            self._accept_thread.join(timeout=1.5)
        self._accept_thread = None
        if self._health_thread is not None and self._health_thread is not threading.current_thread():
            self._health_thread.join(timeout=1.5)
        self._health_thread = None
        if self.injector is not None:
            self.injector.stop()
        was_running = self.running
        self.running = False
        self.local_port = None
        if was_running:
            logmod.log("info", "relay stopped")

    # ------------------------------------------------------------------ accept / relay
    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self._stop.is_set():
            try:
                client, addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self._stop.is_set():
                try:
                    client.close()
                except OSError:
                    pass
                break
            with self._lock:
                active = self._stats["active"]
                max_conns = int(self.cfg.MAX_CONNECTIONS)
            if active >= max_conns:
                logmod.log("warn", f"connection limit {max_conns} reached; dropping {addr[0]}")
                try:
                    client.close()
                except OSError:
                    pass
                continue
            thread = threading.Thread(
                target=self._handle_client, args=(client, addr), name="snibypass-conn", daemon=True
            )
            with self._lock:
                self._conn_threads.add(thread)
            thread.start()

    def _bump(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._stats[key] = self._stats.get(key, 0) + amount

    def _handle_client(self, client: socket.socket, addr: tuple) -> None:
        try:
            self._handle_client_inner(client, addr)
        finally:
            with self._lock:
                self._conn_threads.discard(threading.current_thread())

    def _handle_client_inner(self, client: socket.socket, addr: tuple) -> None:
        cfg = self.cfg
        self._bump("connections", 1)
        retries = max(1, int(cfg.CONNECT_RETRIES))
        targets = self.pool.candidates(retries)
        upstream: socket.socket | None = None
        chosen: Target | None = None
        tried = 0

        for target in targets:
            tried += 1
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _tune_socket(sock)
            local_port: int | None = None
            armed = False
            try:
                # Bind first so we know our source port before connect(); the
                # injector must be armed before the handshake starts.
                sock.bind(("0.0.0.0", 0))
                local_port = int(sock.getsockname()[1])
                if self.injector is not None and self.injector.enabled:
                    armed = self.injector.register(local_port, target.ip, target.port)
                sock.settimeout(float(cfg.CONNECT_TIMEOUT))
                started = time.perf_counter()
                rc = sock.connect_ex((target.ip, target.port))
                if rc != 0:
                    raise OSError(f"connect failed (code {rc})")
                latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
                sock.settimeout(None)
                upstream = sock
                chosen = target
                self.pool.mark_ok(target, latency_ms)
                if tried > 1:
                    self._bump("failovers", tried - 1)
                    logmod.log("info", f"failover: {addr[0]} -> {target.key} ({latency_ms} ms, attempt {tried})")
                else:
                    logmod.log("debug", f"conn {addr[0]} -> {target.key} ({latency_ms} ms)")
                break
            except OSError as exc:
                if self.injector is not None and local_port is not None:
                    if armed:
                        self.injector.unregister(local_port)
                try:
                    sock.close()
                except OSError:
                    pass
                self.pool.mark_fail(target, cooldown=float(cfg.COOLDOWN_SECONDS))
                logmod.log("warn", f"target {target.key} failed: {exc}")

        if upstream is None or chosen is None:
            self._bump("failed_conns", 1)
            logmod.log("warn", f"no reachable target for {addr[0]} after {tried} attempt(s)")
            try:
                client.close()
            except OSError:
                pass
            return

        _tune_socket(client)
        with self._lock:
            self._sockets.add(client)
            self._sockets.add(upstream)
            self._stats["active"] += 1
        try:
            self._relay(client, upstream)
        finally:
            with self._lock:
                self._sockets.discard(client)
                self._sockets.discard(upstream)
                self._stats["active"] = max(0, self._stats["active"] - 1)
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        aborted = threading.Event()

        def close_both() -> None:
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass

        def pump(src: socket.socket, dst: socket.socket, counter: str) -> None:
            try:
                while not aborted.is_set():
                    try:
                        data = src.recv(BUFFER_SIZE)
                    except OSError:
                        aborted.set()
                        break
                    if not data:
                        break
                    try:
                        dst.sendall(data)
                    except OSError:
                        aborted.set()
                        break
                    self._bump(counter, len(data))
            finally:
                if aborted.is_set():
                    close_both()
                else:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

        up = threading.Thread(target=pump, args=(client, upstream, "bytes_up"), name="snibypass-up", daemon=True)
        down = threading.Thread(target=pump, args=(upstream, client, "bytes_down"), name="snibypass-down", daemon=True)
        up.start()
        down.start()
        up.join()
        down.join()

    # ------------------------------------------------------------------ health
    def _health_loop(self) -> None:
        # Initial probe so the dashboard immediately shows which IPs are usable.
        try:
            rows = self.pool.probe_all(float(self.cfg.PROBE_TIMEOUT))
            online = sum(1 for row in rows if row["status"] == "online")
            logmod.log("info", f"health probe: {online}/{len(rows)} target(s) online")
        except Exception as exc:  # noqa: BLE001
            logmod.log("warn", f"initial health probe failed: {exc!r}")
        interval = int(self.cfg.HEALTH_INTERVAL)
        while interval > 0 and not self._stop.wait(interval):
            if not self.running:
                break
            try:
                self.pool.probe_all(float(self.cfg.PROBE_TIMEOUT))
            except Exception as exc:  # noqa: BLE001
                logmod.log("debug", f"health probe failed: {exc!r}")

    # ------------------------------------------------------------------ reporting
    def snapshot(self) -> dict:
        with self._lock:
            stats = dict(self._stats)
        injector = self.injector
        stats.update(
            {
                "running": self.running,
                "method": self.cfg.METHOD,
                "listen": f"{self.cfg.LISTEN_HOST}:{self.local_port or self.cfg.LISTEN_PORT}",
                "uptime": max(0.0, time.time() - stats["started_at"]) if stats["started_at"] else 0.0,
                "decoys": injector.stats.decoys if injector else 0,
                "alerts": injector.stats.alerts if injector else 0,
                "injector_errors": injector.stats.errors if injector else 0,
                "injector_active": bool(injector and injector.enabled),
                "targets_total": len(self.pool),
                "targets_healthy": self.pool.healthy_count(),
                "rows": self.pool.rows(),
            }
        )
        return stats
