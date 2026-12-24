"""WinDivert decoy injector for the two SNI-spoof methods.

ghost (picked from GhostSNI's confirmed set - ws-ts-ack-tlsalert)
    The third handshake ACK is used as the template for an out-of-window
    synthetic ClientHello carrying an Iranian fake SNI, shaped as a canonical
    ACK+RST with zero window and Timestamp/NOP options, followed by a separate
    plaintext TLS close_notify record.  The real ClientHello stays untouched.

mask (new - SNI-Mask, not part of GhostSNI)
    The real ClientHello is cloned and only its SNI is swapped for an
    equal-length Iranian whitelisted domain (so the clone is byte-for-byte a
    genuine-looking Iranian handshake).  The clone is sent behind the real
    sequence number with PSH+ACK (no RST, no alert, no fragmentation) and the
    untouched real ClientHello follows.  The real server discards the clone as
    old data, the DPI latches onto the Iranian SNI.

Both builders are pure functions over pydivert Packet objects, so they can be
unit-tested without opening WinDivert.
"""

from __future__ import annotations

import os
import random
import threading
import time
from dataclasses import dataclass

try:  # Windows only; imported lazily by pydivert itself
    from pydivert import Packet, WinDivert
except Exception:  # pragma: no cover - non-Windows dev machines
    Packet = None  # type: ignore[assignment]
    WinDivert = None  # type: ignore[assignment]

from . import log as logmod
from .config import Config
from .tls import (
    TLS_CLOSE_NOTIFY,
    TLS_HANDSHAKE,
    HANDSHAKE_CLIENT_HELLO,
    build_ts_nop_options,
    make_client_hello,
    parse_client_hello,
    rewrite_sni,
    same_length_sni,
    set_tcp_options,
)

MASK32 = 0xFFFFFFFF
REGISTER_TTL = 20.0  # seconds an armed local port waits for its handshake
MIN_OFFSET = 2048


class DecoyError(RuntimeError):
    """Raised when the WinDivert injector cannot start."""


@dataclass
class InjectorStats:
    decoys: int = 0
    alerts: int = 0
    skipped: int = 0
    errors: int = 0


@dataclass(slots=True)
class Arm:
    local_port: int
    dst_ip: str
    dst_port: int
    expires_at: float
    sni: str


@dataclass
class _ConnState:
    syn_seq: int | None = None
    done: bool = False


# --------------------------------------------------------------------------- pure builders
def _require_packet() -> None:
    if Packet is None:
        raise DecoyError("pydivert is not installed; run: python -m pip install pydivert")


def _clone_packet(base: object) -> object:
    _require_packet()
    return Packet(raw=bytes(base.raw))


def build_ghost_main(base: object, syn_seq: int, fake_hello: bytes, *, offset: int = 0) -> object:
    """Out-of-window synthetic ClientHello shaped as ACK+RST win0 + TS/NOP."""
    decoy = _clone_packet(base)
    decoy.tcp.payload = fake_hello
    existing = bytes(base.tcp.raw[20 : base.tcp.header_len])
    try:
        set_tcp_options(decoy, build_ts_nop_options(existing, noop=4))
    except ValueError:
        pass
    decoy.tcp.window_size = 0
    decoy.tcp.rst = True
    decoy.tcp.psh = False
    decoy.tcp.ack = True
    if offset and offset > 0:
        seq = (syn_seq + 1 - offset) & MASK32
    else:
        # GhostSNI "wrong_seq auto": the decoy ends exactly at syn+1, i.e. it
        # looks like a retransmission of already delivered bytes.
        seq = (syn_seq + 1 - len(fake_hello)) & MASK32
    decoy.tcp.seq_num = seq
    if decoy.ipv4:
        decoy.ipv4.ident = (decoy.ipv4.ident + 1) & 0xFFFF
    return decoy


def build_ghost_alert(base: object, seq: int, alert_payload: bytes = TLS_CLOSE_NOTIFY) -> object:
    """Plaintext TLS close_notify on the same old sequence (separate packet)."""
    alert = _clone_packet(base)
    alert.tcp.payload = alert_payload
    existing = bytes(base.tcp.raw[20 : base.tcp.header_len])
    try:
        set_tcp_options(alert, build_ts_nop_options(existing, noop=4))
    except ValueError:
        pass
    alert.tcp.window_size = 0
    alert.tcp.rst = False
    alert.tcp.fin = False
    alert.tcp.syn = False
    alert.tcp.psh = True
    alert.tcp.ack = True
    alert.tcp.seq_num = seq & MASK32
    if alert.ipv4:
        alert.ipv4.ident = (alert.ipv4.ident + 1) & 0xFFFF
    return alert


def build_mask_decoy(base: object, decoy_payload: bytes, offset: int) -> object:
    """Out-of-window clone of the real ClientHello (PSH+ACK, no RST)."""
    decoy = _clone_packet(base)
    decoy.tcp.payload = decoy_payload
    decoy.tcp.psh = True
    decoy.tcp.ack = True
    decoy.tcp.rst = False
    decoy.tcp.fin = False
    decoy.tcp.syn = False
    decoy.tcp.seq_num = (base.tcp.seq_num - max(MIN_OFFSET, int(offset))) & MASK32
    if decoy.ipv4:
        decoy.ipv4.ident = (decoy.ipv4.ident + 1) & 0xFFFF
    return decoy


def mask_offset(cfg: Config, decoy_len: int, rng: random.Random | None = None) -> int:
    """Distance behind the real sequence; always keeps the decoy out of window."""
    minimum = max(MIN_OFFSET, decoy_len + 1)
    if cfg.DECOY_RANDOM_OFFSET:
        rand = rng or random
        return rand.randint(minimum, 0xFFFF)
    return max(minimum, int(cfg.DECOY_SEQ_OFFSET))


# --------------------------------------------------------------------------- injector
class DecoyInjector:
    """Thread-safe WinDivert decoy sender (all WinDivert calls happen on one thread)."""

    def __init__(self, cfg: Config, targets: list[tuple[str, int]], method: str | None = None):
        self.cfg = cfg
        self.method = str(method or cfg.METHOD).strip().lower()
        self.targets = [(str(ip), int(port)) for ip, port in targets]
        pool = [d for d in cfg.sni_pool() if len(d) <= 200]
        self.snis = pool or ["soft98.ir"]
        self.stats = InjectorStats()
        self._lock = threading.RLock()
        self._pending: dict[int, Arm] = {}
        self._states: dict[int, _ConnState] = {}
        self._sni_rr = 0
        self._rng = random.Random()
        self._handle = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._warned = False

    # ------------------------------------------------------------------ lifecycle
    @property
    def enabled(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.method == "off":
            return
        if self.method not in ("mask", "ghost"):
            raise DecoyError(f"unknown method {self.method!r}")
        if os.name != "nt":
            raise DecoyError("the decoy injector needs Windows (WinDivert)")
        if WinDivert is None or Packet is None:
            raise DecoyError("pydivert is not installed; run: python -m pip install pydivert")
        if self._thread is not None:
            return
        self._stop.clear()
        self._handle = self._open()
        self._thread = threading.Thread(target=self._run, name="snibypass-windivert", daemon=True)
        self._thread.start()
        logmod.log(
            "info",
            f"injector armed: method={self.method} targets={len(self.targets)} fake SNIs={len(self.snis)}",
        )

    def stop(self) -> None:
        self._stop.set()
        handle = self._handle
        self._handle = None
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        with self._lock:
            self._pending.clear()
            self._states.clear()

    def _filter(self) -> str:
        clauses = " or ".join(f"(ip.DstAddr == {ip} and tcp.DstPort == {port})" for ip, port in self.targets)
        if not clauses:
            raise DecoyError("no target endpoints configured for the injector")
        return f"outbound and tcp and ({clauses})"

    def _open(self):
        try:
            handle = WinDivert(self._filter())
            handle.open()
            return handle
        except Exception as exc:  # noqa: BLE001
            text = str(exc).lower()
            if "access" in text or "denied" in text or "error 5" in text or "privilege" in text:
                raise DecoyError(
                    "WinDivert needs Administrator rights - start SNiBypass.bat (accept UAC) "
                    "or choose method 'off' in the Methods menu"
                ) from exc
            raise DecoyError(f"cannot open WinDivert: {exc}") from exc

    # ------------------------------------------------------------------ registration
    def register(self, local_port: int, dst_ip: str, dst_port: int) -> bool:
        """Arm a local outbound port; the next handshake gets one decoy."""
        if not self.enabled:
            return False
        with self._lock:
            sni = self.snis[self._sni_rr % len(self.snis)]
            self._sni_rr += 1
            self._pending[int(local_port)] = Arm(
                local_port=int(local_port),
                dst_ip=str(dst_ip),
                dst_port=int(dst_port),
                expires_at=time.monotonic() + REGISTER_TTL,
                sni=sni,
            )
            self._states.pop(int(local_port), None)
        return True

    def unregister(self, local_port: int) -> None:
        with self._lock:
            self._pending.pop(int(local_port), None)
            self._states.pop(int(local_port), None)

    def _finish(self, port: int, state: _ConnState) -> None:
        state.done = True
        with self._lock:
            self._pending.pop(port, None)
            self._states.pop(port, None)

    # ------------------------------------------------------------------ WinDivert thread
    def _run(self) -> None:
        handle = self._handle
        if handle is None:
            return
        while not self._stop.is_set():
            try:
                packet = handle.recv()
            except Exception:  # noqa: BLE001 - closing the handle lands here
                if not self._stop.is_set():
                    logmod.log("warn", "WinDivert recv failed; injector stopped")
                break
            passed = False
            try:
                passed = self._process(handle, packet)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors += 1
                if not self._warned:
                    self._warned = True
                    logmod.log("warn", f"decoy injection failed: {exc!r}")
            if not passed:
                try:
                    handle.send(packet, recalculate_checksum=False)
                except Exception:  # noqa: BLE001
                    if not self._stop.is_set():
                        logmod.log("warn", "WinDivert send failed; injector stopped")
                    break

    def _process(self, handle, packet) -> bool:
        """Handle one outbound packet. Returns True if the original was already sent."""
        tcp = packet.tcp
        if tcp is None:
            return False
        port = int(packet.src_port)
        dst_ip = packet.ip.dst_addr
        dst_port = int(packet.dst_port)
        now = time.monotonic()
        with self._lock:
            arm = self._pending.get(port)
            if arm is None:
                return False
            if now > arm.expires_at:
                self._pending.pop(port, None)
                self._states.pop(port, None)
                return False
            if arm.dst_ip != dst_ip or arm.dst_port != dst_port:
                return False
            state = self._states.get(port)
            if state is None:
                state = _ConnState()
                self._states[port] = state
        payload = bytes(packet.payload or b"")

        if self.method == "ghost":
            # 1) remember the client's ISN from the SYN
            if tcp.syn and not tcp.ack and not payload:
                if state.syn_seq is None:
                    state.syn_seq = int(tcp.seq_num) & MASK32
                return False
            # 2) third handshake ACK: pass the real ACK, then inject the decoys
            if (
                not state.done
                and tcp.ack
                and not tcp.syn
                and not tcp.rst
                and not tcp.fin
                and not payload
            ):
                if state.syn_seq is None:
                    # The SYN was missed (handle armed late): on the third ACK
                    # the sequence number is still client_isn + 1.
                    state.syn_seq = (int(tcp.seq_num) - 1) & MASK32
                handle.send(packet, recalculate_checksum=False)
                try:
                    self._emit_ghost(handle, packet, state, arm)
                finally:
                    self._finish(port, state)
                return True
            return False

        # mask: build the decoy from the first real ClientHello, send it first
        if (
            not state.done
            and payload
            and payload[0] == TLS_HANDSHAKE
            and len(payload) >= 9
            and payload[5] == HANDSHAKE_CLIENT_HELLO
        ):
            try:
                self._emit_mask(handle, packet, payload)
            finally:
                self._finish(port, state)
        return False

    # ------------------------------------------------------------------ emitters
    def _emit_ghost(self, handle, base, state: _ConnState, arm: Arm) -> None:
        fake = make_client_hello(arm.sni)
        main = build_ghost_main(base, state.syn_seq or 0, fake)
        handle.send(main, recalculate_checksum=True)
        self.stats.decoys += 1
        if self.cfg.DECOY_ALERT:
            alert = build_ghost_alert(base, int(main.tcp.seq_num))
            handle.send(alert, recalculate_checksum=True)
            self.stats.alerts += 1
        logmod.log("debug", f"ghost decoy: sni={arm.sni} len={len(fake)} seq={int(main.tcp.seq_num)}")

    def _emit_mask(self, handle, base, payload: bytes) -> None:
        info = parse_client_hello(payload)
        if info is not None and info.sni:
            fake_host = same_length_sni(
                len(info.sni), self.snis, self._rng, allow_padded=bool(self.cfg.MASK_PAD_SNI)
            )
            decoy_payload = rewrite_sni(payload, fake_host)
            if decoy_payload is not None and len(decoy_payload) > max(len(payload), 1400):
                # Never emit a decoy larger than the real segment that would
                # risk exceeding the path MTU; the clone can be swapped for the
                # compact synthetic hello with the same whitelisted SNI.
                decoy_payload = make_client_hello(fake_host)
                note = f"clone -> {fake_host} (synthetic, length {len(fake_host)}B)"
            elif decoy_payload is None:
                decoy_payload = make_client_hello(self.snis[self._rng.randrange(len(self.snis))])
                note = "synthetic fallback"
            else:
                note = f"clone {info.sni} -> {fake_host} ({len(fake_host)}B{'' if len(fake_host) == len(info.sni) else ' adjusted'})"
        else:
            decoy_payload = make_client_hello(self.snis[self._rng.randrange(len(self.snis))])
            note = "synthetic fallback (hello split across segments)"
        offset = mask_offset(self.cfg, len(decoy_payload), self._rng)
        decoy = build_mask_decoy(base, decoy_payload, offset)
        handle.send(decoy, recalculate_checksum=True)
        self.stats.decoys += 1
        logmod.log("debug", f"mask decoy: {note} len={len(decoy_payload)} offset={offset}")
