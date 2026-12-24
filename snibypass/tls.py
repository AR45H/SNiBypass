"""TLS ClientHello helpers for SNI spoofing.

* parse a single-record ClientHello and locate the SNI span
* rewrite the SNI (lengths fixed at every level)
* pick an Iranian fake SNI that matches the real SNI length exactly
* build the 517-byte synthetic ClientHello used by the ghost recipe
* build TCP Timestamp/NOP options for the decoy packet

The synthetic hello layout is adapted from patterniha/SNI-Spoofing
(https://github.com/patterniha/SNI-Spoofing, GPL-3.0), the same template
family used by GhostSNI.
"""

from __future__ import annotations

import os
import random
import struct
import time
from dataclasses import dataclass

TLS_HANDSHAKE = 0x16
HANDSHAKE_CLIENT_HELLO = 0x01
EXT_SERVER_NAME = 0x0000
NAME_TYPE_HOST = 0x00
MAX_SNI_LEN = 253

TLS_CLOSE_NOTIFY = bytes.fromhex("15030300020100")

# 517-byte TLS 1.3 ClientHello template ("mci.ir" placeholder SNI).
_TEMPLATE_HEX = (
    "1603010200010001fc030341d5b549d9cd1adfa7296c8418d157dc7b624c842824ff493b9375bb48d34f2b20bf018bcc90a7c89a230094815ad0c15b736e38c01209d72d282cb5e2105328150024130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b006700ff0100018f0000000b00090000066d63692e6972000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000010000e000c02683208687474702f312e310016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d0020435bacc4d05f9d41fef44ab3ad55616c36e0613473e2338770efdaa98693d217001500d5000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
)
_TEMPLATE = bytes.fromhex(_TEMPLATE_HEX)
_TEMPLATE_SNI = b"mci.ir"
_STATIC1 = _TEMPLATE[:11]
_STATIC2 = b"\x20"
_STATIC3 = _TEMPLATE[76:120]
_STATIC4 = _TEMPLATE[127 + len(_TEMPLATE_SNI) : 262 + len(_TEMPLATE_SNI)]
_STATIC5 = b"\x00\x15"


@dataclass(slots=True)
class HelloInfo:
    sni: str
    sni_start: int
    sni_end: int
    record_len: int
    hello_len: int
    ext_pos: int
    ext_body: int
    list_len_pos: int
    sni_len_pos: int


def parse_client_hello(payload: bytes) -> HelloInfo | None:
    """Parse a complete, single-record TLS ClientHello and return its SNI span.

    Returns ``None`` when the payload is not a full ClientHello with a
    host_name SNI extension (e.g. it is only the first TCP segment of a
    longer hello, or it is not TLS at all).
    """
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return None
    data = bytes(payload)
    if len(data) < 5 + 4 + 2 + 32 + 1:
        return None
    if data[0] != TLS_HANDSHAKE or data[1] != 0x03:
        return None
    record_len = struct.unpack_from(">H", data, 3)[0]
    record_end = 5 + record_len
    if record_end > len(data):
        return None
    if data[5] != HANDSHAKE_CLIENT_HELLO:
        return None
    hello_len = int.from_bytes(data[6:9], "big")
    if 9 + hello_len > record_end:
        return None

    pos = 9 + 2 + 32  # legacy_version + random
    if pos >= record_end:
        return None
    session_id_len = data[pos]
    pos += 1 + session_id_len
    if pos + 2 > record_end:
        return None
    cipher_len = struct.unpack_from(">H", data, pos)[0]
    pos += 2 + cipher_len
    if pos + 1 > record_end:
        return None
    compression_len = data[pos]
    pos += 1 + compression_len
    if pos + 2 > record_end:
        return None
    extensions_len = struct.unpack_from(">H", data, pos)[0]
    extensions_start = pos + 2
    extensions_end = min(extensions_start + extensions_len, record_end)
    pos = extensions_start

    while pos + 4 <= extensions_end:
        ext_type, ext_len = struct.unpack_from(">HH", data, pos)
        ext_body = pos + 4
        if ext_body + ext_len > extensions_end:
            return None
        if ext_type == EXT_SERVER_NAME:
            if ext_len < 5:
                return None
            list_len = struct.unpack_from(">H", data, ext_body)[0]
            name_type = data[ext_body + 2]
            if name_type != NAME_TYPE_HOST or list_len < 3:
                return None
            name_len = struct.unpack_from(">H", data, ext_body + 3)[0]
            name_start = ext_body + 5
            name_end = name_start + name_len
            if name_end > ext_body + ext_len or name_end > record_end:
                return None
            try:
                sni = data[name_start:name_end].decode("ascii")
            except UnicodeDecodeError:
                return None
            return HelloInfo(
                sni=sni,
                sni_start=name_start,
                sni_end=name_end,
                record_len=record_len,
                hello_len=hello_len,
                ext_pos=pos,
                ext_body=ext_body,
                list_len_pos=ext_body,
                sni_len_pos=name_start - 2,
            )
        pos = ext_body + ext_len
    return None


def read_sni(payload: bytes) -> str | None:
    info = parse_client_hello(payload)
    return info.sni if info else None


def rewrite_sni(payload: bytes, new_name: str) -> bytes | None:
    """Return *payload* with the SNI replaced by *new_name*.

    Every length field (SNI name, SNI list, extension, handshake, TLS record)
    is adjusted, so the result is a structurally valid ClientHello.
    """
    data = bytes(payload)
    info = parse_client_hello(data)
    if info is None:
        return None
    try:
        name = new_name.encode("idna")
    except UnicodeError:
        return None
    if not 1 <= len(name) <= MAX_SNI_LEN:
        return None

    old_len = info.sni_end - info.sni_start
    delta = len(name) - old_len
    if delta == 0:
        out = bytearray(data)
        out[info.sni_start:info.sni_end] = name
        return bytes(out)
    if not (-65535 <= delta <= 65535):
        return None

    out = bytearray(data[: info.sni_start] + name + data[info.sni_end :])
    struct.pack_into(">H", out, info.sni_len_pos, len(name))
    struct.pack_into(">H", out, info.list_len_pos, struct.unpack_from(">H", data, info.list_len_pos)[0] + delta)
    ext_len_pos = info.ext_pos + 2
    struct.pack_into(">H", out, ext_len_pos, struct.unpack_from(">H", data, ext_len_pos)[0] + delta)
    struct.pack_into(">H", out, 3, info.record_len + delta)
    new_hello_len = info.hello_len + delta
    out[6:9] = new_hello_len.to_bytes(3, "big")
    return bytes(out)


def make_client_hello(sni: str | bytes) -> bytes:
    """Build a 517-byte TLS 1.3 ClientHello carrying *sni*."""
    raw = sni.encode("idna") if isinstance(sni, str) else bytes(sni)
    if not 1 <= len(raw) <= 200:
        raise ValueError("SNI length out of range (1..200)")
    rnd = os.urandom(32)
    session_id = os.urandom(32)
    key_share = os.urandom(32)
    server_name = (
        struct.pack("!H", len(raw) + 5)
        + struct.pack("!H", len(raw) + 3)
        + b"\x00"
        + struct.pack("!H", len(raw))
        + raw
    )
    padding = struct.pack("!H", 219 - len(raw)) + b"\x00" * (219 - len(raw))
    return _STATIC1 + rnd + _STATIC2 + session_id + _STATIC3 + server_name + _STATIC4 + key_share + _STATIC5 + padding


# --------------------------------------------------------------------------- fake SNI selection
def _labels_to_len(total_chars: int, rng: random.Random) -> list[str] | None:
    """Split *total_chars* into labels (each 1..63 chars) separated by dots."""
    if total_chars <= 0:
        return []
    # k labels need (k-1) dots, so sum(label lengths) = total_chars - (k-1)
    k = 1
    while True:
        chars = total_chars - (k - 1)
        if chars < k:
            return None
        if chars <= 63 * k:
            break
        k += 1
    lengths = [1] * k
    remaining = chars - k
    for i in range(k):
        add = min(63 - 1, remaining)
        lengths[i] += add
        remaining -= add
    labels: list[str] = []
    for ln in lengths:
        labels.append("".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(ln)))
    return labels


def same_length_sni(
    length: int,
    pool: list[str],
    rng: random.Random | None = None,
    *,
    allow_padded: bool = True,
) -> str:
    """Pick a whitelisted SNI, preferring one whose length equals *length*.

    Order of preference:
      1. a real pool domain that already has the exact length
      2. with ``allow_padded``: a subdomain ``<label>.<pool domain>`` padded to
         the exact length; without it: a random real pool domain
      3. the pool entry closest in length (rewrite adjusts lengths normally)
    """
    rand = rng or random
    clean = [d for d in (pool or []) if d]
    if not clean:
        return "soft98.ir"
    exact = [d for d in clean if len(d) == length]
    if exact:
        return rand.choice(exact)
    if not allow_padded:
        # Keep the decoy SNI an actual whitelisted domain; rewrite_sni then
        # fixes the length fields (the decoy is out-of-window, so its size does
        # not have to match the real ClientHello).
        return rand.choice(clean)

    candidates: list[str] = []
    for d in clean:
        need_prefix = length - len(d) - 1  # prefix + "." + d
        if need_prefix < 1:
            continue
        labels = _labels_to_len(need_prefix, rand)
        if not labels:
            continue
        name = ".".join(labels) + "." + d
        if len(name) != length or len(name) > MAX_SNI_LEN:
            continue
        if any(len(label) > 63 for label in labels):
            continue
        candidates.append(name)
    if candidates:
        return rand.choice(candidates)

    # Fallback: let rewrite_sni change the length; shorter is friendlier.
    shorter = [d for d in clean if len(d) < length]
    if shorter:
        return max(shorter, key=len)
    return min(clean, key=lambda d: abs(len(d) - length))


# --------------------------------------------------------------------------- TCP options
def clean_tcp_options(raw: bytes) -> bytes:
    """Keep real options (MSS/WS/SACK...) from a captured header, drop NOP/TS/EOL."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        kind = raw[i]
        if kind == 0:  # EOL
            break
        if kind == 1:  # NOP
            i += 1
            continue
        if i + 1 >= n:
            break
        length = raw[i + 1]
        if length < 2 or i + length > n:
            break
        if kind == 8:  # Timestamp is rebuilt below
            i += length
            continue
        out += raw[i : i + length]
        i += length
    return bytes(out)


def build_ts_nop_options(existing: bytes = b"", noop: int = 4, tsval: int | None = None, tsecr: int = 0) -> bytes:
    """Compose a padded option block: kept real options + NOP*n + Timestamp."""
    out = bytearray(clean_tcp_options(existing))
    out += b"\x01" * max(0, int(noop))
    if tsval is None:
        tsval = int(time.monotonic() * 1000) & 0xFFFFFFFF
    out += struct.pack("!BBII", 8, 10, tsval & 0xFFFFFFFF, tsecr & 0xFFFFFFFF)
    while len(out) % 4:
        out.append(1)
    if len(out) > 40:
        # Drop the copied options; NOP*noop + TS is at most 4+10=14 bytes.
        out = bytearray(b"\x01" * max(0, int(noop)))
        out += struct.pack("!BBII", 8, 10, tsval & 0xFFFFFFFF, tsecr & 0xFFFFFFFF)
        while len(out) % 4:
            out.append(1)
    return bytes(out)


def set_tcp_options(packet: object, options: bytes) -> None:
    """Replace the TCP option block of a pydivert packet, fixing data offset."""
    tcp = packet.tcp
    header_len = tcp.header_len
    raw = bytes(tcp.raw)
    if header_len < 20 or len(raw) < header_len:
        raise ValueError("malformed TCP header")
    if len(options) % 4:
        raise ValueError("TCP options must be a multiple of 4 bytes")
    if len(options) > 40:
        raise ValueError("TCP options exceed 40 bytes")
    new_header = raw[:20] + options
    new_raw = bytearray(new_header + raw[header_len:])
    new_raw[12] = ((len(new_header) // 4) << 4) | (new_raw[12] & 0x0F)
    tcp.raw = bytes(new_raw)
