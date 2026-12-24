"""Configuration for SNiBypass (load / normalise / atomic save)."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

APP_NAME = "SNiBypass"
VERSION = "1.0.0"
AUTHOR = "@DevMado3ein"
AUTHOR_URL = "https://t.me/DevMado3ein"

PROJECT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_DIR / "config.json"

# Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4).
# The updater can strip these so the relay keeps only non-Cloudflare targets.
CLOUDFLARE_V4 = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

METHODS = ("mask", "ghost", "off")

METHOD_INFO: dict[str, dict[str, str]] = {
    "mask": {
        "title": "SNI-MASK  (new, recommended)",
        "tagline": "ClientHello clone + Iranian SNI, out-of-window PSH+ACK",
        "detail": (
            "Clones your real ClientHello, swaps only the SNI with a whitelisted Iranian "
            "domain (e.g. soft98.ir; exact-length matched when the pool has one), and sends "
            "the clone far behind the real sequence number. DPI parses a 100% genuine-looking "
            "Iranian handshake; the real server drops the clone as old data and your untouched "
            "ClientHello goes through. No RST, no TLS alert, no fragmentation -> nothing for "
            "the DPI to throttle."
        ),
        "needs_admin": "yes",
    },
    "ghost": {
        "title": "GHOST-RECIPE  (one confirmed GhostSNI method)",
        "tagline": "Confirmed GhostSNI recipe: ACK+RST win0 + TS/NOP + close_notify",
        "detail": (
            "The single recipe picked from GhostSNI's confirmed set (ws-ts-ack-tlsalert): "
            "out-of-window synthetic ClientHello carrying an Iranian fake SNI, sent as a "
            "canonical ACK+RST with zero window and Timestamp/NOP options, followed by a "
            "plaintext TLS close_notify record. The real ClientHello is sent untouched."
        ),
        "needs_admin": "yes",
    },
    "off": {
        "title": "DIRECT  (baseline, no WinDivert)",
        "tagline": "Plain TCP relay, no decoy - works without Administrator",
        "detail": (
            "No packet injection. Useful as a control test, or when you only want smart "
            "multi-IP failover and the live dashboard."
        ),
        "needs_admin": "no",
    },
}

DEFAULT_FAKE_SNIS = [
    "soft98.ir",
    "aparat.com",
    "digikala.com",
    "snapp.ir",
    "divar.ir",
    "torob.com",
    "varzesh3.com",
    "alibaba.ir",
]

# Non-Cloudflare starting points (taken from the MTProto engine's working target pool).
# Replace them with your own list through "UPDATE IPs FROM GITHUB".
DEFAULT_TARGET_IPS = [
    "185.207.197.240",
    "185.225.195.9",
    "194.87.44.122",
    "83.217.195.7",
]

# The tuned "no disruption" profile. Every value below is also the built-in
# default, so a fresh config.json starts fully optimised; Settings -> [R]
# re-applies these values without touching targets, fake SNIs, listen port,
# sources or the chosen method.
OPTIMAL_SETTINGS: dict[str, Any] = {
    "DECOY_SEQ_OFFSET": 32768,
    "DECOY_RANDOM_OFFSET": True,
    "MASK_PAD_SNI": False,
    "DECOY_ALERT": True,
    "CONNECT_TIMEOUT": 4.0,
    "CONNECT_RETRIES": 3,
    "PROBE_TIMEOUT": 2.5,
    "HEALTH_INTERVAL": 60,
    "COOLDOWN_SECONDS": 45,
    "MAX_CONNECTIONS": 256,
    "IDLE_TIMEOUT": 0,
    "EXCLUDE_CLOUDFLARE": True,
    "UPDATE_VERIFY": True,
    "UPDATE_MAX": 12,
    "UPDATE_TIMEOUT": 10.0,
    "AUTO_UPDATE_ON_START": True,
    "UPDATE_MAX_AGE_HOURS": 6.0,
    "LOG_LEVEL": "info",
    "UNICODE_UI": False,
}

DEFAULT_UPDATE_SOURCES = [
    "https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt",
]

DEFAULTS: dict[str, Any] = {
    "LISTEN_HOST": "127.0.0.1",
    "LISTEN_PORT": 40443,
    "TARGET_PORT": 443,
    "TARGET_IP": DEFAULT_TARGET_IPS[0],
    "TARGET_IPS": list(DEFAULT_TARGET_IPS),
    "METHOD": "mask",
    "FAKE_SNI": DEFAULT_FAKE_SNIS[0],
    "FAKE_SNIS": list(DEFAULT_FAKE_SNIS),
    "DECOY_SEQ_OFFSET": 32768,
    "DECOY_RANDOM_OFFSET": True,
    "MASK_PAD_SNI": False,
    "DECOY_ALERT": True,
    "CONNECT_TIMEOUT": 4.0,
    "CONNECT_RETRIES": 3,
    "PROBE_TIMEOUT": 2.5,
    "HEALTH_INTERVAL": 60,
    "COOLDOWN_SECONDS": 45,
    "MAX_CONNECTIONS": 256,
    "IDLE_TIMEOUT": 0,
    "EXCLUDE_CLOUDFLARE": True,
    "UPDATE_SOURCES": list(DEFAULT_UPDATE_SOURCES),
    "UPDATE_VERIFY": True,
    "UPDATE_MAX": 12,
    "UPDATE_TIMEOUT": 10.0,
    "AUTO_UPDATE_ON_START": True,
    "UPDATE_MAX_AGE_HOURS": 6.0,
    "LAST_UPDATE": "",
    "LOG_LEVEL": "info",
    "LOG_FILE": "",
    "QUIET": False,
    "UNICODE_UI": False,
}

ALIASES = {
    "TARGETS": "TARGET_IPS",
    "SNI": "FAKE_SNI",
    "SNIS": "FAKE_SNIS",
    "UPDATE_URLS": "UPDATE_SOURCES",
    "UPDATE_URL": "UPDATE_SOURCES",
    "IP_SOURCES": "UPDATE_SOURCES",
    "ALERT": "DECOY_ALERT",
    "SEQ_OFFSET": "DECOY_SEQ_OFFSET",
}

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _norm_key(key: str) -> str:
    k = str(key).strip().upper().replace("-", "_").replace(" ", "_")
    return ALIASES.get(k, k)


def norm_domain(value: Any) -> str:
    """Lower-case a hostname and keep only the bare ASCII name."""
    text = str(value or "").strip().strip("\"'")
    if not text:
        return ""
    text = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", text)
    text = text.split("/", 1)[0].split("?", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.strip().rstrip(".")
    if not text:
        return ""
    try:
        text.encode("ascii")
    except UnicodeEncodeError:
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    if not re.fullmatch(r"[A-Za-z0-9.-]+", text):
        return ""
    if text.startswith(".") or ".." in text or len(text) > 253:
        return ""
    return text.lower()


def norm_endpoint(value: Any, default_port: int = 443) -> str | None:
    """Return canonical "ip:port" for an IPv4 endpoint, or None."""
    text = str(value or "").strip().strip("\"'")
    if not text:
        return None
    text = text.split("#", 1)[0].strip()
    port = default_port
    if text.startswith("["):
        return None  # IPv6 targets are out of scope for the IPv4 injector
    if text.count(":") == 1:
        host, port_txt = text.split(":", 1)
        try:
            port = int(port_txt)
        except ValueError:
            return None
    elif ":" in text:
        return None
    else:
        host = text
    host = host.strip()
    if not _IPV4_RE.match(host):
        return None
    octets = host.split(".")
    try:
        if any(int(o) < 0 or int(o) > 255 or (len(o) > 1 and o.startswith("0")) for o in octets):
            return None
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return f"{host}:{port}"


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y"):
        return True
    if text in ("0", "false", "no", "off", "n"):
        return False
    return default


def _as_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, number))


def _as_float(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return max(lo, min(hi, number))


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[\r\n,;]+", value) if part.strip()]
    return [value]


class Config:
    """Dictionary-backed config with attribute access and normalisation."""

    def __init__(self, data: dict[str, Any] | None = None, path: str | os.PathLike | None = None):
        self.path = Path(path) if path else DEFAULT_CONFIG_PATH
        self._values: dict[str, Any] = dict(DEFAULTS)
        if data:
            normalized = {_norm_key(key): value for key, value in data.items()}
            # A list given on its own must not be polluted by the default primary.
            if "TARGET_IPS" in normalized and "TARGET_IP" not in normalized:
                self._values["TARGET_IP"] = ""
            if "FAKE_SNIS" in normalized and "FAKE_SNI" not in normalized:
                self._values["FAKE_SNI"] = ""
            self._values.update(normalized)
        self.normalize()

    # ------------------------------------------------------------------ load/save
    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Config":
        cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
        data: dict[str, Any] = {}
        if cfg_path.exists():
            try:
                raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
                if isinstance(raw, dict):
                    data = raw
            except (OSError, ValueError):
                data = {}
        return cls(data, cfg_path)

    def save(self, path: str | os.PathLike | None = None) -> Path:
        target = Path(path) if path else self.path
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        text = json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
        return target

    def to_dict(self) -> dict[str, Any]:
        self.normalize()
        return dict(self._values)

    def __setattr__(self, name: str, value: Any) -> None:
        # Uppercase config keys are stored in the value dict, so
        # ``cfg.TARGET_IPS = [...]`` and ``cfg.set("TARGET_IPS", ...)`` behave the same.
        if name in ("path", "_values") or "_values" not in self.__dict__:
            object.__setattr__(self, name, value)
        elif name.isupper():
            self._values[name] = value
        else:
            object.__setattr__(self, name, value)

    def __getattr__(self, name: str) -> Any:
        values = self.__dict__.get("_values")
        if values is not None and name in values:
            return values[name]
        raise AttributeError(name)

    def set(self, key: str, value: Any, *, save: bool = False) -> None:
        self._values[_norm_key(key)] = value
        self.normalize()
        if save:
            self.save()

    # ------------------------------------------------------------------ normalise
    def normalize(self) -> None:
        v = self._values
        v["LISTEN_HOST"] = str(v.get("LISTEN_HOST") or "127.0.0.1").strip() or "127.0.0.1"
        v["LISTEN_PORT"] = _as_int(v.get("LISTEN_PORT"), 40443, 0, 65535)
        v["TARGET_PORT"] = _as_int(v.get("TARGET_PORT"), 443, 1, 65535)

        # Targets: normalise every endpoint, drop invalid / duplicates.
        port = v["TARGET_PORT"]
        targets: list[str] = []
        for item in _as_list(v.get("TARGET_IPS")):
            if isinstance(item, dict):
                item = item.get("ip") or item.get("address") or item.get("server") or ""
            ep = norm_endpoint(item, port)
            if ep and ep not in targets:
                targets.append(ep)
        primary = norm_endpoint(v.get("TARGET_IP"), port)
        if primary:
            primary_ip = primary.split(":", 1)[0]
            if not any(t.split(":", 1)[0] == primary_ip for t in targets):
                targets.insert(0, primary)
        if not targets:
            targets = [f"{DEFAULT_TARGET_IPS[0]}:{port}"]
        v["TARGET_IPS"] = targets
        v["TARGET_IP"] = targets[0].split(":", 1)[0]

        # Fake SNI pool (Iranian whitelisted sites).
        pool: list[str] = []
        for item in _as_list(v.get("FAKE_SNIS")):
            d = norm_domain(item)
            if d and d not in pool:
                pool.append(d)
        primary_sni = norm_domain(v.get("FAKE_SNI"))
        if primary_sni and primary_sni not in pool:
            pool.insert(0, primary_sni)
        if not pool:
            pool = list(DEFAULT_FAKE_SNIS)
        v["FAKE_SNIS"] = pool
        v["FAKE_SNI"] = primary_sni if primary_sni else pool[0]

        method = str(v.get("METHOD") or "mask").strip().lower()
        v["METHOD"] = method if method in METHODS else "mask"

        v["DECOY_SEQ_OFFSET"] = _as_int(v.get("DECOY_SEQ_OFFSET"), 32768, 2048, 65535)
        v["DECOY_RANDOM_OFFSET"] = _as_bool(v.get("DECOY_RANDOM_OFFSET"), False)
        v["MASK_PAD_SNI"] = _as_bool(v.get("MASK_PAD_SNI"), False)
        v["DECOY_ALERT"] = _as_bool(v.get("DECOY_ALERT"), True)
        v["CONNECT_TIMEOUT"] = _as_float(v.get("CONNECT_TIMEOUT"), 4.0, 0.5, 60.0)
        v["CONNECT_RETRIES"] = _as_int(v.get("CONNECT_RETRIES"), 3, 1, 10)
        v["PROBE_TIMEOUT"] = _as_float(v.get("PROBE_TIMEOUT"), 2.5, 0.3, 15.0)
        v["HEALTH_INTERVAL"] = _as_int(v.get("HEALTH_INTERVAL"), 60, 0, 3600)
        v["COOLDOWN_SECONDS"] = _as_int(v.get("COOLDOWN_SECONDS"), 45, 0, 3600)
        v["MAX_CONNECTIONS"] = _as_int(v.get("MAX_CONNECTIONS"), 256, 8, 4096)
        v["IDLE_TIMEOUT"] = _as_int(v.get("IDLE_TIMEOUT"), 0, 0, 86400)

        v["EXCLUDE_CLOUDFLARE"] = _as_bool(v.get("EXCLUDE_CLOUDFLARE"), True)
        sources: list[str] = []
        for item in _as_list(v.get("UPDATE_SOURCES")):
            text = str(item or "").strip()
            if text and text not in sources:
                sources.append(text)
        v["UPDATE_SOURCES"] = sources
        v["UPDATE_VERIFY"] = _as_bool(v.get("UPDATE_VERIFY"), True)
        v["UPDATE_MAX"] = _as_int(v.get("UPDATE_MAX"), 12, 1, 64)
        v["UPDATE_TIMEOUT"] = _as_float(v.get("UPDATE_TIMEOUT"), 10.0, 2.0, 60.0)
        v["AUTO_UPDATE_ON_START"] = _as_bool(v.get("AUTO_UPDATE_ON_START"), False)
        v["UPDATE_MAX_AGE_HOURS"] = _as_float(v.get("UPDATE_MAX_AGE_HOURS"), 24.0, 0.0, 720.0)
        v["LAST_UPDATE"] = str(v.get("LAST_UPDATE") or "")

        v["LOG_LEVEL"] = str(v.get("LOG_LEVEL") or "info").strip().lower()
        v["LOG_FILE"] = str(v.get("LOG_FILE") or "").strip()
        v["QUIET"] = _as_bool(v.get("QUIET"), False)
        v["UNICODE_UI"] = _as_bool(v.get("UNICODE_UI"), False)

    # ------------------------------------------------------------------ helpers
    def sni_pool(self) -> list[str]:
        pool = [d for d in self.FAKE_SNIS if d]
        return pool or [self.FAKE_SNI]

    def endpoints(self) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []
        for item in self.TARGET_IPS:
            host, _, port_s = item.partition(":")
            try:
                port = int(port_s) if port_s else int(self.TARGET_PORT)
            except ValueError:
                port = int(self.TARGET_PORT)
            out.append((host, port))
        return out

    def update_age_hours(self) -> float | None:
        text = (self.LAST_UPDATE or "").strip()
        if not text:
            return None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                stamp = time.mktime(time.strptime(text[:19], fmt))
                return max(0.0, (time.time() - stamp) / 3600.0)
            except (ValueError, OverflowError):
                continue
        return None

    def optimal_diffs(self) -> dict[str, Any]:
        """Keys whose current value differs from the tuned profile."""
        return {
            key: value
            for key, value in OPTIMAL_SETTINGS.items()
            if getattr(self, key) != value
        }


def apply_optimal_settings(cfg: Config) -> list[tuple[str, Any, Any]]:
    """Apply the tuned profile in place and return (key, old, new) changes.

    Method, listen address/port, targets, fake SNI pool, update sources and
    log file are intentionally left untouched.
    """
    changed: list[tuple[str, Any, Any]] = []
    for key, value in OPTIMAL_SETTINGS.items():
        old = getattr(cfg, key)
        if old != value:
            setattr(cfg, key, value)
            changed.append((key, old, value))
    cfg.normalize()
    return changed
