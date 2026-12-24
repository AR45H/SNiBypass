"""SNiBypass CMD UI: gradient banner, menus, live dashboard, editors."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time

from . import log as logmod
from .config import (
    AUTHOR,
    AUTHOR_URL,
    APP_NAME,
    METHODS,
    METHOD_INFO,
    OPTIMAL_SETTINGS,
    Config,
    VERSION,
    apply_optimal_settings,
    norm_domain,
)
from .ips import TargetPool, make_targets, target_from_text
from .proxy import RelayService
from .tester import auto_test
from .updater import run_update

ESC = "\x1b["
RESET = ESC + "0m"
BOLD = ESC + "1m"
DIM = ESC + "2m"
ITALIC = ESC + "3m"


def _fg(n: int) -> str:
    return f"{ESC}38;5;{n}m"


# 256-colour palette
C_CYAN = _fg(51)
C_SKY = _fg(45)
C_BLUE = _fg(39)
C_VIOLET = _fg(99)
C_PURPLE = _fg(141)
C_MAGENTA = _fg(201)
C_PINK = _fg(213)
C_GREEN = _fg(46)
C_LIME = _fg(118)
C_YELLOW = _fg(226)
C_ORANGE = _fg(208)
C_RED = _fg(196)
C_WHITE = _fg(255)
C_LIGHT = _fg(252)
C_GRAY = _fg(244)
C_DIM = _fg(240)

BANNER = [
    " ███████╗███╗   ██╗██╗██████╗ ██╗   ██╗██████╗  █████╗ ███████╗███████╗",
    " ██╔════╝████╗  ██║██║██╔══██╗╚██╗ ██╔╝██╔══██╗██╔══██╗██╔════╝██╔════╝",
    " ███████╗██╔██╗ ██║██║██████╔╝ ╚████╔╝ ██████╔╝███████║███████╗███████╗",
    " ╚════██║██║╚██╗██║██║██╔══██╗  ╚██╔╝  ██╔══██╗██╔══██║╚════██║╚════██║",
    " ███████║██║ ╚████║██║██████╔╝   ██║   ██████╔╝██║  ██║███████║███████║",
    " ╚══════╝╚═╝  ╚═══╝╚═╝╚═════╝    ╚═╝   ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝",
]
BANNER_COLORS = [C_CYAN, C_SKY, C_BLUE, C_VIOLET, C_PURPLE, C_MAGENTA]
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# --------------------------------------------------------------------------- glyph modes
# The CMD UI is ASCII-safe by default: legacy consoles / small raster fonts render
# symbols such as ">" fancy prompts, check marks or box-drawing characters as "?".
# Every Unicode glyph therefore has a 1:1 ASCII replacement (same visible width, so
# all padding and borders stay aligned). Set UNICODE_UI=true in Settings (or the
# SNIBYPASS_UNICODE=1 environment variable) on Windows Terminal / modern conhost to
# get the fancy glyphs and the block-letter banner.
_ASCII_ART = [
    r" ____  _   _ _ ____",
    r"/ ___|| \ | (_) __ ) _   _ _ __   __ _ ___ ___",
    r"\___ \|  \| | |  _ \| | | | '_ \ / _` / __/ __|",
    " ___) | |\\  | | |_) | |_| | |_) | (_| \\__ \\__ \\",
    r"|____/|_| \_|_|____/ \__, | .__/ \__,_|___/___/",
    r"                     |___/|_|",
]

_ASCII_MAP = {
    "❯": ">", "✔": "+", "✓": "+", "✖": "x", "✘": "x", "ℹ": "i", "▲": "!", "△": "!",
    "●": "*", "◆": "*", "•": "*", "·": "-", "→": ">", "←": "<", "…": "~",
    "─": "-", "━": "-", "│": "|", "┃": "|", "╭": "+", "╮": "+", "╰": "+", "╯": "+",
    "╔": "+", "╗": "+", "╚": "+", "╝": "+", "═": "=", "║": "|",
    "├": "+", "┤": "+", "┬": "+", "┴": "+", "┼": "+",
    "—": "-", "–": "-", "»": ">", "«": "<", "’": "'", "‘": "'", '“': '"', '”': '"',
}
_BLOCK_CHARS = set("█▀▄░▒▓▌▐")


def unicode_from_env(default: bool) -> bool:
    raw = os.environ.get("SNIBYPASS_UNICODE")
    if raw is None or not raw.strip():
        return bool(default)
    return raw.strip().lower() in ("1", "true", "yes", "on")


_UNICODE_UI = unicode_from_env(False)


def set_unicode_ui(enabled: bool) -> None:
    global _UNICODE_UI
    _UNICODE_UI = bool(enabled)


def unicode_ui_enabled() -> bool:
    return _UNICODE_UI


def plain_glyphs(text: str) -> str:
    """1:1 Unicode -> ASCII fallback for legacy consoles (width-preserving)."""
    if _UNICODE_UI:
        return text
    out: list[str] = []
    for ch in text:
        if ord(ch) < 128:
            out.append(ch)
        elif ch in _ASCII_MAP:
            out.append(_ASCII_MAP[ch])
        elif ch in _BLOCK_CHARS:
            out.append("#")
        else:
            out.append("?")
    return "".join(out)


# --------------------------------------------------------------------------- terminal plumbing
def enable_ansi() -> None:
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            for handle_id in (-11, -12):
                handle = kernel32.GetStdHandle(handle_id)
                mode = ctypes.c_uint32()
                if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                    kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:  # noqa: BLE001
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


def term_size() -> tuple[int, int]:
    size = shutil.get_terminal_size((110, 32))
    return max(60, size.columns), max(20, size.lines)


def vlen(text: str) -> int:
    return len(ANSI_RE.sub("", text))


def fit(text: str, width: int) -> str:
    """Truncate ANSI-coloured text to *width* visible characters."""
    if width <= 0:
        return ""
    if vlen(text) <= width:
        return text
    out: list[str] = []
    visible = 0
    cut = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\x1b":
            match = ANSI_RE.match(text, i)
            if match:
                out.append(match.group(0))
                i = match.end()
                continue
        if visible >= width - 1:
            cut = True
            break
        out.append(ch)
        visible += 1
        i += 1
    return "".join(out) + ("…" if cut else "") + RESET


def pad(text: str, width: int, align: str = "left") -> str:
    gap = max(0, width - vlen(text))
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def center(text: str) -> str:
    width, _ = term_size()
    return " " * max(0, (width - vlen(text)) // 2) + text


def clear() -> None:
    sys.stdout.write(ESC + "2J" + ESC + "H")
    sys.stdout.flush()


def write(text: str = "") -> None:
    sys.stdout.write(plain_glyphs(text) + "\n")
    sys.stdout.flush()


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def fmt_uptime(seconds: float) -> str:
    seconds = int(max(0, seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def fmt_age(cfg: Config) -> str:
    age = cfg.update_age_hours()
    if age is None:
        return "never"
    if age < 1 / 60:
        return "just now"
    if age < 1:
        return f"{int(age * 60)}m ago"
    if age < 48:
        return f"{age:.0f}h ago"
    return f"{age / 24:.0f}d ago"


def mask_inline(text: str, width: int, color: str | None = None) -> str:
    return (color or "") + fit(text, max(0, width))


# --------------------------------------------------------------------------- drawing blocks
def box(title: str, lines: list[str], color: str = C_CYAN, width: int | None = None) -> str:
    term_w, _ = term_size()
    if width is None:
        longest = max([vlen(line) for line in lines] + [vlen(title) + 4, 48])
        width = min(term_w - 2, max(62, longest + 4))
    width = max(50, min(width, term_w - 1))
    inner = width - 2
    title_txt = f" {title} "
    left = max(0, inner - 2 - vlen(title_txt))
    top = f"{color}╭─{RESET}{BOLD}{C_WHITE}{title_txt}{RESET}{color}" + "─" * left + f"╮{RESET}"
    out = [top]
    for line in lines:
        body = fit(line, inner)
        out.append(f"{color}│{RESET} {pad(body, inner - 1)} {color}│{RESET}")
    out.append(f"{color}╰" + "─" * inner + f"╯{RESET}")
    return "\n".join(out)


def banner() -> str:
    """Adaptive banner: full art on tall/wide consoles, compact/minimal otherwise.

    In ASCII mode (the default) only 7-bit characters are used so legacy CMD
    fonts never show question marks; Unicode mode restores the block artwork.
    """
    width, height = term_size()
    if width < 74 or height < 24:
        mode = "minimal"
    elif width < 78 or height < (30 if _UNICODE_UI else 28):
        mode = "compact"
    else:
        mode = "full"

    if not _UNICODE_UI:
        if mode == "full":
            art_width = max(len(text) for text in _ASCII_ART)
            lines: list[str] = [""]
            for idx, text in enumerate(_ASCII_ART):
                color = BANNER_COLORS[min(idx + 1, len(BANNER_COLORS) - 1)]
                # ljust (not rstrip) keeps every row the same width so the
                # whole logo is centered as ONE block and never falls apart.
                lines.append(center(f"{BOLD}{color}{text.ljust(art_width)}{RESET}"))
            lines.append("")
            lines.append(center(f"{C_GRAY}SNI spoof - DPI bypass - smart failover - GitHub IP sync{RESET}"))
            lines.append(center(f"{C_DIM}crafted by {RESET}{BOLD}{C_PINK}{AUTHOR}{RESET}  {C_DIM}->{RESET}  {C_SKY}{AUTHOR_URL}{RESET}"))
            lines.append("")
            return "\n".join(lines)
        if mode == "compact":
            return "\n".join(
                [
                    "",
                    center(f"{BOLD}{C_CYAN}+---------------------------------------------+{RESET}"),
                    center(f"{BOLD}{C_CYAN}|{RESET}    {BOLD}{C_WHITE}S N i B y p a s s{RESET}  {C_GRAY}-{RESET}  {C_PINK}SNI Spoof Relay{RESET}    {BOLD}{C_CYAN}|{RESET}"),
                    center(f"{BOLD}{C_CYAN}+---------------------------------------------+{RESET}"),
                    "",
                    center(f"{C_GRAY}SNI spoof - DPI bypass - smart failover - GitHub IP sync{RESET}"),
                    center(f"{C_DIM}crafted by {RESET}{BOLD}{C_PINK}{AUTHOR}{RESET}  {C_DIM}->{RESET}  {C_SKY}{AUTHOR_URL}{RESET}"),
                    "",
                ]
            )
        return "\n".join(
            [
                "",
                center(f"{BOLD}{C_CYAN}* {C_WHITE}SNiBypass{RESET} {C_DIM}-{RESET} {C_PINK}SNI Spoof Relay{RESET} {C_DIM}-{RESET} crafted by {BOLD}{C_PINK}{AUTHOR}{RESET}"),
                "",
            ]
        )

    if mode == "full":
        lines = [""]
        for text, color in zip(BANNER, BANNER_COLORS):
            lines.append(center(f"{BOLD}{color}{text}{RESET}"))
        lines.append("")
        lines.append(center(f"{C_GRAY}SNI spoof · DPI bypass · smart failover · GitHub IP sync{RESET}"))
        lines.append(center(f"{C_DIM}crafted by {RESET}{BOLD}{C_PINK}{AUTHOR}{RESET}  {C_DIM}→{RESET}  {C_SKY}{AUTHOR_URL}{RESET}"))
        lines.append("")
        return "\n".join(lines)
    if mode == "compact":
        return "\n".join(
            [
                "",
                center(f"{BOLD}{C_CYAN}╔═════════════════════════════════════════════╗{RESET}"),
                center(f"{BOLD}{C_CYAN}║{RESET}    {BOLD}{C_WHITE}S N i B y p a s s{RESET}  {C_GRAY}·{RESET}  {C_PINK}SNI Spoof Relay{RESET}    {BOLD}{C_CYAN}║{RESET}"),
                center(f"{BOLD}{C_CYAN}╚═════════════════════════════════════════════╝{RESET}"),
                "",
                center(f"{C_GRAY}SNI spoof · DPI bypass · smart failover · GitHub IP sync{RESET}"),
                center(f"{C_DIM}crafted by {RESET}{BOLD}{C_PINK}{AUTHOR}{RESET}  {C_DIM}→{RESET}  {C_SKY}{AUTHOR_URL}{RESET}"),
                "",
            ]
        )
    # minimal (Unicode): keeps the main menu usable on very short consoles
    return "\n".join(
        [
            "",
            center(f"{BOLD}{C_CYAN}◆ {C_WHITE}SNiBypass{RESET} {C_DIM}·{RESET} {C_PINK}SNI Spoof Relay{RESET} {C_DIM}·{RESET} crafted by {BOLD}{C_PINK}{AUTHOR}{RESET}"),
            "",
        ]
    )


def method_badge(method: str) -> str:
    colors = {"mask": C_GREEN, "ghost": C_MAGENTA, "off": C_GRAY}
    return f"{BOLD}{colors.get(method, C_WHITE)}{method.upper()}{RESET}"


def status_strip(cfg: Config, pool: TargetPool | None = None) -> str:
    healthy = pool.healthy_count() if pool is not None else 0
    total = len(pool) if pool is not None else len(cfg.TARGET_IPS)
    tested = pool.tested_count() if pool is not None else 0
    health_color = C_GREEN if total and healthy == total else (C_YELLOW if healthy else C_RED)
    if tested:
        ip_text = f"{health_color}{healthy}/{total} online{RESET}"
    else:
        ip_text = f"{C_LIGHT}{total} targets{RESET}"
    sep = f"  {C_DIM}│{RESET}  "
    full = "  " + sep.join(
        [
            f"{BOLD}{C_WHITE}method{RESET} {method_badge(cfg.METHOD)}",
            f"{C_GRAY}listen{RESET} {C_LIGHT}{cfg.LISTEN_HOST}:{cfg.LISTEN_PORT}{RESET}",
            f"{C_GRAY}IPs{RESET} {ip_text}",
            f"{C_GRAY}fake SNI{RESET} {C_SKY}{cfg.FAKE_SNI}{RESET}",
            f"{C_GRAY}IP sync{RESET} {C_LIGHT}{fmt_age(cfg)}{RESET}",
        ]
    )
    width, _ = term_size()
    if vlen(full) <= width - 1:
        return full
    # Compact variant for narrow consoles: never wrap the menu layout.
    compact = "  " + sep.join(
        [
            f"{BOLD}{C_WHITE}method{RESET} {method_badge(cfg.METHOD)}",
            f"{C_GRAY}IPs{RESET} {ip_text}",
            f"{C_GRAY}fake SNI{RESET} {C_SKY}{cfg.FAKE_SNI}{RESET}",
        ]
    )
    return fit(compact, width - 1)


def _dashboard_budget(height: int, n_rows: int) -> tuple[int, int]:
    """How many target rows and log lines fit the console without scrolling."""
    fixed = 19  # boxes, blank separators and the two footer lines
    budget = max(2, height - fixed)  # lines for table rows + optional "more" row + log lines
    if n_rows <= 0:
        return 0, max(1, min(8, budget))
    # Prefer keeping 2 log lines; on very short consoles fall back to 1.
    for min_log in (2, 1):
        if budget - min_log < 1:
            continue
        shown = min(n_rows, budget - min_log)
        more = 1 if n_rows > shown else 0
        if shown + more + min_log > budget:
            # No room for the "+N more" notice: shrink the table by one row.
            shown = max(1, shown - 1)
            more = 1 if n_rows > shown else 0
        if shown + more + min_log <= budget:
            return shown, min(8, budget - shown - more)
    return min(n_rows, 1), 1


# --------------------------------------------------------------------------- input helpers
def ask(prompt: str, default: str | None = None) -> str | None:
    suffix = f" {C_DIM}[{default}]{RESET}" if default else ""
    try:
        value = input(plain_glyphs(f"  {BOLD}{C_CYAN}❯{RESET} {prompt}{suffix}: ")).strip()
    except (EOFError, KeyboardInterrupt):
        write("")
        return None
    if not value and default is not None:
        return default
    return value


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    value = ask(f"{prompt} {'(Y/n)' if default else '(y/N)'}")
    if value is None:
        return False
    value = value.strip().lower()
    if not value:
        return default
    return value in ("y", "yes", "b", "1", "true")


def pause(text: str = "Press Enter to continue...") -> None:
    try:
        input(f"\n  {C_DIM}{text}{RESET}")
    except (EOFError, KeyboardInterrupt):
        pass


def notice(kind: str, message: str) -> None:
    palette = {
        "ok": (C_GREEN, "✔"),
        "info": (C_SKY, "ℹ"),
        "warn": (C_YELLOW, "▲"),
        "error": (C_RED, "✖"),
    }
    color, icon = palette.get(kind, (C_LIGHT, "•"))
    write(f"  {BOLD}{color}{icon} {message}{RESET}")


def section(title: str) -> None:
    width, _ = term_size()
    left = f" {title} "
    write(f"  {C_VIOLET}──{RESET}{BOLD}{C_WHITE}{left}{RESET}{C_VIOLET}" + "─" * max(0, width - vlen(left) - 8) + f"{RESET}")


def sub_banner(title: str) -> None:
    """Compact one-glance header for sub-screens (keeps them inside 30 rows)."""
    width, _ = term_size()
    write("")
    write(f"  {BOLD}{C_CYAN}SNiBypass{RESET} {C_DIM}·{RESET} {BOLD}{C_WHITE}{fit(title, max(20, width - 42))}{RESET} {C_DIM}· crafted by {AUTHOR}{RESET}")
    write(f"  {C_VIOLET}" + "─" * max(10, min(width - 3, 104)) + f"{RESET}")


# --------------------------------------------------------------------------- context
class AppContext:
    def __init__(self, cfg_path: str | None = None):
        self.cfg = Config.load(cfg_path)
        self.pool = TargetPool(make_targets(self.cfg.endpoints()))
        logmod.configure(self.cfg.LOG_LEVEL, self.cfg.LOG_FILE)
        self.running = True
        set_unicode_ui(unicode_from_env(self.cfg.UNICODE_UI))

    def reload(self) -> None:
        self.cfg = Config.load(self.cfg.path)
        self.pool = TargetPool(make_targets(self.cfg.endpoints()))
        logmod.configure(self.cfg.LOG_LEVEL, self.cfg.LOG_FILE)
        set_unicode_ui(unicode_from_env(self.cfg.UNICODE_UI))

    def save(self) -> None:
        self.cfg.save()
        self.pool.set_targets(make_targets(self.cfg.endpoints()))


# --------------------------------------------------------------------------- methods menu
def methods_menu(ctx: AppContext) -> None:
    cfg = ctx.cfg
    while True:
        clear()
        width, height = term_size()
        sub_banner("METHODS")
        write("")
        # header(3) + blank + 3 cards (title, tagline, detail..., blank) + footer + prompt
        detail_lines = max(1, min(3, (height - 15) // 3))
        for idx, name in enumerate(METHODS, 1):
            info = METHOD_INFO[name]
            active = f"  {BOLD}{C_GREEN}● active{RESET}" if cfg.METHOD == name else ""
            adm = f"{C_YELLOW}admin{RESET}" if info["needs_admin"] == "yes" else f"{C_GREEN}no admin{RESET}"
            color = {"mask": C_GREEN, "ghost": C_MAGENTA, "off": C_GRAY}[name]
            write(fit(f"  {BOLD}{C_CYAN}[{idx}]{RESET} {BOLD}{color}{info['title']}{RESET}{active}", width - 1))
            write(fit(f"       {C_LIGHT}{info['tagline']}{RESET}  {C_DIM}({adm}){RESET}", width - 1))
            words = info["detail"].split()
            wrapped: list[str] = []
            line = ""
            for word in words:
                if len(line) + len(word) + 1 > max(20, width - 12):
                    wrapped.append(line)
                    line = word
                else:
                    line = (line + " " + word).strip()
            if line:
                wrapped.append(line)
            if len(wrapped) > detail_lines:
                wrapped = wrapped[:detail_lines]
                wrapped[-1] = wrapped[-1].rstrip(" .") + "…"
            for text in wrapped:
                write(f"       {C_GRAY}{fit(text, width - 10)}{RESET}")
            write("")
        write(fit(f"  {BOLD}{C_CYAN}[0]{RESET} {C_LIGHT}Back to main menu{RESET}", width - 1))
        choice = ask("Pick a method to activate (or 0)")
        if choice is None or choice == "0":
            return
        if choice in ("1", "2", "3"):
            name = METHODS[int(choice) - 1]
            cfg.set("METHOD", name, save=True)
            notice("ok", f"method set to {name.upper()} and saved")
            pause()
        else:
            notice("warn", "invalid choice")
            pause()


# --------------------------------------------------------------------------- IP pool menu
def _print_pool_table(pool: TargetPool, rows: list[dict] | None = None, total: int | None = None) -> None:
    all_rows = pool.rows()
    shown = all_rows if rows is None else rows
    total_count = len(all_rows) if total is None else total
    write(f"  {C_DIM}{'#':<3} {'TARGET':<24} {'STATUS':<10} {'LATENCY':>9} {'FAILS':>6}{RESET}")
    write(f"  {C_DIM}" + "─" * 58 + f"{RESET}")
    for i, row in enumerate(shown, 1):
        status = row["status"]
        color = C_GREEN if status == "online" else (C_YELLOW if status.startswith("cool") else (C_RED if status == "offline" else C_GRAY))
        lat = f"{row['latency_ms']:.0f} ms" if row["latency_ms"] is not None else "-"
        write(
            f"  {BOLD}{C_CYAN}{i:<3}{RESET} {C_WHITE}{row['target']:<24}{RESET} "
            f"{color}{status:<10}{RESET} {C_LIGHT}{lat:>9}{RESET} {C_GRAY}{row['fails']:>6}{RESET}"
        )
    if not shown:
        write(f"  {C_GRAY}(no targets){RESET}")
    elif total_count > len(shown):
        write(f"  {C_GRAY}… +{total_count - len(shown)} more target(s) not shown - remove some or use update/CLI{RESET}")


def pool_menu(ctx: AppContext) -> None:
    cfg = ctx.cfg
    while True:
        clear()
        width, height = term_size()
        sub_banner("IP POOL  ·  non-Cloudflare targets")
        write("")
        all_rows = ctx.pool.rows()
        max_rows = max(2, height - 12)
        visible = all_rows[:max_rows] if len(all_rows) > max_rows else all_rows
        _print_pool_table(ctx.pool, visible, len(all_rows))
        write("")
        write(fit(f"  {BOLD}{C_CYAN}[S]{RESET} probe all now   {BOLD}{C_CYAN}[B]{RESET} move fastest online first & save   "
                  f"{BOLD}{C_CYAN}[A]{RESET} add IP   {BOLD}{C_CYAN}[D]{RESET} remove IP   {BOLD}{C_CYAN}[0]{RESET} back", width - 1))
        choice = (ask("Action") or "0").strip().lower()
        if choice == "0":
            return
        if choice == "s":
            notice("info", f"probing {len(ctx.pool)} target(s), timeout {cfg.PROBE_TIMEOUT}s ...")
            t0 = time.perf_counter()
            ctx.pool.probe_all(float(cfg.PROBE_TIMEOUT))
            notice("ok", f"probe finished in {(time.perf_counter() - t0):.1f}s")
            pause()
        elif choice == "b":
            ctx.pool.sort_by_latency()
            targets = ctx.pool.targets()
            cfg.TARGET_IPS = [t.key for t in targets]
            cfg.TARGET_IP = targets[0].ip if targets else cfg.TARGET_IP
            cfg.save()
            notice("ok", "pool reordered (fastest online first) and saved")
            pause()
        elif choice == "a":
            value = ask("IP or IP:port to add")
            target = target_from_text(value or "", cfg.TARGET_PORT)
            if target is None:
                notice("error", "not a valid IPv4 / IPv4:port")
                pause()
                continue
            targets = ctx.pool.targets()
            if any(t.key == target.key for t in targets):
                notice("warn", f"{target.key} is already in the pool")
                pause()
                continue
            targets.append(target)
            cfg.TARGET_IPS = [t.key for t in targets]
            cfg.save()
            ctx.pool.set_targets(targets)
            notice("ok", f"added {target.key}")
            pause()
        elif choice == "d":
            value = ask("Number(s) to remove (e.g. 2 or 2,4)")
            indices: list[int] = []
            for part in re.split(r"[\s,]+", value or ""):
                if part.isdigit():
                    indices.append(int(part))
            rows = ctx.pool.rows()
            remove = {rows[i - 1]["target"] for i in indices if 1 <= i <= len(rows)}
            targets = ctx.pool.targets()
            kept = [t for t in targets if t.key not in remove]
            if not remove:
                notice("warn", "nothing removed")
            elif not kept:
                notice("error", "at least one target must remain")
            else:
                cfg.TARGET_IPS = [t.key for t in kept]
                cfg.TARGET_IP = kept[0].ip
                cfg.save()
                ctx.pool.set_targets(kept)
                notice("ok", f"removed {len(remove)} target(s); {len(kept)} left")
            pause()
        else:
            notice("warn", "invalid choice")
            pause()


# --------------------------------------------------------------------------- update menu
def _print_update_report(report) -> None:
    write("")
    lines: list[str] = []
    ok_color = C_GREEN if report.ok else C_RED
    lines.append(f"{BOLD}{ok_color}{'UPDATE OK' if report.ok else 'UPDATE FAILED'}{RESET}   {C_GRAY}{report.elapsed:.1f}s{RESET}")
    lines.append(f"{C_GRAY}sources{RESET}  {report.sources_ok}/{len(report.sources)} reachable   {C_GRAY}mode{RESET} {'verified' if report.verified else 'fast (no probe)'}")
    st = report.stats
    lines.append(
        f"{C_GRAY}parsed{RESET}   {st.raw} raw → {st.valid} valid   "
        f"{C_YELLOW}CF-filtered {st.excluded_cloudflare}{RESET} {C_GRAY}invalid {st.excluded_invalid + st.excluded_private}  dupes {st.duplicates}{RESET}"
    )
    if report.verified:
        lines.append(f"{C_GRAY}candidates{RESET} {report.candidates}   {C_GREEN}alive {report.alive}{RESET}   kept {len(report.targets)}")
    else:
        lines.append(f"{C_GRAY}candidates{RESET} {report.candidates}   kept {len(report.targets)}")
    for source in report.sources:
        mark = f"{C_GREEN}ok  {RESET}" if source.ok else f"{C_RED}fail{RESET}"
        detail = f"{source.bytes} B" if source.ok else source.error
        lines.append(f"  {mark} {C_GRAY}{fit(source.source, 58)}{RESET} {C_DIM}{fit(detail, 40)}{RESET}")
    write(box("GITHUB IP SYNC", lines, C_GREEN if report.ok else C_RED))
    if report.targets:
        write("")
        write(f"  {BOLD}{C_WHITE}Saved targets{RESET}")
        for i, t in enumerate(report.targets, 1):
            lat = report.latencies.get(t.key)
            lat_txt = f"{lat:.0f} ms" if lat is not None else "-"
            write(f"   {BOLD}{C_CYAN}{i:>2}{RESET}  {C_WHITE}{t.key:<24}{RESET} {C_GRAY}{lat_txt:>9}{RESET}")
    elif report.errors:
        notice("warn", "existing target list was kept untouched")
    for error in report.errors[:4]:
        write(f"   {C_DIM}• {fit(error, 90)}{RESET}")


def _edit_sources(ctx: AppContext, inline_prompt: bool = False) -> None:
    cfg = ctx.cfg
    if cfg.UPDATE_SOURCES:
        write(f"  {C_GRAY}current sources:{RESET}")
        for i, src in enumerate(cfg.UPDATE_SOURCES, 1):
            write(f"   {C_DIM}{i}.{RESET} {C_LIGHT}{src}{RESET}")
    else:
        write(f"  {C_GRAY}no sources configured yet.{RESET}")
    write(f"  {C_DIM}Tip: paste a GitHub link (blob links are converted to raw automatically) or a raw text/JSON URL.{RESET}")
    value = ask("URL(s), comma separated (empty = keep)")
    if value is None or not value.strip():
        return
    if value.strip() in ("-", "clear", "none"):
        cfg.UPDATE_SOURCES = []
        cfg.save()
        notice("ok", "sources cleared")
        return
    if inline_prompt:
        parts = [p.strip() for p in re.split(r"[\s,]+", value) if p.strip()]
        cfg.set("UPDATE_SOURCES", parts, save=True)
        notice("ok", f"saved {len(parts)} source(s); running update...")
        return
    parts = [p.strip() for p in re.split(r"[\s,]+", value) if p.strip()]
    cfg.set("UPDATE_SOURCES", parts, save=True)
    notice("ok", f"saved {len(parts)} source(s)")


def update_menu(ctx: AppContext) -> None:
    cfg = ctx.cfg
    while True:
        clear()
        width, height = term_size()
        sub_banner("UPDATE IPs FROM GITHUB")
        write("")
        srcs = cfg.UPDATE_SOURCES
        write(f"  {C_GRAY}sources ({len(srcs)}){RESET}")
        max_listed = 3 if height < 26 else 5
        if srcs:
            for i, src in enumerate(srcs[:max_listed], 1):
                write(f"   {BOLD}{C_CYAN}{i}.{RESET} {C_LIGHT}{fit(src, max(20, width - 8))}{RESET}")
            if len(srcs) > max_listed:
                write(f"   {C_DIM}… +{len(srcs) - max_listed} more (replace the list in [3]){RESET}")
        else:
            write(f"   {C_YELLOW}none yet - choose [3] to add your GitHub IP-list URL{RESET}")
        write("")
        write(f"  {C_GRAY}last update{RESET} {C_LIGHT}{cfg.LAST_UPDATE or 'never'}{RESET} {C_DIM}({fmt_age(cfg)}){RESET}")
        write(f"  {C_GRAY}verify after fetch{RESET} {C_GREEN if cfg.UPDATE_VERIFY else C_GRAY}{'ON' if cfg.UPDATE_VERIFY else 'OFF'}{RESET}   "
              f"{C_GRAY}keep max{RESET} {C_LIGHT}{cfg.UPDATE_MAX}{RESET}   "
              f"{C_GRAY}drop Cloudflare{RESET} {C_GREEN if cfg.EXCLUDE_CLOUDFLARE else C_RED}{'ON' if cfg.EXCLUDE_CLOUDFLARE else 'OFF'}{RESET}")
        write(f"  {C_GRAY}probe timeout{RESET} {C_LIGHT}{cfg.PROBE_TIMEOUT}s{RESET}   {C_GRAY}fetch timeout{RESET} {C_LIGHT}{cfg.UPDATE_TIMEOUT}s{RESET}")
        write("")
        write(f"  {BOLD}{C_CYAN}[1]{RESET} {C_GREEN}Update now{RESET} {C_GRAY}(fetch → filter → probe → save fastest){RESET}")
        write(f"  {BOLD}{C_CYAN}[2]{RESET} {C_LIGHT}Fast update{RESET} {C_GRAY}(skip probe, keep first entries){RESET}")
        write(f"  {BOLD}{C_CYAN}[3]{RESET} {C_LIGHT}Add / replace source URLs{RESET}")
        write(f"  {BOLD}{C_CYAN}[4]{RESET} {C_LIGHT}Toggle default verification{RESET}")
        write(f"  {BOLD}{C_CYAN}[5]{RESET} {C_LIGHT}Toggle drop-Cloudflare filter{RESET}")
        write(f"  {BOLD}{C_CYAN}[0]{RESET} Back")
        choice = (ask("Action") or "0").strip().lower()
        if choice == "0":
            return
        if choice in ("1", "2", "3", "4", "5"):
            if choice in ("1", "2") and not cfg.UPDATE_SOURCES:
                notice("warn", "no sources yet - enter your GitHub IP-list URL first")
                _edit_sources(ctx, inline_prompt=True)
                if not cfg.UPDATE_SOURCES:
                    pause()
                    continue
            if choice == "3":
                _edit_sources(ctx)
                pause()
                continue
            if choice == "4":
                cfg.set("UPDATE_VERIFY", not cfg.UPDATE_VERIFY, save=True)
                continue
            if choice == "5":
                cfg.set("EXCLUDE_CLOUDFLARE", not cfg.EXCLUDE_CLOUDFLARE, save=True)
                continue
            verify = True if choice == "1" else False
            write("")
            report = run_update(cfg, ctx.pool, verify=verify, progress=lambda m: write(f"  {C_GRAY}{m}{RESET}"))
            _print_update_report(report)
            pause()
        else:
            notice("warn", "invalid choice")
            pause()


# --------------------------------------------------------------------------- settings menu
SETTINGS_ITEMS = [
    ("FAKE_SNIS", "Iranian fake SNI pool"),
    ("FAKE_SNI", "Primary fake SNI"),
    ("LISTEN_PORT", "Local relay port"),
    ("TARGET_PORT", "Default target port"),
    ("CONNECT_TIMEOUT", "Connect timeout (s)"),
    ("CONNECT_RETRIES", "Failover attempts"),
    ("DECOY_SEQ_OFFSET", "Mask: sequence offset"),
    ("DECOY_RANDOM_OFFSET", "Mask: randomize offset"),
    ("MASK_PAD_SNI", "Mask: pad SNI to same length"),
    ("DECOY_ALERT", "Ghost: extra close_notify"),
    ("HEALTH_INTERVAL", "Health probe interval (s)"),
    ("PROBE_TIMEOUT", "Probe timeout (s)"),
    ("COOLDOWN_SECONDS", "Failed-IP cooldown (s)"),
    ("MAX_CONNECTIONS", "Max concurrent connections"),
    ("IDLE_TIMEOUT", "Idle timeout (s, 0=off)"),
    ("EXCLUDE_CLOUDFLARE", "Updater: drop Cloudflare IPs"),
    ("UPDATE_VERIFY", "Updater: probe before saving"),
    ("UPDATE_MAX", "Updater: max targets kept"),
    ("AUTO_UPDATE_ON_START", "Updater: auto-sync on start"),
    ("UPDATE_MAX_AGE_HOURS", "Updater: stale after (h)"),
    ("UPDATE_TIMEOUT", "Updater: fetch timeout (s)"),
    ("UPDATE_SOURCES", "GitHub IP-list sources"),
    ("LOG_LEVEL", "Log level"),
    ("UNICODE_UI", "UI: Unicode glyphs (Win Term)"),
]


def _show_value(key: str, value) -> str:
    if key == "FAKE_SNIS":
        return f"{len(value)} domains · primary {value[0]}" if value else "none"
    if key == "UPDATE_SOURCES":
        return f"{len(value)} source(s)" if value else f"{C_YELLOW}not set{RESET}"
    if isinstance(value, bool):
        return f"{C_GREEN}ON{RESET}" if value else f"{C_GRAY}OFF{RESET}"
    text = str(value)
    if key == "HEALTH_INTERVAL" and int(value) == 0:
        text += " (off)"
    if key == "LISTEN_PORT" and int(value) == 0:
        text += " (random)"
    return f"{C_LIGHT}{text}{RESET}"


def _edit_setting(ctx: AppContext, key: str) -> None:
    cfg = ctx.cfg
    if key == "FAKE_SNIS":
        write(f"  {C_GRAY}Current: {', '.join(cfg.FAKE_SNIS)}{RESET}")
        write(f"  {C_DIM}Enter comma-separated domains (Iranian/whitelisted sites). Example: soft98.ir, aparat.com, digikala.com{RESET}")
        value = ask("Fake SNI pool")
        if value is None or not value.strip():
            return
        domains = [norm_domain(part) for part in re.split(r"[\s,;]+", value) if norm_domain(part)]
        if not domains:
            notice("error", "no valid domain found")
            return
        cfg.FAKE_SNIS = domains
        cfg.FAKE_SNI = domains[0]
        cfg.normalize()
        cfg.save()
        notice("ok", f"saved {len(cfg.FAKE_SNIS)} fake SNI(s); primary = {cfg.FAKE_SNI}")
        return
    if key == "FAKE_SNI":
        value = ask("Primary fake SNI", cfg.FAKE_SNI)
        if value is None:
            return
        domain = norm_domain(value)
        if not domain:
            notice("error", "invalid domain")
            return
        pool = [domain] + [d for d in cfg.FAKE_SNIS if d != domain]
        cfg.FAKE_SNI = domain
        cfg.FAKE_SNIS = pool
        cfg.save()
        notice("ok", f"primary fake SNI = {domain}")
        return
    if key == "UPDATE_SOURCES":
        _edit_sources(ctx)
        return
    if key in (
        "DECOY_RANDOM_OFFSET",
        "MASK_PAD_SNI",
        "DECOY_ALERT",
        "EXCLUDE_CLOUDFLARE",
        "UPDATE_VERIFY",
        "AUTO_UPDATE_ON_START",
        "UNICODE_UI",
    ):
        cfg.set(key, not bool(getattr(cfg, key)), save=True)
        if key == "UNICODE_UI":
            set_unicode_ui(unicode_from_env(cfg.UNICODE_UI))
        notice("ok", f"{key} = {'ON' if getattr(cfg, key) else 'OFF'}")
        return
    if key == "LISTEN_PORT":
        current = cfg.LISTEN_PORT
        value = ask("Listen port (1..65535, 0 = random)", str(current))
        if value is None:
            return
        try:
            port = int(value)
        except ValueError:
            notice("error", "not a number")
            return
        if not 0 <= port <= 65535:
            notice("error", "port out of range")
            return
        cfg.set("LISTEN_PORT", port, save=True)
        notice("ok", f"listen port = {cfg.LISTEN_PORT}")
        return
    if key in (
        "TARGET_PORT",
        "CONNECT_RETRIES",
        "DECOY_SEQ_OFFSET",
        "HEALTH_INTERVAL",
        "COOLDOWN_SECONDS",
        "MAX_CONNECTIONS",
        "IDLE_TIMEOUT",
        "UPDATE_MAX",
    ):
        value = ask(f"{key}", str(getattr(cfg, key)))
        if value is None:
            return
        try:
            number = int(value)
        except ValueError:
            notice("error", "not an integer")
            return
        cfg.set(key, number, save=True)
        notice("ok", f"{key} = {getattr(cfg, key)}")
        return
    if key in ("CONNECT_TIMEOUT", "PROBE_TIMEOUT", "UPDATE_TIMEOUT", "UPDATE_MAX_AGE_HOURS"):
        value = ask(f"{key}", str(getattr(cfg, key)))
        if value is None:
            return
        try:
            number = float(value)
        except ValueError:
            notice("error", "not a number")
            return
        cfg.set(key, number, save=True)
        notice("ok", f"{key} = {getattr(cfg, key)}")
        return
    if key == "LOG_LEVEL":
        value = ask("Log level (debug / info / warn / error)", cfg.LOG_LEVEL)
        if value is None:
            return
        level = value.strip().lower()
        if level not in ("debug", "info", "warn", "error"):
            notice("error", "use debug, info, warn or error")
            return
        cfg.set("LOG_LEVEL", level, save=True)
        logmod.configure(cfg.LOG_LEVEL, cfg.LOG_FILE)
        notice("ok", f"log level = {level}")
        return
    notice("warn", "this setting cannot be edited here")


def _settings_page_size(height: int) -> int:
    """Rows available for settings items: blank + brand + rule + footer + summary + prompt."""
    return max(4, min(len(SETTINGS_ITEMS), height - 6))


def settings_menu(ctx: AppContext) -> None:
    page = 0
    total = len(SETTINGS_ITEMS)
    while True:
        clear()
        cfg = ctx.cfg
        width, height = term_size()
        diffs = cfg.optimal_diffs()
        page_size = _settings_page_size(height)
        pages = max(1, (total + page_size - 1) // page_size)
        page = max(0, min(page, pages - 1))
        write("")
        write(fit(f"  {BOLD}{C_CYAN}SNiBypass{RESET} {C_DIM}·{RESET} {BOLD}{C_WHITE}SETTINGS{RESET} {C_DIM}· tuned profile is the default ·{RESET} "
                  f"{C_GREEN}✓{RESET}{C_DIM}=optimal {RESET}{C_YELLOW}▲{RESET}{C_DIM}=differs{RESET}", width - 1))
        write(f"  {C_VIOLET}" + "─" * max(10, min(width - 3, 104)) + f"{RESET}")
        start = page * page_size
        for i in range(start, min(total, start + page_size)):
            key, label = SETTINGS_ITEMS[i]
            value = _show_value(key, getattr(cfg, key))
            marker = ""
            if key in OPTIMAL_SETTINGS:
                if key in diffs:
                    marker = f"  {C_YELLOW}▲ optimal: {_show_value(key, OPTIMAL_SETTINGS[key])}{RESET}"
                else:
                    marker = f"  {C_GREEN}✓{RESET}"
            line = f"  {BOLD}{C_CYAN}[{i + 1:>2}]{RESET} {C_WHITE}{label:<31}{RESET} {value}{marker}"
            write(fit(line, width - 1))
        nav = []
        if pages > 1:
            nav.append(f"{BOLD}{C_CYAN}[N]{RESET} next  {BOLD}{C_CYAN}[P]{RESET} prev")
        nav.append(f"{BOLD}{C_CYAN}[R]{RESET} apply optimal defaults")
        nav.append(f"{BOLD}{C_CYAN}[0]{RESET} back")
        write(fit(f"  {C_DIM}page {page + 1}/{pages}{RESET}   " + "   ".join(nav), width - 1))
        if diffs:
            write(fit(f"  {C_YELLOW}{len(diffs)} differ from optimal - [R] fixes them (method, targets, SNIs, sources kept){RESET}", width - 1))
        else:
            write(fit(f"  {C_GREEN}All {len(OPTIMAL_SETTINGS)} tunable settings match the optimal no-disruption profile.{RESET}", width - 1))
        choice = ask("Setting #, N/P page, R optimal, 0 back")
        if choice is None:
            return
        c = choice.strip().lower()
        if c == "0":
            return
        if c == "n" and pages > 1:
            page = (page + 1) % pages
        elif c == "p" and pages > 1:
            page = (page - 1) % pages
        elif c == "r":
            changed = apply_optimal_settings(cfg)
            cfg.save()
            write("")
            if changed:
                notice("ok", f"applied optimal defaults ({len(changed)} setting(s) updated and saved)")
                for key, old, new in changed:
                    write(f"   {C_DIM}{key}: {old} -> {new}{RESET}")
            else:
                notice("ok", "already at the optimal defaults - nothing to change")
            pause()
        elif c.isdigit() and 1 <= int(c) <= total:
            key = SETTINGS_ITEMS[int(c) - 1][0]
            write("")
            _edit_setting(ctx, key)
            pause()
        else:
            notice("warn", "invalid choice")
            pause()


# --------------------------------------------------------------------------- auto test
def autotest_menu(ctx: AppContext) -> None:
    clear()
    sub_banner("AUTO-TEST  ·  real TLS handshake through the relay")
    write("")
    write(f"  {C_GRAY}Enter a domain that your target server really serves (the SNI of your own config).{RESET}")
    write(f"  {C_GRAY}Leave IP empty to resolve the domain over DoH (1.1.1.1 / 8.8.8.8).{RESET}")
    write("")
    domain = ask("Domain (SNI), e.g. your-server.example.com")
    if not domain:
        return
    ip_value = ask("Target IP[:port] (empty = DoH resolve)")
    ip: str | None = None
    port = 443
    if ip_value:
        target = target_from_text(ip_value, ctx.cfg.TARGET_PORT)
        if target is None:
            notice("error", "invalid IP[:port]")
            pause()
            return
        ip, port = target.ip, target.port
    write("")
    write(f"  {C_GRAY}methods: {', '.join(METHODS)}   ·   each test opens a temporary relay{RESET}")
    write("")

    def progress(message: str) -> None:
        write(f"  {C_DIM}» {message}{RESET}")

    resolved, results = auto_test(ctx.cfg, domain, ip, port=port, progress=progress)
    write("")
    if not resolved:
        notice("error", f"cannot resolve {domain}")
        pause()
        return
    write(f"  {C_GRAY}target {C_WHITE}{resolved}:{port}{RESET}   {C_GRAY}SNI {C_WHITE}{domain}{RESET}")
    write(f"  {C_DIM}{'RESULT':<6}{'METHOD':<7}{'HANDSHAKE':>10}  DETAIL{RESET}")
    write(f"  {C_DIM}" + "─" * 66 + f"{RESET}")
    for result in results:
        state = f"{BOLD}{C_GREEN}PASS{RESET}" if result.ok else f"{BOLD}{C_RED}FAIL{RESET}"
        ms = f"{result.latency_ms:.0f} ms" if result.latency_ms is not None else "-"
        detail = result.http_status or result.error
        write(f"  {state:<4}  {method_badge(result.method):<7} {C_LIGHT}{ms:>10}{RESET}  {C_GRAY}{fit(detail, 58)}{RESET}")
    write("")
    passing = [r for r in results if r.ok and r.method in METHODS]
    if passing:
        best = passing[0].method
        notice("ok", f"best passing method: {best.upper()}")
        if best != ctx.cfg.METHOD and ask_yes_no(f"Set METHOD = {best} and save?", default=True):
            ctx.cfg.set("METHOD", best, save=True)
            notice("ok", f"method set to {best.upper()}")
    else:
        notice("warn", "no method passed - check the target IP, the real domain, or your connection")
        write(f"  {C_DIM}Note: 'off' failing too usually means the domain/IP pair itself does not serve TLS.{RESET}")
    pause()


# --------------------------------------------------------------------------- logs / about / open config
def logs_menu(ctx: AppContext) -> None:
    clear()
    width, height = term_size()
    sub_banner("RECENT LOG")
    write("")
    # header(3) + blank + lines + pause(blank + prompt) <= height
    slots = max(3, height - 7)
    entries = logmod.recent(slots)
    if not entries:
        write(f"  {C_GRAY}no log lines yet{RESET}")
    for ts, level, message in entries:
        color = {"warn": C_YELLOW, "error": C_RED, "ok": C_GREEN, "info": C_SKY}.get(level, C_GRAY)
        stamp = time.strftime("%H:%M:%S", time.localtime(ts))
        write(f"  {C_DIM}{stamp}{RESET}  {color}{level.upper():<5}{RESET}  {C_LIGHT}{fit(message, max(20, width - 18))}{RESET}")
    pause()


def about_screen(ctx: AppContext) -> None:
    clear()
    width, height = term_size()
    cfg = ctx.cfg
    sub_banner("ABOUT  ·  credits & quick guide")
    lines = [
        f"{BOLD}{C_WHITE}{APP_NAME} v{VERSION}{RESET}  {C_GRAY}· SNI spoof relay & DPI bypass for Windows{RESET}",
        f"{C_GRAY}Crafted by{RESET} {BOLD}{C_PINK}{AUTHOR}{RESET} {C_DIM}→{RESET} {C_SKY}{AUTHOR_URL}{RESET}   {C_GRAY}License:{RESET} {C_LIGHT}GPL-3.0{RESET}",
        f"{C_GRAY}Methods{RESET}  {C_GREEN}mask{RESET} ClientHello clone + Iranian SNI, out-of-window PSH+ACK",
        f"         {C_MAGENTA}ghost{RESET} GhostSNI-confirmed: ACK+RST win0 + TS/NOP + close_notify",
        f"         {C_GRAY}off{RESET} plain relay baseline (no admin, no decoy)",
        f"{C_GRAY}Stability{RESET}  smart multi-IP failover · health probes · cooldown · SNI rotation",
        "           untouched hello · no fragmentation · Cloudflare-free IP sync",
        f"{C_GRAY}Client{RESET}  point V2Ray/Xray outbound to {BOLD}{C_WHITE}{cfg.LISTEN_HOST}:{cfg.LISTEN_PORT}{RESET}",
        "        keep serverName / Host / UUID / path unchanged",
        f"{C_DIM}Tip: run [6] AUTO-TEST with your own server domain to pick mask or ghost.{RESET}",
    ]
    write(box("ABOUT", lines, C_PINK, width=min(width - 2, 100)))
    pause()


def open_config(ctx: AppContext) -> None:
    path = str(ctx.cfg.path)
    try:
        if not ctx.cfg.path.exists():
            ctx.cfg.save()
        subprocess.Popen(["notepad.exe", path])
    except Exception as exc:  # noqa: BLE001
        notice("error", f"cannot open notepad: {exc}")
        pause()
        return
    write("")
    notice("info", f"opened {path} in Notepad")
    pause("Press Enter after saving to reload config...")
    ctx.reload()
    notice("ok", "config reloaded")


# --------------------------------------------------------------------------- live dashboard
def _kb_hit() -> str | None:
    if os.name != "nt":
        return None
    try:
        import msvcrt

        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):  # arrow / function key prefix
                if msvcrt.kbhit():
                    msvcrt.getwch()
                return None
            return ch
    except Exception:  # noqa: BLE001
        return None
    return None


def _format_log_line(ts: float, level: str, message: str, width: int) -> str:
    color = {"warn": C_YELLOW, "error": C_RED, "ok": C_GREEN, "info": C_SKY}.get(level, C_GRAY)
    stamp = time.strftime("%H:%M:%S", time.localtime(ts))
    return f"{C_DIM}{stamp}{RESET} {color}{level.upper():<5}{RESET} {C_LIGHT}{fit(message, max(20, width - 16))}{RESET}"


def live_dashboard(ctx: AppContext) -> None:
    cfg = ctx.cfg

    # Optional automatic GitHub sync before starting.
    if cfg.AUTO_UPDATE_ON_START and cfg.UPDATE_SOURCES:
        age = cfg.update_age_hours()
        if age is None or (cfg.UPDATE_MAX_AGE_HOURS > 0 and age >= cfg.UPDATE_MAX_AGE_HOURS):
            clear()
            write(banner())
            notice("info", "auto-sync: target list is stale, pulling fresh IPs from GitHub...")
            write("")
            try:
                report = run_update(cfg, ctx.pool, progress=lambda m: write(f"  {C_GRAY}{m}{RESET}"))
                _print_update_report(report)
            except Exception as exc:  # noqa: BLE001
                notice("warn", f"auto-sync failed: {exc}")
            pause("Press Enter to continue starting...")

    service = RelayService(cfg, ctx.pool)
    clear()
    write(banner())
    notice("info", "starting relay & arming decoy injector...")
    try:
        service.start()
    except Exception as exc:  # noqa: BLE001 - DecoyError / ServiceError show a nice panel
        clear()
        write(banner())
        lines = [
            f"{BOLD}{C_RED}Could not start the relay{RESET}",
            "",
            f"{C_LIGHT}{fit(str(exc), 88)}{RESET}",
            "",
            f"{C_GRAY}Tips:{RESET}",
            f"  {C_LIGHT}•{RESET} run {C_WHITE}SNiBypass.bat{RESET} and accept the UAC prompt (needed for WinDivert)",
            f"  {C_LIGHT}•{RESET} or pick method {C_WHITE}off{RESET} in the Methods menu (no admin, no decoy)",
            f"  {C_LIGHT}•{RESET} if the port is busy, change LISTEN_PORT in Settings",
        ]
        write(box("START FAILED", lines, C_RED))
        pause()
        return

    logmod.log("ok", "dashboard started - press Q to stop the relay")
    probe_thread: threading.Thread | None = None
    clear()  # wipe the pre-start banner/messages before the first frame
    sys.stdout.write(ESC + "?25l")  # hide cursor
    last_frame = 0.0
    try:
        while service.running:
            # keyboard
            key = _kb_hit()
            if key:
                if key.lower() in ("q", "\x1b"):
                    break
                if key.lower() == "r":
                    if probe_thread is None or not probe_thread.is_alive():
                        logmod.log("info", "re-probing all targets...")
                        probe_thread = threading.Thread(
                            target=ctx.pool.probe_all, args=(float(cfg.PROBE_TIMEOUT),), daemon=True
                        )
                        probe_thread.start()
            now = time.time()
            if now - last_frame < 0.35:
                time.sleep(0.05)
                continue
            last_frame = now
            _paint_frame(_render_dashboard(ctx, service), term_size()[1])
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write(ESC + "?25h" + RESET)
        sys.stdout.flush()
        service.stop()
        write("")
        notice("ok", "relay stopped")
        pause("Press Enter to return to the menu...")


def _render_dashboard(ctx: AppContext, service: RelayService) -> str:
    cfg = ctx.cfg
    snap = service.snapshot()
    width, height = term_size()
    box_w = min(width - 2, 104)
    state = f"{BOLD}{C_GREEN}● RUNNING{RESET}" if snap["running"] else f"{BOLD}{C_RED}● STOPPED{RESET}"
    inj_txt = f"{C_GREEN}armed{RESET}" if snap["injector_active"] else (f"{C_GRAY}n/a{RESET}" if snap["method"] == "off" else f"{C_RED}not armed{RESET}")
    head = [
        f"{state}    {C_GRAY}method{RESET} {method_badge(snap['method'])}    {C_GRAY}listen{RESET} {BOLD}{C_WHITE}{snap['listen']}{RESET}    {C_GRAY}injector{RESET} {inj_txt}",
        f"{C_GRAY}uptime{RESET} {C_LIGHT}{fmt_uptime(snap['uptime'])}{RESET}    {C_GRAY}targets{RESET} {C_LIGHT}{snap['targets_healthy']}/{snap['targets_total']} online{RESET}    "
        f"{C_GRAY}fake SNI{RESET} {C_SKY}{cfg.FAKE_SNI}{RESET} {C_DIM}({len(cfg.FAKE_SNIS)} in pool){RESET}    {C_GRAY}IP sync{RESET} {C_LIGHT}{fmt_age(cfg)}{RESET}",
    ]
    lines: list[str] = [box("SNiBypass  ·  LIVE DASHBOARD", head, C_CYAN, width=box_w), ""]
    stats_lines = [
        f"{C_GRAY}connections{RESET} {BOLD}{C_WHITE}{snap['connections']}{RESET}    {C_GRAY}active{RESET} {C_GREEN}{snap['active']}{RESET}    "
        f"{C_GRAY}failed{RESET} {C_RED}{snap['failed_conns']}{RESET}    {C_GRAY}failovers{RESET} {C_YELLOW}{snap['failovers']}{RESET}",
        f"{C_GRAY}upload{RESET} {C_LIGHT}{fmt_bytes(snap['bytes_up'])}{RESET}    {C_GRAY}download{RESET} {C_LIGHT}{fmt_bytes(snap['bytes_down'])}{RESET}    "
        f"{C_GRAY}decoys{RESET} {C_GREEN}{snap['decoys']}{RESET} {C_DIM}(alerts {snap['alerts']}, errors {snap['injector_errors']}){RESET}",
    ]
    lines.extend([box("TRAFFIC", stats_lines, C_BLUE, width=box_w), ""])

    # Fit the target table + live log into the console height (30 rows default).
    rows = snap["rows"]
    shown_n, log_slots = _dashboard_budget(height, len(rows))
    shown = rows[:shown_n]
    table = [f"{C_DIM}{'#':<3} {'TARGET':<24} {'STATUS':<10} {'LATENCY':>9} {'FAILS':>6}{RESET}"]
    for i, row in enumerate(shown, 1):
        status = row["status"]
        color = C_GREEN if status == "online" else (C_YELLOW if status.startswith("cool") else (C_RED if status == "offline" else C_GRAY))
        lat = f"{row['latency_ms']:.0f} ms" if row["latency_ms"] is not None else "-"
        table.append(f"{BOLD}{C_CYAN}{i:<3}{RESET} {C_WHITE}{row['target']:<24}{RESET} {color}{status:<10}{RESET} {C_LIGHT}{lat:>9}{RESET} {C_GRAY}{row['fails']:>6}{RESET}")
    if len(rows) > len(shown):
        table.append(f"{C_GRAY}… +{len(rows) - len(shown)} more target(s) - see IP POOL{RESET}")
    lines.extend([box("TARGETS  ·  smart failover", table, C_VIOLET, width=box_w), ""])
    log_lines = [_format_log_line(ts, level, message, width - 8) for ts, level, message in logmod.recent(log_slots)]
    if not log_lines:
        log_lines = [f"{C_GRAY}waiting for events...{RESET}"]
    lines.extend([box("LIVE LOG", log_lines, C_SKY, width=box_w), ""])
    # Every plain footer line is clipped to the console width so it never wraps.
    lines.append(fit(f"  {BOLD}{C_CYAN}[Q]{RESET} {C_LIGHT}stop & back to menu{RESET}   {BOLD}{C_CYAN}[R]{RESET} {C_LIGHT}re-probe targets{RESET}   {C_DIM}keep this window open while using your client{RESET}", width - 1))
    local_port = snap["listen"].rsplit(":", 1)[-1]
    lines.append(fit(f"  {C_DIM}client outbound → {cfg.LISTEN_HOST}:{local_port}   ·   real ClientHello stays untouched{RESET}", width - 1))
    return "\n".join(lines)


def _paint_frame(frame: str, height: int) -> None:
    """Redraw the dashboard in place without leftovers and without scrolling.

    Each line is erased to its end before moving on (so blank/short lines wipe
    old banner characters), everything below the frame is cleared, and the
    final line is written without a trailing newline so a frame that fills the
    window exactly never scrolls the console.
    """
    frame_lines = frame.split("\n")
    if len(frame_lines) > height:
        frame_lines = frame_lines[:height]
    body = plain_glyphs((RESET + ESC + "K\n").join(frame_lines))
    sys.stdout.write(ESC + "H" + body + RESET + ESC + "K" + ESC + "J")
    sys.stdout.flush()


# --------------------------------------------------------------------------- main menu
def main_menu(ctx: AppContext) -> None:
    while ctx.running:
        clear()
        width, height = term_size()
        head = banner()
        items = [
            ("1", "START NOW", "quick start: saved method + smart failover + live dashboard", C_GREEN),
            ("2", "METHODS", "mask (new) / ghost (one GhostSNI pick) / off", C_MAGENTA),
            ("3", "IP POOL", "probe targets, latencies, pick best, add / remove", C_CYAN),
            ("4", "UPDATE IPs FROM GITHUB", "fetch your list → drop Cloudflare → verify → save", C_YELLOW),
            ("5", "SETTINGS", "tuned profile (✓), fake SNIs, ports, timeouts, sources", C_SKY),
            ("6", "AUTO-TEST", "try the methods through a real TLS handshake", C_PINK),
            ("7", "LIVE LOG", "recent relay / injector events", C_LIGHT),
            ("8", "OPEN config.json", "edit in Notepad and reload", C_LIGHT),
            ("9", "ABOUT", "credits, guide, client setup", C_LIGHT),
        ]
        lines = []
        for key, title, desc, color in items:
            left = f"{BOLD}{C_CYAN}[{key}]{RESET}  {BOLD}{color}{title:<24}{RESET}"
            lines.append(f"{left} {C_GRAY}{fit(desc, max(20, width - 44))}{RESET}")
        lines.append("")
        lines.append(f"{BOLD}{C_CYAN}[0]{RESET}  {BOLD}{C_GRAY}EXIT{RESET}")
        menu = box("MAIN MENU", lines, C_CYAN, width=min(width - 2, 106))
        # head + status + blank + menu + blank + prompt (+ optional blank + tip + blank)
        used = (head.count("\n") + 1) + 1 + 1 + (menu.count("\n") + 1) + 1 + 1
        show_tip = used + 2 <= height
        write(head)
        write(status_strip(ctx.cfg, ctx.pool))
        write("")
        write(menu)
        write("")
        if show_tip:
            write(fit(f"  {C_DIM}tip: [4] UPDATE IPs keeps the fastest live non-Cloudflare IPs automatically.{RESET}", width - 1))
            write("")
        choice = (ask("Select") or "0").strip().lower()
        write("")
        if choice == "0":
            ctx.running = False
            clear()
            write(banner())
            write(center(f"{C_GREEN}Goodbye!{RESET}  {C_GRAY}—  {AUTHOR} · {AUTHOR_URL}{RESET}"))
            write("")
            return
        if choice == "1":
            live_dashboard(ctx)
        elif choice == "2":
            methods_menu(ctx)
        elif choice == "3":
            pool_menu(ctx)
        elif choice == "4":
            update_menu(ctx)
        elif choice == "5":
            settings_menu(ctx)
        elif choice == "6":
            autotest_menu(ctx)
        elif choice == "7":
            logs_menu(ctx)
        elif choice == "8":
            open_config(ctx)
        elif choice == "9":
            about_screen(ctx)
        else:
            notice("warn", "unknown choice - type a number from the menu")
            pause()


def run_menu(cfg_path: str | None = None) -> int:
    enable_ansi()
    ctx = AppContext(cfg_path)  # also selects ASCII or Unicode glyphs
    try:
        main_menu(ctx)
    except KeyboardInterrupt:
        write(f"\n  {C_GRAY}interrupted - bye{RESET}")
    return 0
