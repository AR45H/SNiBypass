#!/usr/bin/env python3
"""SNiBypass entry point: interactive CMD UI or headless subcommands.

Crafted by @DevMado3ein  (https://t.me/DevMado3ein)
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
import time

from snibypass import __version__
from snibypass import log as logmod
from snibypass import ui
from snibypass.config import APP_NAME, AUTHOR, AUTHOR_URL, METHODS, Config
from snibypass.ips import TargetPool, make_targets
from snibypass.proxy import RelayService, ServiceError
from snibypass.tester import auto_test, doh_resolve, test_method
from snibypass.updater import maybe_auto_update, run_update


def _extract_config_arg(argv: list[str]) -> tuple[str | None, list[str]]:
    """Allow --config/-c anywhere on the command line."""
    out: list[str] = []
    config_path: str | None = None
    i = 0
    while i < len(argv):
        if argv[i] in ("--config", "-c") and i + 1 < len(argv):
            config_path = argv[i + 1]
            i += 2
            continue
        out.append(argv[i])
        i += 1
    return config_path, out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="snibypass",
        description=f"{APP_NAME} v{__version__} - SNI spoof relay with a CMD dashboard (by {AUTHOR})",
    )
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("menu", help="interactive CMD UI (default)")

    start = sub.add_parser("start", help="start the relay headless (Ctrl+C to stop)")
    start.add_argument("--method", choices=METHODS, help="override METHOD for this run")
    start.add_argument("--port", type=int, help="override LISTEN_PORT for this run")

    update = sub.add_parser("update", help="pull fresh target IPs from GitHub and save")
    update.add_argument("--url", action="append", default=None, help="override source URL (repeatable)")
    update.add_argument("--verify", dest="verify", action="store_true", default=None, help="probe after fetch")
    update.add_argument("--no-verify", dest="verify", action="store_false", help="skip probing (fast)")
    update.add_argument("--max", type=int, default=None, help="max targets to keep")

    scan = sub.add_parser("scan", help="probe current targets and print latency")
    scan.add_argument("--sort", action="store_true", help="reorder TARGET_IPS by latency and save")

    test = sub.add_parser("test", help="test one method through a real TLS handshake")
    test.add_argument("domain")
    test.add_argument("--ip", default=None)
    test.add_argument("--port", type=int, default=443)
    test.add_argument("--method", choices=METHODS, default=None)

    auto = sub.add_parser("auto", help="try mask/ghost/off and suggest the best")
    auto.add_argument("domain")
    auto.add_argument("--ip", default=None)
    auto.add_argument("--port", type=int, default=443)

    config = sub.add_parser("config", help="print effective config; --set KEY=VALUE saves changes")
    config.add_argument("--set", action="append", default=[], metavar="KEY=VALUE")

    sub.add_parser("about", help="credits and short guide")
    sub.add_parser("version", help="print version")
    return parser


# --------------------------------------------------------------------------- commands
def cmd_start(cfg: Config, args: argparse.Namespace) -> int:
    ui.enable_ansi()
    print(ui.banner())
    if args.method:
        cfg.set("METHOD", args.method)
    if args.port:
        cfg.set("LISTEN_PORT", args.port)
    pool = TargetPool(make_targets(cfg.endpoints()))

    auto_report = maybe_auto_update(cfg, pool)
    if auto_report is not None:
        print(f"  auto-sync: {'ok' if auto_report.ok else 'failed'} ({len(auto_report.targets)} target(s))")
        for err in auto_report.errors[:3]:
            print(f"    ! {err}")

    service = RelayService(cfg, pool)

    def sink(ts: float, level: str, message: str) -> None:
        color = {"warn": ui.C_YELLOW, "error": ui.C_RED, "ok": ui.C_GREEN, "info": ui.C_SKY}.get(level, ui.C_GRAY)
        stamp = time.strftime("%H:%M:%S", time.localtime(ts))
        print(f"  {ui.C_DIM}{stamp}{ui.RESET} {color}{level.upper():<5}{ui.RESET} {message}", flush=True)

    logmod.add_sink(sink)
    try:
        try:
            service.start()
        except (ServiceError, Exception) as exc:  # noqa: BLE001
            print(f"\n  {ui.C_RED}start failed: {exc}{ui.RESET}\n")
            return 1
        print(f"  {ui.C_GREEN}running{ui.RESET}  listen {ui.C_WHITE}{cfg.LISTEN_HOST}:{service.local_port}{ui.RESET}"
              f"  method {ui.C_WHITE}{cfg.METHOD.upper()}{ui.RESET}  targets {len(pool)}")
        print(f"  {ui.C_GRAY}point your client outbound to {cfg.LISTEN_HOST}:{service.local_port} and keep the real SNI/Host.{ui.RESET}")
        print(f"  {ui.C_GRAY}press Ctrl+C to stop.{ui.RESET}\n")
        try:
            while service.running:
                time.sleep(0.4)
        except KeyboardInterrupt:
            print("")
        finally:
            service.stop()
        return 0
    finally:
        logmod.remove_sink(sink)


def cmd_update(cfg: Config, args: argparse.Namespace) -> int:
    ui.enable_ansi()
    cfg_path = cfg.path
    print(ui.banner())
    pool = TargetPool(make_targets(cfg.endpoints()))
    report = run_update(
        cfg,
        pool,
        sources=args.url,
        verify=args.verify,
        max_targets=args.max,
        progress=lambda m: print(f"  {ui.C_GRAY}{m}{ui.RESET}", flush=True),
    )
    print("")
    ui._print_update_report(report)
    print("")
    if report.ok:
        print(f"  {ui.C_GREEN}saved to {cfg_path}{ui.RESET}")
        return 0
    print(f"  {ui.C_RED}update failed - existing targets kept{ui.RESET}")
    return 1


def cmd_scan(cfg: Config, args: argparse.Namespace) -> int:
    ui.enable_ansi()
    pool = TargetPool(make_targets(cfg.endpoints()))
    print(f"\n  probing {len(pool)} target(s), timeout {cfg.PROBE_TIMEOUT}s ...\n")
    pool.probe_all(float(cfg.PROBE_TIMEOUT))
    ui._print_pool_table(pool)
    print("")
    if args.sort:
        pool.sort_by_latency()
        targets = pool.targets()
        cfg.TARGET_IPS = [t.key for t in targets]
        cfg.TARGET_IP = targets[0].ip if targets else cfg.TARGET_IP
        cfg.save()
        print(f"  {ui.C_GREEN}pool reordered (fastest online first) and saved{ui.RESET}")
    return 0


def cmd_test(cfg: Config, args: argparse.Namespace) -> int:
    ui.enable_ansi()
    method = args.method or cfg.METHOD
    ip = args.ip
    if not ip:
        print(f"  resolving {args.domain} over DoH ...")
        ip, note = doh_resolve(args.domain)
        if not ip:
            print(f"  {ui.C_RED}cannot resolve {args.domain}: {note}{ui.RESET}")
            return 1
        print(f"  -> {ip} ({note})")
    print(f"  testing method={method} domain={args.domain} target={ip}:{args.port} ...")
    result = test_method(cfg, method, args.domain, ip, port=args.port)
    color = ui.C_GREEN if result.ok else ui.C_RED
    print(f"\n  {color}{result.line()}{ui.RESET}")
    if result.decoys:
        print(f"  {ui.C_GRAY}decoys sent: {result.decoys}{ui.RESET}")
    print("")
    return 0 if result.ok else 1


def cmd_auto(cfg: Config, args: argparse.Namespace) -> int:
    ui.enable_ansi()
    print(f"  auto-testing domain={args.domain} (DoH resolve if no --ip) ...\n")
    ip, results = auto_test(
        cfg,
        args.domain,
        args.ip,
        port=args.port,
        progress=lambda m: print(ui.plain_glyphs(f"  {ui.C_GRAY}» {m}{ui.RESET}"), flush=True),
    )
    print("")
    for result in results:
        color = ui.C_GREEN if result.ok else ui.C_RED
        print(f"  {color}{result.line()}{ui.RESET}")
    print("")
    if not ip:
        print(f"  {ui.C_RED}resolution failed{ui.RESET}")
        return 1
    passing = [r for r in results if r.ok and r.method in METHODS]
    if passing:
        best = passing[0].method
        print(f"  {ui.C_GREEN}best passing method: {best.upper()}{ui.RESET}")
        print(f"  {ui.C_GRAY}apply it with: python run.py config --set METHOD={best}{ui.RESET}")
        return 0
    print(f"  {ui.C_YELLOW}no method passed{ui.RESET}")
    return 1


def _parse_set_value(raw: str):
    """Parse a --set value: JSON first, then Python literals, else plain text.

    Handles all common CMD/PowerShell quoting styles, e.g.
    ``--set DECOY_RANDOM_OFFSET=false``, ``--set FAKE_SNIS=soft98.ir,aparat.com``
    and ``--set FAKE_SNIS='["soft98.ir","aparat.com"]'`` (single quotes come
    from cmd.exe, which keeps them as part of the argument).
    """
    try:
        return json.loads(raw)
    except ValueError:
        pass
    try:
        value = ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return raw
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def cmd_config(cfg: Config, args: argparse.Namespace) -> int:
    changed = False
    for item in args.set:
        if "=" not in item:
            print(f"  invalid --set {item!r}; expected KEY=VALUE")
            return 2
        key, raw = item.split("=", 1)
        cfg.set(key.strip(), _parse_set_value(raw))
        changed = True
    if changed:
        cfg.save()
        print(f"  saved to {cfg.path}")
    print(json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_about() -> int:
    ui.enable_ansi()
    print(ui.banner())
    print(f"  {ui.C_LIGHT}{APP_NAME} v{__version__}{ui.RESET} - SNI spoof relay & DPI bypass for Windows")
    print(f"  Crafted by {ui.BOLD}{ui.C_PINK}{AUTHOR}{ui.RESET} -> {ui.C_SKY}{AUTHOR_URL}{ui.RESET}\n")
    print(f"  methods : {', '.join(METHODS)}  (default: mask)")
    print("  usage   : python run.py            interactive CMD UI")
    print("            python run.py start      headless relay")
    print("            python run.py update     pull IPs from GitHub sources")
    print("            python run.py scan       probe targets")
    print("            python run.py test DOMAIN [--ip IP] [--method M]")
    print("            python run.py auto DOMAIN [--ip IP]")
    print("")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    config_path, rest = _extract_config_arg(argv)
    if not rest:
        return ui.run_menu(config_path)
    parser = build_parser()
    args = parser.parse_args(rest)
    cmd = args.cmd or "menu"
    if cmd == "menu":
        return ui.run_menu(config_path)
    if cmd == "about":
        return cmd_about()
    if cmd == "version":
        print(f"{APP_NAME} {__version__} by {AUTHOR} ({AUTHOR_URL})")
        return 0
    cfg = Config.load(config_path)
    if cmd == "start":
        return cmd_start(cfg, args)
    if cmd == "update":
        return cmd_update(cfg, args)
    if cmd == "scan":
        return cmd_scan(cfg, args)
    if cmd == "test":
        return cmd_test(cfg, args)
    if cmd == "auto":
        return cmd_auto(cfg, args)
    if cmd == "config":
        return cmd_config(cfg, args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
