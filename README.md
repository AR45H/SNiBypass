<div align="center">

# SNiBypass

**SNI-spoof relay for DPI & SNI-filtering bypass — with a custom CMD UI, Cloudflare filtering and GitHub IP sync**

[![Version](https://img.shields.io/badge/version-1.0.0-00d4ff?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.10%2B-ffd43b?style=flat-square&logo=python&logoColor=black)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d6?style=flat-square&logo=windows&logoColor=white)](#requirements)
[![Tests](https://img.shields.io/badge/tests-74%20offline%20passing-2ecc71?style=flat-square)](tests/)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square)](LICENSE)

**Author:** [**@iMoh4mm4d**](https://t.me/iMoh4mm4d) &nbsp;·&nbsp; **Telegram Channel:** [**@DevMado3ein**](https://t.me/DevMado3ein)

</div>

---

> ⚠️ **Disclaimer:** SNiBypass is not a VPN, proxy or encryption tool. It only reduces the effect of DPI on the SNI of **your own TLS traffic**; your data remains standard, encrypted TLS and no certificate or encryption is modified. You are responsible for using it legally.

---

## What Does SNiBypass Do?

**SNiBypass** is a local TCP relay on `127.0.0.1:40443` that sits between your client (V2Ray/Xray) and the destination server. DPI usually reads the first `ClientHello` packet and blocks it based on the SNI. Without touching your real packet, SNiBypass injects a **decoy packet** carrying a whitelisted Iranian SNI outside the TCP window so the DPI is fooled — while your real `ClientHello` reaches the server **untouched and unfragmented**.

```text
  V2Ray / Xray                SNiBypass (127.0.0.1:40443)                  Server
 ┌────────────┐   TCP/TLS    ┌──────────────────────────────┐    TCP    ┌──────────┐
 │  Client    │ ───────────► │  relay + out-of-window decoy │ ────────► │  Target  │
 │  Hello     │              │  (mask / ghost / off)        │           │  Server  │
 └────────────┘              └──────────────────────────────┘           └──────────┘
                                        │
                                        └──► DPI sees a whitelisted Iranian SNI
                                             (real ClientHello stays untouched)
```

## Features

- **Custom CMD UI** — adaptive ASCII banner, colored menus, live dashboard, automatic pagination for small consoles and optional Unicode support for Windows Terminal.
- **`mask` method (default)** — full clone of the real `ClientHello` with an Iranian SNI, sent out-of-window with `PSH+ACK`; no `RST`, no `TLS alert`, no fragmentation.
- **`ghost` method** — only one GhostSNI-confirmed recipe (`ws-ts-ack-tlsalert`): `ACK+RST` with `win=0` + `Timestamp/NOP` + a `close_notify` record.
- **`off` method** — plain TCP relay with no injection and no Administrator requirement (for testing and comparison).
- **Smart Failover** — multiple non-Cloudflare IPs, fastest healthy IP selection, retry on the next IP, and background health monitoring with automatic recovery.
- **GitHub IP sync** — pull from GitHub/raw/Gist/local file, drop Cloudflare and invalid IPs, auto-probe, and save atomically.
- **AUTO-TEST** — real TLS + HTTP test for all three methods that recommends the best one.
- **Optimal profile by default** — all 24 settings start at the low-disruption tuned values.
- **Full CLI** — headless run, update, scan, test and config editing without the menu.
- **74 offline tests** + GitHub Actions workflow.

---

## Requirements

| Item | Minimum |
|---|---|
| OS | Windows 10/11 (64-bit) |
| Python | 3.10 or newer |
| Privileges | Administrator for `mask` and `ghost` (WinDivert) — `off` works without admin |
| Main dependency | `pydivert>=3.0` (auto-installed by `SNiBypass.bat` if missing) |
| Client | A V2Ray/Xray config with TLS |

---

## Quick Start

```bat
:: 1) Install dependencies (optional; SNiBypass.bat does this automatically)
install.bat

:: 2) Launch with Administrator privileges (accept the UAC prompt)
SNiBypass.bat
```

1. Open **[4] UPDATE IPs FROM GITHUB** and enter your IP-list URL (or add entries manually in `[3] IP POOL`).
2. Run **[6] AUTO-TEST** with your server's real domain to verify that `mask` (or `ghost`) passes on your network.
3. Press **[1] START NOW**; the relay starts and the live dashboard stays on screen.
4. In your V2Ray/Xray client, change only `address` to `127.0.0.1` and `port` to `40443`. **Do not touch** `serverName`, `Host`, `UUID`, `path` or any other TLS setting.

> 📌 **Important:** `TARGET_IPS` is empty by default. Add your own server or CDN IPs before starting the relay, or configure `UPDATE_SOURCES` with your own IP list.

---

## CMD Menu

```text
 ____  _   _ _ ____
/ ___|| \ | (_) __ ) _   _ _ __   __ _ ___ ___
\___ \|  \| | |  _ \| | | | '_ \ / _` / __/ __|
 ___) | |\  | | |_) | |_| | |_) | (_| \__ \__ \
|____/|_| \_|_|____/ \__, | .__/ \__,_|___/___/
                     |___/|_|
```

| Option | What it does |
|---|---|
| **[1] START NOW** | Quick start with the saved method + smart failover + live dashboard. `Q` stops and returns to the menu, `R` re-probes the IPs. |
| **[2] METHODS** | Choose `mask` / `ghost` / `off` with a full description of each method. |
| **[3] IP POOL** | IP table with status, latency and error count; probe all (`S`), sort fastest (`B`), add (`A`) and remove (`D`). |
| **[4] UPDATE IPs FROM GITHUB** | Fetch the list from GitHub/URL, drop Cloudflare and invalid entries, probe and save the fastest IPs. Also has a fast update mode without probing. |
| **[5] SETTINGS** | Edit 24 settings with optimal-value markers (`+` / `! optimal`; `✓` / `▲` in Unicode mode). `R` applies the optimal profile. Short consoles auto-paginate with `N`/`P`. |
| **[6] AUTO-TEST** | Real TLS/HTTP test through the relay for all three methods and a recommendation. |
| **[7] LIVE LOG** | Latest relay and injector events. |
| **[8] OPEN config.json** | Open `config.json` in Notepad and reload it after saving. |
| **[9] ABOUT** | Credits, client setup guide and method descriptions. |

> 🔤 The UI uses ASCII only by default so nothing turns into `?` on legacy CMD fonts. If you use **Windows Terminal**, enable `[24] UI: Unicode glyphs` in SETTINGS (or `UNICODE_UI=true` / `SNIBYPASS_UNICODE=1`).

---

## Methods

SNiBypass has only two spoof methods (not all of GhostSNI's methods) plus a direct baseline:

### `mask` — SNI-Mask (default, new)

1. The first real `ClientHello` packet from your client is captured.
2. An exact copy is made and **only the SNI** is swapped for an Iranian domain from the `FAKE_SNIS` pool (e.g. `soft98.ir`). If the pool contains a domain of the same length, that one is picked and the inner TLS lengths are fixed too.
3. The copy is sent with an old sequence number (out-of-window), far behind the real `seq` (default 32768 bytes) and with `PSH+ACK` flags — **no RST, no TLS alert, no fragmentation**.
4. DPI sees a completely natural ClientHello for an Iranian website; the real server discards the copy as old data and your original, untouched ClientHello goes through.

- Since the real ClientHello bytes never change, throttling or disconnects caused by fragment/RST tricks are not triggered.
- The decoy SNI rotates through `FAKE_SNIS` between connections. With `MASK_PAD_SNI=true`, a same-length subdomain is generated when no same-length domain exists in the pool.
- Requires **Administrator** (WinDivert).

### `ghost` — One GhostSNI-Confirmed Recipe

Only the `ws-ts-ack-tlsalert` variant from GhostSNI is implemented:

- After the third handshake ACK, a synthetic 517-byte ClientHello carrying an Iranian SNI is injected as a canonical **ACK+RST with `window=0`** and **Timestamp + 4×NOP** options with `seq = syn_seq + 1 - len(decoy)`.
- Then a separate **TLS `close_notify`** record is sent on the same old `seq` (`DECOY_ALERT`).
- The real ClientHello passes through untouched.
- Requires **Administrator** (WinDivert).

### `off` — No Decoy

A plain TCP relay with no injection and no Administrator requirement; useful as a baseline test, for troubleshooting, or when you only want failover and the live dashboard.

---

## Why No Disruption?

| Mechanism | Explanation |
|---|---|
| Untouched real ClientHello | No fragmentation, no TLS record modification; `mask` doesn't even inject RST/alert. |
| Smart failover | Every connection starts with healthy IPs that have the fewest errors / lowest latency; on failure it retries up to `CONNECT_RETRIES` times on the next IPs. |
| Background health monitor | Every `HEALTH_INTERVAL` seconds all IPs are checked with a TCP probe; a dead IP enters cooldown and recovers automatically. |
| Last resort | Even if every IP is in cooldown, they are still tried in order so the service never fully dies. |
| Decoy SNI rotation | Each connection picks an Iranian SNI from the pool so no fixed pattern is built. |
| Offset randomization | With `DECOY_RANDOM_OFFSET`, the `seq` distance is randomized (2048..65535). |
| Sockets | `TCP_NODELAY`, `SO_KEEPALIVE` and proper half-close in both directions. |
| Safe updates | If an update fails or no live IP is found, `config.json` and the current list remain untouched. |
| Scoped injection | The WinDivert filter only touches outbound packets to the target IPs/ports and registered local ports; other applications' traffic passes through untouched. |

---

## GitHub IP Updates

Use **[4] UPDATE IPs FROM GITHUB** or `python run.py update`.

### Configuring a Source

- In the menu: `[4]` → add/replace source URLs → enter the link to your IP file on GitHub.
- Or in `config.json`:

```json
"UPDATE_SOURCES": [
  "https://github.com/USER/REPO/blob/main/ips.txt",
  "https://raw.githubusercontent.com/USER/REPO/main/extra.json"
]
```

- `github.com/.../blob/...` links are automatically converted to `raw.githubusercontent.com`. Gist links and local Windows files are supported as well.

### Supported Formats

- **Plain text:** one IP or `IP:port` per line; comments with `#`; even lines containing an IP inside text are parsed.
- **JSON:** `{"TARGET_IPS": [...]}`, `{"ips": [...]}`, a plain list, a list of objects like `{"ip": "...", "port": ...}` / `{"address": ..., "server": ...}`, and nested V2Ray `vnext` structures.
- **JSON Lines:** one JSON object per line.

### Update Pipeline

1. **Fetch:** each source is read with a timeout (`UPDATE_TIMEOUT`); an error in one source does not stop the rest.
2. **Parse & Filter:** invalid, private/loopback/reserved and duplicate IPs are removed; with `EXCLUDE_CLOUDFLARE` enabled all Cloudflare IPv4 ranges are dropped too.
3. **Verify:** all candidates are TCP-probed concurrently; live IPs are sorted by latency and up to `UPDATE_MAX` are kept.
4. **Save:** only on success are `TARGET_IPS` / `TARGET_IP` / `TARGET_PORT` and `LAST_UPDATE` written atomically to `config.json`, and the live pool is refreshed immediately.

### Modes

- **Update now:** fetch + filter + probe + save the fastest IPs.
- **Fast update:** no probe; the first `UPDATE_MAX` valid entries are saved.
- **AUTO_UPDATE_ON_START** (enabled by default): if `UPDATE_SOURCES` is configured and `LAST_UPDATE` is older than `UPDATE_MAX_AGE_HOURS` (default 6 hours), it updates automatically before starting the relay.

CLI examples:

```bat
python run.py update
python run.py update --no-verify --max 8
python run.py update --url https://github.com/USER/REPO/blob/main/ips.txt
```

---

## `config.json` Settings

| Key | Default | Description |
|---|---|---|
| `LISTEN_HOST` | `127.0.0.1` | Local listen address |
| `LISTEN_PORT` | `40443` | Local port (0 = OS-assigned) |
| `TARGET_PORT` | `443` | Default target port for IPs without a port |
| `TARGET_IP` | empty | Optional primary IP; configure your own server IP |
| `TARGET_IPS` | `[]` | Your own target list as `IP` or `IP:port` |
| `METHOD` | `mask` | `mask` / `ghost` / `off` |
| `FAKE_SNI` | `soft98.ir` | Primary fake SNI |
| `FAKE_SNIS` | 8 Iranian domains | Fake SNI pool (rotated between connections) |
| `DECOY_SEQ_OFFSET` | `32768` | `seq` distance in `mask` (minimum 2048) |
| `DECOY_RANDOM_OFFSET` | `true` | Randomize the offset in `mask` (2048..65535) |
| `MASK_PAD_SNI` | `false` | Build a same-length subdomain as the fake SNI in `mask` |
| `DECOY_ALERT` | `true` | Send the TLS `close_notify` record in `ghost` |
| `CONNECT_TIMEOUT` | `4.0` | Per-IP connect timeout (seconds) |
| `CONNECT_RETRIES` | `3` | Maximum IPs tried per client connection |
| `PROBE_TIMEOUT` | `2.5` | TCP probe timeout (seconds) |
| `HEALTH_INTERVAL` | `60` | Health probe interval (seconds; 0 = initial probe only) |
| `COOLDOWN_SECONDS` | `45` | Temporary cooldown for a dead IP (seconds) |
| `MAX_CONNECTIONS` | `256` | Maximum concurrent connections |
| `IDLE_TIMEOUT` | `0` | Reserved (0 = disabled) |
| `EXCLUDE_CLOUDFLARE` | `true` | Drop Cloudflare ranges during updates |
| `UPDATE_SOURCES` | `[]` | List of IP source URLs / paths |
| `UPDATE_VERIFY` | `true` | Probe candidates before saving |
| `UPDATE_MAX` | `12` | Maximum IPs kept after an update |
| `UPDATE_TIMEOUT` | `10.0` | Per-source fetch timeout (seconds) |
| `AUTO_UPDATE_ON_START` | `true` | Auto-update on start when sources are configured |
| `UPDATE_MAX_AGE_HOURS` | `6.0` | List staleness threshold (hours) |
| `LAST_UPDATE` | `""` | Time of the last successful update |
| `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` |
| `UNICODE_UI` | `false` | Unicode glyphs and banner (for Windows Terminal) |
| `LOG_FILE` | `""` | Optional log file path |
| `QUIET` | `false` | Reserved |

### Optimal Profile (Default)

The defaults are the tuned low-disruption profile (`OPTIMAL_SETTINGS` in `snibypass/config.py`):

- `METHOD=mask` — full clone of the real ClientHello + Iranian SNI, no RST or fragmentation
- `DECOY_RANDOM_OFFSET=true` + `DECOY_SEQ_OFFSET=32768` — random offset, always out-of-window
- `MASK_PAD_SNI=false` — use real domains from the pool (same-length padding is optional)
- `DECOY_ALERT=true` — `close_notify` record matching the confirmed `ghost` method
- `CONNECT_TIMEOUT=4.0` / `CONNECT_RETRIES=3` / `PROBE_TIMEOUT=2.5` — balance of speed and stability
- `HEALTH_INTERVAL=60` / `COOLDOWN_SECONDS=45` — continuous monitoring and automatic IP recovery
- `MAX_CONNECTIONS=256` / `IDLE_TIMEOUT=0` — no automatic idle disconnects
- `EXCLUDE_CLOUDFLARE=true` / `UPDATE_VERIFY=true` / `UPDATE_MAX=12` — live, non-Cloudflare IPs only
- `AUTO_UPDATE_ON_START=true` / `UPDATE_MAX_AGE_HOURS=6.0` / `UPDATE_TIMEOUT=10.0` — fresh lists automatically
- `LOG_LEVEL=info` / `UNICODE_UI=false` — useful logs and full legacy-CMD compatibility

In the **SETTINGS** menu, every option matching the optimal profile is marked green `+` and every differing option shows yellow `! optimal: ...` (Unicode: `✓` / `▲`). Pressing **R** applies the optimal profile; it **does not touch your method, IP list, listen port, fake SNIs or update sources**.

---

## Client Setup

SNiBypass is a **raw TCP relay**, not a SOCKS/HTTP proxy. Only change the destination in your client:

```json
"vnext": [{
  "address": "127.0.0.1",
  "port": 40443,
  "users": [{ "id": "YOUR-UUID" }]
}]
```

- Keep `serverName`, `Host`, `path`, `network`, `security: tls`, `fingerprint`, `alpn` and the UUID **unchanged**.
- `TARGET_IPS` must contain your real server/CDN IPs; the real SNI is read from the client's own ClientHello and is never modified.

Quick curl test (with the relay running):

```bat
curl.exe -k --connect-to example.com:443:127.0.0.1:40443 https://example.com/
```

---

## Command Line (CLI)

```text
python run.py [menu]                         Interactive CMD UI (default)
python run.py start [--method M] [--port N]  Headless relay (Ctrl+C to stop)
python run.py update [--url URL ...] [--verify|--no-verify] [--max N]
python run.py scan [--sort]                  Probe current IPs (and sort/save)
python run.py test DOMAIN [--ip IP] [--port N] [--method M]
python run.py auto DOMAIN [--ip IP] [--port N]
python run.py config [--set KEY=VALUE ...]   Show / change settings
python run.py about | version
```

- `--config FILE` (or `-c FILE`) can be used anywhere in the command.
- `test` resolves the domain via DoH (`1.1.1.1`/`8.8.8.8`) unless `--ip` is given, starts a temporary relay with the selected method, and performs a real TLS handshake + HTTP request.
- `auto` tries all three methods `mask`/`ghost`/`off` and recommends the best passing one.

Examples:

```bat
python run.py start --method ghost
python run.py config --set METHOD=ghost --set FAKE_SNIS=soft98.ir,aparat.com --set DECOY_RANDOM_OFFSET=false
python run.py config --set FAKE_SNIS='["soft98.ir","aparat.com"]'
python run.py auto your-server.example.com --ip YOUR_SERVER_IP
```

---

## AUTO-TEST

In **[6] AUTO-TEST**:

1. Enter a domain for which your destination server **actually** serves (the same `serverName` as your client config). If the IP is left empty, the domain is resolved via DoH.
2. The app opens a temporary relay for each method, performs a TLS handshake and a `GET /` request through it, and reports PASS/FAIL, handshake time and HTTP response.
3. If a method passes, it offers to save it as the new `METHOD`.

> If even `off` fails, that domain/IP pair does not serve valid TLS (or the network/filtering blocks it); it is not a spoof-method issue.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `WinDivert needs Administrator rights` | Run `SNiBypass.bat` and accept UAC (or use the `off` method temporarily). |
| `cannot listen on 127.0.0.1:40443` | The port is in use; pick another port in Settings or close the process using it (`netstat -ano \| findstr 40443`). |
| `pydivert is not installed` | Run `install.bat` or `python -m pip install -r requirements.txt`. |
| Update says `no UPDATE_SOURCES configured` | Use the add-source option in the update menu and enter your GitHub link. |
| Update fails but old IPs remain | Intentional: on fetch failure or no live IP, the previous list is kept untouched. Check the error text (e.g. `HTTP 404` means a wrong URL). |
| Every IP stopped working | `[3] IP POOL` → `S` to re-probe, or `[4]` to update from GitHub. |
| Client connects but websites don't open | The client's `serverName`/`Host` must be the real server domain, and `TARGET_IPS` must be your server's IPs. Verify with `AUTO-TEST`. |
| Certificate error in the client | SNiBypass does not modify certificates; check the system clock and the client's TLS settings. |
| Console shows broken colors/boxes | Use Windows Terminal or a console with the Consolas font. |

---

## Tests

```bat
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
:: or simply on Windows:
run-tests.bat
```

**74 offline tests** (no Administrator or internet required; only `test_proxy.py` needs `cryptography` from `requirements-dev.txt` to generate a temporary certificate). The GitHub Actions workflow in `.github/workflows/tests.yml` runs the same tests on `windows-latest` with Python 3.10 to 3.12.

Test coverage:

- `test_tls.py` — parse a real ClientHello (Python `ssl`), rewrite the SNI, generate same-length Iranian SNIs, the synthetic 517-byte ClientHello, and TCP options (NOP+TS).
- `test_injector.py` — build `ghost` and `mask` packets offline with `pydivert.Packet` (lengths, flags, out-of-window `seq`, custom ports) and verify the exact send order.
- `test_config_ips.py` — config normalization, text/JSON/JSON-lines/vnext parsing, Cloudflare and private-range filtering, IP pool (rotation, cooldown, sorting, real probe against a local listener).
- `test_updater.py` — GitHub URL conversion, local HTTP fetch, filtering and dedupe, mock verification, failure modes (previous list kept), and stale auto-update.
- `test_proxy.py` — real relay in `off` mode over an echo server, failover from a dead IP to a live one, closing the client when all IPs are dead, port-in-use error, and a real TLS + HTTP handshake through the relay.
- `test_ui.py` — dashboard fitting for console height/width, full frame clearing, adaptive banner in ASCII/Unicode, ASCII logo block alignment, settings pagination, and optimal-profile key coverage.
- `test_cli.py` — `config --set` parsing with JSON/Python literals/plain strings (`cmd.exe`-quoting compatible), end-to-end saving, and `--config` extraction from any position.

---

## Contributing

- Create a separate branch for your changes and run the tests before opening a Pull Request: `python -m unittest discover -s tests -v`.
- Keep UI changes working on small consoles like 80×25 without scrolling or clipping (see `term_size()` and `tests/test_ui.py`).
- To add a new method, follow the `ghost`/`mask` packet builders in `snibypass/injector.py` and write offline packet tests with `pydivert.Packet`.
- Never commit secrets, tokens or personal IP lists; each user configures their own list via `UPDATE_SOURCES` or menu `[4]`.
- Bug reports and ideas: open an Issue, or reach out on Telegram [@iMoh4mm4d](https://t.me/iMoh4mm4d) or the channel [@DevMado3ein](https://t.me/DevMado3ein).

---

## Project Structure

```text
SNiBypass/
├─ SNiBypass.bat          CMD UI launcher with UAC + Python check (automatic)
├─ install.bat            Install pydivert
├─ run-tests.bat          Run tests on Windows
├─ run.py                 CLI / menu entry point
├─ config.json            Default settings (optimal profile)
├─ requirements.txt       pydivert>=3.0
├─ requirements-dev.txt   + cryptography (for tests)
├─ CHANGELOG.md · README.md · LICENSE (GPL-3.0) · NOTICE
├─ .github/workflows/     Run tests automatically on GitHub Actions
├─ snibypass/
│  ├─ config.py           Config model + CLOUDFLARE_V4 + optimal profile + method metadata
│  ├─ tls.py              ClientHello parse/rewrite, same-length SNI, 517-byte template, TCP options
│  ├─ injector.py         WinDivert engine + pure ghost/mask packet builders
│  ├─ proxy.py            TCP relay, failover, health monitor, stats
│  ├─ ips.py              List parsing, Cloudflare filter, TargetPool, probe
│  ├─ updater.py          GitHub/URL fetch, final selection, atomic save
│  ├─ tester.py           TLS/HTTP test through the relay + auto-test + DoH resolve
│  ├─ ui.py               Adaptive banner, paginated menus, live dashboard, editors
│  └─ log.py              Ring/file logger
└─ tests/                 Unit and end-to-end tests
```

---

## Credits & License

<div align="center">

**SNiBypass** — SNI spoof relay with a CMD dashboard

Made by [**@iMoh4mm4d**](https://t.me/iMoh4mm4d) &nbsp;·&nbsp; Telegram channel: [**@DevMado3ein**](https://t.me/DevMado3ein)

</div>

- **License:** GPL-3.0 — because it uses the 517-byte ClientHello template from `patterniha/SNI-Spoofing` via GhostSNI; see `NOTICE` for details. Any reuse or fork must preserve the GPL-3.0 terms.
- The `wrong_seq`/decoy technique is inspired by the SNI-Spoofing/SniMirage/GhostSNI family; `ghost` is the single GhostSNI-confirmed `ws-ts-ack-tlsalert` method, and `mask` is this project's new method.
- WinDivert (LGPL-3.0) is used through the `pydivert` package.
