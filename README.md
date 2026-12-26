<div align="center">
  <img src="assets/bonlogin-logo.svg" width="96" height="96" alt="BonLogin Logo" />
  <h1>BonLogin</h1>
  <p><strong>Pure-Rust Antidetect Browser, Proxy Tunnel & AI Agent Command Center for macOS</strong></p>
  <p>
    <a href="#why-bonlogin">Why BonLogin</a> •
    <a href="#feature-overview">Features</a> •
    <a href="#system-architecture">Architecture</a> •
    <a href="#getting-started">Getting Started</a> •
    <a href="#desktop-ui-guide">Desktop UI Guide</a> •
    <a href="#cli-reference">CLI Reference</a> •
    <a href="#local-http-control-api">HTTP API</a> •
    <a href="#agent-flow-playbooks">Agent Flows</a> •
    <a href="#roadmap">Roadmap</a> •
    <a href="LICENSE">License</a>
  </p>
</div>

---

**BonLogin** is a 100% pure-Rust, GPU-accelerated (`GPUI` / Metal 120fps) antidetect browser manager and headless AI automation control plane for macOS (Apple Silicon & Intel). Built as a local-first, zero-bloat alternative to Electron/Node.js multilogin suites, BonLogin combines:

- **C++ Kernel-Level Fingerprint Isolation** via [`adryfish/fingerprint-chromium`](https://github.com/adryfish/fingerprint-chromium) (Chromium 148).
- **In-Process Async Proxy Tunneling** (`HTTP CONNECT` & `SOCKS5` with remote DNS `ATYP = 0x03`) written in pure Rust (`tokio`).
- **Fail-Closed Pre-Launch GeoIP Synchronization** (automatic IP, Country, IANA Timezone, and ICU Locale alignment before browser spawn).
- **Native Stealth Automation** via [`vercel-labs/agent-browser`](https://github.com/vercel-labs/agent-browser), **Patchright**, a built-in **DOM Playbook Recorder (`AgentFlow`)**, and a **Local HTTP Control API (`127.0.0.1:19820`)**.

---

## Why BonLogin?

Checked against public changelogs and docs in December 2026. Donut Browser and CloakBrowser also patch the engine in C++, so engine-level spoofing alone is not unique to BonLogin.

| Capability | Electron Antidetect Browsers | Stock Playwright / CDP | **BonLogin (Rust + GPUI)** |
| :--- | :--- | :--- | :--- |
| **UI & Supervisor Memory** | 450–900 MB (Chromium UI + Node.js) | N/A (CLI only) | **~35 MB (Native Rust + Metal GPUI)** |
| **Fingerprint Spoofing** | Varies: engine-level (Donut, CloakBrowser) or JS injection | Unpatched Chromium | **C++ Blink / V8 / Skia (`fingerprint-chromium` 148)** |
| **WebGPU / WebGL on Apple Silicon** | Often software-rendered or mismatched | Default | **Hardware Metal Passthrough (`--disable-spoofing=gpu`) or Seed GPU** |
| **Authenticated Proxies (`user:pass`)** | MV3 extension hacks or external binaries | Context-only limits | **In-process Tokio `LocalProxyTunnel` (HTTP & SOCKS5 `0x03`)** |
| **DNS & WebRTC Leak Protection** | Varies | None | **Fail-Closed GeoIP + country lock + UDP lock** |
| **CDP Stealth (`Runtime.enable`)** | Detected when automation attaches | Flagged by Cloudflare / CreepJS | **C++ patched `Runtime.enable` + `cdp_guard` relay (hides the stack-capture timing leak) + Stealth Guardrails** |
| **Control Surfaces** | GUI, local API; browser automation is often a paid plan | Code only | **120fps Desktop UI + Full Headless CLI + Local HTTP API + MCP, all free** |

---

## Feature Overview

### 1. C++ Fingerprint Engine & Hardware Coherence
- **Deterministic 32-bit Seed (`--fingerprint=<seed>`):** Every profile generates a seed whose WebGL renderer maps to verified hardware configurations (passing CreepJS & BrowserScan without hex-gibberish penalties).
- **Multi-OS & Brand Emulation:** Emulate **macOS**, **Windows 11**, or **Linux** with **Chrome 148** or **Edge 148** Client Hints (`Sec-CH-UA`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Full-Version-List`).
- **Per-Vector Spoofing Toggles:** Independently toggle C++ noise for **Canvas**, **WebGL**, **AudioContext**, **Fonts**, and **ClientRects**, or switch WebGL to **Apple Metal Native Passthrough** (`--disable-spoofing=gpu`).
- **Visual Identity & Multi-Tab Startup:** Automatically colors each Chromium profile's toolbar/avatar to match its row dot in BonLogin (`[#id4] Profile Name`) and supports launching multiple startup URLs per profile.

### Account Safety Pins
- **Kernel pin:** the first launch pins a profile to its browser kernel. Installing a newer one never moves an account with history; change it yourself in `Edit Profile > Kernel` or with `--kernel <name|latest>`.
- **Country lock:** the first proxied launch records the exit country. If the proxy later exits elsewhere, launch is blocked before Chromium starts. `--country-lock <CC|auto|off>`.
- **Signed extensions:** Chrome Web Store downloads must carry valid developer and Web Store signatures. `bon-login ext update` re-checks them on every update.
- **Reopen last tabs:** off by default, per profile (`--restore-tabs on`).

### 2. Zero-Leak Network, Proxy Manager & Fail-Closed GeoIP
- **In-Process `LocalProxyTunnel` (`src/proxy_tunnel.rs`):**
  - Binds an ephemeral local loopback listener (`127.0.0.1:<port>`) per active profile with a 10-second upstream handshake timeout and automatic `JoinSet` socket cleanup on exit.
  - Supports upstream **HTTP/HTTPS** (`Proxy-Authorization: Basic`) and **SOCKS5** (`RFC 1928/1929` username/password auth).
  - Forces **`ATYP = 0x03` (Domain Name)** on SOCKS5 and the HTTP tunnel receives hostnames via CONNECT, so no local DNS (no `--host-resolver-rules`: Chromium 148 flags it as unsupported).
- **Fail-Closed Pre-Launch Check (`src/geoip.rs`):**
  - Before Chromium spawns, BonLogin probes egress IP, Country, and Timezone *through the profile's own tunnel* (`ipwho.is` → `ipinfo.io` → `ip-api.com`, 8s timeout).
  - If the proxy is dead or misconfigured, launch aborts immediately (**Fail-Closed**).
  - When live, BonLogin caches the resolved GeoIP and injects matching `--timezone=<iana_tz>`, `--lang=<icu_locale>`, and `--accept-lang` flags.
- **Proxy Pool Manager & 1-Click IP Rotation:**
  - Bulk import HTTP/SOCKS5 proxies (`type:host:port:user:pass:name|http://rotate_url`), organize by `#tags`, track expiration dates (`DD/MM/YYYY`), extend validity (`+30d`), and round-robin assign proxies to profiles.
  - Trigger single or batch **Proxy IP Rotation** via provider webhook URLs (`change_ip_url`) and automatically re-verify the new exit IP across all linked profiles.

### 3. Operator Productivity & Profile Lifecycle
- **Universal 6-Format Cookie Importer & Live Sync:**
  - Paste or import cookies in **Playwright State JSON**, **Cookie-Editor JSON**, **J2Team JSON**, **Netscape `.txt`**, **cURL commands**, or **raw `key=value` / MMO pipe lines** (`UID|Pass|2FA|c_user=...`).
  - Injects cookies into pre-launch storage or hot-loads them into an already-running browser, and automatically flushes updated cookies back to disk on browser exit.
- **Cookie Robot (Auto Warm-up):** Automatically visits preset or custom URLs (Google, YouTube, Reddit, Amazon, etc.), scrolls naturally with human dwell times, and saves accumulated cookies.
- **Built-in 2FA TOTP Authenticator:** Generates live 6-digit RFC 6238 TOTP codes (`Base32` or `otpauth://`) with countdown timers; 1-click copies and human-types the code (`cdp_type_as_human`) into the focused browser input—or broadcasts 2FA across all running browsers at once.
- **Bookmarks Bar Manager:** Manage per-profile Bookmarks Bar items from the UI (`Overview`, `Bookmarks` tab, `Quick Meta`, or `Detail` drawer). Clicking a bookmark chip on a running profile navigates the active tab immediately.
- **Window Tile & Grid Arranger (`Browser.setWindowBounds`):** Tile all or selected running browsers across any connected macOS display (`Auto Fit`, `2×1`, `2×2`, `3×2`, `4×2`, or custom `W,H`) using pure Browser-domain CDP—zero `Emulation.*` viewport leaks.
- **Clipboard Sync & Human Typing (`Input.dispatchKeyEvent`):** Bypass paste-blocking forms by typing clipboard text character-by-character into one or all running browsers simultaneously.
- **Saved Logins & Autofill:** Keep website usernames and passwords per profile, encrypted with AES-256-GCM (key in the macOS Keychain, or protected by Windows DPAPI). Autofill clicks and types the username, password and 2FA code with real input events, only on the website the login was saved for. Saved logins are never part of an export.
- **Backups, CSV Bulk I/O, Disk Cache Cleaner & Trash Bin:**
  - **Portable `.zip` Profile Archives:** Export/restore full profile archives (`.zip` containing metadata, pre-launch cookies, and essential `user-data-dir` Cookies/LocalStorage/IndexedDB).
  - **CSV / TSV & JSON Backup:** Bulk import/export profiles via CSV, TSV, or JSON.
  - **Moving from another browser:** Import also reads `.xlsx` sheets (including BitBrowser exports) and AdsPower `.txt` exports: proxy, cookies, 2FA and website logins. Columns are matched by name, and the report lists the ones it ignored.
  - ⚠️ `.zip`, JSON and CSV exports contain proxy passwords and 2FA (TOTP) secrets in plain text. Do not share them.
  - **Clean Cache vs. Wipe Data:** Strip megabytes of Chromium shader/cache bloat while keeping cookies (`🧹 Clean Cache`), or reset a profile's browser directory cleanly while keeping its fingerprint config (`🧼 Wipe Data`).
  - **Soft-Delete Trash Bin:** Deleted profiles move to the `Trash` tab with full data preserved until restored or permanently wiped.

### 4. Curated Extension Vault & Agent-Ready MV3 Patching
- **14 Built-in & Web Store Extensions:** One-click enable/disable for **uBlock Origin Lite**, **Authenticator (2FA)**, **Cookie-Editor**, **Bitwarden**, **Violentmonkey**, **CapSolver**, **Simple Translate**, **MetaMask**, **Rabby Wallet**, **Phantom**, **OKX Wallet**, plus 3 built-in operator extensions (**Cookie & Token Grabber**, **Proxy / IP Status Badge**, **Coordinates Helper**).
- **Custom CRX / ZIP / Chrome Web Store Installer:** Upload `.crx`/`.zip` files or paste any Chrome Web Store URL/32-char ID.
- **Deterministic Extension Identity & Agent Shim:** Extracts RSA public keys from CRX headers so unpacked extensions keep their exact `chrome-extension://<32-char-id>` origin, and injects a lightweight tab/popup bridge so AI agents can inspect extension popups as standard tabs.

---

## System Architecture

```
+-----------------------------------------------------------------------------------+
|                        BonLogin Desktop & CLI Control Plane                       |
|  +-------------------------+  +-----------------------+  +---------------------+  |
|  | GPUI Desktop (Metal)    |  | Headless CLI          |  | Local HTTP API      |  |
|  | - Profiles / Groups     |  | - bon-login launch    |  | - 127.0.0.1:19820   |  |
|  | - Proxy Pool Manager    |  | - bon-login agent     |  | - /profiles, /type  |  |
|  | - Extensions & Flows UI |  | - bon-login flow      |  | - /arrange, /totp   |  |
|  +------------+------------+  +-----------+-----------+  +----------+----------+  |
+---------------|---------------------------|-------------------------|-------------+
                +---------------------------+-------------------------+
                                            |
                                            v
+-----------------------------------------------------------------------------------+
|                         Core Services Layer (Pure Rust)                           |
|  +-------------------+   +----------------------+   +--------------------------+  |
|  | SQLite (db.rs)    |   | Proxy & GeoIP Engine |   | Process & CDP Supervisor |  |
|  | - WAL mode        |   | - Tokio Local Tunnel |   | - Locate/xattr Kernel    |  |
|  | - Profiles,       |   |   (HTTP & SOCKS5     |   | - --remote-debugging-    |  |
|  |   Proxies, Groups,|   |    ATYP 0x03 domain) |   |   port=0                 |  |
|  |   Tags, Extensions|   | - Fail-Closed GeoIP  |   | - DevToolsActivePort     |  |
|  +-------------------+   +----------------------+   +--------------------------+  |
+-------------------------------------------+---------------------------------------+
                                            |
                                            v
+-----------------------------------------------------------------------------------+
|                    adryfish/fingerprint-chromium (macOS 148)                      |
|  --fingerprint=<seed>  --no-first-run                                            |
|  --no-pings --disable-breakpad --disable-background-networking                    |
|  --proxy-server=http://127.0.0.1:<tunnel_port>  (hostnames resolved remotely)    |
+-------------------------------------------+---------------------------------------+
                                            |
                    DevToolsActivePort (ws://127.0.0.1:<port>/devtools/browser/...)
                                            |
                      +---------------------+---------------------+
                      v                                           v
        +---------------------------+               +---------------------------+
        | vercel-labs/agent-browser |               | Patchright / Custom CDP   |
        | - Stealth Guardrails      |               | - Zero Runtime.enable leak|
        | - Multi-Agent --pin-tab   |               | - Native Browser.* bounds |
        | - Self-Healing AgentFlows |               +---------------------------+
        +---------------------------+
```

---

## Getting Started

### Prerequisites

1. **macOS** (Apple Silicon `arm64` or Intel `x86_64`) with Xcode Command Line Tools:
   ```bash
   xcode-select --install
   ```
2. **Rust Toolchain** (automatically pinned via `rust-toolchain.toml`):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
3. **Optional — `agent-browser` CLI** (for AI agent DOM snapshots, Cookie Robot warm-up, and Flow Playbooks):
   ```bash
   npm install -g agent-browser
   ```

### Build & Run

```bash
# Clone the repository
git clone https://github.com/bonnguyenitc/bon-login.git
cd bon-login

# Launch the GPUI Desktop App
cargo run

# Or build a standalone macOS BonLogin.app release bundle
./scripts/build-release.sh
open target/release/BonLogin.app
```

### Windows 10 / 11 (x64)

```powershell
# Needs the Rust MSVC toolchain and the Windows SDK. Creates dist\BonLogin-windows-x64.zip
.\scripts\build-release.ps1
```

The package holds two copies of one program: `BonLogin.exe` is the desktop app, `bon-login.exe` is the CLI (and MCP server). Data lives in `%LOCALAPPDATA%\com.bonlogin.app`. Differences from macOS:

- Flow `cmd` steps run in PowerShell instead of `sh`, so flows with shell steps are not portable between the two systems.
- Kernel 150 can be installed with `bon-login kernel install --version 150`. 148 stays the default because upstream has open reports of 150 crashing on canvas readback.
- The desktop app needs a Direct3D 11 adapter.

> **Automatic Kernel Installer (SHA-256 checked):** If `adryfish/fingerprint-chromium` is not installed yet, click **Download Kernel** in the bottom-left sidebar (or run `bon-login kernel install`) to automatically download, mount, extract, and unquarantine (`xattr -cr`) `Chromium.app` (`148.0.7778.215`).

---

## Desktop UI Guide

### 1. Top Header & Global Controls
- **`🔌 Local API` / `🟢 API :19820`:** Starts or stops the embedded Local HTTP JSON Control Server on `127.0.0.1:19820` and copies the endpoint URL to your clipboard.
- **`▶️ Flows (N)`:** Opens the **Agent Flow Playbooks** modal to replay saved DOM automation flows (`flows/*.json`), pass `{{var}}` overrides, or save a profile's recorded steps as a reusable flow. **`✎ Builder`** (or the pencil on a saved flow) opens the drag-and-drop **Flow Builder**: drag blocks (browser actions, HTTP, files, regex/JSON, shell, if/else/loop/foreach/break) from the palette into the step list, drag steps to reorder (an if/loop/foreach moves with its body), click a step to edit its arguments and output `{{var}}`, and `▶ Run` it on the selected profile with a live step highlight and the failed step marked red. Every edit saves to the same `flows/<name>.json` that `bon-login flow add/run` use; variables and CSV still come from the Flows modal.
- **`🖥️ Arrange (N)`:** Opens the **Window Tile & Grid Arranger** modal to tile all (or checked) running browsers across any monitor (`Auto Fit`, `2×1`, `2×2`, `3×2`, `4×2`, or custom `Width,Height`).
- **`⚡ Quick add`:** Batch-create up to 50 profiles at once with custom name prefixes, OS (`Windows 11` / `Mac OS` / `Linux`), browser brand (`Chrome` / `Edge`), group assignment, and round-robin proxy selection.

### 2. Profiles Workspace (`Local` | `Groups` | `Trash`)
- **Toolbar Actions:** Search by name/ID/IP/tag/note/seed, **`🧹 Clean Cache`**, **`📊 Import CSV, XLSX, AdsPower`**, **`📤 Export CSV`**, **`📥 Import JSON`**, and **`📥 Import .zip`**.
- **Batch Action Bar** (appears when 1+ profiles are checked):
  - **`▶ Start N` / `■ Stop N`** — Launch or gracefully stop selected profiles.
  - **`🖥️ Arrange N`** — Tile selected running browser windows.
  - **`⚡ Sync Clipboard`** — Navigate all selected running browsers to a copied URL, or human-type copied text into their active inputs simultaneously.
  - **`🔐 Broadcast 2FA`** — Generate and human-type each running profile's own 6-digit TOTP code into its active browser window.
  - **`📁 Assign to group`** — Move selected profiles to a folder.
  - **`↻ Reseed`** — Randomize hardware-coherent fingerprint seeds for all selected profiles.
  - **`🛡️ Check proxy` / `🔄 Rotate IP` / `🔁 Update proxy`** — Verify proxies, trigger IP rotation webhooks, or reassign proxies in bulk.
  - **`🎚️ Update profiles` / `🔖 Tags, Bookmarks & Note` / `🤖 Cookie Robot` / `▶️ Run Flow`**.
  - **`⋯` Menu:** Copy IDs, Copy names, Export `.zip` archives, Export JSON backup, or Move to Trash.
- **Row `⋯` Context Menu & Right-Hand `Detail` Drawer:**
  - Inspect live fingerprint parameters, **Disk Usage**, **Bookmarks** (1-click open in active tab), and live **2FA TOTP** countdown badge.
  - Actions: `Edit`, `Bookmarks, Tags, 2FA & Logins`, `Autofill Saved Login`, `Copy 2FA Code`, `Focus Browser Window`, `Human-Type Clipboard`, `Capture Screenshot`, `Rotate Proxy IP`, `Cookie Robot (Warm-up)`, `Agent Flows (Playbooks)`, `Copy Agent CLI`, `Copy Pinned-Tab CLI`, `Import/Export Cookies`, `Export Backup (.zip)`, `Clean Disk Cache`, `Wipe Browser Data`, `Clone (1-click)`, `Clone Multiple...`, `Copy ID`, `Copy Proxy`, `Move to Trash`.

### 3. Proxy Management Workspace
- Import HTTP/SOCKS5 proxies (`1 per line`), filter or delete `#tags`, track `Started at` / `Expired at` badges, and view how many profiles use each proxy.
- Single & batch actions: **`Check`**, **`🔄 Rotate IP`**, **`Extend (+30d)`**, **`Copy`**, **`Assign to profiles`**, **`✎ Edit proxy / Rotate URL`**, and **`Delete`**.

---

## CLI Reference

The `bon-login` binary is a dual-mode executable: running `bon-login` with no arguments opens the GPUI Desktop App, while passing any subcommand runs in headless CLI mode (returning structured JSON).

### Browser & Live Session Control
```bash
# List all profiles with live PID, CDP port, and WebSocket status (JSON)
bon-login list [--group <group>] [--search <query>]

# Launch profile(s) with fail-closed GeoIP check & auto-connect agent-browser
bon-login launch <id|name|--group <g>|--all> [--pin-tab <tag>] [--url <url>]

# Gracefully stop running profile(s) and flush SQLite cookies to disk
bon-login stop <id|name|--group <g>|--all>

# Re-scan CDP targets (OAuth popups, Web3 wallet windows, extensions) into tabs
bon-login sync <id|name>

# Tile all running browser windows into a non-overlapping screen grid
bon-login arrange [--size <W,H>]

# Bring a running profile's browser window to the front
bon-login focus <id|name>

# Human-type text character-by-character via CDP Input.dispatchKeyEvent
bon-login type <id|name> <text...>
# Generate 6-digit 2FA TOTP code (and optionally type it into the running browser)
bon-login totp <id|name> [--type]

# Capture a zero-leak PNG screenshot via CDP Page.captureScreenshot
bon-login screenshot <id|name> [--out <file.png>]

# Generate (and optionally open) a zero-bandwidth local Stealth & Proxy Health Preflight Card
bon-login preflight <id|name|--group <g>|--all> [--open]
# Website logins, encrypted. `--password -` reads the password from stdin, so it stays out of shell history
bon-login account add <id|name> <site> <username> --password <p|->
bon-login account list <id|name>
bon-login account remove <id|name> <site> [username]
bon-login account fill <id|name> [--user <username>] [--submit]

# Broadcast URL navigation, human typing, or per-profile 2FA across running browsers
bon-login broadcast <open|type|totp> [value] [--group <group>]

# Live 1-to-N Multi-Profile Synchronizer (mouse, wheel, keyboard, and URL navigation)
bon-login synchronizer <master_id|name> [follower1,follower2...|--group <g>] [--tile] [--duration <secs>]
```

### Profile Lifecycle Management (`bon-login profile ...`)
```bash
bon-login profile list [--group <g>] [--search <q>]
bon-login profile show <id|name>

# Create a profile with full fingerprint, proxy, 2FA, bookmarks, and spoofing flags
bon-login profile create "TikTok US 01" \
  --os windows --brand chrome --group "TikTok" --tags "Live,VIP" \
  --proxy-tag "US-Residential" --totp "JBSWY3DPEHPK3PXP" \
  --gpu seed --canvas on --audio on --font on --rects on \
  --window-size 1920,1080 --startup-url "https://seller-us.tiktok.com" \
  --bookmarks "Seller Center|https://seller-us.tiktok.com,Analytics|https://ads.tiktok.com"

# Reuse settings: templates never contain the proxy, cookies, notes or 2FA secret
bon-login profile template list | save <template> <id|name> | delete <template>
bon-login profile create "Shop 02" --template <template>        # also batch-create

# Pins and session behaviour
bon-login profile update <id> --kernel <name|latest> --country-lock <CC|auto|off> --restore-tabs <on|off>

# Update single, group, or all profiles
bon-login profile update <id|name|--group <g>|--all> [same flags as create]

# Manage per-profile Bookmarks Bar (list, add, set, or clear)
bon-login profile bookmarks <id|name> [list | add <Name|URL,...> | set <Name|URL,...> | clear]
bon-login profile reseed <id|name|--group <g>|--all>
bon-login profile clone <id|name> [--count <n>] [--name <prefix>]
bon-login profile batch-create --count 10 --prefix "Shop" --group "TikTok" --os windows --proxy-tag "US"

# Proxy verification, IP rotation, and cookie warm-up (with custom dwell seconds)
bon-login profile check-proxy <id|name|--group <g>|--all>
bon-login profile rotate-proxy <id|name|--group <g>|--all>
bon-login profile warmup <id|name|--group <g>|--all> [url1,url2,...] [--dwell <secs>]
bon-login profile seed <id|name>
bon-login audit <id|name>

# Cookies, Archives (.zip), CSV, JSON Backup & Disk Maintenance
bon-login profile export-cookies <id|name> [--out <file.json>]
bon-login profile import-cookies <id|name> <file_or_raw_cookie_payload>
bon-login profile export-zip <id|name|--group <g>|--all>
bon-login profile import-zip <archive.zip>
bon-login profile export-csv [--out <file.csv>]
bon-login profile import <file.csv|.tsv|.xlsx|adspower.txt>   # `import-csv` is the same command
bon-login profile backup [--out <backup.json>]
bon-login profile restore <backup.json>
bon-login profile clean-cache <id|name|--group <g>|--all>
bon-login profile wipe <id|name|--group <g>|--all>
bon-login profile trash [list | restore <id|--all> | empty]
bon-login profile delete <id|name|--group <g>|--all> [--permanent]
```

### Kernels, Schedules & MCP
```bash
bon-login kernel list
bon-login kernel install [--version <v>] [--force]
bon-login kernel add <browser_binary_or_.app> [--name <n>] [--engine adryfish|cloak]

# Runs while the desktop app, `bon-login serve` or `bon-login schedule run` is open.
# Browsers a scheduled run opened are closed when it ends.
bon-login schedule add <flow> <id|name|group:<g>|all> <--every 30m|6h|1d | --daily HH:MM>
bon-login schedule list | remove <id> | enable <id> | disable <id> | run

# MCP server on stdio for Claude, Cursor, Codex and other clients
bon-login mcp config
claude mcp add bonlogin -- bon-login mcp
```

**Chromium 159 (Moltskin kernel):** `bon-login kernel install --version 159`, or **+ Download** in `Edit Profile > Kernel`. It is opt-in per profile (`profile update <id> --kernel moltskin-159.0.8154.113`), Chrome brand only; 148 stays the default. macOS Apple Silicon and Windows x64.

`kernel add` only points at a browser you installed yourself. CloakBrowser needs its own license key, and its license requires an OEM agreement to ship it inside a product.

MCP tools act on one profile per call, go through the same Stealth Guardrails as `bon-login agent`, and cannot delete profiles or export secrets.

### Proxy, Group, Tag, Extension & Kernel CLI
```bash
# Proxy Pool Manager
bon-login proxy list [--tag <tag>]
bon-login proxy free [--protocol socks5|http] [--country <CC>] [--search <q>] [--limit <n>] [--verify] [--save] [--tag <t>]
bon-login proxy add "socks5://user:pass@1.2.3.4:1080|https://api.rot.local/ip" --tag "US" --expire 30d
bon-login proxy update <id|name|--tag <t>|--all> [--name <n>] [--proxy <host:port:user:pass|socks5://...>] [--tag <t>] [--expire <days_or_date|none>] [--rotate-url <url|none>]
bon-login proxy check <id|name|--tag <t>|--all>
bon-login proxy rotate <id|name|--tag <t>|--all>
bon-login proxy extend <id|name|--tag <t>|--all> <days|0|clear>
bon-login proxy assign <proxy_id|--tag <t>|--all|none> --to <profile_id|--group <g>|--all>
bon-login proxy export [--tag <t>] [--out <file.txt>]
bon-login proxy delete <id|name|--tag <t>|--all>

# Groups & Proxy Tags
bon-login group list | add <name> | delete <name> | move <target> <group|none>
bon-login tag list   | add <name> | delete <name>

# Extensions
bon-login ext list
bon-login ext enable <id|name|--all> | disable <id|name|--all>
bon-login ext add <crx_or_zip_or_folder_or_webstore_url_or_id>
bon-login ext remove <id|name>
bon-login ext open <ext_id|name> [--profile <profile_id|name>]

# Fingerprint-Chromium Kernel
bon-login kernel status | check | install [--force]
```

---

## Agent Flow Playbooks (`bon-login flow`)

BonLogin includes a built-in **DOM Playbook Recorder & Self-Healing Runner** on top of `agent-browser`:

1. **Automatic Step Recording (`@eN` → Resilient Multi-Locators):**
   Whenever you run `bon-login agent <profile> snapshot -i -c` followed by `bon-login agent <profile> click @e3` or `fill @e5 "value"`, BonLogin inspects the live DOM attributes (`data-testid`, `id`, `name`, `aria-label`, `placeholder`, `href`, and ARIA `role:name`) and records a ranked fallback locator list into `_history_<id8>.json`.
2. **Parameterize Secrets & Variables (`{{var}}`):**
   Save a profile's recorded steps as a reusable playbook while replacing literal credentials with `{{var}}` placeholders (plus built-in `{{profile.name}}`, `{{profile.short_id}}`, and `{{profile.notes}}`).
3. **Self-Healing Execution:**
   When a selector changes on a target website, `bon-login flow run` automatically tries each fallback locator, promotes the winning locator to index `0`, or outputs a ready-to-run `bon-login flow heal` command with a fresh DOM snapshot.

```bash
# 1. Interact with a profile via stealth-guarded agent-browser
bon-login agent "TikTok US 01" open "https://example.com/login"
bon-login agent "TikTok US 01" snapshot -i -c
bon-login agent "TikTok US 01" fill @e1 "alice@example.com"
bon-login agent "TikTok US 01" fill @e2 "SuperSecret123"
bon-login agent "TikTok US 01" click @e3

# 2. Save the recorded session history as a parameterized flow
bon-login flow save login_playbook "TikTok US 01" \
  --var email="alice@example.com" \
  --var password="SuperSecret123"

# 3. Replay the flow across any profile or group with custom variables, CSV data, & concurrency
bon-login flow run login_playbook --group "TikTok" \
  --csv accounts.csv --concurrency 5 \
  --var email="bob@example.com" \
  --var password="OtherPassword456"
# 4. Self-heal a broken step if the website layout changes
bon-login flow heal login_playbook 2 "TikTok US 01" click @e9

# 5. Mark a dismissible banner/popup step as optional (or delete a step)
bon-login flow step login_playbook 1 optional
```

### Data steps (`bon-login flow add`, GenLogin-style Data nodes)

Flows can also call APIs, read/write files, and pass results between steps. Add steps with `bon-login flow add <flow> [--at <n>] [--out <var>] [--optional] <op> [args...]` (creates the flow if missing) or with the **+ Add Step** row in the Flows modal (same syntax, targets the flow name typed above it). `--out <var>` stores the step's result in `{{var}}` for later steps.

| Op | Args | Result (`--out`) |
|---|---|---|
| `http` | `<url> [--method POST] [--header 'K: V']... [--body '...']` | Response body (non-2xx fails). Proxied profiles go through their own tunnel; without a live tunnel the step fails instead of using your real IP. |
| `read_file` | `<path>` | File text |
| `write_file` | `<path> <content> [--append]` | Written path (`--append` adds a line) |
| `regex` | `<input> <pattern>` | Capture group 1, else whole match; no match fails (use `--optional`) |
| `json` | `<input> <data.otp \| /data/otp>` | Field value |
| `cmd` | `'<shell command>' [--timeout <secs>]` (default 120s) | Stdout. Runs `sh -c` in the `files/` dir; non-zero exit fails. `{{var}}` values are inserted shell-quoted, so write `echo {{email}}`, not `echo "{{email}}"`. |
| any agent-browser command without a locator | e.g. `get text "h1"`, `get url`, `eval "document.title"` | Trimmed stdout |

Relative paths resolve under `~/Library/Application Support/com.bonlogin.app/files/`.

```bash
bon-login flow add otp_login --out resp http "https://otp.example/api?user={{email}}" -H 'Authorization: Bearer {{token}}'
bon-login flow add otp_login --out otp json {{resp}} data.code
bon-login flow add otp_login fill "#otp" {{otp}}
bon-login flow add otp_login --out title get text "h1"
bon-login flow add otp_login write_file results.csv "{{profile.name}},{{title}},{{otp}}" --append
```

Control flow (`--out` sets the loop variable):

| Op | Meaning |
|---|---|
| `if <a> <op> <b>` … `[else]` … `end` | `op`: `==`, `!=`, `contains`, `!contains`, `matches` (regex), `<`, `>`, `<=`, `>=` (numbers) |
| `loop <n>` … `end` | Repeat `n` times (max 100000); `--out i` gets 1..n |
| `foreach <text>` … `end` | One iteration per non-empty line, e.g. `foreach {{emails}}` after `read_file` |
| `break` | Leave the innermost loop/foreach |

```bash
# Wait up to 30s for a captcha to disappear, then log every email from a file
bon-login flow add f loop 30
bon-login flow add f   --out n get count "#captcha"
bon-login flow add f   if {{n}} == 0
bon-login flow add f     break
bon-login flow add f   end
bon-login flow add f   wait 1000
bon-login flow add f end
bon-login flow add f --out emails read_file emails.txt
bon-login flow add f --out email foreach {{emails}}
bon-login flow add f   cmd 'echo {{email}} >> seen.txt'
bon-login flow add f end
```

Resuming with `--from-step` skips earlier `--out` steps, so pass those values with `--var`.

> **Stealth Guardrails:** `bon-login agent` automatically blocks any `agent-browser` command or flag that invokes CDP `Emulation.*` (`set viewport`, `set device`, `set geo`, `set media`, `set headers`, `--user-agent`, `--proxy`), ensuring your C++ fingerprint remains 100% intact. It also blocks `read <url>`, `read --llms` and `read --require-md`, which fetch over agent-browser's own HTTP client from your real IP instead of the profile proxy; use `open <url>` then plain `read`.

> **Human Input:** every interaction sent through `bon-login agent`, `flow run` and the UI's flow runner is replayed as real, trusted input with human timing instead of agent-browser's instant/JS path: `click` = curved approach to an off-centre point + press/hold/release; `fill`/`type` = click into the field, caret-to-end + Backspace per character, then per-key `keydown/keyup` with a per-profile typing rhythm (non-US characters are committed like an IME); `scroll`/off-screen targets = momentum-shaped wheel ticks; `hover`, `check`/`uncheck`, `press` and `keyboard type` likewise. `find role|text|label` keeps agent-browser's own input (flows resolve those to snapshot refs first), and raw `agent-browser` commands copied from the UI bypass this layer.

---

## Local HTTP Control API

Toggle **`🔌 Local API`** in the top header bar or run `bon-login serve [--port 19820]` to expose a local JSON control plane on `127.0.0.1:19820` (protected against browser cross-origin CSRF / DNS rebinding requests):

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Health check (`{"ok": true, "service": "bon-login"}`) |
| `GET /profiles` | List all profiles, proxy metadata, tags, and live runtime status |
| `GET /flows` | List all saved Agent Flows, required `{{vars}}`, and DOM steps |
| `GET /proxies/free` | Discover and live-check up to 30 free public proxies |
| `POST /profiles/<id\|name>/launch` | Launch profile via supervisor and return `{pid, cdp_port, ws_url}` |
| `POST /profiles/<id\|name>/stop` | Gracefully stop running profile and flush cookies |
| `POST /profiles/<id\|name>/focus` | Bring the browser window to the front |
| `POST /profiles/<id\|name>/rotate-proxy` | Trigger proxy IP rotation webhook and return new `GeoInfo` |
| `POST /profiles/<id\|name>/clean-cache` | Clean Chromium disk cache for a stopped profile |
| `POST /profiles/<id\|name>/type` | Human-type raw request body into the active browser input |
| `POST /profiles/<id\|name>/totp` | Generate and human-type the profile's 6-digit 2FA TOTP code |
| `POST /profiles/<id\|name>/autofill` | Type the saved login and 2FA code into the open page (optional JSON `{"user": "...", "submit": true}`; `submit` also presses Enter) |
| `POST /profiles/<id\|name>/screenshot` | Capture a PNG screenshot and return its file path |
| `POST /profiles/<id\|name>/preflight` | Generate local Stealth & Proxy Preflight Card HTML and navigate if running |
| `POST /profiles/<id\|name>/seed` | Launch/attach profile and warm up cookies by visiting its seed URLs |
| `POST /profiles/<id\|name>/audit` | Launch/attach profile and run a fingerprint coherence audit |
| `POST /profiles/<id\|name>/flow/<flow_name>` | Launch/attach profile and replay saved Agent Flow (JSON `{"vars":{...}}` or `k=v` body) |
| `POST /arrange` | Tile all running browser windows (optional body `"960,600"`) |
| `GET /synchronizer` | Query active 1-to-N Multi-Profile Synchronizer status & mirrored event count |
| `POST /synchronizer/start` | Start background Synchronizer (`{"master": "<id>", "followers": ["<id2>"]}`) |
| `POST /synchronizer/stop` | Stop active background Synchronizer session |
```bash
# Example: Launch a profile and type its 2FA code via cURL / n8n / Python
curl -X POST http://127.0.0.1:19820/profiles/a1b2c3d4/launch
curl -X POST http://127.0.0.1:19820/profiles/a1b2c3d4/totp
```

### AdsPower-compatible API

Scripts written for AdsPower's Local API v1 work without changes: run `bon-login serve --port 50325`, or turn on **`AdsPower port`** next to the Local API button. Supported: `/status`, `/api/v1/browser/start`, `stop`, `active`, `/api/v1/user/list`, `/api/v1/user/create`, `/api/v1/group/list`. `user_id` is the BonLogin profile ID. `serial_number`, `user/update` and `user/delete` are not supported, and no chromedriver path is returned (`webdriver` is empty).

---

## Data Storage Layout

All application data is stored locally under `~/Library/Application Support/com.bonlogin.app/`:

| Path | Description |
| :--- | :--- |
| `bonlogin.sqlite3` | Local SQLite database (WAL mode: `profiles`, `proxies`, `profile_groups`, `proxy_tags`, `extensions`, `profile_accounts` with encrypted passwords) |
| `kernels/chromium-148.0.7778.215/` | Unquarantined `adryfish/fingerprint-chromium` macOS `.app` bundle |
| `profiles/<profile_uuid>/` | Isolated Chromium `--user-data-dir` (plus `bon_runtime.json` & `DevToolsActivePort`) |
| `states/bon_<id8>_prelaunch.json` | Normalized pre-launch & exported cookie/storage bundles |
| `extensions/<ext_id>/` | Unpacked Manifest V3 extensions patched for `agent-browser` |
| `flows/<flow_name>.json` | Saved `AgentFlow` DOM playbooks & per-profile `_history_<id8>.json` |
| `screenshots/` | PNG screenshots captured via CDP `Page.captureScreenshot` |

---

## Testing

```bash
# Run the full unit & integration test suite (36 tests: SOCKS5 ATYP 0x03, Fail-Closed GeoIP,
# SQLite CRUD, Cookie Parser, CRX3 Key Extraction, AgentFlow Locators, HTTP API, E2E Launch)
cargo test --bin bon-login
```

---

## Roadmap

High-leverage operator & stealth automation features planned and delivered under the Ponytail zero-bloat philosophy:

| # | Feature | Status | Description |
| :-: | :--- | :---: | :--- |
| **1** | **Multi-Profile Synchronizer (1-to-N Live Input Mirror)** | ✅ **Done** | Real-time Master → Follower mirroring of mouse clicks (viewport-scaled), wheel scrolling, keyboard typing (`Input.dispatchKeyEvent`), and URL navigation across running profiles (`bon-login synchronizer <master> [followers...]`, `POST /synchronizer/*`, and Desktop UI `🔗 Sync` controls). |
| **2** | **Paste as Human Typing + Auto-2FA Broadcast** | ✅ **Done** | Bypass anti-bot clipboard paste listeners via character-by-character CDP keystroke dispatch and 1-click RFC 6238 TOTP typing (`bon-login type`, `bon-login totp --type`, `bon-login broadcast`). |
| **3** | **Smart Cookie Robot / 1-Click Warm-up** | ✅ **Done** | Automated multi-domain browsing and human scrolling to warm up fresh cookie stores before sensitive logins (`bon-login profile warmup`). |
| **4** | **Profile Storage Cleaner & Disk Quota** | ✅ **Done** | Strip Chromium shader/code/crashpad caches while preserving 100% of Cookies, LocalStorage, and IndexedDB (`bon-login profile clean-cache`). |
| **5** | **Batch AgentFlow Runner + CSV Data Variables (`--csv`, `--concurrency N`)** | ✅ **Done** | Execute parameterized `AgentFlow` playbooks across 50+ profiles with per-row CSV credentials (`{{email}}`, `{{pass}}`, matched by profile or index) and bounded worker concurrency (`bon-login flow run ... --csv <file> --concurrency <n>` & UI). |
| **6** | **Stealth & Proxy Health Preflight Card (Local Start Page)** | ✅ **Done** | Zero-bandwidth local diagnostic start page (`bon://preflight`, `bon-login preflight`, `POST /profiles/:id/preflight`, and UI `🛡️ Preflight`) showing live Exit IP, Timezone/Locale coherence, WebRTC/DNS lock status, Seed/GPU summary, and quick bookmarks. |

---

## License

Released under the [MIT License](LICENSE).

The Chromium 159 kernel is downloaded from the Moltskin Browser project, and its launch flags and the AdsPower/BitBrowser import formats follow that project (MIT, Copyright (c) 2026 Orlando Liu and Moltskin contributors).
