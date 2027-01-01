<div align="center">

<h1>Clonet One</h1>

<p><strong>Multiple protocols. One client.</strong></p>

<p>
  <strong>English</strong> · <a href="README.ru.md">🇷🇺 Русская версия</a>
</p>

<p>
  <a href="https://github.com/Veynero/clonet-one/releases/latest">
    <img src="https://img.shields.io/github/v/release/Veynero/clonet-one?style=flat-square&color=18181b&labelColor=09090b" alt="Latest release" />
  </a>
  <a href="https://github.com/Veynero/clonet-one/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Veynero/clonet-one/ci.yml?style=flat-square&label=CI&labelColor=09090b" alt="CI status" />
  </a>
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-18181b?style=flat-square&labelColor=09090b" alt="Windows 10/11 x64" />
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/Veynero/clonet-one?style=flat-square&color=18181b&labelColor=09090b" alt="License" />
  </a>
  <a href="https://github.com/Veynero/clonet-one/releases">
    <img src="https://img.shields.io/github/downloads/Veynero/clonet-one/total?style=flat-square&color=18181b&labelColor=09090b" alt="Downloads" />
  </a>
</p>

<p>
  Free, open-source Windows VPN desktop client built on <strong>Tauri 2 + Rust + React/TypeScript</strong>.<br />
  Supports <strong>VLESS</strong>, <strong>AmneziaWG</strong>, <strong>Hysteria2</strong>, <strong>Trojan</strong>, <strong>Shadowsocks</strong>, <strong>VMess</strong>, and <strong>TUIC</strong> in one OLED interface.
</p>

<p>
  <a href="https://github.com/Veynero/clonet-one/releases/latest/download/Clonet-One-setup.exe">
    <strong>⬇ Download Clonet One Setup (Windows x64)</strong>
  </a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Veynero/clonet-one/releases">All Releases</a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

<sub>Latest <code>v0.5.0</code> SHA-256: <code>CF4609B89350446E14A0BD59EA9A6E9B542A336A76C3081E751047E8020B79FE</code></sub>

</div>

---

## Screenshots

<p align="center">
  <img src="docs/screenshots/home.png" alt="Clonet One — connected OLED main screen" width="49%" />
  &nbsp;
  <img src="docs/screenshots/rules.png" alt="Clonet One — RU direct bypass and split tunneling" width="49%" />
</p>

> [!NOTE]
> **Security & transparency.** Because creating TUN network interfaces requires Windows administrator privileges, the installer sets up the background **`Clonet One Service`**. The source code is fully open under GNU GPL-3.0: the service binds strictly to `127.0.0.1:47892`, validates every incoming tunnel config against a strict allowlist (`guard.rs`), encrypts your subscriptions and keys with **Windows DPAPI**, automatically masks secrets in diagnostic logs, and enforces **mandatory SHA-256 verification** on every auto-update.

## Features

- **7 protocols in one client:** `VLESS` (including Reality), `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (via `sing-box` TUN), and `AmneziaWG` (`amneziawg://`, `vpn://`, and `.conf` with obfuscation params `Jc`, `S1–S4`, `H1–H4`).
- **Universal import & multi-subscriptions:** store multiple subscription URLs and manual keys simultaneously (DPAPI v2 storage with transparent legacy migration). Supports URI lists, Base64, `XRAY_JSON` (Remnawave), and `sing-box JSON` with smart `User-Agent` fallback, stub detection, and honest transport compatibility badges (e.g. `VLESS · xHTTP`).
- **Compact locations view:** single-line country rows, provider filter bar (with 2+ subscriptions), and collapsible groups on both Home and Connections screens.
- **Per-app split tunneling & RU direct bypass for every protocol:** unified router (`awg-wireproxy` + `sing-box` TUN) with **Only selected** and **Bypass selected** modes, Squirrel launcher resolution (`Update.exe` → real `app-*\*.exe` for Discord/Slack), and an offline **RU sites & banks direct** toggle backed by official `.srs` rule-sets (`sing-geosite` + `sing-geoip`) with direct DNS for RU domains.
- **Reliable TCP DNS & clean WinTUN lifecycle:** remote DNS runs over TCP across all protocols; the background service gracefully stops `sing-box` / `awg-wireproxy` via `CTRL_BREAK_EVENT` (`strict_route: false`), waits for adapter removal, flushes the DNS cache, and refuses to start on top of another active VPN adapter.
- **Windows autostart & clean OLED boot:** launch with Windows, optional start-minimized to tray (`--minimized`, zero window flash), borderless OLED app icon, live status tray icon, and a crisp 2.2s boot splash.
- **Silent auto-updates with mandatory SHA-256:** checks GitHub Releases automatically, blocks updates without a valid 64-hex SHA-256 digest, verifies downloaded bytes, and restarts cleanly while keeping all configs.

## Installation

1. Download [`Clonet-One-setup.exe`](https://github.com/Veynero/clonet-one/releases/latest/download/Clonet-One-setup.exe) from the [latest release](https://github.com/Veynero/clonet-one/releases/latest).
2. Run the installer — it installs **Clonet One** and registers **`Clonet One Service`** for prompt-free connections.
3. Paste any subscription URL, share link, or drop a `.conf` / `.json` file into the window.

## Architecture

- **UI:** React 18 + TypeScript + Vite
- **Desktop shell:** Tauri 2 + Rust (`single-instance`, system tray, `GetIfTable2` live traffic, masked diagnostic log)
- **Background service:** `clonet-service.exe` (Rust + `windows-service`, listens strictly on `127.0.0.1:47892`)
- **Tunnel cores:** `sing-box.exe` (VLESS / Trojan / SS / VMess / Hy2 / TUIC TUN + split-tunnel router), `amneziawg.exe` + `wintun.dll` (kernel AmneziaWG), and `awg-wireproxy.exe` (userspace AmneziaWG for split tunneling & RU bypass)

## Build from source

Place the tunnel core binaries (`sing-box.exe`, `amneziawg.exe`, `awg.exe`, `awg-wireproxy.exe`, `wintun.dll`) in `src-tauri/cores/`. Then build the background service and copy it there as well (so the NSIS installer packages the up-to-date service):

```powershell
cd src-tauri
cargo build --release --bin clonet-service
copy target\release\clonet-service.exe cores\
cd ..
```

```powershell
npm.cmd install
npm.cmd run tauri dev                        # dev mode
npm.cmd run tauri build -- --bundles nsis    # Windows NSIS installer
```

To run the full Rust test suite including live `sing-box check -c` validation against the bundled `.srs` rule-sets:

```powershell
$env:SING_BOX = "$PWD\src-tauri\cores\sing-box.exe"
cargo test --manifest-path src-tauri\Cargo.toml --lib
```

## Roadmap

- Pre-connect honest latency check (`Real Delay`) and fastest-node selector.
- Second core (`xray-core`) for native `VLESS · xHTTP` support.
- WFP Kill Switch and IPv6 leak protection.
- Automated upstream core fetching for full GitHub Actions release builds.

## License

[GNU GPL-3.0](LICENSE) © 2026 Veynero
