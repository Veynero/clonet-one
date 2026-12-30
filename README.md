# Clonet One

**Multiple protocols. One client.**

Бесплатный open-source VPN-клиент для Windows на **Tauri 2 + Rust + React/TypeScript** с поддержкой **VLESS**, **Trojan**, **Shadowsocks**, **VMess**, **Hysteria2**, **TUIC** и **AmneziaWG** в одном приложении.

Free, open-source Windows VPN client built on **Tauri 2 + Rust + React/TypeScript**, supporting **VLESS**, **Trojan**, **Shadowsocks**, **VMess**, **Hysteria2**, **TUIC**, and **AmneziaWG** in one focused app.

*Created by Veynero*

---

## Возможности (RU)

- **7 протоколов в одном клиенте:** `VLESS`, `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (через `sing-box` TUN) и `AmneziaWG` (`amneziawg://` URI, `vpn://` и `.conf` со всеми параметрами обфускации `Jc`, `S1–S4`, `H1–H4`).
- **Универсальный импорт и мультиподписки:** можно хранить сразу несколько URL-подписок и ручных ключей одновременно (DPAPI v2 хранилище с миграцией со старого формата). Автоматически распознаёт URI-списки, Base64, `XRAY_JSON` (Remnawave) и `sing-box JSON`, использует цепочку `User-Agent` с детектором заглушек и честно помечает неподдерживаемые транспорты (например, `VLESS · xHTTP`).
- **Компактный список локаций:** однострочные строки стран, фильтр по провайдерам (при 2+ подписках) и сворачиваемые группы на главном экране и в «Подключениях».
- **Раздельное туннелирование и обход RU-сайтов для всех протоколов:** единый роутер (`awg-wireproxy` + `sing-box` TUN) с двумя режимами — **«Только выбранные»** (через VPN) и **«Кроме выбранных»** (напрямую), автоопределением настоящих `.exe` за лаунчерами Squirrel (`Update.exe`, Discord/Slack) и тумблером **«RU-сайты и банки напрямую»** (официальные бинарные `.srs` базы `sing-geosite` и `sing-geoip`, локальный DNS для RU-доменов).
- **Автозапуск с Windows и чистая стартовая заставка:** переключатели запуска с системой и сворачивания в трей (`--minimized` без мигания окна), плюс 2.2-секундный OLED-старт с плавной сборкой интерфейса.
- **Стабильный DNS по TCP и мягкая работа с WinTUN:** удалённый DNS работает по TCP для всех протоколов; фоновая служба штатно завершает `sing-box` / `awg-wireproxy` через `CTRL_BREAK_EVENT` (`strict_route: false`), ждёт снятия адаптера, чистит DNS-кэш и предупреждает о запуске поверх другого активного VPN-адаптера.
- **Editorial OLED Monochrome дизайн:** глубокий чёрный OLED-интерфейс, фоновый градиент флага страны с мягким изумрудным свечением при подключении, чистая векторная иконка без рамки, отдельный живой значок в трее Windows и чёткие HiDPI 3× баннеры установщика NSIS.
- **Фоновая служба `Clonet One Service`:** запуск туннелей без постоянных запросов UAC, проверка конфигов (`guard.rs`), шифрование хранилища через Windows DPAPI и тихие автообновления с **обязательной** проверкой SHA-256.

## Features (EN)

- **7 protocols in one client:** `VLESS`, `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (`sing-box` TUN), and `AmneziaWG` (`amneziawg://`, `vpn://`, and `.conf` with obfuscation params).
- **Universal import & multi-subscriptions:** store multiple URL subscriptions and manual keys simultaneously (DPAPI v2 storage with legacy migration). Supports URI lists, Base64, `XRAY_JSON` (Remnawave), and `sing-box JSON` with smart `User-Agent` fallback, stub detection, and honest transport/compatibility badges (e.g. `VLESS · xHTTP`).
- **Compact locations view:** single-line country rows, provider filter strip (with 2+ providers), and collapsible groups on both Home and Connections views.
- **Per-app split tunneling & RU direct bypass for all protocols:** unified router (`awg-wireproxy` + `sing-box` TUN) with **Only selected** and **Bypass selected** modes, Squirrel launcher resolution (`Update.exe` → real `app-*\*.exe`), and a **RU sites & banks direct** toggle backed by official offline `.srs` rule-sets (`sing-geosite` + `sing-geoip`) with local DNS for RU domains.
- **Windows autostart & clean boot splash:** launch on startup with optional start-minimized to tray (`--minimized`, zero window flash) and a crisp 2.2s OLED boot splash followed by staggered UI assembly.
- **Reliable TCP DNS & clean WinTUN lifecycle:** remote DNS runs over TCP across all protocols; the background service gracefully stops `sing-box` / `awg-wireproxy` via `CTRL_BREAK_EVENT` (`strict_route: false`), waits for adapter removal, flushes DNS cache, and blocks starting on top of another active VPN adapter.
- **Editorial OLED Monochrome UI:** deep black canvas, ambient country flag gradients with subtle emerald connected glow, crisp borderless app icon, live status system tray icon, and HiDPI 3× NSIS installer artwork.
- **Background Windows service (`Clonet One Service`):** zero UAC prompts on connect, strict config guard (`guard.rs`), DPAPI-encrypted storage, and silent auto-updates with **mandatory** SHA-256 verification.

---

## Установка / Download

Скачайте `Clonet-One-setup.exe` со страницы [Releases](https://github.com/Veynero/clonet-one/releases) и запустите установщик. Он автоматически установит приложение и фоновую службу `Clonet One Service`.

- Latest `v0.5.0` SHA-256: `CF4609B89350446E14A0BD59EA9A6E9B542A336A76C3081E751047E8020B79FE`
- Подробный список изменений: [CHANGELOG.md](CHANGELOG.md)

## Архитектура / Architecture

- **UI:** React 18 + TypeScript + Vite
- **Desktop shell:** Tauri 2 + Rust (`single-instance`, системный трей, `GetIfTable2` трафик, диагностический журнал)
- **Background service:** `clonet-service.exe` (Rust + `windows-service`, слушает только `127.0.0.1:47892`)
- **Tunnel cores:** `sing-box.exe` (VLESS/Trojan/SS/VMess/Hy2/TUIC TUN + маршрутизация по приложениям), `amneziawg.exe` + `wintun.dll` (kernel AmneziaWG) и `awg-wireproxy.exe` (userspace AmneziaWG для раздельного туннелирования)

## Сборка из исходников / Build from source

Перед сборкой поместите бинарники ядер (`sing-box.exe`, `amneziawg.exe`, `awg.exe`, `awg-wireproxy.exe`, `wintun.dll`) в `src-tauri/cores/`. Затем соберите службу и положите её туда же. Если забыть этот шаг, в установщик попадёт старая служба:

```powershell
cd src-tauri
cargo build --release --bin clonet-service
copy target\release\clonet-service.exe cores\
cd ..
```

```powershell
npm.cmd install
npm.cmd run tauri dev                  # dev mode
npm.cmd run tauri build -- --bundles nsis   # Windows NSIS installer
```

## Roadmap (v0.5.x / v0.6.0)

- Честный авто-пинг до подключения (`Real Delay`) и выбор быстрейшего узла.
- Второе ядро `xray-core` для поддержки `VLESS · xHTTP`.
- WFP Kill Switch и защита от утечек IPv6.

## License

[GNU GPL-3.0](LICENSE) © 2026 Veynero
