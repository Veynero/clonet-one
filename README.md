# Clonet One

**Multiple protocols. One client.**

Бесплатный open-source VPN-клиент для Windows на **Tauri 2 + Rust + React/TypeScript** с поддержкой **VLESS**, **Trojan**, **Shadowsocks**, **VMess**, **Hysteria2**, **TUIC** и **AmneziaWG** в одном приложении.

Free, open-source Windows VPN client built on **Tauri 2 + Rust + React/TypeScript**, supporting **VLESS**, **Trojan**, **Shadowsocks**, **VMess**, **Hysteria2**, **TUIC**, and **AmneziaWG** in one focused app.

*Created by Veynero*

---

## Возможности (RU)

- **7 протоколов в одном клиенте:** `VLESS`, `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (через `sing-box` TUN) и `AmneziaWG` (`amneziawg://` URI, `vpn://` и `.conf` со всеми параметрами обфускации `Jc`, `S1–S4`, `H1–H4`).
- **Универсальный импорт подписок:** автоматически распознаёт URI-списки, Base64, `XRAY_JSON` (Remnawave) и `sing-box JSON`, использует цепочку `User-Agent` с детектором заглушек и честно помечает неподдерживаемые транспорты (например, `VLESS · xHTTP`).
- **Раздельное туннелирование для всех протоколов:** единый роутер (`awg-wireproxy` + `sing-box` TUN) с двумя режимами — **«Только выбранные»** (через VPN) и **«Кроме выбранных»** (напрямую), плюс автоопределение настоящих `.exe` за лаунчерами Squirrel (`Update.exe`, Discord/Slack).
- **Стабильный DNS по TCP:** удалённый DNS работает по TCP для всех протоколов и не отваливается на узлах, режущих UDP-53.
- **Editorial OLED Monochrome дизайн:** глубокий чёрный OLED-интерфейс, фоновый градиент флага страны с мягким изумрудным свечением при подключении, чистая векторная иконка без рамки и отдельный живой значок в трее Windows с автоподстройкой под светлую/тёмную панель задач.
- **Фоновая служба `Clonet One Service`:** запуск туннелей без постоянных запросов UAC, проверка конфигов (`guard.rs`), шифрование хранилища через Windows DPAPI и тихие автообновления с проверкой SHA-256.

## Features (EN)

- **7 protocols in one client:** `VLESS`, `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (`sing-box` TUN), and `AmneziaWG` (`amneziawg://`, `vpn://`, and `.conf` with obfuscation params).
- **Universal subscription import:** supports URI lists, Base64, `XRAY_JSON` (Remnawave), and `sing-box JSON` with smart `User-Agent` fallback, stub detection, and honest transport/compatibility badges (e.g. `VLESS · xHTTP`).
- **Per-app split tunneling for all protocols:** unified router (`awg-wireproxy` + `sing-box` TUN) with both **Only selected** and **Bypass selected** modes, plus Squirrel launcher resolution (`Update.exe` → real `app-*\*.exe`).
- **Reliable TCP DNS:** remote DNS runs over TCP across all protocols to avoid failures on nodes that block UDP-53.
- **Editorial OLED Monochrome UI:** deep black canvas, ambient country flag gradients with subtle emerald connected glow, crisp borderless app icon, and a live status system tray icon that adapts to dark/light Windows taskbars.
- **Background Windows service (`Clonet One Service`):** zero UAC prompts on connect, strict config guard (`guard.rs`), DPAPI-encrypted storage, and silent auto-updates verified by SHA-256.

---

## Установка / Download

Скачайте `Clonet-One-setup.exe` со страницы [Releases](https://github.com/Veynero/clonet-one/releases) и запустите установщик. Он автоматически установит приложение и фоновую службу `Clonet One Service`.

- Latest `v0.4.3` SHA-256: `365FFDEC7A252F82C5AD6A6F6D386B10DC5C90FD14B0B0FEE533BCCE4D7DA55B`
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

## Roadmap (v0.5.0 MVP)

- Мультиподписки (несколько провайдеров одновременно без перезаписи).
- Компактный список локаций со сворачиваемыми группами провайдеров.
- Честный авто-пинг до подключения (`Real Delay`) и выбор быстрейшего узла.
- Переключатель «RU-сайты и банки напрямую» (GeoSite/GeoIP).
- Автозапуск с Windows в настройках.

## License

[GNU GPL-3.0](LICENSE) © 2026 Veynero
