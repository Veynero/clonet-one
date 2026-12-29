# Clonet One

**Multiple protocols. One client.**

Бесплатный open-source VPN-клиент для Windows на **Tauri 2 + Rust + React/TypeScript** с поддержкой **VLESS (TUN)** и **AmneziaWG** в одном приложении.

Free, open-source Windows VPN client built on **Tauri 2 + Rust + React/TypeScript**, supporting **VLESS (TUN)** and **AmneziaWG** in one focused app.

*Powered by [clonet.vpn](https://t.me/veynero) · Created by Veynero*

---

## Возможности (RU)

- **Два протокола в одном клиенте:** `VLESS` (Reality / TLS / WS / gRPC / HTTPUpgrade через `sing-box` TUN) и `AmneziaWG` (`amneziawg://` URI и `.conf` со всеми параметрами обфускации `Jc`, `S1–S4`, `H1–H4`).
- **Раздельное туннелирование для обоих протоколов (VLESS + AmneziaWG):**
  - Единый роутер на базе `sing-box` TUN + userspace `awg-wireproxy`: выбранные приложения идут **через VPN**, весь остальной трафик — напрямую.
  - Без выбранных приложений для AmneziaWG автоматически используется нативный kernel-драйвер `amneziawg.exe` (WireGuardNT).
  - **Сканирование приложений в реальном времени:** видит и запущенные процессы, и закрытые программы (реестр Windows, ярлыки меню «Пуск», а также helper-бинарники вроде `resources\bin\*.exe`).
- **Editorial OLED Monochrome дизайн:**
  - Глубокий чёрный OLED-интерфейс, белая типографика, монохромные бейджи и цветные акценты исключительно от флагов стран (плавный GPU-градиент в фоне + круглые SVG-флаги).
  - Полупрозрачная сворачивающаяся боковая панель по наведению, перетаскивание `.conf` / вставка ключей с главного экрана, статистика трафика и сессии, просмотр внешнего IP по клику, контекстное меню серверов по ПКМ и опциональный падающий снег.
- **Умный импорт:** автоматически распознаёт HTTPS-подписки, `vless://`, `amneziawg://`, `awg://`, `vpn://`, `wireguard://` и `.conf` файлы (через буфер обмена `Ctrl+V`, выбор файла или drag-and-drop).
- **Журнал диагностики и реальный трафик:** встроенный просмотрщик логов ядер (`sing-box`, `awg-wireproxy`, `amneziawg`) с фильтрацией по уровню и реальный счётчик RX/TX через Windows `GetIfTable2`.
- **Фоновая служба `Clonet One Service`:** запуск туннелей без постоянных запросов UAC и всплывающих окон консоли.

## Features (EN)

- **Two protocols in one client:** `VLESS` (`sing-box` TUN) and `AmneziaWG` (`amneziawg://` URI & `.conf` with obfuscation params).
- **Per-app split tunneling for both VLESS and AmneziaWG:** unified router (`awg-wireproxy` + `sing-box` TUN) routes selected apps through VPN while everything else goes direct; falls back to native kernel WireGuardNT when no split rules are active.
- **Real-time Windows app scanner:** discovers running processes, closed installed apps (Registry + Start Menu `.lnk`), and nested helper executables (`resources\bin\*.exe`).
- **Editorial OLED Monochrome UI:** deep black canvas, ambient GPU-composited country flag gradients, collapsible frosted hover rail, drag-and-drop / `Ctrl+V` import start screen, live traffic & external IP lookup, server context menu, and optional falling snow.
- **Diagnostics & native traffic stats:** built-in diagnostic log viewer and real adapter RX/TX counters via `GetIfTable2`.
- **Background Windows service (`Clonet One Service`):** zero UAC prompts on connect, no console flashes, single-instance app behavior.

---

## Установка / Download

Скачайте `Clonet-One-setup.exe` со страницы [Releases](https://github.com/Veynero/clonet-one/releases) и запустите установщик. Он автоматически установит приложение и фоновую службу `Clonet One Service`.

- Latest `v0.4.2` SHA-256: `BF76D820E648E8A094A6232246BED54E1564F47C82FF9CEE45879A6D671EC79D`
- Подробный список изменений: [CHANGELOG.md](CHANGELOG.md)

## Архитектура / Architecture

- **UI:** React 18 + TypeScript + Vite
- **Desktop shell:** Tauri 2 + Rust (`single-instance`, системный трей, `GetIfTable2` трафик, диагностический журнал)
- **Background service:** `clonet-service.exe` (Rust + `windows-service`, слушает только `127.0.0.1:47892`)
- **Tunnel cores:** `sing-box.exe` (VLESS TUN + маршрутизация по приложениям), `amneziawg.exe` + `wintun.dll` (kernel AmneziaWG) и `awg-wireproxy.exe` (userspace AmneziaWG для раздельного туннелирования)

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

## Roadmap

- Поддержка дополнительных протоколов: Hysteria2, Shadowsocks, TUIC.
- Правила маршрутизации по доменам и RU-сервисам.
- Вход в один клик через Telegram для пользователей `clonet.vpn`.
- Android-клиент.

## License

[GNU GPL-3.0](LICENSE) © 2026 Veynero
