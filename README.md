# Clonet One

**Multiple protocols. One client.**

Бесплатный open-source VPN-клиент для Windows на **Tauri 2 + Rust + React/TypeScript** с поддержкой **VLESS (TUN)** и **AmneziaWG** в одном приложении.

Free, open-source Windows VPN client built on **Tauri 2 + Rust + React/TypeScript**, supporting **VLESS (TUN)** and **AmneziaWG** in one focused app.

*Powered by [clonet.vpn](https://t.me/veynero) · Created by Veynero*

---

## Возможности (RU)

- **Два протокола в одном клиенте:** `VLESS` (Reality / TLS / WS / gRPC / HTTPUpgrade через `sing-box` TUN) и `AmneziaWG` (`amneziawg://` URI и `.conf` со всеми параметрами обфускации `Jc`, `S1–S4`, `H1–H4`).
- **Умный импорт («Добавить подключение»):** автоматически распознаёт HTTPS-подписки, `vless://`, `amneziawg://`, `awg://`, `vpn://` и `.conf` файлы.
- **Раздельное туннелирование по приложениям (VLESS TUN):**
  - Два режима: **`Через VPN`** (только выбранные приложения идут через VPN) и **`В обход VPN`** (выбранные идут напрямую).
  - **Отдельный сохранённый список** приложений для каждого режима.
  - **Мгновенный поиск по компьютеру:** запущенные процессы и установленные программы из реестра Windows (`App Paths` / `Uninstall`), сопоставление по полному пути (`process_path`) или по имени файла (`process_name`).
  - Защита от редактирования во время активного туннеля.
- **Фоновая служба `Clonet One Service`:** запуск туннелей без постоянных запросов UAC и всплывающих окон консоли.
- **Честный пинг:** 3 реальных HTTP-замера (`generate_204`) через активный VPN-туннель с расчётом медианы (без фейкового пинга до входного узла каскада).
- **Адаптивный интерфейс:** компактный режим (`500×760`) и широкий двухколоночный режим на десктопных мониторах (`>= 820px`).

## Features (EN)

- **Two protocols in one client:** `VLESS` (`sing-box` TUN) and `AmneziaWG` (`amneziawg://` URI & `.conf` with obfuscation params).
- **Smart auto-detect import:** HTTPS subscriptions, `vless://`, `amneziawg://`, `awg://`, `vpn://`, and `.conf` files.
- **Per-app split tunneling (VLESS TUN):** separate saved app lists for **`Only through VPN`** and **`Bypass VPN`**, instant Windows app discovery, match by full path (`process_path`) or filename (`process_name`).
- **Background Windows service (`Clonet One Service`):** zero UAC prompts on connect, no console flashes, single-instance app behavior.
- **Honest tunnel ping:** 3-sample median HTTP `generate_204` RTT measured strictly through the active tunnel.
- **Responsive layout:** compact (`500×760`) and wide two-column desktop mode (`>= 820px`).

---

## Установка / Download

Скачайте `Clonet-One-setup.exe` со страницы [Releases](https://github.com/Veynero/clonet-one/releases) и запустите установщик. Он автоматически установит приложение и фоновую службу `Clonet One Service`.

- Latest `v0.2.0-beta` SHA-256: `BC80BF5F7A8BEBA54D9ED8D1AC906E4C18AE1CB0B3C9BD7610520E47562DA5D4`
- [VirusTotal scan report](https://www.virustotal.com/gui/file/bc80bf5f7a8beba54d9ed8d1ac906e4c18ae1cb0b3c9bd7610520e47562DA5D4)

## Архитектура / Architecture

- **UI:** React 18 + TypeScript + Vite
- **Desktop shell:** Tauri 2 + Rust (`single-instance`, системный трей)
- **Background service:** `clonet-service.exe` (Rust + `windows-service`, слушает только `127.0.0.1:47892`)
- **Tunnel cores:** `sing-box.exe` (VLESS TUN + маршрутизация по приложениям) и `amneziawg.exe` + `wintun.dll` (AmneziaWG)

## Сборка из исходников / Build from source

Перед сборкой поместите бинарники ядер (`sing-box.exe`, `amneziawg.exe`, `wintun.dll`) и собранный `clonet-service.exe` в `src-tauri/cores/`.

```powershell
npm.cmd install
npm.cmd run tauri dev                  # dev mode
npm.cmd run tauri build -- --bundles nsis   # Windows NSIS installer
```

## Roadmap

- Единый роутер для **AmneziaWG** (`sing-box` + userspace `amneziawg-go`) — раздельное туннелирование для обоих протоколов.
- Правила маршрутизации по доменам и RU-сервисам.
- Настоящие иконки `.exe` в поиске приложений и сканирование ярлыков меню «Пуск».
- Вход в один клик через Telegram для пользователей `clonet.vpn`.
- Android-клиент.

## License

[MIT](LICENSE) © 2026 Veynero
