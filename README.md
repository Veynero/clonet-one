# Clonet One

**Multiple protocols. One client.**

Бесплатный VPN-клиент для Windows с открытым исходным кодом. Добавьте свою подписку или отдельный ключ и выбирайте между **VLESS** и **AmneziaWG** в одном списке локаций.

[Скачать для Windows · Releases](https://github.com/Veynero/clonet-one/releases) · [English](#english) · [Сборка / Build](#build) · [MIT](LICENSE)

## Быстрый старт

1. Откройте [Releases](https://github.com/Veynero/clonet-one/releases) и скачайте установщик Windows из раздела **Assets**. Для установки приложения и фоновой службы **Clonet One Service** нужны права администратора.
2. Нажмите **Добавить подключение**. Вставьте HTTPS-ссылку на подписку, ключ `vless://`, `amneziawg://` или `awg://`. Для файла AmneziaWG нажмите **Выбрать .conf файл**.
3. На главном экране выберите локацию и нажмите кнопку питания. Дождитесь статуса **Подключено**.

Для подключения понадобится доступ к своему серверу или конфигурация от провайдера. Если ключ `vpn://` не импортируется, запросите у провайдера файл AmneziaWG `.conf`.

## Правила для приложений

В версии 0.2.0 раздельное туннелирование доступно **только для VLESS в режиме TUN**. Отключите VPN, откройте **Правила** и найдите приложение по названию. Для каждого режима сохраняется свой список.

| Режим | Выбранные приложения | Остальные приложения |
| --- | --- | --- |
| Через VPN | Через VPN | Напрямую |
| В обход VPN | Напрямую | Через VPN |

Например, чтобы только браузер использовал VPN, выберите **Через VPN**, добавьте браузер и подключитесь к локации VLESS.

## Задержка и данные устройства

- **Пинг** доступен при активном подключении. Клиент делает три HTTP-запроса к `www.gstatic.com/generate_204` и показывает время отклика по успешным попыткам. При раздельном туннелировании запросы самого клиента могут идти напрямую. Значение не подтверждает маршрут конкретного приложения.
- При загрузке и обновлении подписки её сервер получает идентификатор устройства (`x-hwid`), ОС, её версию и имя компьютера Windows (`x-device-model`). Используйте ссылки доверенных провайдеров.
- Перед публикацией отчёта об ошибке скройте ссылки подписок, ключи, QR-коды и идентификаторы устройств.

## English

Clonet One is a free, open-source Windows VPN client. Bring your own subscription or server configuration and select **VLESS** or **AmneziaWG** from one location list.

1. Download the Windows installer under **Assets** on the [Releases page](https://github.com/Veynero/clonet-one/releases). Installing the app and **Clonet One Service** requires administrator privileges.
2. Select **Добавить подключение** (Add connection). Paste an HTTPS subscription URL, a `vless://`, `amneziawg://` or `awg://` link, or import an AmneziaWG `.conf` file. If a `vpn://` key fails to import, ask your provider for a `.conf` file.
3. Choose a location on the home screen and press the power button.

**Per-app routing** is available for **VLESS TUN only** in 0.2.0. Disconnect before editing **Правила** (Rules). Each mode keeps a separate list.

| Mode | Selected apps | Other apps |
| --- | --- | --- |
| Через VPN | VPN | Direct |
| В обход VPN | Direct | VPN |

**Latency** uses successful responses from three HTTP requests to `www.gstatic.com/generate_204` while connected. With split tunneling, the client’s requests may take a direct route.

**Privacy.** Subscription requests send the provider a device identifier, OS name and version, and Windows computer name. Remove credentials, subscription URLs, QR codes and device identifiers from bug reports.

## Build

Windows · Tauri 2 · Rust · React 18 · TypeScript · Vite

1. Установите Node.js с npm и [зависимости Tauri для Windows](https://v2.tauri.app/start/prerequisites/). / Install Node.js with npm and the Windows prerequisites for Tauri.
2. Создайте `src-tauri/cores/` и поместите туда бинарные файлы для Windows. / Create `src-tauri/cores/` and supply the Windows binaries.

| File | Role |
| --- | --- |
| `sing-box.exe` | VLESS TUN and per-app routing |
| `amneziawg.exe`, `wintun.dll` | AmneziaWG |

3. Из корня репозитория соберите службу, затем установщик. / From the repository root, build the service and package the installer.

```powershell
npm.cmd ci
cargo build --manifest-path src-tauri/Cargo.toml --release --bin clonet-service
Copy-Item src-tauri/target/release/clonet-service.exe src-tauri/cores/ -Force
npm.cmd run tauri build -- --bundles nsis
```

Режим разработки / Development mode — `npm.cmd run tauri dev`.

## Roadmap

- Раздельное туннелирование AmneziaWG / Per-app routing for AmneziaWG
- Правила по доменам и российским сервисам / Domain and regional routing rules
- Иконки приложений и поиск в меню «Пуск» / App icons and Start menu search
- Вход через Telegram для clonet.vpn / Telegram sign-in for clonet.vpn
- Android

## License

Clonet One · [MIT](LICENSE) © 2026 [Veynero](https://github.com/Veynero) · Powered by [clonet.vpn](https://t.me/veynero)

Third-party binaries retain their respective licenses.
