<div align="center">

<h1>Clonet One</h1>

<p><strong>Multiple protocols. One client.</strong></p>

<p>
  <a href="README.md">🇬🇧 English</a> · <strong>🇷🇺 Русский</strong>
</p>

<p>
  <a href="https://github.com/Veynero/clonet-one/releases/latest">
    <img src="https://img.shields.io/github/v/release/Veynero/clonet-one?style=flat-square&color=18181b&labelColor=09090b" alt="Последний релиз" />
  </a>
  <a href="https://github.com/Veynero/clonet-one/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Veynero/clonet-one/ci.yml?style=flat-square&label=CI&labelColor=09090b" alt="Статус CI" />
  </a>
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-18181b?style=flat-square&labelColor=09090b" alt="Windows 10/11 x64" />
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/Veynero/clonet-one?style=flat-square&color=18181b&labelColor=09090b" alt="Лицензия" />
  </a>
  <a href="https://github.com/Veynero/clonet-one/releases">
    <img src="https://img.shields.io/github/downloads/Veynero/clonet-one/total?style=flat-square&color=18181b&labelColor=09090b" alt="Скачивания" />
  </a>
</p>

<p>
  Бесплатный open-source VPN-клиент для Windows на <strong>Tauri 2 + Rust + React/TypeScript</strong>.<br />
  Поддерживает <strong>VLESS</strong>, <strong>AmneziaWG</strong>, <strong>Hysteria2</strong>, <strong>Trojan</strong>, <strong>Shadowsocks</strong>, <strong>VMess</strong> и <strong>TUIC</strong> в одном OLED-приложении.
</p>

<p>
  <a href="https://github.com/Veynero/clonet-one/releases/latest/download/Clonet-One-setup.exe">
    <strong>⬇ Скачать Clonet One Setup (Windows x64)</strong>
  </a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Veynero/clonet-one/releases">Все релизы</a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Список изменений</a>
</p>

<sub>Актуальный <code>v0.5.0</code> SHA-256: <code>CF4609B89350446E14A0BD59EA9A6E9B542A336A76C3081E751047E8020B79FE</code></sub>

</div>

---

## Скриншоты

<p align="center">
  <img src="docs/screenshots/home.png" alt="Clonet One — главный OLED-экран при подключении" width="49%" />
  &nbsp;
  <img src="docs/screenshots/rules.png" alt="Clonet One — обход RU-сайтов и раздельное туннелирование" width="49%" />
</p>

> [!NOTE]
> **Безопасность и прозрачность.** Для создания сетевого TUN-интерфейса Windows требуются права администратора, поэтому установщик ставит фоновую службу **`Clonet One Service`**. Весь исходный код открыт под лицензией GNU GPL-3.0: служба слушает строго `127.0.0.1:47892`, проверяет каждый входящий конфиг по жёсткому белому списку (`guard.rs`), подписки и ключи шифруются через **Windows DPAPI**, секреты автоматически скрываются в диагностическом журнале, а автообновления проходят **обязательную проверку SHA-256**.

## Возможности

- **7 протоколов в одном клиенте:** `VLESS` (включая Reality), `Trojan`, `Shadowsocks`, `VMess`, `Hysteria2`, `TUIC` (через `sing-box` TUN) и `AmneziaWG` (`amneziawg://`, `vpn://` и `.conf` со всеми параметрами обфускации `Jc`, `S1–S4`, `H1–H4`).
- **Универсальный импорт и мультиподписки:** можно хранить сразу несколько URL-подписок и ручных ключей одновременно (хранилище DPAPI v2 с прозрачной миграцией со старого формата). Автоматически распознаёт URI-списки, Base64, `XRAY_JSON` (Remnawave) и `sing-box JSON`, использует цепочку `User-Agent` с детектором заглушек и честно помечает неподдерживаемые транспорты (например, `VLESS · xHTTP`).
- **Компактный список локаций:** однострочные строки стран, фильтр по провайдерам (при 2+ подписках) и сворачиваемые группы на главном экране и в «Подключениях».
- **Раздельное туннелирование и обход RU-сайтов для всех протоколов:** единый роутер (`awg-wireproxy` + `sing-box` TUN) с двумя режимами — **«Только выбранные»** (через VPN) и **«Кроме выбранных»** (напрямую), автоопределением настоящих `.exe` за лаунчерами Squirrel (`Update.exe`, Discord/Slack) и тумблером **«RU-сайты и банки напрямую»** на базе официальных офлайн-баз `.srs` (`sing-geosite` + `sing-geoip`) с прямым DNS для RU-доменов.
- **Стабильный DNS по TCP и мягкая работа с WinTUN:** удалённый DNS работает по TCP для всех протоколов; фоновая служба штатно завершает `sing-box` / `awg-wireproxy` через `CTRL_BREAK_EVENT` (`strict_route: false`), ждёт снятия адаптера, чистит DNS-кэш и не даёт запуститься поверх другого активного VPN-адаптера.
- **Автозапуск с Windows и чистый OLED-дизайн:** запуск с системой и сворачивание в трей (`--minimized`, без мигания окна), скруглённая OLED-иконка без рамки, живой значок статуса в трее Windows и чистая 2.2-секундная стартовая заставка.
- **Тихие автообновления с обязательным SHA-256:** проверяют релизы GitHub в фоне, блокируют обновление без валидной 64-значной контрольной суммы, сверяют скачанный файл и мягко перезапускают приложение с сохранением всех настроек.

## Установка

1. Скачайте [`Clonet-One-setup.exe`](https://github.com/Veynero/clonet-one/releases/latest/download/Clonet-One-setup.exe) из [последнего релиза](https://github.com/Veynero/clonet-one/releases/latest).
2. Запустите установщик — он поставит **Clonet One** и фоновую службу **`Clonet One Service`** для подключения без постоянных запросов UAC.
3. Вставьте ссылку подписки, ключ или перетащите файл `.conf` / `.json` прямо в окно.

## Архитектура

- **UI:** React 18 + TypeScript + Vite
- **Оболочка:** Tauri 2 + Rust (`single-instance`, системный трей, `GetIfTable2` трафик, диагностический журнал с маскировкой секретов)
- **Фоновая служба:** `clonet-service.exe` (Rust + `windows-service`, слушает строго `127.0.0.1:47892`)
- **Ядра туннеля:** `sing-box.exe` (VLESS / Trojan / SS / VMess / Hy2 / TUIC TUN + роутер раздельного туннелирования), `amneziawg.exe` + `wintun.dll` (kernel AmneziaWG) и `awg-wireproxy.exe` (userspace AmneziaWG для раздельного туннелирования и обхода RU)

## Сборка из исходников

Перед сборкой поместите бинарники ядер (`sing-box.exe`, `amneziawg.exe`, `awg.exe`, `awg-wireproxy.exe`, `wintun.dll`) в `src-tauri/cores/`. Затем соберите службу и скопируйте её туда же, чтобы в установщик попала актуальная версия:

```powershell
cd src-tauri
cargo build --release --bin clonet-service
copy target\release\clonet-service.exe cores\
cd ..
```

```powershell
npm.cmd install
npm.cmd run tauri dev                        # dev-режим
npm.cmd run tauri build -- --bundles nsis    # установщик Windows NSIS
```

Для запуска всех Rust-тестов, включая реальную проверку конфигов через `sing-box check -c` со встроенными `.srs`-базами:

```powershell
$env:SING_BOX = "$PWD\src-tauri\cores\sing-box.exe"
cargo test --manifest-path src-tauri\Cargo.toml --lib
```

## Планы развития (Roadmap)

- Честный авто-пинг до подключения (`Real Delay`) и выбор быстрейшего узла.
- Второе ядро `xray-core` для поддержки `VLESS · xHTTP`.
- WFP Kill Switch и защита от утечек IPv6.
- Автоматическая загрузка бинарников ядер для полной релизной сборки в GitHub Actions.

## Лицензия

[GNU GPL-3.0](LICENSE) © 2026 Veynero
