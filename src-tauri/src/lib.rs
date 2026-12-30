mod apps;
mod autostart;
mod awg;
mod guard;
mod hwid;
mod logs;
mod netstats;
mod proc;
mod singbox_config;
mod subscription;
mod updater;
mod vpn;

use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Как часто проверяем, жив ли туннель.
const WATCH_EVERY: Duration = Duration::from_secs(3);

use subscription::{ServerProfile, SubscriptionInfo};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use vpn::{ConnectionState, VpnManager, VpnStatus};

const TRAY_OFF_DARK: &[u8] = include_bytes!("../icons/tray-off-dark.png");
const TRAY_ON_DARK: &[u8] = include_bytes!("../icons/tray-on-dark.png");
const TRAY_OFF_LIGHT: &[u8] = include_bytes!("../icons/tray-off-light.png");
const TRAY_ON_LIGHT: &[u8] = include_bytes!("../icons/tray-on-light.png");

#[cfg(target_os = "windows")]
fn is_light_taskbar() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD,
    };

    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
        .encode_utf16()
        .collect();
    let value: Vec<u16> = "SystemUsesLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    status == 0 && data == 1
}

#[cfg(not(target_os = "windows"))]
fn is_light_taskbar() -> bool {
    false
}

fn tray_icon_for(connected: bool) -> Option<tauri::image::Image<'static>> {
    let bytes = match (connected, is_light_taskbar()) {
        (true, false) => TRAY_ON_DARK,
        (false, false) => TRAY_OFF_DARK,
        (true, true) => TRAY_ON_LIGHT,
        (false, true) => TRAY_OFF_LIGHT,
    };
    tauri::image::Image::from_bytes(bytes).ok()
}

struct TrayState {
    tray: TrayIcon,
    status_item: MenuItem<tauri::Wry>,
    disconnect_item: MenuItem<tauri::Wry>,
}

fn data_dir(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        let _ = app.emit("window-visible", true);
    }
}

fn hide_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
        // WebView2 сам не замечает, что окно спрятано в трей, и продолжал рисовать снег.
        let _ = app.emit("window-visible", false);
    }
}

/// Подключение, отключение и выход занимают секунды: на главном потоке окно зависало.
async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|e| format!("Внутренняя ошибка: {e}"))
}

fn disconnect_and_sync(app: &AppHandle) -> Result<VpnStatus, String> {
    let vpn = app.state::<VpnManager>();
    let res = vpn.disconnect(&data_dir(app));
    sync_tray_and_ui(app, &vpn.status());
    res
}

fn quit(app: AppHandle) {
    std::thread::spawn(move || {
        let _ = disconnect_and_sync(&app);
        app.exit(0);
    });
}

fn sync_tray_and_ui(app: &AppHandle, status: &VpnStatus) {
    let connected = matches!(status.state, ConnectionState::Connected);
    if let Some(ts) = app.try_state::<TrayState>() {
        let label = if connected {
            match &status.active_server_name {
                Some(name) => format!("● Подключено: {name}"),
                None => "● Статус: Подключено".to_string(),
            }
        } else if matches!(status.state, ConnectionState::Error) {
            "○ Статус: Ошибка подключения".to_string()
        } else {
            "○ Статус: Отключено".to_string()
        };
        let tooltip = if connected {
            "Clonet One · Подключено"
        } else {
            "Clonet One · Отключено"
        };
        let _ = ts.status_item.set_text(label);
        let _ = ts.disconnect_item.set_enabled(connected);
        let _ = ts.tray.set_tooltip(Some(tooltip));
        if let Some(icon) = tray_icon_for(connected) {
            let _ = ts.tray.set_icon(Some(icon));
        }
    }
    let _ = app.emit("vpn-status-changed", status);
}

#[tauri::command(async)]
fn get_hwid(app: AppHandle) -> String {
    hwid::get_device_headers(&data_dir(&app)).hwid
}

#[tauri::command(async)]
fn load_subscriptions(app: AppHandle) -> Vec<SubscriptionInfo> {
    subscription::load_all(&data_dir(&app))
}

#[tauri::command]
async fn fetch_subscription(app: AppHandle, url: String) -> Result<Vec<SubscriptionInfo>, String> {
    let dir = data_dir(&app);
    let url = check_web_url(&url)?;
    let device = {
        let dir = dir.clone();
        blocking(move || hwid::get_device_headers(&dir)).await?
    };
    let info = subscription::fetch(&url, &device, Some(&dir)).await?;
    subscription::upsert_subscription(&dir, info)
}

#[tauri::command]
async fn refresh_subscription(
    app: AppHandle,
    sub_id: String,
) -> Result<Vec<SubscriptionInfo>, String> {
    let dir = data_dir(&app);
    let list = subscription::load_all(&dir);
    let target_url = list
        .into_iter()
        .find(|s| s.id == sub_id)
        .map(|s| s.url)
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| "Подписка не найдена".to_string())?;
    let url = check_web_url(&target_url)?;
    let device = {
        let dir = dir.clone();
        blocking(move || hwid::get_device_headers(&dir)).await?
    };
    let info = subscription::fetch(&url, &device, Some(&dir)).await?;
    subscription::upsert_subscription(&dir, info)
}

#[tauri::command(async)]
fn import_manual_config(
    app: AppHandle,
    content: String,
    title: Option<String>,
) -> Result<Vec<SubscriptionInfo>, String> {
    let dir = data_dir(&app);
    let device = hwid::get_device_headers(&dir);
    let parsed = subscription::parse_manual(&content, title.as_deref(), &device.hwid)?;
    subscription::add_manual_servers(&dir, parsed)
}

#[tauri::command]
fn clear_subscription(app: AppHandle) -> Result<(), String> {
    subscription::clear(&data_dir(&app))
}

#[tauri::command(async)]
fn remove_subscription(app: AppHandle, sub_id: String) -> Result<Vec<SubscriptionInfo>, String> {
    subscription::remove_provider(&data_dir(&app), &sub_id)
}

#[tauri::command(async)]
fn delete_server(app: AppHandle, server_id: String) -> Result<Vec<SubscriptionInfo>, String> {
    subscription::delete_server(&data_dir(&app), &server_id)
}

#[tauri::command]
fn get_vpn_status(vpn: State<VpnManager>) -> VpnStatus {
    vpn.status()
}

#[tauri::command]
async fn connect_vpn(
    app: AppHandle,
    server: ServerProfile,
    split_tunnel: Option<singbox_config::SplitTunnelConfig>,
) -> Result<VpnStatus, String> {
    let st = split_tunnel.unwrap_or_default();
    blocking(move || {
        let vpn = app.state::<VpnManager>();
        let res = vpn.connect(&data_dir(&app), server, &st);
        sync_tray_and_ui(&app, &vpn.status());
        res
    })
    .await?
}

#[tauri::command]
async fn discover_apps() -> Result<Vec<apps::DiscoveredApp>, String> {
    tauri::async_runtime::spawn_blocking(apps::discover_apps)
        .await
        .map_err(|e| format!("Ошибка потока сканирования: {e}"))?
}

#[tauri::command]
async fn get_app_icons(
    paths: Vec<String>,
) -> Result<std::collections::HashMap<String, String>, String> {
    tauri::async_runtime::spawn_blocking(move || apps::get_app_icons(paths))
        .await
        .map_err(|e| format!("Ошибка загрузки значков: {e}"))
}

#[tauri::command]
async fn disconnect_vpn(app: AppHandle) -> Result<VpnStatus, String> {
    blocking(move || disconnect_and_sync(&app)).await?
}

fn tunnel_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(4000))
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())
}

/// Measures real end-to-end HTTP latency through the currently active VPN tunnel.
/// The first request opens the connection (DNS + TCP) and is not counted; then the
/// median of 3 requests over the same connection is one real round trip.
///
/// NOTE: We deliberately do NOT ping the entry server IP directly because cascades
/// (e.g. Moscow -> Estonia -> Finland) would report misleading Moscow-only RTT (1-4 ms).
#[tauri::command]
async fn ping_active_tunnel(vpn: State<'_, VpnManager>) -> Result<Option<u32>, String> {
    if !matches!(vpn.status().state, ConnectionState::Connected) {
        return Ok(None);
    }
    let client = tunnel_client()?;
    let probe = || async {
        let start = Instant::now();
        let resp = client
            .get("http://www.gstatic.com/generate_204")
            .header("Cache-Control", "no-store")
            .send()
            .await
            .ok()?;
        let ok = resp.status().is_success();
        // Дочитываем ответ, иначе соединение не переиспользуется.
        resp.bytes().await.ok()?;
        ok.then(|| (start.elapsed().as_millis() as u32).max(1))
    };

    // Туннель мог подняться только что — даём одну повторную попытку.
    if probe().await.is_none() && probe().await.is_none() {
        return Ok(None);
    }
    let mut samples: Vec<u32> = Vec::with_capacity(3);
    for _ in 0..3 {
        if let Some(ms) = probe().await {
            samples.push(ms);
        }
    }
    samples.sort_unstable();
    Ok(samples.get(samples.len() / 2).copied())
}

/// Внешний IP глазами самого приложения. Запрос из окна (WebView2) при раздельном
/// туннелировании шёл мимо VPN и показывал настоящий адрес.
#[tauri::command]
async fn get_external_ip() -> Result<String, String> {
    let text = tunnel_client()?
        .get("https://api.ipify.org")
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    text.trim()
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| "Некорректный ответ".to_string())
}

/// Cumulative RX/TX counters of Clonet's virtual adapters (real tunnel traffic).
#[tauri::command]
fn get_traffic() -> netstats::TrafficSample {
    netstats::read_vpn_traffic()
}

/// Tail of every core's log file (unmasked; the UI masks keys and IPs).
#[tauri::command]
async fn read_logs(app: AppHandle) -> Result<Vec<logs::LogLine>, String> {
    let dir = data_dir(&app);
    tauri::async_runtime::spawn_blocking(move || logs::read_logs(&dir))
        .await
        .map_err(|e| format!("Ошибка чтения журнала: {e}"))
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    quit(app);
}

#[tauri::command]
fn hide_window(app: AppHandle) {
    hide_main_window(&app);
}

#[tauri::command]
async fn check_update(app: AppHandle) -> Result<Option<updater::UpdateInfo>, String> {
    let ver = app.package_info().version.to_string();
    updater::check_update(&ver).await
}

#[tauri::command(async)]
fn get_autostart() -> autostart::AutostartState {
    autostart::get()
}

#[tauri::command(async)]
fn set_autostart(enabled: bool, minimized: bool) -> Result<autostart::AutostartState, String> {
    autostart::set(enabled, minimized)
}

#[tauri::command]
async fn download_update(
    app: AppHandle,
    url: String,
    sha256: String,
) -> Result<String, String> {
    updater::download_update(&app, &url, &sha256).await
}

#[tauri::command]
async fn install_update(app: AppHandle, path: String) -> Result<(), String> {
    // Launch silent NSIS installer helper, disconnect VPN, and exit cleanly
    updater::launch_silent_installer(&path)?;
    let app_clone = app.clone();
    std::thread::spawn(move || {
        let _ = disconnect_and_sync(&app_clone);
        app_clone.exit(0);
    });
    Ok(())
}

fn check_web_url(url: &str) -> Result<String, String> {
    let parsed = url::Url::parse(url.trim()).map_err(|_| "Некорректная ссылка".to_string())?;
    match parsed.scheme() {
        "https" | "http" => Ok(parsed.to_string()),
        _ => Err("Поддерживаются только ссылки http(s)".to_string()),
    }
}

/// Без `cmd /C start`: там символы `&` и `|` из ссылки выполнялись бы как команды.
#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let url = check_web_url(&url)?;
    #[cfg(target_os = "windows")]
    std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", &url])
        .spawn()
        .map_err(|e| e.to_string())?;
    let _ = url;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .manage(VpnManager::default())
        .setup(|app| {
            let status_item =
                MenuItem::with_id(app, "status", "○ Статус: Отключено", false, None::<&str>)?;
            let show_item =
                MenuItem::with_id(app, "show", "Открыть Clonet One", true, None::<&str>)?;
            let disconnect_item =
                MenuItem::with_id(app, "disconnect", "Отключить VPN", false, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[&status_item, &show_item, &disconnect_item, &quit_item],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Clonet One · Отключено")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "disconnect" => {
                        let app = app.clone();
                        std::thread::spawn(move || {
                            let _ = disconnect_and_sync(&app);
                        });
                    }
                    "quit" => quit(app.clone()),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = tray_icon_for(false).or_else(|| app.default_window_icon().cloned()) {
                tray_builder = tray_builder.icon(icon);
            }
            let tray = tray_builder.build(app)?;

            app.manage(TrayState {
                tray,
                status_item,
                disconnect_item,
            });

            // Окно создаётся скрытым (`visible: false`), чтобы при автозапуске
            // с `--minimized` оно вообще не мелькало на экране.
            let start_minimized = std::env::args().any(|a| a == "--minimized");
            if start_minimized {
                hide_main_window(app.handle());
            } else {
                show_main_window(app.handle());
            }

            // Подхватываем туннель, переживший перезапуск приложения, и следим,
            // чтобы окно не показывало «Защищено», когда ядро уже упало.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let vpn = handle.state::<VpnManager>();
                let dir = data_dir(&handle);
                vpn.restore(&dir);
                sync_tray_and_ui(&handle, &vpn.status());
                loop {
                    std::thread::sleep(WATCH_EVERY);
                    if let Some(lost) = vpn.check_alive(&dir) {
                        sync_tray_and_ui(&handle, &lost);
                    }
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                hide_main_window(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_hwid,
            load_subscriptions,
            fetch_subscription,
            refresh_subscription,
            import_manual_config,
            clear_subscription,
            remove_subscription,
            delete_server,
            get_vpn_status,
            connect_vpn,
            disconnect_vpn,
            discover_apps,
            get_app_icons,
            ping_active_tunnel,
            get_external_ip,
            hide_window,
            get_traffic,
            read_logs,
            quit_app,
            open_external_url,
            get_autostart,
            set_autostart,
            check_update,
            download_update,
            install_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running Clonet.vpn");
}
