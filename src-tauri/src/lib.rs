mod apps;
mod hwid;
mod logs;
mod netstats;
mod singbox_config;
mod subscription;
mod vpn;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;
use subscription::{ServerProfile, SubscriptionInfo};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use vpn::{ConnectionState, VpnManager, VpnStatus};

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
    }
}

fn sync_tray_and_ui(app: &AppHandle, status: &VpnStatus) {
    let connected = matches!(status.state, ConnectionState::Connected);
    if let Some(ts) = app.try_state::<TrayState>() {
        let label = if connected {
            match &status.active_server_name {
                Some(name) => format!("● Подключено: {name}"),
                None => "● Статус: Подключено".to_string(),
            }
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
    }
    let _ = app.emit("vpn-status-changed", status);
}

#[tauri::command]
fn get_hwid(app: AppHandle) -> String {
    hwid::get_device_headers(&data_dir(&app)).hwid
}

#[tauri::command]
fn load_saved_subscription(app: AppHandle) -> Option<SubscriptionInfo> {
    subscription::load_saved(&data_dir(&app))
}

#[tauri::command]
async fn fetch_subscription(app: AppHandle, url: String) -> Result<SubscriptionInfo, String> {
    let dir = data_dir(&app);
    let device = hwid::get_device_headers(&dir);
    let info = subscription::fetch(url.trim(), &device).await?;
    subscription::save(&dir, &info)?;
    Ok(info)
}

#[tauri::command]
fn import_manual_config(
    app: AppHandle,
    content: String,
    title: Option<String>,
) -> Result<SubscriptionInfo, String> {
    let dir = data_dir(&app);
    let device = hwid::get_device_headers(&dir);
    let parsed = subscription::parse_manual(&content, title.as_deref(), &device.hwid)?;
    // Merge into existing saved subscription/profile list if present, avoiding duplicate IDs
    let final_info = if let Some(mut existing) = subscription::load_saved(&dir) {
        for srv in parsed.servers {
            if !existing.servers.iter().any(|s| s.raw == srv.raw) {
                existing.servers.push(srv);
            }
        }
        for cfg in parsed.raw_amnezia_configs {
            if !existing
                .raw_amnezia_configs
                .iter()
                .any(|c| c.content == cfg.content)
            {
                existing.raw_amnezia_configs.push(cfg);
            }
        }
        existing.fetched_at = chrono::Utc::now().timestamp_millis();
        existing
    } else {
        parsed
    };
    subscription::save(&dir, &final_info)?;
    Ok(final_info)
}

#[tauri::command]
fn clear_subscription(app: AppHandle) -> Result<(), String> {
    subscription::clear(&data_dir(&app))
}

#[tauri::command]
fn get_vpn_status(vpn: State<VpnManager>) -> VpnStatus {
    vpn.status()
}

#[tauri::command]
fn connect_vpn(
    app: AppHandle,
    vpn: State<VpnManager>,
    server: ServerProfile,
    split_tunnel: Option<singbox_config::SplitTunnelConfig>,
) -> Result<VpnStatus, String> {
    let st = split_tunnel.unwrap_or_default();
    let res = vpn.connect(&data_dir(&app), server, &st);
    let current = vpn.status();
    sync_tray_and_ui(&app, &current);
    res
}

#[tauri::command]
async fn discover_apps() -> Result<Vec<apps::DiscoveredApp>, String> {
    tauri::async_runtime::spawn_blocking(apps::discover_apps)
        .await
        .map_err(|e| format!("Ошибка потока сканирования: {e}"))?
}

#[tauri::command]
fn disconnect_vpn(app: AppHandle, vpn: State<VpnManager>) -> Result<VpnStatus, String> {
    let res = vpn.disconnect();
    let current = vpn.status();
    sync_tray_and_ui(&app, &current);
    res
}

/// Measures real end-to-end HTTP latency through the currently active VPN tunnel.
/// Performs 3 HTTP `GET http://www.gstatic.com/generate_204` requests and returns
/// the median RTT in milliseconds. Returns `None` if disconnected or all probes fail.
///
/// NOTE: We deliberately do NOT ping the entry server IP directly because cascades
/// (e.g. Moscow -> Estonia -> Finland) would report misleading Moscow-only RTT (1-4 ms).
#[tauri::command]
async fn ping_active_tunnel(vpn: State<'_, VpnManager>) -> Result<Option<u32>, String> {
    let status = vpn.status();
    if !matches!(status.state, ConnectionState::Connected) {
        return Ok(None);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(4000))
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let probe_url = "http://www.gstatic.com/generate_204";
    let mut samples: Vec<u32> = Vec::with_capacity(3);

    // Warm up DNS/TCP gently? Keep all 3 real HTTP GETs to measure actual round-trip time.
    for _ in 0..3 {
        let start = Instant::now();
        let res = client
            .get(probe_url)
            .header("Connection", "close")
            .header("Cache-Control", "no-store")
            .send()
            .await;
        if let Ok(resp) = res {
            if resp.status().is_success() || resp.status().as_u16() == 204 {
                let ms = start.elapsed().as_millis();
                if ms > 0 {
                    samples.push(ms as u32);
                }
            }
        }
    }

    if samples.is_empty() {
        return Ok(None);
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    Ok(Some(median))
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
fn quit_app(app: AppHandle, vpn: State<VpnManager>) {
    let _ = vpn.disconnect();
    app.exit(0);
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "", &url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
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
                        let vpn = app.state::<VpnManager>();
                        if let Ok(next) = vpn.disconnect() {
                            sync_tray_and_ui(app, &next);
                        }
                    }
                    "quit" => {
                        let vpn = app.state::<VpnManager>();
                        let _ = vpn.disconnect();
                        app.exit(0);
                    }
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

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let tray = tray_builder.build(app)?;

            app.manage(TrayState {
                tray,
                status_item,
                disconnect_item,
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_hwid,
            load_saved_subscription,
            fetch_subscription,
            import_manual_config,
            clear_subscription,
            get_vpn_status,
            connect_vpn,
            disconnect_vpn,
            discover_apps,
            ping_active_tunnel,
            get_traffic,
            read_logs,
            quit_app,
            open_external_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running Clonet.vpn");
}
