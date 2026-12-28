use crate::subscription::{ProtocolType, ServerProfile};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const AWG_TUNNEL_NAME: &str = "clonet-awg";
const AWG_SOCKS_PORT: u16 = 47895;
const SERVICE_ADDR: &str = "127.0.0.1:47892";

#[derive(Debug, Serialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest<'a> {
    Ping,
    ConnectVless {
        config_json: &'a str,
    },
    ConnectAwg {
        conf_text: &'a str,
    },
    ConnectAwgRouter {
        wireproxy_conf: &'a str,
        singbox_config_json: &'a str,
    },
    Disconnect,
}

#[derive(Debug, Deserialize)]
struct ServiceResponse {
    ok: bool,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn send_service_request(req: &ServiceRequest<'_>, io_timeout: Duration) -> Option<ServiceResponse> {
    let addr: SocketAddr = SERVICE_ADDR.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let payload = serde_json::to_string(req).ok()?;
    stream.write_all(payload.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    serde_json::from_str(line.trim()).ok()
}

fn service_is_running() -> bool {
    matches!(
        send_service_request(&ServiceRequest::Ping, Duration::from_secs(2)),
        Some(ServiceResponse { ok: true, .. })
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStatus {
    pub state: ConnectionState,
    pub active_server_id: Option<String>,
    pub active_server_name: Option<String>,
    pub active_protocol: Option<ProtocolType>,
    pub message: Option<String>,
}

impl Default for VpnStatus {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            active_server_id: None,
            active_server_name: None,
            active_protocol: None,
            message: None,
        }
    }
}

pub struct VpnManager {
    stop_flag_path: Mutex<Option<PathBuf>>,
    active_protocol: Mutex<Option<ProtocolType>>,
    active_awg_router: Mutex<bool>,
    used_service: Mutex<bool>,
    status: Mutex<VpnStatus>,
}

impl Default for VpnManager {
    fn default() -> Self {
        Self {
            stop_flag_path: Mutex::new(None),
            active_protocol: Mutex::new(None),
            active_awg_router: Mutex::new(false),
            used_service: Mutex::new(false),
            status: Mutex::new(VpnStatus::default()),
        }
    }
}

impl VpnManager {
    pub fn status(&self) -> VpnStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn connect(
        &self,
        app_data_dir: &Path,
        server: ServerProfile,
        split_tunnel: &crate::singbox_config::SplitTunnelConfig,
    ) -> Result<VpnStatus, String> {
        let _ = self.disconnect();

        let use_service = service_is_running();
        let cores_dir = find_cores_dir(app_data_dir);
        let note = match server.protocol {
            ProtocolType::Vless => {
                let cfg_json =
                    crate::singbox_config::vless_uri_to_singbox_tun_json(&server.raw, split_tunnel)?;

                if use_service {
                    match send_service_request(
                        &ServiceRequest::ConnectVless {
                            config_json: &cfg_json,
                        },
                        Duration::from_secs(12),
                    ) {
                        Some(resp) if resp.ok => {
                            *self.used_service.lock().unwrap() = true;
                            *self.active_protocol.lock().unwrap() = Some(ProtocolType::Vless);
                            if !split_tunnel.enabled || split_tunnel.apps.is_empty() {
                                resp.message
                                    .or_else(|| Some("TUN-туннель активен · VLESS".to_string()))
                            } else {
                                Some(format!(
                                    "TUN активен · правил: {}",
                                    split_tunnel.apps.len()
                                ))
                            }
                        }
                        Some(resp) => {
                            let msg = resp
                                .error
                                .unwrap_or_else(|| "Сервис не смог запустить sing-box".to_string());
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                        None => {
                            let msg = "Потеряна связь с фоновой службой Clonet One".to_string();
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                    }
                } else {
                    let singbox = cores_dir.join("sing-box.exe");
                    if !singbox.exists() {
                        let msg = format!(
                            "Не найдено ядро sing-box.exe (положите его в {})",
                            cores_dir.display()
                        );
                        let err_status = VpnStatus {
                            state: ConnectionState::Error,
                            active_server_id: None,
                            active_server_name: None,
                            active_protocol: None,
                            message: Some(msg.clone()),
                        };
                        *self.status.lock().unwrap() = err_status;
                        return Err(msg);
                    }

                    fs::create_dir_all(app_data_dir)
                        .map_err(|e| format!("Не удалось создать папку данных: {e}"))?;

                    let cfg_path = app_data_dir.join("singbox-config.json");
                    let out_log = app_data_dir.join("singbox-out.log");
                    let err_log = app_data_dir.join("singbox-err.log");
                    let stop_flag = app_data_dir.join("stop.flag");
                    let ps_script = app_data_dir.join("run-tun.ps1");

                    let _ = fs::remove_file(&stop_flag);
                    let _ = fs::write(&out_log, "");
                    let _ = fs::write(&err_log, "");
                    fs::write(&cfg_path, cfg_json)
                        .map_err(|e| format!("Не удалось записать singbox-config.json: {e}"))?;

                    let script_body = format!(
                        r#"$ErrorActionPreference = 'SilentlyContinue'
$proc = Start-Process -FilePath '{exe}' -ArgumentList @('run', '-c', '{cfg}') -WindowStyle Hidden -RedirectStandardOutput '{out}' -RedirectStandardError '{err}' -PassThru
if (-not $proc) {{ exit 1 }}
while (-not $proc.HasExited) {{
    if (Test-Path '{stop}') {{
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        break
    }}
    Start-Sleep -Milliseconds 250
}}
Remove-Item '{stop}' -Force -ErrorAction SilentlyContinue
"#,
                        exe = ps_escape(&singbox),
                        cfg = ps_escape(&cfg_path),
                        out = ps_escape(&out_log),
                        err = ps_escape(&err_log),
                        stop = ps_escape(&stop_flag),
                    );
                    fs::write(&ps_script, script_body)
                        .map_err(|e| format!("Не удалось создать скрипт запуска TUN: {e}"))?;

                    launch_elevated_script(&ps_script)?;

                    // Wait briefly for UAC approval & sing-box startup
                    let mut started = false;
                    for _ in 0..24 {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        if is_process_running("sing-box.exe") {
                            started = true;
                            break;
                        }
                    }

                    if !started {
                        let msg = read_tail_error(
                            &err_log,
                            &out_log,
                            "Запуск TUN отменён или не удалось стартовать sing-box.exe",
                        );
                        let err_status = VpnStatus {
                            state: ConnectionState::Error,
                            active_server_id: None,
                            active_server_name: None,
                            active_protocol: None,
                            message: Some(msg.clone()),
                        };
                        *self.status.lock().unwrap() = err_status;
                        return Err(msg);
                    }

                    std::thread::sleep(std::time::Duration::from_millis(450));
                    if !is_process_running("sing-box.exe") {
                        let msg = read_tail_error(
                            &err_log,
                            &out_log,
                            "sing-box.exe завершился сразу после запуска",
                        );
                        let err_status = VpnStatus {
                            state: ConnectionState::Error,
                            active_server_id: None,
                            active_server_name: None,
                            active_protocol: None,
                            message: Some(msg.clone()),
                        };
                        *self.status.lock().unwrap() = err_status;
                        return Err(msg);
                    }

                    *self.used_service.lock().unwrap() = false;
                    *self.stop_flag_path.lock().unwrap() = Some(stop_flag);
                    *self.active_protocol.lock().unwrap() = Some(ProtocolType::Vless);
                    if !split_tunnel.enabled || split_tunnel.apps.is_empty() {
                        Some("TUN-туннель активен · VLESS".to_string())
                    } else {
                        Some(format!("TUN активен · правил: {}", split_tunnel.apps.len()))
                    }
                }
            }
            ProtocolType::Amneziawg => {
                let conf_text = decode_amneziawg_uri_to_conf(&server.raw)?;
                let use_router = split_tunnel.enabled && !split_tunnel.apps.is_empty();

                if use_router {
                    let wireproxy_conf = crate::singbox_config::prepare_awg_wireproxy_conf(
                        &conf_text,
                        &format!("127.0.0.1:{AWG_SOCKS_PORT}"),
                    );
                    let cfg_json = crate::singbox_config::socks5_to_singbox_tun_json(
                        "127.0.0.1",
                        AWG_SOCKS_PORT,
                        split_tunnel,
                    )?;

                    if use_service {
                        match send_service_request(
                            &ServiceRequest::ConnectAwgRouter {
                                wireproxy_conf: &wireproxy_conf,
                                singbox_config_json: &cfg_json,
                            },
                            Duration::from_secs(18),
                        ) {
                            Some(resp) if resp.ok => {
                                *self.used_service.lock().unwrap() = true;
                                *self.active_protocol.lock().unwrap() =
                                    Some(ProtocolType::Amneziawg);
                                *self.active_awg_router.lock().unwrap() = true;
                                Some(format!(
                                    "TUN-роутер AmneziaWG · правил: {}",
                                    split_tunnel.apps.len()
                                ))
                            }
                            Some(resp) => {
                                let msg = resp.error.unwrap_or_else(|| {
                                    "Сервис не смог запустить роутер AmneziaWG".to_string()
                                });
                                let err_status = VpnStatus {
                                    state: ConnectionState::Error,
                                    active_server_id: None,
                                    active_server_name: None,
                                    active_protocol: None,
                                    message: Some(msg.clone()),
                                };
                                *self.status.lock().unwrap() = err_status;
                                return Err(msg);
                            }
                            None => {
                                let msg =
                                    "Потеряна связь с фоновой службой Clonet One".to_string();
                                let err_status = VpnStatus {
                                    state: ConnectionState::Error,
                                    active_server_id: None,
                                    active_server_name: None,
                                    active_protocol: None,
                                    message: Some(msg.clone()),
                                };
                                *self.status.lock().unwrap() = err_status;
                                return Err(msg);
                            }
                        }
                    } else {
                        let wireproxy = cores_dir.join("awg-wireproxy.exe");
                        if !wireproxy.exists() {
                            let msg = format!(
                                "Не найдено ядро awg-wireproxy.exe (положите его в {})",
                                cores_dir.display()
                            );
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                        let singbox = cores_dir.join("sing-box.exe");
                        if !singbox.exists() {
                            let msg = format!(
                                "Не найдено ядро sing-box.exe (положите его в {})",
                                cores_dir.display()
                            );
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }

                        fs::create_dir_all(app_data_dir)
                            .map_err(|e| format!("Не удалось создать папку данных: {e}"))?;

                        let wp_cfg_path = app_data_dir.join("awg-wireproxy.conf");
                        let wp_log_path = app_data_dir.join("awg-wireproxy.log");
                        let sb_cfg_path = app_data_dir.join("singbox-awg-config.json");
                        let sb_out_log = app_data_dir.join("singbox-awg-out.log");
                        let sb_err_log = app_data_dir.join("singbox-awg-err.log");
                        let stop_flag = app_data_dir.join("stop-awg-router.flag");
                        let ps_script = app_data_dir.join("run-awg-router.ps1");

                        let _ = fs::remove_file(&stop_flag);
                        let _ = fs::write(&wp_log_path, "");
                        let _ = fs::write(&sb_out_log, "");
                        let _ = fs::write(&sb_err_log, "");
                        fs::write(&wp_cfg_path, wireproxy_conf).map_err(|e| {
                            format!("Не удалось записать awg-wireproxy.conf: {e}")
                        })?;
                        fs::write(&sb_cfg_path, cfg_json).map_err(|e| {
                            format!("Не удалось записать singbox-config.json: {e}")
                        })?;

                        let script_body = format!(
                            r#"$ErrorActionPreference = 'SilentlyContinue'
$wp = Start-Process -FilePath '{wp_exe}' -ArgumentList @('-c', '{wp_cfg}') -WindowStyle Hidden -RedirectStandardOutput '{wp_log}' -RedirectStandardError '{wp_log}' -PassThru
Start-Sleep -Milliseconds 450
$sb = Start-Process -FilePath '{sb_exe}' -ArgumentList @('run', '-c', '{sb_cfg}') -WindowStyle Hidden -RedirectStandardOutput '{sb_out}' -RedirectStandardError '{sb_err}' -PassThru
while ($sb -and -not $sb.HasExited -and $wp -and -not $wp.HasExited) {{
    if (Test-Path '{stop}') {{
        break
    }}
    Start-Sleep -Milliseconds 250
}}
if ($sb -and -not $sb.HasExited) {{ Stop-Process -Id $sb.Id -Force -ErrorAction SilentlyContinue }}
if ($wp -and -not $wp.HasExited) {{ Stop-Process -Id $wp.Id -Force -ErrorAction SilentlyContinue }}
Remove-Item '{stop}' -Force -ErrorAction SilentlyContinue
"#,
                            wp_exe = ps_escape(&wireproxy),
                            wp_cfg = ps_escape(&wp_cfg_path),
                            wp_log = ps_escape(&wp_log_path),
                            sb_exe = ps_escape(&singbox),
                            sb_cfg = ps_escape(&sb_cfg_path),
                            sb_out = ps_escape(&sb_out_log),
                            sb_err = ps_escape(&sb_err_log),
                            stop = ps_escape(&stop_flag),
                        );
                        fs::write(&ps_script, script_body).map_err(|e| {
                            format!("Не удалось создать скрипт запуска роутера: {e}")
                        })?;

                        launch_elevated_script(&ps_script)?;

                        let mut started = false;
                        for _ in 0..28 {
                            std::thread::sleep(std::time::Duration::from_millis(250));
                            if is_process_running("sing-box.exe")
                                && is_process_running("awg-wireproxy.exe")
                            {
                                started = true;
                                break;
                            }
                        }

                        if !started {
                            let msg = read_tail_error(
                                &sb_err_log,
                                &wp_log_path,
                                "Запуск роутера AmneziaWG отменён или не удалось стартовать ядра",
                            );
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }

                        *self.used_service.lock().unwrap() = false;
                        *self.stop_flag_path.lock().unwrap() = Some(stop_flag);
                        *self.active_protocol.lock().unwrap() = Some(ProtocolType::Amneziawg);
                        *self.active_awg_router.lock().unwrap() = true;
                        Some(format!(
                            "TUN-роутер AmneziaWG · правил: {}",
                            split_tunnel.apps.len()
                        ))
                    }
                } else if use_service {
                    match send_service_request(
                        &ServiceRequest::ConnectAwg {
                            conf_text: &conf_text,
                        },
                        Duration::from_secs(15),
                    ) {
                        Some(resp) if resp.ok => {
                            *self.used_service.lock().unwrap() = true;
                            *self.active_protocol.lock().unwrap() = Some(ProtocolType::Amneziawg);
                            resp.message
                                .or_else(|| Some("Туннель активен · AmneziaWG".to_string()))
                        }
                        Some(resp) => {
                            let msg = resp
                                .error
                                .unwrap_or_else(|| "Сервис не смог запустить AmneziaWG".to_string());
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                        None => {
                            let msg = "Потеряна связь с фоновой службой Clonet One".to_string();
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                    }
                } else {
                    let awg = cores_dir.join("amneziawg.exe");
                    if !awg.exists() {
                        let msg = format!(
                            "Не найдено ядро amneziawg.exe (положите его в {})",
                            cores_dir.display()
                        );
                        let err_status = VpnStatus {
                            state: ConnectionState::Error,
                            active_server_id: None,
                            active_server_name: None,
                            active_protocol: None,
                            message: Some(msg.clone()),
                        };
                        *self.status.lock().unwrap() = err_status;
                        return Err(msg);
                    }

                    fs::create_dir_all(app_data_dir)
                        .map_err(|e| format!("Не удалось создать папку данных: {e}"))?;

                    let cfg_path = app_data_dir.join(format!("{AWG_TUNNEL_NAME}.conf"));
                    let stop_flag = app_data_dir.join("stop-awg.flag");
                    let err_log = app_data_dir.join("awg-err.log");
                    let ps_script = app_data_dir.join("run-awg.ps1");

                    let _ = fs::remove_file(&stop_flag);
                    let _ = fs::write(&err_log, "");
                    fs::write(&cfg_path, conf_text)
                        .map_err(|e| format!("Не удалось записать конфиг AmneziaWG: {e}"))?;

                    let script_body = format!(
                        r#"$ErrorActionPreference = 'SilentlyContinue'
$install = Start-Process -FilePath '{exe}' -ArgumentList @('/installtunnelservice', '{cfg}') -WindowStyle Hidden -PassThru -Wait
if ($install.ExitCode -ne 0) {{
    "installtunnelservice exit code: $($install.ExitCode)" | Out-File -FilePath '{err}' -Encoding utf8
    exit $install.ExitCode
}}
while (-not (Test-Path '{stop}')) {{
    Start-Sleep -Milliseconds 250
}}
Start-Process -FilePath '{exe}' -ArgumentList @('/uninstalltunnelservice', '{tun}') -WindowStyle Hidden -Wait
Remove-Item '{stop}' -Force -ErrorAction SilentlyContinue
"#,
                        exe = ps_escape(&awg),
                        cfg = ps_escape(&cfg_path),
                        tun = AWG_TUNNEL_NAME,
                        err = ps_escape(&err_log),
                        stop = ps_escape(&stop_flag),
                    );
                    fs::write(&ps_script, script_body)
                        .map_err(|e| format!("Не удалось создать скрипт запуска AmneziaWG: {e}"))?;

                    launch_elevated_script(&ps_script)?;

                    // Wait for UAC approval & Windows tunnel service creation
                    let service_name = format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}");
                    let mut started = false;
                    for _ in 0..28 {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        if is_windows_service_running(&service_name) {
                            started = true;
                            break;
                        }
                        let err_txt = fs::read_to_string(&err_log).unwrap_or_default();
                        if !err_txt.trim().is_empty() {
                            let msg = format!("AmneziaWG: {}", err_txt.trim());
                            let err_status = VpnStatus {
                                state: ConnectionState::Error,
                                active_server_id: None,
                                active_server_name: None,
                                active_protocol: None,
                                message: Some(msg.clone()),
                            };
                            *self.status.lock().unwrap() = err_status;
                            return Err(msg);
                        }
                    }

                    if !started {
                        let msg =
                            "Запуск AmneziaWG отменён или служба туннеля не стартовала".to_string();
                        let err_status = VpnStatus {
                            state: ConnectionState::Error,
                            active_server_id: None,
                            active_server_name: None,
                            active_protocol: None,
                            message: Some(msg.clone()),
                        };
                        *self.status.lock().unwrap() = err_status;
                        return Err(msg);
                    }

                    *self.used_service.lock().unwrap() = false;
                    *self.stop_flag_path.lock().unwrap() = Some(stop_flag);
                    *self.active_protocol.lock().unwrap() = Some(ProtocolType::Amneziawg);
                    Some("Туннель активен · AmneziaWG".to_string())
                }
            }
            ProtocolType::Unknown => {
                return Err("Неподдерживаемый протокол сервера".to_string());
            }
        };

        let next = VpnStatus {
            state: ConnectionState::Connected,
            active_server_id: Some(server.id),
            active_server_name: Some(server.name),
            active_protocol: Some(server.protocol),
            message: note,
        };
        *self.status.lock().unwrap() = next.clone();
        Ok(next)
    }

    pub fn disconnect(&self) -> Result<VpnStatus, String> {
        let proto = self.active_protocol.lock().unwrap().take();
        let was_awg_router = std::mem::take(&mut *self.active_awg_router.lock().unwrap());
        let was_service = std::mem::take(&mut *self.used_service.lock().unwrap());
        if was_service {
            let _ = send_service_request(&ServiceRequest::Disconnect, Duration::from_secs(10));
        }
        if let Some(flag) = self.stop_flag_path.lock().unwrap().take() {
            let _ = fs::write(&flag, "stop");
            for _ in 0..16 {
                let still_up = match (proto.as_ref(), was_awg_router) {
                    (Some(ProtocolType::Amneziawg), true) => {
                        is_process_running("sing-box.exe")
                            || is_process_running("awg-wireproxy.exe")
                    }
                    (Some(ProtocolType::Amneziawg), false) => {
                        is_windows_service_running(&format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}"))
                    }
                    _ => is_process_running("sing-box.exe"),
                };
                if !still_up {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
        let next = VpnStatus::default();
        *self.status.lock().unwrap() = next.clone();
        Ok(next)
    }
}

impl Drop for VpnManager {
    fn drop(&mut self) {
        let _ = self.disconnect();
    }
}

/// Decodes `amneziawg://<base64>#name` or `awg://<base64>#name` into a WireGuard/AmneziaWG `.conf` INI file.
/// Passes raw `[Interface]` configs through unchanged.
fn decode_amneziawg_uri_to_conf(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return Ok(trimmed.to_string());
    }

    let without_frag = trimmed.split('#').next().unwrap_or(trimmed).trim();
    let payload = without_frag
        .strip_prefix("amneziawg://")
        .or_else(|| without_frag.strip_prefix("awg://"))
        .or_else(|| without_frag.strip_prefix("AMNEZIAWG://"))
        .or_else(|| without_frag.strip_prefix("AWG://"))
        .unwrap_or(without_frag)
        .trim();

    let compact: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
        .map_err(|e| format!("Не удалось декодировать Base64 AmneziaWG: {e}"))?;

    let text = String::from_utf8(bytes)
        .map_err(|e| format!("Конфиг AmneziaWG не в UTF-8: {e}"))?;

    if !text.contains("[Interface]") {
        return Err("В декодированном ключе AmneziaWG нет секции [Interface]".to_string());
    }

    Ok(text)
}

fn read_tail_error(err_log: &Path, out_log: &Path, fallback: &str) -> String {
    let details = format!(
        "{}\n{}",
        fs::read_to_string(err_log).unwrap_or_default(),
        fs::read_to_string(out_log).unwrap_or_default()
    );
    let tail: String = details
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ");
    if tail.is_empty() {
        fallback.to_string()
    } else {
        format!("sing-box: {tail}")
    }
}

fn ps_escape(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "''")
}

#[cfg(target_os = "windows")]
fn launch_elevated_script(script_path: &Path) -> Result<(), String> {
    let ps_cmd = format!(
        "Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','{}')",
        ps_escape(script_path)
    );
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        &ps_cmd,
    ])
    .creation_flags(CREATE_NO_WINDOW);
    let status = cmd
        .status()
        .map_err(|e| format!("Ошибка запроса прав администратора: {e}"))?;
    if !status.success() {
        return Err("Пользователь отменил запрос прав администратора (UAC)".to_string());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn launch_elevated_script(_script_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn is_process_running(image_name: &str) -> bool {
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FI", &format!("IMAGENAME eq {image_name}"), "/NH"])
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(output) = cmd.output() {
        let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
        return stdout.contains(&image_name.to_lowercase());
    }
    false
}

#[cfg(not(target_os = "windows"))]
fn is_process_running(_image_name: &str) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn is_windows_service_running(service_name: &str) -> bool {
    let mut cmd = Command::new("sc");
    cmd.args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(output) = cmd.output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return stdout.contains("RUNNING");
    }
    false
}

#[cfg(not(target_os = "windows"))]
fn is_windows_service_running(_service_name: &str) -> bool {
    false
}

fn find_cores_dir(app_data_dir: &Path) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let next_to_exe = parent.join("cores");
            if next_to_exe.exists() {
                return next_to_exe;
            }
            if let Some(target_dir) = parent.parent() {
                if let Some(src_tauri) = target_dir.parent() {
                    let dev_cores = src_tauri.join("cores");
                    if dev_cores.exists() {
                        return dev_cores;
                    }
                }
            }
        }
    }
    let cwd_cores = PathBuf::from("cores");
    if cwd_cores.exists() {
        return cwd_cores;
    }
    let cwd_tauri_cores = PathBuf::from("src-tauri").join("cores");
    if cwd_tauri_cores.exists() {
        return cwd_tauri_cores;
    }
    app_data_dir.join("cores")
}
