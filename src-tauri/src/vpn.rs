use crate::subscription::{ProtocolType, ServerProfile};
use crate::{guard, netstats, proc, singbox_config};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const AWG_TUNNEL_NAME: &str = "clonet-awg";
const AWG_SOCKS_PORT: u16 = 47895;
const SERVICE_ADDR: &str = "127.0.0.1:47892";
const SERVICE_LOST: &str = "Потеряна связь с фоновой службой Clonet One";

/// Сколько проверок подряд служба может молчать, прежде чем считать туннель упавшим.
const MISSES_BEFORE_LOST: u32 = 3;

// ───────── протокол службы ─────────

#[derive(Debug, Serialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest<'a> {
    Ping,
    Status,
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
    running: Option<bool>,
    #[serde(default)]
    active_protocol: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn send_service_request(req: &ServiceRequest<'_>, io_timeout: Duration) -> Option<ServiceResponse> {
    let addr: SocketAddr = SERVICE_ADDR.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut payload = serde_json::to_string(req).ok()?;
    payload.push('\n');
    stream.write_all(payload.as_bytes()).ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    serde_json::from_str(line.trim()).ok()
}

fn service_is_running() -> bool {
    matches!(
        send_service_request(&ServiceRequest::Ping, Duration::from_secs(3)),
        Some(ServiceResponse { ok: true, .. })
    )
}

// ───────── состояние ─────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Время подключения, мс Unix.
    #[serde(default)]
    pub connected_at: Option<i64>,
}

impl Default for VpnStatus {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            active_server_id: None,
            active_server_name: None,
            active_protocol: None,
            message: None,
            connected_at: None,
        }
    }
}

impl VpnStatus {
    fn error(message: impl Into<String>) -> Self {
        Self {
            state: ConnectionState::Error,
            message: Some(message.into()),
            ..Self::default()
        }
    }
}

/// Кто держит туннель.
#[derive(Debug, Clone)]
enum Runner {
    Service,
    /// Запасной режим без службы: скрипт с правами администратора ждёт файл-флаг.
    Elevated { stop_flag: PathBuf, kind: Kind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Singbox,
    AwgKernel,
    AwgRouter,
}

/// Готовые конфиги: собираются ДО отключения текущего туннеля.
enum Plan {
    Vless { cfg: String },
    AwgKernel { conf: String },
    AwgRouter { wireproxy: String, cfg: String },
}

impl Plan {
    fn new(server: &ServerProfile, split: &singbox_config::SplitTunnelConfig) -> Result<Self, String> {
        match server.protocol {
            ProtocolType::Vless
            | ProtocolType::Trojan
            | ProtocolType::Shadowsocks
            | ProtocolType::Vmess
            | ProtocolType::Hysteria2
            | ProtocolType::Tuic => {
                let cfg = singbox_config::uri_to_singbox_tun_json(&server.raw, split)?;
                guard::check_singbox(&cfg)?;
                Ok(Plan::Vless { cfg })
            }
            ProtocolType::Amneziawg => {
                let conf = singbox_config::strip_scripts(&crate::awg::to_conf(&server.raw)?);
                if split.needs_router() {
                    let addr = format!("127.0.0.1:{AWG_SOCKS_PORT}");
                    let exclude_cidrs = singbox_config::extract_awg_endpoint_cidrs(&conf);
                    Ok(Plan::AwgRouter {
                        wireproxy: singbox_config::prepare_awg_wireproxy_conf(&conf, &addr),
                        cfg: singbox_config::socks5_to_singbox_tun_json(
                            "127.0.0.1",
                            AWG_SOCKS_PORT,
                            split,
                            &exclude_cidrs,
                        )?,
                    })
                } else {
                    guard::check_awg(&conf, None)?;
                    Ok(Plan::AwgKernel { conf })
                }
            }
            ProtocolType::Unknown => Err("Неподдерживаемый протокол сервера".to_string()),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Plan::Vless { .. } => Kind::Singbox,
            Plan::AwgKernel { .. } => Kind::AwgKernel,
            Plan::AwgRouter { .. } => Kind::AwgRouter,
        }
    }

    fn note(&self, split: &singbox_config::SplitTunnelConfig) -> String {
        let ru = if split.bypass_ru { " · RU напрямую" } else { "" };
        match self {
            Plan::Vless { .. } if split.has_app_rules() => {
                format!("TUN активен · правил: {}{ru}", split.apps.len())
            }
            Plan::Vless { .. } => format!("TUN-туннель активен{ru}"),
            Plan::AwgKernel { .. } => "Туннель активен · AmneziaWG".to_string(),
            Plan::AwgRouter { .. } if split.has_app_rules() => {
                format!("TUN-роутер AmneziaWG · правил: {}{ru}", split.apps.len())
            }
            Plan::AwgRouter { .. } => format!("TUN-роутер AmneziaWG{ru}"),
        }
    }
}

#[derive(Default)]
pub struct VpnManager {
    /// Подключение и отключение идут строго по очереди (окно, трей, выход).
    op: Mutex<()>,
    runner: Mutex<Option<Runner>>,
    status: Mutex<VpnStatus>,
    misses: Mutex<u32>,
    cores_dir: Mutex<Option<PathBuf>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn session_file(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("active-session.json")
}

impl VpnManager {
    pub fn status(&self) -> VpnStatus {
        lock(&self.status).clone()
    }

    fn set_status(&self, next: VpnStatus) -> VpnStatus {
        *lock(&self.status) = next.clone();
        next
    }

    fn cores(&self, app_data_dir: &Path) -> PathBuf {
        lock(&self.cores_dir)
            .get_or_insert_with(|| find_cores_dir(app_data_dir))
            .clone()
    }

    pub fn connect(
        &self,
        app_data_dir: &Path,
        server: ServerProfile,
        split_tunnel: &singbox_config::SplitTunnelConfig,
    ) -> Result<VpnStatus, String> {
        let _op = lock(&self.op);
        // Сначала разбираем ключ: из-за опечатки в новом сервере рабочее
        // подключение рваться не должно.
        let plan = Plan::new(&server, split_tunnel)?;
        self.disconnect_locked(app_data_dir)?;

        if let Some(foreign) = netstats::active_foreign_vpn_adapter() {
            let msg = format!(
                "Активен другой VPN ({foreign}). Сначала отключите его, чтобы не сломать сеть."
            );
            self.set_status(VpnStatus::error(msg.clone()));
            return Err(msg);
        }

        let cores = self.cores(app_data_dir);
        if split_tunnel.bypass_ru {
            for rs in guard::ALLOWED_RULE_SET_FILES {
                if !cores.join(rs).exists() {
                    let msg = format!(
                        "Не найдена база RU-правил {rs} (положите её в {})",
                        cores.display()
                    );
                    self.set_status(VpnStatus::error(msg.clone()));
                    return Err(msg);
                }
            }
        }
        let result = if service_is_running() {
            Self::start_in_service(&plan).map(|_| Runner::Service)
        } else {
            Self::start_elevated(app_data_dir, &cores, &plan)
        };

        match result {
            Ok(runner) => {
                *lock(&self.runner) = Some(runner);
                *lock(&self.misses) = 0;
                let next = VpnStatus {
                    state: ConnectionState::Connected,
                    active_server_id: Some(server.id),
                    active_server_name: Some(server.name),
                    active_protocol: Some(server.protocol),
                    message: Some(plan.note(split_tunnel)),
                    connected_at: Some(chrono::Utc::now().timestamp_millis()),
                };
                if let Ok(json) = serde_json::to_string(&next) {
                    let _ = fs::create_dir_all(app_data_dir);
                    let _ = fs::write(session_file(app_data_dir), json);
                }
                Ok(self.set_status(next))
            }
            Err(msg) => {
                self.set_status(VpnStatus::error(msg.clone()));
                Err(msg)
            }
        }
    }

    pub fn disconnect(&self, app_data_dir: &Path) -> Result<VpnStatus, String> {
        let _op = lock(&self.op);
        self.disconnect_locked(app_data_dir)
    }

    /// При неудаче статус остаётся прежним: нельзя писать «Отключено», пока туннель жив.
    fn disconnect_locked(&self, app_data_dir: &Path) -> Result<VpnStatus, String> {
        let runner = lock(&self.runner).clone();
        let cores = self.cores(app_data_dir);
        match &runner {
            None => {}
            Some(Runner::Service) => {
                let ask =
                    || send_service_request(&ServiceRequest::Disconnect, Duration::from_secs(40));
                let mut answer = ask();
                // Служба могла упасть: Windows поднимает её за несколько секунд.
                for _ in 0..5 {
                    if answer.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    answer = ask();
                }
                match answer {
                    Some(resp) if resp.ok => {}
                    Some(resp) => {
                        return Err(resp
                            .error
                            .unwrap_or_else(|| "Служба не смогла отключить VPN".to_string()))
                    }
                    None => {
                        let alive = [Kind::Singbox, Kind::AwgKernel, Kind::AwgRouter]
                            .iter()
                            .any(|k| tunnel_alive(&cores, *k));
                        if alive {
                            return Err(format!("{SERVICE_LOST}: VPN ещё включён"));
                        }
                    }
                }
            }
            Some(Runner::Elevated { stop_flag, kind }) => {
                fs::write(stop_flag, "stop")
                    .map_err(|e| format!("Не удалось остановить туннель: {e}"))?;
                let mut stopped = false;
                for _ in 0..40 {
                    if !tunnel_alive(&cores, *kind) {
                        stopped = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                if !stopped {
                    return Err("Туннель не остановился — попробуйте ещё раз".to_string());
                }
            }
        }
        *lock(&self.runner) = None;
        let _ = fs::remove_file(session_file(app_data_dir));
        Ok(self.set_status(VpnStatus::default()))
    }

    /// Приложение могло перезапуститься при живом туннеле — подхватываем его,
    /// иначе окно показывало бы «Отключено» при включённом VPN.
    pub fn restore(&self, app_data_dir: &Path) {
        let _op = lock(&self.op);
        let resp = send_service_request(&ServiceRequest::Status, Duration::from_secs(5));
        if let Some(resp) = resp.filter(|r| r.ok) {
            if resp.running == Some(true) {
                let saved = fs::read_to_string(session_file(app_data_dir))
                    .ok()
                    .and_then(|t| serde_json::from_str::<VpnStatus>(&t).ok())
                    .filter(|s| s.state == ConnectionState::Connected);
                *lock(&self.runner) = Some(Runner::Service);
                self.set_status(saved.unwrap_or_else(|| VpnStatus {
                    state: ConnectionState::Connected,
                    active_protocol: match resp.active_protocol.as_deref() {
                        Some("vless") => Some(ProtocolType::Vless),
                        Some(_) => Some(ProtocolType::Amneziawg),
                        None => None,
                    },
                    ..VpnStatus::default()
                }));
                return;
            }
        } else {
            // Без службы: гасим скрипты, оставшиеся от прошлого аварийного выхода.
            for kind in [Kind::Singbox, Kind::AwgKernel, Kind::AwgRouter] {
                if tunnel_alive(&self.cores(app_data_dir), kind) {
                    let _ = fs::write(app_data_dir.join(stop_flag_name(kind)), "stop");
                }
            }
        }
        let _ = fs::remove_file(session_file(app_data_dir));
    }

    /// Вызывается раз в несколько секунд. `Some` — туннель упал сам.
    pub fn check_alive(&self, app_data_dir: &Path) -> Option<VpnStatus> {
        let _op = self.op.try_lock().ok()?;
        if self.status().state != ConnectionState::Connected {
            return None;
        }
        let runner = lock(&self.runner).clone()?;
        let mut misses = lock(&self.misses);
        let lost = match runner {
            Runner::Service => {
                match send_service_request(&ServiceRequest::Status, Duration::from_secs(3)) {
                    Some(resp) if resp.ok => {
                        *misses = 0;
                        resp.running == Some(false)
                    }
                    _ => {
                        *misses += 1;
                        *misses >= MISSES_BEFORE_LOST
                    }
                }
            }
            Runner::Elevated { kind, .. } => {
                if tunnel_alive(&self.cores(app_data_dir), kind) {
                    *misses = 0;
                } else {
                    *misses += 1;
                }
                *misses >= 2
            }
        };
        if !lost {
            return None;
        }
        *misses = 0;
        *lock(&self.runner) = None;
        let _ = fs::remove_file(session_file(app_data_dir));
        Some(self.set_status(VpnStatus::error(
            "VPN-соединение оборвалось — трафик идёт напрямую",
        )))
    }

    // ───────── запуск через службу ─────────

    fn start_in_service(plan: &Plan) -> Result<(), String> {
        let req = match plan {
            Plan::Vless { cfg } => ServiceRequest::ConnectVless { config_json: cfg },
            Plan::AwgKernel { conf } => ServiceRequest::ConnectAwg { conf_text: conf },
            Plan::AwgRouter { wireproxy, cfg } => ServiceRequest::ConnectAwgRouter {
                wireproxy_conf: wireproxy,
                singbox_config_json: cfg,
            },
        };
        match send_service_request(&req, Duration::from_secs(45)) {
            Some(resp) if resp.ok => Ok(()),
            Some(resp) => Err(resp
                .error
                .unwrap_or_else(|| "Служба не смогла запустить туннель".to_string())),
            None => {
                // Не дождались ответа — не оставляем туннель, о котором окно не знает.
                let _ = send_service_request(&ServiceRequest::Disconnect, Duration::from_secs(20));
                Err(SERVICE_LOST.to_string())
            }
        }
    }

    // ───────── запасной запуск с UAC ─────────

    fn start_elevated(dir: &Path, cores: &Path, plan: &Plan) -> Result<Runner, String> {
        let kind = plan.kind();
        let needed: &[&str] = match kind {
            Kind::Singbox => &["sing-box.exe"],
            Kind::AwgKernel => &["amneziawg.exe"],
            Kind::AwgRouter => &["awg-wireproxy.exe", "sing-box.exe"],
        };
        for core in needed {
            if !cores.join(core).exists() {
                return Err(format!(
                    "Не найдено ядро {core} (положите его в {})",
                    cores.display()
                ));
            }
        }
        fs::create_dir_all(dir).map_err(|e| format!("Не удалось создать папку данных: {e}"))?;

        let write = |name: &str, text: &str| -> Result<PathBuf, String> {
            let path = dir.join(name);
            fs::write(&path, text).map_err(|e| format!("Не удалось записать {name}: {e}"))?;
            Ok(path)
        };
        let stop_flag = dir.join(stop_flag_name(kind));
        let _ = fs::remove_file(&stop_flag);
        let singbox = ps_escape(&cores.join("sing-box.exe"));
        let cores_dir = ps_escape(cores);
        let stop = ps_escape(&stop_flag);

        let (script, err_log, out_log, core_name) = match plan {
            Plan::Vless { cfg } => {
                let cfg = write("singbox-config.json", cfg)?;
                let out = write("singbox-out.log", "")?;
                let err = write("singbox-err.log", "")?;
                let body = format!(
                    r#"$ErrorActionPreference = 'SilentlyContinue'
$sb = Start-Process -FilePath '{singbox}' -ArgumentList 'run --disable-color -c "{cfg}"' -WorkingDirectory '{cores_dir}' -WindowStyle Hidden -RedirectStandardOutput '{out}' -RedirectStandardError '{err}' -PassThru
while ($sb -and -not $sb.HasExited -and -not (Test-Path -LiteralPath '{stop}')) {{ Start-Sleep -Milliseconds 250 }}
if ($sb -and -not $sb.HasExited) {{ Stop-Process -Id $sb.Id -Force }}
ipconfig /flushdns | Out-Null
Remove-Item -LiteralPath '{stop}','{cfg}' -Force
"#,
                    cfg = ps_escape(&cfg),
                    out = ps_escape(&out),
                    err = ps_escape(&err),
                );
                (body, err, out, "sing-box")
            }
            Plan::AwgRouter { wireproxy, cfg } => {
                let wp_cfg = write("awg-wireproxy.conf", wireproxy)?;
                let wp_out = write("awg-wireproxy.log", "")?;
                // Start-Process не умеет писать оба потока в один файл.
                let wp_err = write("awg-wireproxy-err.log", "")?;
                let cfg = write("singbox-awg-config.json", cfg)?;
                let out = write("singbox-awg-out.log", "")?;
                let err = write("singbox-awg-err.log", "")?;
                let body = format!(
                    r#"$ErrorActionPreference = 'SilentlyContinue'
$wp = Start-Process -FilePath '{wp}' -ArgumentList '-c "{wp_cfg}"' -WindowStyle Hidden -RedirectStandardOutput '{wp_out}' -RedirectStandardError '{wp_err}' -PassThru
Start-Sleep -Milliseconds 700
$sb = Start-Process -FilePath '{singbox}' -ArgumentList 'run --disable-color -c "{cfg}"' -WorkingDirectory '{cores_dir}' -WindowStyle Hidden -RedirectStandardOutput '{out}' -RedirectStandardError '{err}' -PassThru
while ($sb -and -not $sb.HasExited -and $wp -and -not $wp.HasExited -and -not (Test-Path -LiteralPath '{stop}')) {{ Start-Sleep -Milliseconds 250 }}
if ($sb -and -not $sb.HasExited) {{ Stop-Process -Id $sb.Id -Force }}
if ($wp -and -not $wp.HasExited) {{ Stop-Process -Id $wp.Id -Force }}
ipconfig /flushdns | Out-Null
Remove-Item -LiteralPath '{stop}','{cfg}','{wp_cfg}' -Force
"#,
                    wp = ps_escape(&cores.join("awg-wireproxy.exe")),
                    wp_cfg = ps_escape(&wp_cfg),
                    wp_out = ps_escape(&wp_out),
                    wp_err = ps_escape(&wp_err),
                    cfg = ps_escape(&cfg),
                    out = ps_escape(&out),
                    err = ps_escape(&err),
                );
                (body, err, wp_err, "AmneziaWG")
            }
            Plan::AwgKernel { conf } => {
                let cfg = write(&format!("{AWG_TUNNEL_NAME}.conf"), conf)?;
                let err = write("awg-err.log", "")?;
                let body = format!(
                    r#"$ErrorActionPreference = 'SilentlyContinue'
$install = Start-Process -FilePath '{exe}' -ArgumentList '/installtunnelservice "{cfg}"' -WindowStyle Hidden -PassThru -Wait
if (-not $install -or $install.ExitCode -ne 0) {{
    "installtunnelservice exit code: $($install.ExitCode)" | Out-File -LiteralPath '{err}' -Encoding utf8
    exit 1
}}
while (-not (Test-Path -LiteralPath '{stop}')) {{ Start-Sleep -Milliseconds 250 }}
Start-Process -FilePath '{exe}' -ArgumentList '/uninstalltunnelservice {AWG_TUNNEL_NAME}' -WindowStyle Hidden -Wait
Remove-Item -LiteralPath '{stop}','{cfg}' -Force
"#,
                    exe = ps_escape(&cores.join("amneziawg.exe")),
                    cfg = ps_escape(&cfg),
                    err = ps_escape(&err),
                );
                (body, err, PathBuf::new(), "AmneziaWG")
            }
        };

        // BOM обязателен: иначе Windows PowerShell читает русские буквы в путях
        // (C:\Users\Иван) в другой кодировке и не находит файлы.
        let script_path = write("run-tunnel.ps1", &format!("\u{feff}{script}"))?;
        launch_elevated_script(&script_path)?;

        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(250));
            let up = match kind {
                Kind::AwgKernel => tunnel_alive(cores, kind),
                _ => tunnel_alive(cores, kind) && netstats::read_vpn_traffic().adapter_found,
            };
            if up {
                return Ok(Runner::Elevated { stop_flag, kind });
            }
            if kind == Kind::AwgKernel
                && fs::read_to_string(&err_log).is_ok_and(|t| t.trim().len() > 3)
            {
                break;
            }
        }
        // Скрипт может стартовать позже нас — пусть сразу остановится.
        let _ = fs::write(&stop_flag, "stop");
        Err(read_tail_error(
            core_name,
            &err_log,
            &out_log,
            "Запуск отменён или ядро не стартовало",
        ))
    }
}

fn stop_flag_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Singbox => "stop.flag",
        Kind::AwgKernel => "stop-awg.flag",
        Kind::AwgRouter => "stop-awg-router.flag",
    }
}

fn tunnel_alive(cores: &Path, kind: Kind) -> bool {
    match kind {
        Kind::Singbox => proc::is_running(&cores.join("sing-box.exe")),
        Kind::AwgRouter => {
            proc::is_running(&cores.join("sing-box.exe"))
                && proc::is_running(&cores.join("awg-wireproxy.exe"))
        }
        Kind::AwgKernel => {
            is_windows_service_running(&format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}"))
        }
    }
}

fn read_tail_error(core: &str, err_log: &Path, out_log: &Path, fallback: &str) -> String {
    let details = format!(
        "{}\n{}",
        fs::read_to_string(err_log).unwrap_or_default(),
        fs::read_to_string(out_log).unwrap_or_default()
    );
    let lines: Vec<&str> = details
        .lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}'))
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return fallback.to_string();
    }
    let tail = lines[lines.len().saturating_sub(4)..].join(" | ");
    format!("{core}: {tail}")
}

fn ps_escape(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "''")
}

#[cfg(target_os = "windows")]
fn launch_elevated_script(script_path: &Path) -> Result<(), String> {
    let ps_cmd = format!(
        "$ErrorActionPreference='Stop'; Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{}\"'",
        ps_escape(script_path)
    );
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &ps_cmd,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Ошибка запроса прав администратора: {e}"))?;
    if !status.success() {
        return Err("Запрос прав администратора отклонён".to_string());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn launch_elevated_script(_script_path: &Path) -> Result<(), String> {
    let _ = Command::new("true");
    Err("Подключение доступно только в Windows".to_string())
}

#[cfg(target_os = "windows")]
fn is_windows_service_running(service_name: &str) -> bool {
    Command::new("sc")
        .args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("RUNNING"))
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
            // Режим разработки: src-tauri/target/<профиль>/clonet-vpn.exe → src-tauri/cores.
            if let Some(src_tauri) = parent.parent().and_then(Path::parent) {
                let dev_cores = src_tauri.join("cores");
                if dev_cores.exists() {
                    return dev_cores;
                }
            }
        }
    }
    app_data_dir.join("cores")
}
