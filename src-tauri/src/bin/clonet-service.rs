#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const SERVICE_NAME: &str = "ClonetVpnService";
const SERVICE_ADDR: &str = "127.0.0.1:47892";
const AWG_TUNNEL_NAME: &str = "clonet-awg";

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest {
    Ping,
    Status,
    ConnectVless { config_json: String },
    ConnectAwg { conf_text: String },
    Disconnect,
}

#[derive(Debug, Serialize)]
struct ServiceResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl ServiceResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            running: None,
            active_protocol: None,
            message: None,
            error: None,
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            running: None,
            active_protocol: None,
            message: None,
            error: Some(msg.into()),
        }
    }
}

struct DaemonState {
    singbox_child: Option<Child>,
    active_protocol: Option<String>,
    cores_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl DaemonState {
    fn new() -> Self {
        let cores_dir = detect_cores_dir();
        let runtime_dir = detect_runtime_dir();
        let _ = fs::create_dir_all(&runtime_dir);
        Self {
            singbox_child: None,
            active_protocol: None,
            cores_dir,
            runtime_dir,
        }
    }

    fn refresh_status(&mut self) -> (bool, Option<String>) {
        match self.active_protocol.as_deref() {
            Some("vless") => {
                let alive = if let Some(child) = self.singbox_child.as_mut() {
                    matches!(child.try_wait(), Ok(None))
                } else {
                    false
                };
                if !alive {
                    self.singbox_child = None;
                    self.active_protocol = None;
                    (false, None)
                } else {
                    (true, Some("vless".to_string()))
                }
            }
            Some("amneziawg") => {
                if is_windows_service_running(&format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}")) {
                    (true, Some("amneziawg".to_string()))
                } else {
                    self.active_protocol = None;
                    (false, None)
                }
            }
            _ => (false, None),
        }
    }

    fn disconnect(&mut self) {
        if let Some(mut child) = self.singbox_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Clean up any stray sing-box or AWG tunnel service
        #[cfg(target_os = "windows")]
        {
            if is_process_running("sing-box.exe") {
                let mut cmd = Command::new("taskkill");
                cmd.args(["/F", "/IM", "sing-box.exe"])
                    .creation_flags(CREATE_NO_WINDOW);
                let _ = cmd.status();
            }
            let svc_name = format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}");
            if is_windows_service_exists(&svc_name) {
                let awg = self.cores_dir.join("amneziawg.exe");
                if awg.exists() {
                    let mut cmd = Command::new(&awg);
                    cmd.args(["/uninstalltunnelservice", AWG_TUNNEL_NAME])
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = cmd.status();
                } else {
                    let mut cmd = Command::new("sc");
                    cmd.args(["stop", &svc_name])
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = cmd.status();
                    let mut del = Command::new("sc");
                    del.args(["delete", &svc_name])
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = del.status();
                }
            }
        }
        self.active_protocol = None;
    }

    fn connect_vless(&mut self, config_json: &str) -> ServiceResponse {
        self.disconnect();

        let singbox = self.cores_dir.join("sing-box.exe");
        if !singbox.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро sing-box.exe в {}",
                self.cores_dir.display()
            ));
        }
        if let Err(e) = fs::create_dir_all(&self.runtime_dir) {
            return ServiceResponse::err(format!("Не удалось создать рабочую папку сервиса: {e}"));
        }

        let cfg_path = self.runtime_dir.join("singbox-config.json");
        let out_log = self.runtime_dir.join("singbox-out.log");
        let err_log = self.runtime_dir.join("singbox-err.log");

        if let Err(e) = fs::write(&cfg_path, config_json) {
            return ServiceResponse::err(format!("Не удалось записать singbox-config.json: {e}"));
        }

        let out_file = File::create(&out_log).ok();
        let err_file = File::create(&err_log).ok();

        let mut cmd = Command::new(&singbox);
        cmd.args(["run", "-c"])
            .arg(&cfg_path)
            .current_dir(&self.cores_dir);
        #[cfg(target_os = "windows")]
        cmd.creation_flags(CREATE_NO_WINDOW);

        if let Some(f) = out_file {
            cmd.stdout(Stdio::from(f));
        } else {
            cmd.stdout(Stdio::null());
        }
        if let Some(f) = err_file {
            cmd.stderr(Stdio::from(f));
        } else {
            cmd.stderr(Stdio::null());
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return ServiceResponse::err(format!("Не удалось запустить sing-box.exe: {e}")),
        };

        std::thread::sleep(Duration::from_millis(650));
        match child.try_wait() {
            Ok(None) => {
                self.singbox_child = Some(child);
                self.active_protocol = Some("vless".to_string());
                let mut resp = ServiceResponse::ok();
                resp.running = Some(true);
                resp.active_protocol = Some("vless".to_string());
                resp.message = Some("TUN-туннель активен · VLESS".to_string());
                resp
            }
            Ok(Some(_)) => {
                let msg = read_tail_error(
                    &err_log,
                    &out_log,
                    "sing-box.exe завершился сразу после запуска",
                );
                ServiceResponse::err(msg)
            }
            Err(e) => ServiceResponse::err(format!("Ошибка проверки sing-box.exe: {e}")),
        }
    }

    fn connect_awg(&mut self, conf_text: &str) -> ServiceResponse {
        self.disconnect();

        let awg = self.cores_dir.join("amneziawg.exe");
        if !awg.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро amneziawg.exe в {}",
                self.cores_dir.display()
            ));
        }
        if let Err(e) = fs::create_dir_all(&self.runtime_dir) {
            return ServiceResponse::err(format!("Не удалось создать рабочую папку сервиса: {e}"));
        }

        let cfg_path = self.runtime_dir.join(format!("{AWG_TUNNEL_NAME}.conf"));
        if let Err(e) = fs::write(&cfg_path, conf_text) {
            return ServiceResponse::err(format!("Не удалось записать конфиг AmneziaWG: {e}"));
        }

        let mut cmd = Command::new(&awg);
        cmd.args(["/installtunnelservice"])
            .arg(&cfg_path)
            .current_dir(&self.cores_dir);
        #[cfg(target_os = "windows")]
        cmd.creation_flags(CREATE_NO_WINDOW);

        match cmd.output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let code = out.status.code().unwrap_or(-1);
                if err.is_empty() {
                    return ServiceResponse::err(format!(
                        "AmneziaWG: installtunnelservice exit code: {code}"
                    ));
                }
                return ServiceResponse::err(format!("AmneziaWG: {err}"));
            }
            Err(e) => {
                return ServiceResponse::err(format!("Не удалось запустить amneziawg.exe: {e}"));
            }
        }

        let service_name = format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}");
        for _ in 0..28 {
            std::thread::sleep(Duration::from_millis(250));
            if is_windows_service_running(&service_name) {
                self.active_protocol = Some("amneziawg".to_string());
                let mut resp = ServiceResponse::ok();
                resp.running = Some(true);
                resp.active_protocol = Some("amneziawg".to_string());
                resp.message = Some("Туннель активен · AmneziaWG".to_string());
                return resp;
            }
        }

        ServiceResponse::err("Служба туннеля AmneziaWG не перешла в состояние RUNNING")
    }
}

fn detect_cores_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.join("sing-box.exe").exists() || parent.join("amneziawg.exe").exists() {
                return parent.to_path_buf();
            }
            let nested = parent.join("cores");
            if nested.exists() {
                return nested;
            }
            return parent.to_path_buf();
        }
    }
    PathBuf::from(".")
}

fn detect_runtime_dir() -> PathBuf {
    if let Ok(program_data) = std::env::var("PROGRAMDATA") {
        PathBuf::from(program_data).join("ClonetVpn")
    } else {
        std::env::temp_dir().join("ClonetVpn")
    }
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

#[cfg(target_os = "windows")]
fn is_windows_service_exists(service_name: &str) -> bool {
    let mut cmd = Command::new("sc");
    cmd.args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(output) = cmd.output() {
        return output.status.success();
    }
    false
}

fn handle_client(stream: TcpStream, state: &Arc<Mutex<DaemonState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<ServiceRequest>(line.trim()) {
        Ok(ServiceRequest::Ping) => {
            let mut st = state.lock().unwrap();
            let (running, proto) = st.refresh_status();
            let mut resp = ServiceResponse::ok();
            resp.running = Some(running);
            resp.active_protocol = proto;
            resp.message = Some("pong".to_string());
            resp
        }
        Ok(ServiceRequest::Status) => {
            let mut st = state.lock().unwrap();
            let (running, proto) = st.refresh_status();
            let mut resp = ServiceResponse::ok();
            resp.running = Some(running);
            resp.active_protocol = proto;
            resp
        }
        Ok(ServiceRequest::ConnectVless { config_json }) => {
            let mut st = state.lock().unwrap();
            st.connect_vless(&config_json)
        }
        Ok(ServiceRequest::ConnectAwg { conf_text }) => {
            let mut st = state.lock().unwrap();
            st.connect_awg(&conf_text)
        }
        Ok(ServiceRequest::Disconnect) => {
            let mut st = state.lock().unwrap();
            st.disconnect();
            let mut resp = ServiceResponse::ok();
            resp.running = Some(false);
            resp
        }
        Err(e) => ServiceResponse::err(format!("Некорректный запрос к сервису: {e}")),
    };

    let mut writer = stream;
    if let Ok(json) = serde_json::to_string(&response) {
        let _ = writer.write_all(json.as_bytes());
        let _ = writer.write_all(b"\n");
        let _ = writer.flush();
    }
}

fn run_server(shutdown: Arc<AtomicBool>) {
    let listener = match TcpListener::bind(SERVICE_ADDR) {
        Ok(l) => l,
        Err(_) => return,
    };
    let _ = listener.set_nonblocking(true);

    let state = Arc::new(Mutex::new(DaemonState::new()));

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let st = Arc::clone(&state);
                std::thread::spawn(move || handle_client(stream, &st));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(120));
            }
        }
    }

    state.lock().unwrap().disconnect();
}

#[cfg(target_os = "windows")]
mod win_svc {
    use super::*;
    use std::ffi::OsString;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    define_windows_service!(ffi_service_main, my_service_main);

    pub fn start_dispatcher() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn my_service_main(_arguments: Vec<OsString>) {
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_signal = Arc::clone(&shutdown);

        let status_handle = match service_control_handler::register(SERVICE_NAME, move |control| {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    shutdown_signal.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        }) {
            Ok(h) => h,
            Err(_) => return,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        run_server(shutdown);

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console") {
        let shutdown = Arc::new(AtomicBool::new(false));
        run_server(shutdown);
        return;
    }

    #[cfg(target_os = "windows")]
    {
        if win_svc::start_dispatcher().is_err() {
            // Fallback for direct launch
            let shutdown = Arc::new(AtomicBool::new(false));
            run_server(shutdown);
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        run_server(shutdown);
    }
}
