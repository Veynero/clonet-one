#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[path = "../guard.rs"]
mod guard;
#[path = "../netstats.rs"]
mod netstats;
#[path = "../proc.rs"]
mod proc;

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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
/// Запрос длиннее этого — точно не от Clonet One.
const MAX_REQUEST: u64 = 4 * 1024 * 1024;
const AWG_SOCKS_ADDR: &str = "127.0.0.1:47895";

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest {
    Ping,
    Status,
    ConnectVless {
        config_json: String,
    },
    ConnectAwg {
        conf_text: String,
    },
    ConnectAwgRouter {
        wireproxy_conf: String,
        singbox_config_json: String,
    },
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
    awg_proxy_child: Option<Child>,
    active_protocol: Option<String>,
    cores_dir: PathBuf,
    /// Журналы: читает приложение обычного пользователя.
    runtime_dir: PathBuf,
    /// Конфиги с ключами: доступ только у SYSTEM и администраторов.
    config_dir: PathBuf,
}

impl DaemonState {
    fn new() -> Self {
        let cores_dir = detect_cores_dir();
        let runtime_dir = detect_runtime_dir();
        let config_dir = runtime_dir.join("private");
        // Папку с ключами создаём заново: её мог заранее подложить обычный пользователь.
        let _ = fs::create_dir_all(&runtime_dir);
        let _ = fs::remove_dir_all(&config_dir);
        protect_logs(&runtime_dir);
        let _ = fs::create_dir_all(&config_dir);
        let _ = protect_configs(&config_dir);
        // Старые версии хранили конфиги с ключами в общедоступной папке.
        for name in [
            "singbox-config.json",
            "singbox-awg-config.json",
            "awg-wireproxy.conf",
            "clonet-awg.conf",
        ] {
            let _ = fs::remove_file(runtime_dir.join(name));
        }
        let mut state = Self {
            singbox_child: None,
            awg_proxy_child: None,
            active_protocol: None,
            cores_dir,
            runtime_dir,
            config_dir,
        };
        // Хвосты после аварийного завершения или перезагрузки: туннель, о котором
        // приложение уже ничего не знает.
        state.disconnect();
        state
    }

    fn prepare_dirs(&self) -> Result<(), String> {
        fs::create_dir_all(&self.config_dir)
            .map_err(|e| format!("Не удалось создать рабочую папку сервиса: {e}"))?;
        protect_configs(&self.config_dir)
    }

    /// Ждёт, пока sing-box поднимет адаптер. Раньше успехом считались любые 650 мс жизни.
    fn wait_singbox(child: &mut Child, err_log: &Path, out_log: &Path) -> Result<(), String> {
        for step in 0..50 {
            std::thread::sleep(Duration::from_millis(150));
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(read_tail_error(
                        "sing-box",
                        err_log,
                        out_log,
                        "sing-box.exe завершился сразу после запуска",
                    ))
                }
                Err(e) => return Err(format!("Ошибка проверки sing-box.exe: {e}")),
            }
            if step >= 3 && netstats::read_vpn_traffic().adapter_found {
                return Ok(());
            }
        }
        proc::stop_child_gracefully(child, Duration::from_secs(3));
        Err(read_tail_error(
            "sing-box",
            err_log,
            out_log,
            "sing-box.exe не смог поднять сетевой адаптер",
        ))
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
            Some("amneziawg_router") => {
                let sb_alive = if let Some(child) = self.singbox_child.as_mut() {
                    matches!(child.try_wait(), Ok(None))
                } else {
                    false
                };
                let wp_alive = if let Some(child) = self.awg_proxy_child.as_mut() {
                    matches!(child.try_wait(), Ok(None))
                } else {
                    false
                };
                if !sb_alive || !wp_alive {
                    self.disconnect();
                    (false, None)
                } else {
                    (true, Some("amneziawg".to_string()))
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
        let had_session = self.active_protocol.is_some()
            || self.singbox_child.is_some()
            || self.awg_proxy_child.is_some()
            || netstats::read_vpn_traffic().adapter_found;
        if let Some(mut child) = self.singbox_child.take() {
            proc::stop_child_gracefully(&mut child, Duration::from_secs(3));
        }
        if let Some(mut child) = self.awg_proxy_child.take() {
            proc::stop_child_gracefully(&mut child, Duration::from_millis(1500));
        }
        // Только ядра из нашей папки: sing-box других VPN-клиентов не трогаем.
        proc::kill_all(&self.cores_dir.join("sing-box.exe"));
        proc::kill_all(&self.cores_dir.join("awg-wireproxy.exe"));
        #[cfg(target_os = "windows")]
        {
            let svc_name = format!("AmneziaWGTunnel${AWG_TUNNEL_NAME}");
            if is_windows_service_exists(&svc_name) {
                let awg = self.cores_dir.join("amneziawg.exe");
                if awg.exists() {
                    let mut cmd = Command::new(&awg);
                    cmd.args(["/uninstalltunnelservice", AWG_TUNNEL_NAME])
                        .stdin(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = cmd.status();
                }
                if !wait_service_gone(&svc_name, 30) {
                    for action in ["stop", "delete"] {
                        let mut cmd = Command::new("sc");
                        cmd.args([action, &svc_name])
                            .stdin(Stdio::null())
                            .creation_flags(CREATE_NO_WINDOW);
                        let _ = cmd.status();
                    }
                    wait_service_gone(&svc_name, 30);
                }
            }
        }
        if had_session {
            for _ in 0..15 {
                if !netstats::read_vpn_traffic().adapter_found {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            flush_dns_cache();
        }
        for name in ["singbox-config.json", "singbox-awg-config.json", "awg-wireproxy.conf"] {
            let _ = fs::remove_file(self.config_dir.join(name));
        }
        let _ = fs::remove_file(self.config_dir.join(format!("{AWG_TUNNEL_NAME}.conf")));
        self.active_protocol = None;
    }

    fn connect_vless(&mut self, config_json: &str) -> ServiceResponse {
        if let Err(e) = guard::check_singbox(config_json) {
            return ServiceResponse::err(e);
        }
        self.disconnect();

        let singbox = self.cores_dir.join("sing-box.exe");
        if !singbox.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро sing-box.exe в {}",
                self.cores_dir.display()
            ));
        }
        if let Err(e) = self.prepare_dirs() {
            return ServiceResponse::err(e);
        }

        let cfg_path = self.config_dir.join("singbox-config.json");
        let out_log = self.runtime_dir.join("singbox-out.log");
        let err_log = self.runtime_dir.join("singbox-err.log");

        if let Err(e) = fs::write(&cfg_path, config_json) {
            return ServiceResponse::err(format!("Не удалось записать singbox-config.json: {e}"));
        }

        let out_file = File::create(&out_log).ok();
        let err_file = File::create(&err_log).ok();

        let mut cmd = Command::new(&singbox);
        cmd.args(["run", "--disable-color", "-c"])
            .arg(&cfg_path)
            .current_dir(&self.cores_dir)
            .stdin(Stdio::null());
        #[cfg(target_os = "windows")]
        cmd.creation_flags(proc::CREATE_NO_WINDOW_GROUP);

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

        if let Err(msg) = Self::wait_singbox(&mut child, &err_log, &out_log) {
            self.disconnect();
            return ServiceResponse::err(msg);
        }
        self.singbox_child = Some(child);
        self.active_protocol = Some("vless".to_string());
        let mut resp = ServiceResponse::ok();
        resp.running = Some(true);
        resp.active_protocol = Some("vless".to_string());
        resp.message = Some("TUN-туннель активен · VLESS".to_string());
        resp
    }

    fn connect_awg(&mut self, conf_text: &str) -> ServiceResponse {
        if let Err(e) = guard::check_awg(conf_text, None) {
            return ServiceResponse::err(e);
        }
        self.disconnect();

        let awg = self.cores_dir.join("amneziawg.exe");
        if !awg.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро amneziawg.exe в {}",
                self.cores_dir.display()
            ));
        }
        if let Err(e) = self.prepare_dirs() {
            return ServiceResponse::err(e);
        }

        let cfg_path = self.config_dir.join(format!("{AWG_TUNNEL_NAME}.conf"));
        if let Err(e) = fs::write(&cfg_path, conf_text) {
            return ServiceResponse::err(format!("Не удалось записать конфиг AmneziaWG: {e}"));
        }

        let mut cmd = Command::new(&awg);
        cmd.args(["/installtunnelservice"])
            .arg(&cfg_path)
            .current_dir(&self.cores_dir)
            .stdin(Stdio::null());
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

        // Не оставляем наполовину установленный туннель: он поднялся бы сам после перезагрузки.
        self.disconnect();
        ServiceResponse::err("Служба туннеля AmneziaWG не перешла в состояние RUNNING")
    }

    fn connect_awg_router(
        &mut self,
        wireproxy_conf: &str,
        singbox_config_json: &str,
    ) -> ServiceResponse {
        if let Err(e) = guard::check_awg(wireproxy_conf, Some(AWG_SOCKS_ADDR))
            .and_then(|_| guard::check_singbox(singbox_config_json))
        {
            return ServiceResponse::err(e);
        }
        self.disconnect();

        let wireproxy = self.cores_dir.join("awg-wireproxy.exe");
        if !wireproxy.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро awg-wireproxy.exe в {}",
                self.cores_dir.display()
            ));
        }
        let singbox = self.cores_dir.join("sing-box.exe");
        if !singbox.exists() {
            return ServiceResponse::err(format!(
                "Не найдено ядро sing-box.exe в {}",
                self.cores_dir.display()
            ));
        }
        if let Err(e) = self.prepare_dirs() {
            return ServiceResponse::err(e);
        }

        let wp_cfg_path = self.config_dir.join("awg-wireproxy.conf");
        let wp_log_path = self.runtime_dir.join("awg-wireproxy.log");
        let sb_cfg_path = self.config_dir.join("singbox-awg-config.json");
        let sb_out_log = self.runtime_dir.join("singbox-awg-out.log");
        let sb_err_log = self.runtime_dir.join("singbox-awg-err.log");

        if let Err(e) = fs::write(&wp_cfg_path, wireproxy_conf) {
            return ServiceResponse::err(format!(
                "Не удалось записать awg-wireproxy.conf: {e}"
            ));
        }
        if let Err(e) = fs::write(&sb_cfg_path, singbox_config_json) {
            return ServiceResponse::err(format!(
                "Не удалось записать singbox-config.json: {e}"
            ));
        }

        let wp_out = File::create(&wp_log_path).ok();
        let wp_err = wp_out.as_ref().and_then(|f| f.try_clone().ok());

        let mut wp_cmd = Command::new(&wireproxy);
        wp_cmd
            .args(["-c"])
            .arg(&wp_cfg_path)
            .current_dir(&self.cores_dir)
            .stdin(Stdio::null());
        #[cfg(target_os = "windows")]
        wp_cmd.creation_flags(proc::CREATE_NO_WINDOW_GROUP);

        if let Some(f) = wp_out {
            wp_cmd.stdout(Stdio::from(f));
        } else {
            wp_cmd.stdout(Stdio::null());
        }
        if let Some(f) = wp_err {
            wp_cmd.stderr(Stdio::from(f));
        } else {
            wp_cmd.stderr(Stdio::null());
        }

        let mut wp_child = match wp_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return ServiceResponse::err(format!(
                    "Не удалось запустить awg-wireproxy.exe: {e}"
                ))
            }
        };

        // Wait briefly for awg-wireproxy to bind its local SOCKS5 port
        let socks_addr: SocketAddr = AWG_SOCKS_ADDR.parse().unwrap();
        let mut socks_ready = false;
        for _ in 0..20 {
            if let Ok(Some(_)) = wp_child.try_wait() {
                let msg = read_tail_error(
                    "awg-wireproxy",
                    &wp_log_path,
                    Path::new(""),
                    "awg-wireproxy.exe завершился сразу после запуска",
                );
                return ServiceResponse::err(msg);
            }
            if TcpStream::connect_timeout(&socks_addr, Duration::from_millis(100)).is_ok() {
                socks_ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        if !socks_ready {
            proc::stop_child_gracefully(&mut wp_child, Duration::from_millis(1500));
            let msg = read_tail_error(
                "awg-wireproxy",
                &wp_log_path,
                Path::new(""),
                "awg-wireproxy.exe не открыл локальный SOCKS5-порт",
            );
            return ServiceResponse::err(msg);
        }

        let sb_out_file = File::create(&sb_out_log).ok();
        let sb_err_file = File::create(&sb_err_log).ok();

        let mut sb_cmd = Command::new(&singbox);
        sb_cmd
            .args(["run", "--disable-color", "-c"])
            .arg(&sb_cfg_path)
            .current_dir(&self.cores_dir)
            .stdin(Stdio::null());
        #[cfg(target_os = "windows")]
        sb_cmd.creation_flags(proc::CREATE_NO_WINDOW_GROUP);

        if let Some(f) = sb_out_file {
            sb_cmd.stdout(Stdio::from(f));
        } else {
            sb_cmd.stdout(Stdio::null());
        }
        if let Some(f) = sb_err_file {
            sb_cmd.stderr(Stdio::from(f));
        } else {
            sb_cmd.stderr(Stdio::null());
        }

        let mut sb_child = match sb_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                proc::stop_child_gracefully(&mut wp_child, Duration::from_millis(1500));
                return ServiceResponse::err(format!("Не удалось запустить sing-box.exe: {e}"));
            }
        };

        if let Err(msg) = Self::wait_singbox(&mut sb_child, &sb_err_log, &sb_out_log) {
            proc::stop_child_gracefully(&mut wp_child, Duration::from_millis(1500));
            self.disconnect();
            return ServiceResponse::err(msg);
        }
        self.awg_proxy_child = Some(wp_child);
        self.singbox_child = Some(sb_child);
        self.active_protocol = Some("amneziawg_router".to_string());
        let mut resp = ServiceResponse::ok();
        resp.running = Some(true);
        resp.active_protocol = Some("amneziawg".to_string());
        resp.message = Some("TUN-роутер активен · AmneziaWG".to_string());
        resp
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

#[cfg(target_os = "windows")]
fn icacls(dir: &Path, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("icacls");
    cmd.arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let output = cmd
        .output()
        .map_err(|e| format!("Не удалось запустить icacls для защиты конфигов: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "Не удалось установить права доступа к папке конфигов ({}): {}",
            output.status, detail
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
const FULL_ACCESS: [&str; 2] = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];

/// Журналы: менять могут только SYSTEM и администраторы, читать — все пользователи ПК.
#[cfg(target_os = "windows")]
fn protect_logs(dir: &Path) {
    let _ = icacls(dir, &["/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"]);
    let _ = icacls(dir, &["/reset", "/T", "/C", "/Q"]);
    let users = "*S-1-5-32-545:(OI)(CI)RX";
    let _ = icacls(
        dir,
        &["/inheritance:r", "/grant:r", FULL_ACCESS[0], FULL_ACCESS[1], users, "/C", "/Q"],
    );
}

/// Конфиги с ключами: только SYSTEM и администраторы.
#[cfg(target_os = "windows")]
fn protect_configs(dir: &Path) -> Result<(), String> {
    icacls(
        dir,
        &["/inheritance:r", "/grant:r", FULL_ACCESS[0], FULL_ACCESS[1], "/C", "/Q"],
    )
}

#[cfg(not(target_os = "windows"))]
fn protect_logs(_dir: &Path) {}

#[cfg(not(target_os = "windows"))]
fn protect_configs(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn read_tail_error(core: &str, err_log: &Path, out_log: &Path, fallback: &str) -> String {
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
        format!("{core}: {tail}")
    }
}

#[cfg(target_os = "windows")]
fn flush_dns_cache() {
    let mut cmd = Command::new("ipconfig");
    cmd.arg("/flushdns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

#[cfg(not(target_os = "windows"))]
fn flush_dns_cache() {}

#[cfg(target_os = "windows")]
fn is_windows_service_running(service_name: &str) -> bool {
    let mut cmd = Command::new("sc");
    cmd.args(["query", service_name])
        .stdin(Stdio::null())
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
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(output) = cmd.output() {
        return output.status.success();
    }
    false
}

/// Ждёт исчезновения службы туннеля; `true` — её больше нет.
#[cfg(target_os = "windows")]
fn wait_service_gone(service_name: &str, steps: u32) -> bool {
    for _ in 0..steps {
        if !is_windows_service_exists(service_name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}

fn lock(state: &Mutex<DaemonState>) -> std::sync::MutexGuard<'_, DaemonState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

fn handle_client(stream: TcpStream, state: &Arc<Mutex<DaemonState>>) {
    // В Windows принятый сокет наследует неблокирующий режим слушателя: чтение
    // обрывалось, если запрос приходил на миг позже, и приложение видело
    // «Потеряна связь с фоновой службой».
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s.take(MAX_REQUEST),
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<ServiceRequest>(line.trim()) {
        Ok(ServiceRequest::Ping) => {
            // Без блокировки: пока идёт подключение, служба всё равно «жива».
            let mut resp = ServiceResponse::ok();
            resp.message = Some("pong".to_string());
            resp
        }
        Ok(ServiceRequest::Status) => {
            let mut st = lock(state);
            let (running, proto) = st.refresh_status();
            let mut resp = ServiceResponse::ok();
            resp.running = Some(running);
            resp.active_protocol = proto;
            resp
        }
        Ok(ServiceRequest::ConnectVless { config_json }) => {
            let mut st = lock(state);
            st.connect_vless(&config_json)
        }
        Ok(ServiceRequest::ConnectAwg { conf_text }) => {
            let mut st = lock(state);
            st.connect_awg(&conf_text)
        }
        Ok(ServiceRequest::ConnectAwgRouter {
            wireproxy_conf,
            singbox_config_json,
        }) => {
            let mut st = lock(state);
            st.connect_awg_router(&wireproxy_conf, &singbox_config_json)
        }
        Ok(ServiceRequest::Disconnect) => {
            let mut st = lock(state);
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

/// `false` — порт так и не освободился (например, ещё завершается прежняя служба).
fn run_server(shutdown: Arc<AtomicBool>) -> bool {
    let mut bound = None;
    for _ in 0..40 {
        if shutdown.load(Ordering::SeqCst) {
            return true;
        }
        match TcpListener::bind(SERVICE_ADDR) {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
    let Some(listener) = bound else {
        return false;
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

    lock(&state).disconnect();
    true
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

        // Дескриптор появляется только после регистрации обработчика.
        let handle_slot: Arc<Mutex<Option<service_control_handler::ServiceStatusHandle>>> =
            Arc::new(Mutex::new(None));
        let slot = Arc::clone(&handle_slot);

        let status_handle = match service_control_handler::register(SERVICE_NAME, move |control| {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    // Снятие туннеля занимает секунды — сообщаем, что ещё останавливаемся.
                    if let Ok(guard) = slot.lock() {
                        if let Some(h) = guard.as_ref() {
                            let _ = h.set_service_status(status(
                                ServiceState::StopPending,
                                0,
                                Duration::from_secs(20),
                            ));
                        }
                    }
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

        if let Ok(mut guard) = handle_slot.lock() {
            *guard = Some(status_handle);
        }
        let _ = status_handle.set_service_status(status(
            ServiceState::Running,
            0,
            Duration::default(),
        ));

        let ok = run_server(shutdown);

        // Ненулевой код — Windows перезапустит службу по правилу восстановления.
        let _ = status_handle.set_service_status(status(
            ServiceState::Stopped,
            if ok { 0 } else { 1 },
            Duration::default(),
        ));
    }

    fn status(state: ServiceState, code: u32, wait_hint: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console") {
        let shutdown = Arc::new(AtomicBool::new(false));
        let _ = run_server(shutdown);
        return;
    }

    #[cfg(target_os = "windows")]
    {
        if win_svc::start_dispatcher().is_err() {
            // Fallback for direct launch
            let shutdown = Arc::new(AtomicBool::new(false));
            let _ = run_server(shutdown);
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let _ = run_server(shutdown);
    }
}
