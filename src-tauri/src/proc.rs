//! Поиск и завершение только СВОИХ ядер — по полному пути к файлу.
//! Чужие `sing-box.exe` (другие VPN-клиенты) не трогаем.
#![allow(dead_code)]

use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
pub const CREATE_NO_WINDOW_GROUP: u32 = 0x0800_0000 | 0x0000_0200;

#[cfg(target_os = "windows")]
static CONSOLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "windows")]
unsafe extern "system" fn ignore_console_ctrl(_ctrl_type: u32) -> i32 {
    1
}

/// Sends `CTRL_BREAK_EVENT` to a process launched with `CREATE_NEW_PROCESS_GROUP`
/// so `sing-box` / `awg-wireproxy` can run graceful shutdown (`tun.Close()`, route rollback).
#[cfg(target_os = "windows")]
pub fn send_ctrl_break(pid: u32) -> bool {
    use windows_sys::Win32::System::Console::{
        AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler,
        SetStdHandle, ATTACH_PARENT_PROCESS, CTRL_BREAK_EVENT, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };

    let _guard = CONSOLE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        let mut detached_prev = false;
        let mut attached = AttachConsole(pid) != 0;
        if !attached {
            if FreeConsole() != 0 {
                detached_prev = true;
            }
            attached = AttachConsole(pid) != 0;
        }
        if !attached {
            if detached_prev {
                let _ = AttachConsole(ATTACH_PARENT_PROCESS);
            }
            return false;
        }
        let _ = SetConsoleCtrlHandler(Some(ignore_console_ctrl), 1);
        let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0;
        std::thread::sleep(Duration::from_millis(80));
        let _ = FreeConsole();
        let _ = SetConsoleCtrlHandler(Some(ignore_console_ctrl), 0);
        if detached_prev {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        } else {
            // Headless service (Session 0): clear stale console std handles so
            // subsequent Command::spawn calls do not fail with ERROR_INVALID_HANDLE (os error 6).
            let _ = SetStdHandle(STD_INPUT_HANDLE, 0);
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, 0);
            let _ = SetStdHandle(STD_ERROR_HANDLE, 0);
        }
        sent
    }
}

#[cfg(not(target_os = "windows"))]
pub fn send_ctrl_break(_pid: u32) -> bool {
    false
}

/// Attempts graceful shutdown via `CTRL_BREAK_EVENT`, falling back to `child.kill()` only on timeout.
pub fn stop_child_gracefully(child: &mut Child, timeout: Duration) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        if send_ctrl_break(child.id()) {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = timeout;
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "windows")]
fn normalize(path: &str) -> String {
    path.trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_lowercase()
}

/// PID процессов, запущенных именно из `exe`.
#[cfg(target_os = "windows")]
fn pids_of(exe: &Path) -> Vec<u32> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let Some(wanted_name) = exe.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return Vec::new();
    };
    let wanted_path = normalize(&exe.to_string_lossy());
    let mut found = Vec::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return found;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut entry) != 0;
        while more {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
            if name == wanted_name {
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if handle != 0 {
                    let mut buf = [0u16; 1024];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
                        let path = String::from_utf16_lossy(&buf[..size as usize]);
                        if normalize(&path) == wanted_path {
                            found.push(entry.th32ProcessID);
                        }
                    }
                    CloseHandle(handle);
                }
            }
            more = Process32NextW(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
    }
    found
}

#[cfg(target_os = "windows")]
pub fn is_running(exe: &Path) -> bool {
    !pids_of(exe).is_empty()
}

#[cfg(target_os = "windows")]
pub fn kill_all(exe: &Path) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    for pid in pids_of(exe) {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            if handle != 0 {
                let exited = send_ctrl_break(pid) && WaitForSingleObject(handle, 2500) == 0;
                if !exited && TerminateProcess(handle, 1) != 0 {
                    WaitForSingleObject(handle, 3000);
                }
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_running(_exe: &Path) -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn kill_all(_exe: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_real_singbox_gracefully_with_ctrl_break() {
        let Ok(exe) = std::env::var("SING_BOX") else {
            return;
        };
        let cfg = std::env::temp_dir().join(format!(
            "clonet-ctrl-break-test-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &cfg,
            r#"{"log":{"level":"warn"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let mut cmd = std::process::Command::new(exe);
        cmd.args(["run", "-c"]).arg(&cfg);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW_GROUP);
        }
        let mut child = cmd.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(400));
        stop_child_gracefully(&mut child, Duration::from_secs(3));
        let status = child.try_wait().unwrap().expect("process should have exited");
        let _ = std::fs::remove_file(&cfg);
        assert!(status.success(), "expected graceful exit 0, got {status}");
    }
}
