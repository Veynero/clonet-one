//! Поиск и завершение только СВОИХ ядер — по полному пути к файлу.
//! Чужие `sing-box.exe` (другие VPN-клиенты) не трогаем.
#![allow(dead_code)]

use std::path::Path;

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
                if TerminateProcess(handle, 1) != 0 {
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
