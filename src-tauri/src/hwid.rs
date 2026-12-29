use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub struct DeviceHeaders {
    pub hwid: String,
    pub os: String,
    pub os_version: String,
    pub model: String,
}

pub fn get_device_headers(app_data_dir: &Path) -> DeviceHeaders {
    let raw_id = read_windows_machine_guid()
        .or_else(|| read_or_create_fallback_id(app_data_dir))
        .unwrap_or_else(|| "lonet-default-win-device".to_string());

    let mut hasher = Sha256::new();
    hasher.update(b"lonet-vpn-hwid-v1:");
    hasher.update(raw_id.as_bytes());
    let digest = hasher.finalize();
    // 32 hex chars satisfies INCY/Happ 10..64 char HWID requirement
    let hwid = digest
        .iter()
        .take(16)
        .map(|b| format!("{:02x}", b))
        .collect::<String>();

    let model = header_safe(&std::env::var("COMPUTERNAME").unwrap_or_default(), "Windows-PC");
    let os_version = header_safe(&read_windows_version().unwrap_or_default(), "10/11");

    DeviceHeaders {
        hwid,
        os: "Windows".to_string(),
        os_version,
        model,
    }
}

/// Заголовок HTTP не принимает кириллицу: на компьютере с именем «Иван-ПК» подписка
/// вообще не загружалась.
fn header_safe(value: &str, fallback: &str) -> String {
    let clean = value.trim();
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        fallback.to_string()
    } else {
        clean.to_string()
    }
}

#[cfg(target_os = "windows")]
fn read_windows_machine_guid() -> Option<String> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.contains("MachineGuid") {
            if let Some(val) = line.split_whitespace().last() {
                if val.len() >= 8 {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn read_windows_machine_guid() -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn read_windows_version() -> Option<String> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            "DisplayVersion",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.contains("DisplayVersion") {
            if let Some(val) = line.split_whitespace().last() {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn read_windows_version() -> Option<String> {
    None
}

fn read_or_create_fallback_id(app_data_dir: &Path) -> Option<String> {
    let _ = fs::create_dir_all(app_data_dir);
    let path = app_data_dir.join("device_id.txt");
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let _ = fs::write(&path, &id);
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::header_safe;

    #[test]
    fn cyrillic_computer_name() {
        assert_eq!(header_safe("ИВАН-ПК", "Windows-PC"), "Windows-PC");
        assert_eq!(header_safe("DESKTOP-1", "Windows-PC"), "DESKTOP-1");
    }
}
