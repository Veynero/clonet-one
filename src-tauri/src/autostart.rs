use serde::{Deserialize, Serialize};
use std::path::Path;

#[allow(dead_code)]
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[allow(dead_code)]
const VALUE_NAME: &str = "Clonet One";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutostartState {
    pub enabled: bool,
    pub minimized: bool,
}

#[allow(dead_code)]
pub fn format_run_value(exe: &Path, minimized: bool) -> String {
    let exe_str = exe.to_string_lossy();
    if minimized {
        format!("\"{exe_str}\" --minimized")
    } else {
        format!("\"{exe_str}\"")
    }
}

#[allow(dead_code)]
pub fn parse_run_value(raw: &str) -> AutostartState {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return AutostartState::default();
    }
    let minimized = trimmed
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case("--minimized"));
    AutostartState {
        enabled: true,
        minimized,
    }
}

#[cfg(target_os = "windows")]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
pub fn get() -> AutostartState {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ,
    };

    let subkey = to_wide_null(RUN_SUBKEY);
    let name = to_wide_null(VALUE_NAME);
    let mut hkey: HKEY = 0;

    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return AutostartState::default();
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let q1 = RegQueryValueExW(
            hkey,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        );
        if q1 != 0 || kind != REG_SZ || size == 0 {
            RegCloseKey(hkey);
            return AutostartState::default();
        }
        let words = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; words];
        let q2 = RegQueryValueExW(
            hkey,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut size,
        );
        RegCloseKey(hkey);
        if q2 != 0 {
            return AutostartState::default();
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let raw = String::from_utf16_lossy(&buf[..len]);
        parse_run_value(&raw)
    }
}

#[cfg(target_os = "windows")]
pub fn set(enabled: bool, minimized: bool) -> Result<AutostartState, String> {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    let subkey = to_wide_null(RUN_SUBKEY);
    let name = to_wide_null(VALUE_NAME);
    let mut hkey: HKEY = 0;

    unsafe {
        let open_rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
        if open_rc != 0 {
            return Err(format!("Не удалось открыть автозапуск Windows (код {open_rc})"));
        }
        if !enabled {
            let del_rc = RegDeleteValueW(hkey, name.as_ptr());
            RegCloseKey(hkey);
            if del_rc != 0 && del_rc != ERROR_FILE_NOT_FOUND {
                return Err(format!("Не удалось отключить автозапуск (код {del_rc})"));
            }
            return Ok(AutostartState::default());
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к приложению: {e}"))?;
        let val = format_run_value(&exe, minimized);
        let wide = to_wide_null(&val);
        let byte_len = (wide.len() * 2) as u32;
        let set_rc = RegSetValueExW(
            hkey,
            name.as_ptr(),
            0,
            REG_SZ,
            wide.as_ptr().cast(),
            byte_len,
        );
        RegCloseKey(hkey);
        if set_rc != 0 {
            return Err(format!("Не удалось сохранить автозапуск (код {set_rc})"));
        }
        Ok(AutostartState {
            enabled: true,
            minimized,
        })
    }
}

#[cfg(not(target_os = "windows"))]
pub fn get() -> AutostartState {
    AutostartState::default()
}

#[cfg(not(target_os = "windows"))]
pub fn set(_enabled: bool, _minimized: bool) -> Result<AutostartState, String> {
    Err("Автозапуск поддерживается только на Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_autostart_command() {
        let exe = Path::new(r"C:\Program Files\Clonet One\clonet-vpn.exe");
        let normal = format_run_value(exe, false);
        assert_eq!(normal, r#""C:\Program Files\Clonet One\clonet-vpn.exe""#);
        assert_eq!(
            parse_run_value(&normal),
            AutostartState {
                enabled: true,
                minimized: false
            }
        );

        let mini = format_run_value(exe, true);
        assert_eq!(
            mini,
            r#""C:\Program Files\Clonet One\clonet-vpn.exe" --minimized"#
        );
        assert_eq!(
            parse_run_value(&mini),
            AutostartState {
                enabled: true,
                minimized: true
            }
        );

        assert_eq!(parse_run_value(""), AutostartState::default());
        assert_eq!(parse_run_value("   "), AutostartState::default());
    }
}
