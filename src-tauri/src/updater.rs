use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use url::Url;

const RELEASES_API_URL: &str = "https://api.github.com/repos/Veynero/clonet-one/releases/latest";
const MAX_INSTALLER_BYTES: u64 = 150 * 1024 * 1024;
const UPDATE_DIR_NAME: &str = "Clonet-One-update";

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: u64,
    pub percent: u8,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let cleaned = raw
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .split(['-', '+'])
        .next()?
        .trim();
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn is_newer(remote: &str, current: &str) -> bool {
    match (parse_semver(remote), parse_semver(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_uppercase())
    } else {
        None
    }
}

fn extract_sha256(body: &str) -> Option<String> {
    for line in body.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("sha-256") && !lower.contains("sha256") {
            continue;
        }
        for token in line.split(|c: char| !c.is_ascii_hexdigit()) {
            if token.len() == 64 {
                return Some(token.to_ascii_uppercase());
            }
        }
    }
    None
}

fn is_allowed_download_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw.trim()) else {
        return false;
    };
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    host == "github.com"
        || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
}

fn update_dir() -> PathBuf {
    std::env::temp_dir().join(UPDATE_DIR_NAME)
}

pub async fn check_update(current_version: &str) -> Result<Option<UpdateInfo>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("Clonet-One/{current_version}"))
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))?;

    let resp = client
        .get(RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Не удалось проверить обновления: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub вернул ошибку HTTP {}", resp.status()));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("Ошибка чтения ответа GitHub: {e}"))?;

    let release: GhRelease = serde_json::from_str(&body)
        .map_err(|e| format!("Некорректный ответ GitHub: {e}"))?;

    if release.draft || release.prerelease {
        return Ok(None);
    }

    if !is_newer(&release.tag_name, current_version) {
        return Ok(None);
    }

    let asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("Clonet-One-setup.exe"))
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe"))
        })
        .ok_or_else(|| "В новом релизе не найден установщик для Windows".to_string())?;

    if !is_allowed_download_url(&asset.browser_download_url) {
        return Err("Недопустимый источник загрузки обновления".to_string());
    }

    let version = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();

    let sha256 = extract_sha256(&release.body)
        .or_else(|| asset.digest.as_deref().and_then(normalize_sha256))
        .ok_or_else(|| {
            "В релизе отсутствует контрольная сумма SHA-256 — обновление заблокировано ради безопасности"
                .to_string()
        })?;

    Ok(Some(UpdateInfo {
        version,
        url: asset.browser_download_url.clone(),
        size: asset.size,
        sha256,
    }))
}

pub async fn download_update(
    app: &AppHandle,
    url: &str,
    expected_sha256: &str,
) -> Result<String, String> {
    if !is_allowed_download_url(url) {
        return Err("Недопустимый источник загрузки обновления".to_string());
    }
    let expected = normalize_sha256(expected_sha256).ok_or_else(|| {
        "Отсутствует корректная контрольная сумма SHA-256 — загрузка отменена ради безопасности"
            .to_string()
    })?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("Clonet-One-Updater")
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))?;

    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Ошибка загрузки обновления: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Ошибка загрузки HTTP {}", resp.status()));
    }

    if !is_allowed_download_url(resp.url().as_str()) {
        return Err("Перенаправление на недопустимый домен заблокировано".to_string());
    }

    let total = resp.content_length().unwrap_or(0);
    if total > MAX_INSTALLER_BYTES {
        return Err("Файл обновления превышает допустимый размер".to_string());
    }

    let dir = update_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку загрузки: {e}"))?;
    let target = dir.join("Clonet-One-setup.exe");
    let part = dir.join("Clonet-One-setup.exe.part");
    let mut file = File::create(&part).map_err(|e| format!("Не удалось создать файл: {e}"))?;

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Ошибка чтения потока: {e}"))?
    {
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_INSTALLER_BYTES {
            drop(file);
            let _ = fs::remove_file(&part);
            return Err("Файл обновления превышает допустимый размер".to_string());
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .map_err(|e| format!("Ошибка записи файла: {e}"))?;

        if last_emit.elapsed() >= Duration::from_millis(90) {
            let percent = if total > 0 {
                ((downloaded.saturating_mul(100)) / total).min(99) as u8
            } else {
                0
            };
            let _ = app.emit(
                "update-progress",
                UpdateProgress {
                    downloaded,
                    total,
                    percent,
                },
            );
            last_emit = Instant::now();
        }
    }

    file.flush()
        .map_err(|e| format!("Ошибка финализации файла: {e}"))?;
    drop(file);

    let actual_sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect();

    if actual_sha != expected {
        let _ = fs::remove_file(&part);
        return Err(
            "Контрольная сумма SHA-256 не совпала — загрузка отменена ради безопасности"
                .to_string(),
        );
    }

    let _ = fs::remove_file(&target);
    fs::rename(&part, &target).map_err(|e| format!("Не удалось сохранить установщик: {e}"))?;

    let _ = app.emit(
        "update-progress",
        UpdateProgress {
            downloaded,
            total: total.max(downloaded),
            percent: 100,
        },
    );

    Ok(target.to_string_lossy().to_string())
}

#[cfg(target_os = "windows")]
pub fn launch_silent_installer(installer_path: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let path = Path::new(installer_path);
    let expected_dir = update_dir();
    if !path.is_file()
        || !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        || path.parent() != Some(expected_dir.as_path())
    {
        return Err("Файл установщика не найден или повреждён".to_string());
    }

    let exe_to_relaunch = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| r"C:\Program Files\Clonet One\clonet-vpn.exe".to_string());

    let esc = |s: &str| s.replace('\'', "''");
    let script = format!(
        "Start-Sleep -Milliseconds 600; \
         $p = Start-Process -FilePath '{}' -ArgumentList '/S' -Verb RunAs -PassThru -Wait; \
         if ($p.ExitCode -eq 0 -and (Test-Path '{}')) {{ Start-Process -FilePath '{}' }}",
        esc(installer_path),
        esc(&exe_to_relaunch),
        esc(&exe_to_relaunch)
    );

    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn launch_silent_installer(_installer_path: &str) -> Result<(), String> {
    Err("Автоустановка поддерживается только на Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison() {
        assert!(is_newer("v0.4.0", "0.3.1"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("v0.3.1", "0.3.1"));
        assert!(!is_newer("v0.3.0", "0.3.1"));
        assert!(!is_newer("v0.2.0-beta", "0.3.1"));
    }

    #[test]
    fn sha256_extraction() {
        let body = "## Checksum\n- **SHA-256:** `08D9BBF7951559CD9FB776BAB26C0028DBCB4477F3A14127797731F87553802D`\n";
        assert_eq!(
            extract_sha256(body).as_deref(),
            Some("08D9BBF7951559CD9FB776BAB26C0028DBCB4477F3A14127797731F87553802D")
        );
        assert_eq!(extract_sha256("no checksum here"), None);
    }

    #[test]
    fn download_url_whitelist() {
        assert!(is_allowed_download_url(
            "https://github.com/Veynero/clonet-one/releases/download/v0.4.0/Clonet-One-setup.exe"
        ));
        assert!(is_allowed_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_allowed_download_url("http://github.com/x.exe"));
        assert!(!is_allowed_download_url("https://evil.example/Clonet-One-setup.exe"));
    }

    #[test]
    fn mandatory_sha256_validation() {
        let valid = "e8e180ca15fd97649cebb006f2fc512eaea7e628e54591e99de06ade311e5f8f";
        assert_eq!(
            normalize_sha256(valid).as_deref(),
            Some("E8E180CA15FD97649CEBB006F2FC512EAEA7E628E54591E99DE06ADE311E5F8F")
        );
        assert!(normalize_sha256("").is_none());
        assert!(normalize_sha256("deadbeef").is_none());
        assert!(normalize_sha256(&"g".repeat(64)).is_none());
    }

    #[test]
    fn asset_digest_parsing() {
        let digest = "sha256:e8e180ca15fd97649cebb006f2fc512eaea7e628e54591e99de06ade311e5f8f";
        assert_eq!(
            normalize_sha256(digest).as_deref(),
            Some("E8E180CA15FD97649CEBB006F2FC512EAEA7E628E54591E99DE06ADE311E5F8F")
        );
        assert_eq!(
            normalize_sha256("SHA256:08D9BBF7951559CD9FB776BAB26C0028DBCB4477F3A14127797731F87553802D").as_deref(),
            Some("08D9BBF7951559CD9FB776BAB26C0028DBCB4477F3A14127797731F87553802D")
        );
        assert!(normalize_sha256("md5:08d9bbf7").is_none());
    }
}
