use crate::hwid::DeviceHeaders;
use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolType {
    Vless,
    Amneziawg,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub country: String,
    pub protocol: ProtocolType,
    pub address: String,
    pub port: u16,
    pub raw: String,
    /// Добавлен вручную: обновление подписки такие подключения не трогает.
    #[serde(default)]
    pub manual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAmneziaConfig {
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub manual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    pub url: String,
    pub title: String,
    pub is_active: bool,
    pub is_unlimited: bool,
    pub expire_timestamp: Option<i64>,
    pub expire_label: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub devices_used: Option<u32>,
    pub devices_limit: Option<u32>,
    pub update_interval_hours: Option<u32>,
    pub hwid: String,
    pub servers: Vec<ServerProfile>,
    pub raw_amnezia_configs: Vec<RawAmneziaConfig>,
    pub fetched_at: i64,
}

pub fn parse_manual(content: &str, title: Option<&str>, hwid: &str) -> Result<SubscriptionInfo, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Вставьте ключ, ссылку или содержимое .conf файла".to_string());
    }
    let headers = HeaderMap::new();
    let mut info = parse_response("", &headers, trimmed, hwid);
    // Имя файла .conf — единственное осмысленное имя: раньше оно терялось.
    let own_title = title.map(str::trim).filter(|t| !t.is_empty());
    if let Some(name) = own_title {
        let several = info.servers.len() > 1;
        for (i, srv) in info.servers.iter_mut().enumerate() {
            if srv.raw.contains("[Interface]") {
                srv.name = if several { format!("{name} · {}", i + 1) } else { name.to_string() };
                srv.country = srv.name.clone();
                if let Some(cfg) = info.raw_amnezia_configs.iter_mut().find(|c| c.content == srv.raw) {
                    cfg.name = srv.name.clone();
                }
            }
        }
    }
    for srv in &mut info.servers {
        srv.manual = true;
    }
    for cfg in &mut info.raw_amnezia_configs {
        cfg.manual = true;
    }
    if info.servers.is_empty() {
        return Err(
            "Не удалось распознать формат. Поддерживаются: https-подписки, vless://, amneziawg://, awg://, vpn:// и .conf файлы AmneziaWG."
                .to_string(),
        );
    }
    info.title = title
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Локальный профиль".to_string());
    Ok(info)
}

const DPAPI_PREFIX: &str = "CLONET-DPAPI-V1\n";
const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;

#[cfg(target_os = "windows")]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| "Данные слишком велики для DPAPI")?,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &mut input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("Не удалось зашифровать хранилище подписки (DPAPI)".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| "Данные слишком велики для DPAPI")?,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("Не удалось расшифровать хранилище подписки (DPAPI)".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(out)
}

pub fn load_saved(app_data_dir: &Path) -> Option<SubscriptionInfo> {
    let path = app_data_dir.join("subscription.json");
    let raw = fs::read_to_string(path).ok()?;
    let (data, was_plaintext) = if let Some(rest) = raw.strip_prefix(DPAPI_PREFIX) {
        #[cfg(target_os = "windows")]
        {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let cipher = STANDARD.decode(rest.trim()).ok()?;
            let plain = dpapi_unprotect(&cipher).ok()?;
            (String::from_utf8(plain).ok()?, false)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = rest;
            return None;
        }
    } else {
        (raw, true)
    };

    let mut info: SubscriptionInfo = serde_json::from_str(&data).ok()?;
    // Профиль без ссылки целиком состоит из ручных ключей (в том числе у старых версий).
    if info.url.is_empty() {
        info.servers.iter_mut().for_each(|s| s.manual = true);
        info.raw_amnezia_configs.iter_mut().for_each(|c| c.manual = true);
    }
    // Срок мог выйти уже после последнего обновления.
    refresh_expiry(&mut info);
    #[cfg(target_os = "windows")]
    if was_plaintext {
        let _ = save(app_data_dir, &info);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = was_plaintext;
    Some(info)
}

pub fn save(app_data_dir: &Path, info: &SubscriptionInfo) -> Result<(), String> {
    fs::create_dir_all(app_data_dir).map_err(|e| format!("Не удалось создать папку данных: {e}"))?;
    let json = serde_json::to_string_pretty(info).map_err(|e| e.to_string())?;
    #[cfg(target_os = "windows")]
    let payload = {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cipher = dpapi_protect(json.as_bytes())?;
        format!("{DPAPI_PREFIX}{}", STANDARD.encode(cipher))
    };
    #[cfg(not(target_os = "windows"))]
    let payload = json;
    // Через временный файл: сбой посреди записи не должен стереть все ключи.
    let tmp = app_data_dir.join("subscription.json.tmp");
    fs::write(&tmp, payload).map_err(|e| format!("Не удалось сохранить подписку: {e}"))?;
    fs::rename(&tmp, app_data_dir.join("subscription.json"))
        .map_err(|e| format!("Не удалось сохранить подписку: {e}"))
}

fn refresh_expiry(info: &mut SubscriptionInfo) {
    let (active, unlimited, label) = format_expire_label(info.expire_timestamp);
    let used = info.upload_bytes.saturating_add(info.download_bytes);
    info.is_active = active && (info.total_bytes == 0 || used < info.total_bytes);
    info.is_unlimited = unlimited;
    info.expire_label = label;
}

/// Переносит в свежую подписку ключи, добавленные вручную.
pub fn keep_manual(fresh: &mut SubscriptionInfo, old: SubscriptionInfo) {
    for srv in old.servers.into_iter().filter(|s| s.manual) {
        if !fresh.servers.iter().any(|s| s.raw == srv.raw) {
            fresh.servers.push(srv);
        }
    }
    for cfg in old.raw_amnezia_configs.into_iter().filter(|c| c.manual) {
        if !fresh.raw_amnezia_configs.iter().any(|c| c.content == cfg.content) {
            fresh.raw_amnezia_configs.push(cfg);
        }
    }
}

pub fn clear(app_data_dir: &Path) -> Result<(), String> {
    let path = app_data_dir.join("subscription.json");
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn delete_server(app_data_dir: &Path, server_id: &str) -> Result<Option<SubscriptionInfo>, String> {
    let Some(mut info) = load_saved(app_data_dir) else {
        return Ok(None);
    };
    let Some(pos) = info.servers.iter().position(|s| s.id == server_id) else {
        return Ok(Some(info));
    };
    if !info.servers[pos].manual && !info.url.is_empty() {
        return Err("Серверы из подписки нельзя удалять по отдельности — удалите саму подписку".to_string());
    }
    let removed_raw = info.servers.remove(pos).raw;
    if !info.servers.iter().any(|s| s.raw == removed_raw) {
        info.raw_amnezia_configs.retain(|c| c.content != removed_raw);
    }
    if info.servers.is_empty() {
        clear(app_data_dir)?;
        return Ok(None);
    }
    save(app_data_dir, &info)?;
    Ok(Some(info))
}

pub fn remove_subscription_only(app_data_dir: &Path) -> Result<Option<SubscriptionInfo>, String> {
    let Some(mut info) = load_saved(app_data_dir) else {
        return Ok(None);
    };
    info.servers.retain(|s| s.manual);
    info.raw_amnezia_configs.retain(|c| c.manual);
    if info.servers.is_empty() {
        clear(app_data_dir)?;
        return Ok(None);
    }
    info.url = String::new();
    info.title = "Локальный профиль".to_string();
    info.is_active = true;
    info.is_unlimited = true;
    info.expire_timestamp = None;
    info.expire_label = "бессрочно".to_string();
    info.upload_bytes = 0;
    info.download_bytes = 0;
    info.total_bytes = 0;
    info.devices_used = None;
    info.devices_limit = None;
    info.update_interval_hours = None;
    save(app_data_dir, &info)?;
    Ok(Some(info))
}

pub async fn fetch(url: &str, device: &DeviceHeaders) -> Result<SubscriptionInfo, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("INCY/1.0 (Clonet.vpn Windows)")
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))?;

    let mut resp = client
        .get(url)
        .header("x-hwid", &device.hwid)
        .header("x-device-os", &device.os)
        .header("x-ver-os", &device.os_version)
        .header("x-device-model", &device.model)
        .send()
        .await
        .map_err(|e| describe_fetch_error(&e))?;

    if resp
        .content_length()
        .is_some_and(|n| n > MAX_SUBSCRIPTION_BYTES as u64)
    {
        return Err("Ответ сервера подписки слишком большой (больше 4 МБ)".to_string());
    }

    let status = resp.status();
    let headers = resp.headers().clone();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Ошибка чтения ответа: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err("Ответ сервера подписки слишком большой (больше 4 МБ)".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&buf).into_owned();

    if !status.is_success() {
        let msg = body.trim();
        if msg.is_empty() {
            return Err(format!("Сервер вернул ошибку HTTP {status}"));
        }
        // Страница ошибки в HTML в уведомлении бесполезна.
        if msg.starts_with('<') {
            return Err(format!("Сервер вернул ошибку HTTP {status}"));
        }
        return Err(msg.chars().take(300).collect());
    }

    let info = parse_response(url, &headers, &body, &device.hwid);
    // Пустой ответ (заглушка провайдера, страница входа Wi-Fi) не должен стирать
    // уже сохранённые серверы.
    if info.servers.is_empty() {
        return Err("По ссылке нет ни одного сервера — прежний список сохранён".to_string());
    }
    Ok(info)
}

fn describe_fetch_error(err: &reqwest::Error) -> String {
    let mut chain = String::new();
    let mut source: Option<&dyn std::error::Error> = std::error::Error::source(err);
    while let Some(e) = source {
        chain = e.to_string();
        source = e.source();
    }
    let low = chain.to_lowercase();
    if low.contains("certificate") {
        return "Сертификат сервера подписки не прошёл проверку — соединение могли подменить"
            .to_string();
    }
    if err.is_timeout() {
        return "Сервер подписки не ответил вовремя".to_string();
    }
    if chain.is_empty() {
        chain = err.to_string();
    }
    format!("Не удалось загрузить подписку: {chain}")
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        // Названия приходят и в «сыром» UTF-8, который to_str() отвергает.
        .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn decode_body_if_base64(body: &str) -> String {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.contains("vless://")
        || trimmed.contains("amneziawg://")
        || trimmed.contains("awg://")
        || trimmed.contains("wg://")
        || trimmed.contains("wireguard://")
        || trimmed.contains("vpn://")
        || trimmed.contains("[Interface]")
    {
        return trimmed.to_string();
    }

    crate::awg::decode_base64_any(trimmed)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| trimmed.to_string())
}

fn parse_userinfo(header: &str) -> (u64, u64, u64, Option<i64>) {
    let mut upload = 0u64;
    let mut download = 0u64;
    let mut total = 0u64;
    let mut expire: Option<i64> = None;

    for part in header.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let k = kv.next().unwrap_or("").trim().to_lowercase();
        let v = kv.next().unwrap_or("").trim();
        match k.as_str() {
            "upload" => upload = v.parse().unwrap_or(0),
            "download" => download = v.parse().unwrap_or(0),
            "total" => total = v.parse().unwrap_or(0),
            "expire" => {
                if let Ok(ts) = v.parse::<i64>() {
                    if ts > 0 {
                        expire = Some(ts);
                    }
                }
            }
            _ => {}
        }
    }
    (upload, download, total, expire)
}

fn format_expire_label(expire: Option<i64>) -> (bool, bool, String) {
    let Some(ts) = expire else {
        return (true, true, "бессрочно".to_string());
    };
    let now = Utc::now().timestamp();
    if ts <= now {
        return (false, false, "истекла".to_string());
    }
    let dt = DateTime::<Utc>::from_timestamp(ts, 0);
    match dt {
        Some(d) => (true, false, format!("до {}", d.format("%d.%m.%Y"))),
        None => (true, true, "бессрочно".to_string()),
    }
}

/// Зависит только от ключа: раньше сюда входил номер в списке, и после обновления
/// подписки выбранный сервер «терялся».
fn make_server_id(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    format!("srv-{short}")
}

fn decode_fragment(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.fragment().map(|f| f.to_string()))
        .map(|f| percent_decode(&f))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_default()
}

pub fn percent_decode(input: &str) -> String {
    let src = input.as_bytes();
    let mut bytes = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'%' && i + 2 < src.len() {
            if let Some(val) = std::str::from_utf8(&src[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                bytes.push(val);
                i += 3;
                continue;
            }
        }
        bytes.push(src[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn split_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return None;
    }
    if let Some((addr, port)) = endpoint.rsplit_once(':') {
        let addr = addr.trim().trim_matches(|c| c == '[' || c == ']');
        if !addr.is_empty() {
            return Some((addr.to_string(), port.trim().parse().unwrap_or(51820)));
        }
    }
    Some((endpoint.to_string(), 51820))
}

fn conf_endpoint(conf: &str) -> Option<(String, u16)> {
    split_endpoint(&parse_ini_field(conf, "Endpoint")?)
}

fn is_key_line(line: &str) -> bool {
    let lower = line.trim().to_lowercase();
    ["vless://", "amneziawg://", "awg://", "wg://", "wireguard://", "vpn://"]
        .iter()
        .any(|s| lower.starts_with(s))
}

fn parse_ini_field(block: &str, key: &str) -> Option<String> {
    let needle = key.to_lowercase();
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().to_lowercase() == needle {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn decode_profile_title(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 7 && t[..7].eq_ignore_ascii_case("base64:") {
        let b64 = &t[7..];
        crate::awg::decode_base64_any(b64)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| t.to_string())
    } else {
        t.to_string()
    }
}

fn body_profile_title(decoded: &str) -> Option<String> {
    for line in decoded.lines().take(20) {
        let trimmed = line.trim();
        let rest = if trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case("#profile-title:") {
            &trimmed[15..]
        } else {
            continue;
        };
        let title = decode_profile_title(rest);
        if !title.is_empty() {
            return Some(title);
        }
    }
    None
}

fn disposition_title(header: &str) -> Option<String> {
    let mut plain: Option<String> = None;
    let mut ext: Option<String> = None;
    for part in header.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "filename*" {
            let encoded = val.split_once("''").map(|(_, rest)| rest).unwrap_or(val);
            let decoded = percent_decode(encoded.trim_matches('"'));
            if !decoded.trim().is_empty() {
                ext = Some(decoded.trim().to_string());
            }
        } else if key == "filename" {
            let cleaned = val.trim_matches('"').trim();
            if !cleaned.is_empty() {
                plain = Some(cleaned.to_string());
            }
        }
    }
    let raw = ext.or(plain)?;
    let lower = raw.to_ascii_lowercase();
    let stripped = [".txt", ".conf", ".yaml", ".yml", ".json", ".sub"]
        .iter()
        .find_map(|suffix| lower.ends_with(suffix).then(|| &raw[..raw.len() - suffix.len()]))
        .unwrap_or(&raw)
        .trim();
    (!stripped.is_empty()).then(|| stripped.to_string())
}

fn url_host_title(url: &str) -> Option<String> {
    let parsed = Url::parse(url.trim()).ok()?;
    let host = parsed.host_str()?.trim();
    let clean = host.strip_prefix("www.").unwrap_or(host).trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn parse_response(url: &str, headers: &HeaderMap, body: &str, hwid: &str) -> SubscriptionInfo {
    let decoded = decode_body_if_base64(body);

    let title = header_str(headers, "profile-title")
        .map(|t| decode_profile_title(&t))
        .filter(|s| !s.is_empty())
        .or_else(|| body_profile_title(&decoded))
        .or_else(|| header_str(headers, "content-disposition").and_then(|h| disposition_title(&h)))
        .or_else(|| url_host_title(url))
        .unwrap_or_else(|| {
            if url.trim().is_empty() {
                "Локальный профиль".to_string()
            } else {
                "Подписка".to_string()
            }
        });

    let (upload_bytes, download_bytes, total_bytes, expire_timestamp) =
        header_str(headers, "subscription-userinfo")
            .map(|h| parse_userinfo(&h))
            .unwrap_or((0, 0, 0, None));

    let (is_active, is_unlimited, expire_label) = format_expire_label(expire_timestamp);

    let update_interval_hours =
        header_str(headers, "profile-update-interval").and_then(|v| v.parse().ok());

    let devices_limit = header_str(headers, "x-hwid-limit").and_then(|v| v.parse().ok());
    let devices_used = header_str(headers, "x-hwid-used").and_then(|v| v.parse().ok());

    let mut servers = Vec::new();
    let mut raw_amnezia_configs = Vec::new();

    // Блоки .conf. Строки с ключами-ссылками после блока в него не входят.
    if decoded.contains("[Interface]") {
        let mut blocks: Vec<String> = Vec::new();
        let mut inside = false;
        for line in decoded.lines() {
            if line.trim() == "[Interface]" {
                blocks.push(String::new());
                inside = true;
            } else if is_key_line(line) {
                inside = false;
            }
            if inside {
                if let Some(block) = blocks.last_mut() {
                    block.push_str(line);
                    block.push('\n');
                }
            }
        }
        for block in blocks.iter().filter(|b| b.contains("[Peer]")) {
            let conf = block.trim().to_string();
            let (addr, port) = conf_endpoint(&conf).unwrap_or((String::new(), 51820));
            let name = default_awg_name(&addr, servers.len());
            raw_amnezia_configs.push(RawAmneziaConfig {
                name: name.clone(),
                content: conf.clone(),
                manual: false,
            });
            servers.push(ServerProfile {
                id: make_server_id(&conf),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Amneziawg,
                address: addr,
                port,
                raw: conf,
                manual: false,
            });
        }
    }

    // Extract URI lines (vless://, amneziawg://, awg://, wg://, wireguard://, vpn://)
    for line in decoded.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("vless://") {
            let parsed = Url::parse(trimmed).ok();
            let addr = parsed
                .as_ref()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            let port = parsed
                .as_ref()
                .and_then(|u| u.port())
                .unwrap_or(443);
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("VLESS · {addr}")
            } else {
                label
            };
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vless,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
            });
        } else if lower.starts_with("amneziawg://")
            || lower.starts_with("awg://")
            || lower.starts_with("wg://")
            || lower.starts_with("wireguard://")
            || lower.starts_with("vpn://")
        {
            // Битый ключ всё равно показываем: при подключении будет понятная ошибка.
            let (addr, port) = crate::awg::to_conf(trimmed)
                .ok()
                .and_then(|conf| conf_endpoint(&conf))
                .unwrap_or((String::new(), 51820));
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                default_awg_name(&addr, servers.len())
            } else {
                label
            };
            raw_amnezia_configs.push(RawAmneziaConfig {
                name: name.clone(),
                content: trimmed.to_string(),
                manual: false,
            });
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Amneziawg,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
            });
        }
    }

    // Повторы одного ключа давали одинаковые строки в списке.
    let mut seen = std::collections::HashSet::new();
    servers.retain(|s: &ServerProfile| seen.insert(s.raw.clone()));

    let mut info = SubscriptionInfo {
        url: url.to_string(),
        title,
        is_active,
        is_unlimited,
        expire_timestamp,
        expire_label,
        upload_bytes,
        download_bytes,
        total_bytes,
        devices_used,
        devices_limit,
        update_interval_hours,
        hwid: hwid.to_string(),
        servers,
        raw_amnezia_configs,
        fetched_at: Utc::now().timestamp_millis(),
    };
    refresh_expiry(&mut info);
    info
}

/// Вид «AmneziaWG · адрес»: с номером вместо адреса заголовком на экране была цифра «1».
fn default_awg_name(addr: &str, idx: usize) -> String {
    if addr.is_empty() {
        format!("AmneziaWG · Конфиг {}", idx + 1)
    } else {
        format!("AmneziaWG · {addr}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "[Interface]\nPrivateKey = A=\n\n[Peer]\nPublicKey = B=\nEndpoint = 5.6.7.8:443\n";
    const VLESS: &str = "vless://00000000-0000-0000-0000-000000000000@nl.example.com:443?security=tls#%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B";

    #[test]
    fn mixed_list_and_stable_ids() {
        let a = parse_response("", &HeaderMap::new(), &format!("{CONF}\n{VLESS}\n{VLESS}"), "h");
        assert_eq!(a.servers.len(), 2);
        assert!(!a.servers[0].raw.contains("vless://"));
        assert_eq!(a.servers[0].address, "5.6.7.8");
        assert_eq!(a.servers[1].name, "Нидерланды");
        let b = parse_response("", &HeaderMap::new(), &format!("{VLESS}\n{CONF}"), "h");
        assert!(b.servers.iter().any(|s| s.id == a.servers[1].id));
    }

    #[test]
    fn file_name_becomes_server_name() {
        let info = parse_manual(CONF, Some("Домашний"), "h").unwrap();
        assert_eq!(info.servers[0].name, "Домашний");
        assert!(info.servers[0].manual);
    }

    #[test]
    fn refresh_keeps_manual_keys() {
        let old = parse_manual(CONF, None, "h").unwrap();
        let mut fresh = parse_response("https://x", &HeaderMap::new(), VLESS, "h");
        keep_manual(&mut fresh, old);
        assert_eq!(fresh.servers.len(), 2);
        assert_eq!(fresh.raw_amnezia_configs.len(), 1);
    }

    #[test]
    fn percent() {
        assert_eq!(percent_decode("a%2Bb%zz%"), "a+b%zz%");
        assert_eq!(percent_decode("%41"), "A");
    }

    #[test]
    fn title_fallback_chain() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        // 1a. Plain profile-title header
        let mut h = HeaderMap::new();
        h.insert("profile-title", "MyVPN".parse().unwrap());
        assert_eq!(parse_response("https://sub.example.com/a", &h, VLESS, "h").title, "MyVPN");

        // 1b. Base64 profile-title header
        let mut h_b64 = HeaderMap::new();
        let b64 = STANDARD.encode("Мой VPN".as_bytes());
        h_b64.insert("profile-title", format!("BASE64:{b64}").parse().unwrap());
        assert_eq!(parse_response("https://sub.example.com/a", &h_b64, VLESS, "h").title, "Мой VPN");

        // 2. #profile-title: in body
        let body_with_title = format!("#profile-title: BodyVPN\n{VLESS}");
        assert_eq!(
            parse_response("https://sub.example.com/a", &HeaderMap::new(), &body_with_title, "h").title,
            "BodyVPN"
        );

        // 3a. Content-Disposition filename=
        let mut h_cd = HeaderMap::new();
        h_cd.insert("content-disposition", "attachment; filename=\"SuperVPN.txt\"".parse().unwrap());
        assert_eq!(parse_response("https://sub.example.com/a", &h_cd, VLESS, "h").title, "SuperVPN");

        // 3b. Content-Disposition filename*=UTF-8''
        let mut h_cd_ext = HeaderMap::new();
        h_cd_ext.insert(
            "content-disposition",
            "attachment; filename*=UTF-8''%D0%9F%D1%80%D0%BE%D0%B2%D0%B0%D0%B9%D0%B4%D0%B5%D1%80.yaml"
                .parse()
                .unwrap(),
        );
        assert_eq!(parse_response("https://sub.example.com/a", &h_cd_ext, VLESS, "h").title, "Провайдер");

        // 4. URL host fallback (strips www.)
        assert_eq!(
            parse_response("https://www.sub.myvpn.io/s/123", &HeaderMap::new(), VLESS, "h").title,
            "sub.myvpn.io"
        );

        // 5. Empty fallbacks
        assert_eq!(
            parse_response("", &HeaderMap::new(), VLESS, "h").title,
            "Локальный профиль"
        );
        assert_eq!(
            parse_response("not-a-url", &HeaderMap::new(), VLESS, "h").title,
            "Подписка"
        );
    }

    #[test]
    fn delete_server_and_remove_subscription_only() {
        let dir = std::env::temp_dir().join(format!("clonet_del_test_{}", uuid::Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);

        let manual = parse_manual(CONF, Some("Мой AWG"), "h").unwrap();
        let mut sub = parse_response("https://example.invalid/sub", &HeaderMap::new(), VLESS, "h");
        keep_manual(&mut sub, manual);
        save(&dir, &sub).unwrap();
        assert_eq!(sub.servers.len(), 2);
        assert_eq!(sub.raw_amnezia_configs.len(), 1);

        // Subscription server cannot be deleted individually
        let sub_id = sub.servers.iter().find(|s| !s.manual).unwrap().id.clone();
        assert!(delete_server(&dir, &sub_id).is_err());

        // Delete the manual AWG key and verify both lists shrink
        let awg_id = sub.servers.iter().find(|s| s.manual).unwrap().id.clone();
        let after_del = delete_server(&dir, &awg_id).unwrap().unwrap();
        assert_eq!(after_del.servers.len(), 1);
        assert_eq!(after_del.raw_amnezia_configs.len(), 0);

        // Re-add manual AWG key, then remove only the subscription
        let mut with_both = after_del;
        keep_manual(&mut with_both, parse_manual(CONF, Some("Мой AWG"), "h").unwrap());
        save(&dir, &with_both).unwrap();
        let manual_only = remove_subscription_only(&dir).unwrap().unwrap();
        assert_eq!(manual_only.servers.len(), 1);
        assert!(manual_only.servers[0].manual);
        assert!(manual_only.url.is_empty());
        assert_eq!(manual_only.raw_amnezia_configs.len(), 1);

        // Delete the last remaining server — clears storage and returns None
        let last_id = manual_only.servers[0].id.clone();
        let empty = delete_server(&dir, &last_id).unwrap();
        assert!(empty.is_none());
        assert!(!dir.join("subscription.json").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_roundtrip_and_migration() {
        let dir = std::env::temp_dir().join(format!("clonet_dpapi_test_{}", uuid::Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);

        let info = parse_manual(VLESS, Some("TestSub"), "hwid-1").unwrap();
        save(&dir, &info).unwrap();

        let disk = fs::read_to_string(dir.join("subscription.json")).unwrap();
        assert!(disk.starts_with(DPAPI_PREFIX));
        assert!(!disk.contains("vless://"));

        let loaded = load_saved(&dir).expect("must decrypt DPAPI file");
        assert_eq!(loaded.servers.len(), 1);
        assert_eq!(loaded.servers[0].raw, VLESS);

        // Simulate legacy plaintext subscription.json from v0.2.0 / v0.3.0
        let legacy_json = serde_json::to_string_pretty(&info).unwrap();
        fs::write(dir.join("subscription.json"), legacy_json).unwrap();
        let migrated = load_saved(&dir).expect("must load legacy plaintext");
        assert_eq!(migrated.servers[0].raw, VLESS);

        let disk_after = fs::read_to_string(dir.join("subscription.json")).unwrap();
        assert!(disk_after.starts_with(DPAPI_PREFIX));
        assert!(!disk_after.contains("vless://"));

        let _ = fs::remove_dir_all(&dir);
    }
}
