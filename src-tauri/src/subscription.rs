use crate::hwid::DeviceHeaders;
use base64::{engine::general_purpose, Engine as _};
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAmneziaConfig {
    pub name: String,
    pub content: String,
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

pub fn load_saved(app_data_dir: &Path) -> Option<SubscriptionInfo> {
    let path = app_data_dir.join("subscription.json");
    let data = fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

pub fn save(app_data_dir: &Path, info: &SubscriptionInfo) -> Result<(), String> {
    fs::create_dir_all(app_data_dir).map_err(|e| format!("Не удалось создать папку данных: {e}"))?;
    let path = app_data_dir.join("subscription.json");
    let json = serde_json::to_string_pretty(info).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("Не удалось сохранить подписку: {e}"))
}

pub fn clear(app_data_dir: &Path) -> Result<(), String> {
    let path = app_data_dir.join("subscription.json");
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn fetch(url: &str, device: &DeviceHeaders) -> Result<SubscriptionInfo, String> {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("INCY/1.0 (Clonet.vpn Windows)")
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))?;

    let resp = client
        .get(url)
        .header("x-hwid", &device.hwid)
        .header("x-device-os", &device.os)
        .header("x-ver-os", &device.os_version)
        .header("x-device-model", &device.model)
        .send()
        .await
        .map_err(|e| format!("Не удалось загрузить подписку: {e}"))?;

    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Ошибка чтения ответа: {e}"))?;

    if !status.is_success() {
        let msg = body.trim();
        if msg.is_empty() {
            return Err(format!("Сервер вернул ошибку HTTP {status}"));
        }
        return Err(msg.to_string());
    }

    Ok(parse_response(url, &headers, &body, &device.hwid))
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn decode_body_if_base64(body: &str) -> String {
    let trimmed = body.trim();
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

    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(bytes) = general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
    {
        if let Ok(text) = String::from_utf8(bytes) {
            return text;
        }
    }
    trimmed.to_string()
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

fn make_server_id(raw: &str, idx: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    format!("srv-{idx}-{short}")
}

fn decode_fragment(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.fragment().map(|f| f.to_string()))
        .map(|f| percent_decode(&f))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_default()
}

fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let mut iter = input.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let h1 = iter.next();
            let h2 = iter.next();
            if let (Some(a), Some(c)) = (h1, h2) {
                let hex = [a, c];
                if let Ok(s) = std::str::from_utf8(&hex) {
                    if let Ok(val) = u8::from_str_radix(s, 16) {
                        bytes.push(val);
                        continue;
                    }
                }
            }
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).to_string()
}

pub fn extract_amnezia_endpoint(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    let ini = if trimmed.contains("[Interface]") {
        trimmed.to_string()
    } else {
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
            .ok()?;
        String::from_utf8(bytes).ok()?
    };

    let endpoint = parse_ini_field(&ini, "Endpoint")?;
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return None;
    }
    if let Some((addr, port_str)) = endpoint.rsplit_once(':') {
        let clean_addr = addr.trim().trim_matches(|c| c == '[' || c == ']');
        let port = port_str.trim().parse().unwrap_or(51820);
        if !clean_addr.is_empty() {
            return Some((clean_addr.to_string(), port));
        }
    }
    Some((endpoint.to_string(), 51820))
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

fn parse_response(url: &str, headers: &HeaderMap, body: &str, hwid: &str) -> SubscriptionInfo {
    let title = header_str(headers, "profile-title")
        .map(|t| {
            if let Some(b64) = t.strip_prefix("base64:") {
                general_purpose::STANDARD
                    .decode(b64.trim())
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .unwrap_or(t)
            } else {
                t
            }
        })
        .unwrap_or_else(|| "Clonet.vpn".to_string());

    let (upload_bytes, download_bytes, total_bytes, expire_timestamp) =
        header_str(headers, "subscription-userinfo")
            .map(|h| parse_userinfo(&h))
            .unwrap_or((0, 0, 0, None));

    let (is_active, is_unlimited, expire_label) = format_expire_label(expire_timestamp);

    let update_interval_hours =
        header_str(headers, "profile-update-interval").and_then(|v| v.parse().ok());

    let devices_limit = header_str(headers, "x-hwid-limit").and_then(|v| v.parse().ok());
    let devices_used = header_str(headers, "x-hwid-used").and_then(|v| v.parse().ok());

    let decoded = decode_body_if_base64(body);
    let mut servers = Vec::new();
    let mut raw_amnezia_configs = Vec::new();

    // Extract raw WireGuard / AmneziaWG INI blocks if present
    if decoded.contains("[Interface]") {
        let mut current = String::new();
        for line in decoded.lines() {
            if line.trim() == "[Interface]" && !current.trim().is_empty() {
                if current.contains("[Peer]") {
                    let endpoint = parse_ini_field(&current, "Endpoint").unwrap_or_default();
                    let (addr, port) = endpoint
                        .rsplit_once(':')
                        .map(|(a, p)| (a.to_string(), p.parse().unwrap_or(51820)))
                        .unwrap_or((endpoint, 51820));
                    let name = format!("AmneziaWG · {}", servers.len() + 1);
                    raw_amnezia_configs.push(RawAmneziaConfig {
                        name: name.clone(),
                        content: current.trim().to_string(),
                    });
                    servers.push(ServerProfile {
                        id: make_server_id(&current, servers.len()),
                        name: name.clone(),
                        country: name,
                        protocol: ProtocolType::Amneziawg,
                        address: addr,
                        port,
                        raw: current.trim().to_string(),
                    });
                }
                current.clear();
            }
            current.push_str(line);
            current.push('\n');
        }
        if current.contains("[Interface]") && current.contains("[Peer]") {
            let endpoint = parse_ini_field(&current, "Endpoint").unwrap_or_default();
            let (addr, port) = endpoint
                .rsplit_once(':')
                .map(|(a, p)| (a.to_string(), p.parse().unwrap_or(51820)))
                .unwrap_or((endpoint, 51820));
            let name = format!("AmneziaWG · {}", servers.len() + 1);
            raw_amnezia_configs.push(RawAmneziaConfig {
                name: name.clone(),
                content: current.trim().to_string(),
            });
            servers.push(ServerProfile {
                id: make_server_id(&current, servers.len()),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Amneziawg,
                address: addr,
                port,
                raw: current.trim().to_string(),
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
                id: make_server_id(trimmed, servers.len()),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vless,
                address: addr,
                port,
                raw: trimmed.to_string(),
            });
        } else if lower.starts_with("amneziawg://")
            || lower.starts_with("awg://")
            || lower.starts_with("wg://")
            || lower.starts_with("wireguard://")
            || lower.starts_with("vpn://")
        {
            let (addr, port) = extract_amnezia_endpoint(trimmed).unwrap_or_else(|| {
                let parsed = Url::parse(trimmed).ok();
                let a = parsed
                    .as_ref()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| "awg".to_string());
                let p = parsed.as_ref().and_then(|u| u.port()).unwrap_or(51820);
                (a, p)
            });
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("AmneziaWG · {}", servers.len() + 1)
            } else {
                label
            };
            raw_amnezia_configs.push(RawAmneziaConfig {
                name: name.clone(),
                content: trimmed.to_string(),
            });
            servers.push(ServerProfile {
                id: make_server_id(trimmed, servers.len()),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Amneziawg,
                address: addr,
                port,
                raw: trimmed.to_string(),
            });
        }
    }

    SubscriptionInfo {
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
    }
}
