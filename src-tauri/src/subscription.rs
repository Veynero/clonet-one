use crate::hwid::DeviceHeaders;
use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolType {
    Vless,
    Trojan,
    Shadowsocks,
    Vmess,
    Hysteria2,
    Tuic,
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
    /// Необычный транспорт (`xhttp`, `ws`, `grpc`, `httpupgrade`, `h2`, `tcp+http`, ...).
    #[serde(default)]
    pub transport: Option<String>,
    /// Причина, почему ядро sing-box не может запустить этот узел.
    #[serde(default)]
    pub unsupported_reason: Option<String>,
    /// Идентификатор провайдера (подписки или `manual`).
    #[serde(default)]
    pub provider_id: String,
    /// Название провайдера для отображения в карточках и списке локаций.
    #[serde(default)]
    pub provider_title: String,
}

fn enrich_server_support(servers: &mut [ServerProfile]) {
    for s in servers {
        let (transport, reason) = crate::singbox_config::inspect_server_support(&s.protocol, &s.raw);
        s.transport = transport;
        s.unsupported_reason = reason;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAmneziaConfig {
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub manual: bool,
}

pub const MANUAL_PROVIDER_ID: &str = "manual";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    #[serde(default)]
    pub id: String,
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
            "Не удалось распознать формат. Поддерживаются: подписки, vless://, trojan://, ss://, vmess://, hysteria2://, tuic://, amneziawg://, awg://, vpn:// и .conf файлы."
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

pub fn make_provider_id(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return MANUAL_PROVIDER_ID.to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(trimmed.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    format!("sub-{short}")
}

fn make_scoped_server_id(provider_id: &str, raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(provider_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    format!("srv-{short}")
}

fn normalize_provider(info: &mut SubscriptionInfo) {
    let id = if info.url.trim().is_empty() {
        MANUAL_PROVIDER_ID.to_string()
    } else {
        make_provider_id(&info.url)
    };
    let is_manual = id == MANUAL_PROVIDER_ID;
    info.id = id.clone();
    if info.title.trim().is_empty() {
        info.title = if is_manual {
            "Добавленные вручную".to_string()
        } else {
            Url::parse(info.url.trim())
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .unwrap_or_else(|| "Подписка".to_string())
        };
    }
    for srv in &mut info.servers {
        srv.manual = is_manual;
        srv.provider_id = id.clone();
        srv.provider_title = info.title.clone();
        srv.id = make_scoped_server_id(&id, &srv.raw);
    }
    for cfg in &mut info.raw_amnezia_configs {
        cfg.manual = is_manual;
    }
    refresh_expiry(info);
    enrich_server_support(&mut info.servers);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SubscriptionsStore {
    version: u32,
    subscriptions: Vec<SubscriptionInfo>,
}

fn read_store_raw(app_data_dir: &Path) -> Option<(String, bool)> {
    let path = app_data_dir.join("subscription.json");
    let raw = fs::read_to_string(path).ok()?;
    if let Some(rest) = raw.strip_prefix(DPAPI_PREFIX) {
        #[cfg(target_os = "windows")]
        {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let cipher = STANDARD.decode(rest.trim()).ok()?;
            let plain = dpapi_unprotect(&cipher).ok()?;
            Some((String::from_utf8(plain).ok()?, false))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = rest;
            None
        }
    } else {
        Some((raw, true))
    }
}

pub fn load_all(app_data_dir: &Path) -> Vec<SubscriptionInfo> {
    let Some((data, was_plaintext)) = read_store_raw(app_data_dir) else {
        return Vec::new();
    };

    let mut migrated = false;
    let mut list: Vec<SubscriptionInfo> = if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
        if v.get("subscriptions").and_then(|s| s.as_array()).is_some() {
            match serde_json::from_value::<SubscriptionsStore>(v) {
                Ok(store) => store.subscriptions,
                Err(_) => return Vec::new(),
            }
        } else if let Ok(legacy) = serde_json::from_value::<SubscriptionInfo>(v) {
            migrated = true;
            if !legacy.url.trim().is_empty()
                && legacy.servers.iter().any(|s| s.manual)
                && legacy.servers.iter().any(|s| !s.manual)
            {
                let mut url_sub = legacy.clone();
                url_sub.servers.retain(|s| !s.manual);
                url_sub.raw_amnezia_configs.retain(|c| !c.manual);

                let manual_servers: Vec<ServerProfile> =
                    legacy.servers.into_iter().filter(|s| s.manual).collect();
                let manual_cfgs: Vec<RawAmneziaConfig> =
                    legacy.raw_amnezia_configs.into_iter().filter(|c| c.manual).collect();
                let manual_sub = SubscriptionInfo {
                    id: MANUAL_PROVIDER_ID.to_string(),
                    url: String::new(),
                    title: "Добавленные вручную".to_string(),
                    is_active: true,
                    is_unlimited: true,
                    expire_timestamp: None,
                    expire_label: "бессрочно".to_string(),
                    upload_bytes: 0,
                    download_bytes: 0,
                    total_bytes: 0,
                    devices_used: None,
                    devices_limit: None,
                    update_interval_hours: None,
                    hwid: legacy.hwid,
                    servers: manual_servers,
                    raw_amnezia_configs: manual_cfgs,
                    fetched_at: Utc::now().timestamp_millis(),
                };
                vec![url_sub, manual_sub]
            } else {
                vec![legacy]
            }
        } else {
            return Vec::new();
        }
    } else {
        return Vec::new();
    };

    for info in &mut list {
        normalize_provider(info);
    }
    list.retain(|info| !info.servers.is_empty());

    if migrated || was_plaintext {
        #[cfg(target_os = "windows")]
        let _ = save_all(app_data_dir, &list);
        #[cfg(not(target_os = "windows"))]
        if migrated {
            let _ = save_all(app_data_dir, &list);
        }
    }
    list
}

pub fn save_all(app_data_dir: &Path, subscriptions: &[SubscriptionInfo]) -> Result<(), String> {
    if subscriptions.is_empty() {
        return clear(app_data_dir);
    }
    fs::create_dir_all(app_data_dir).map_err(|e| format!("Не удалось создать папку данных: {e}"))?;
    let store = SubscriptionsStore {
        version: 2,
        subscriptions: subscriptions.to_vec(),
    };
    let json = serde_json::to_string_pretty(&store).map_err(|e| e.to_string())?;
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
    fs::write(&tmp, payload).map_err(|e| format!("Не удалось сохранить подписки: {e}"))?;
    fs::rename(&tmp, app_data_dir.join("subscription.json"))
        .map_err(|e| format!("Не удалось сохранить подписки: {e}"))
}

pub fn upsert_subscription(
    app_data_dir: &Path,
    mut fresh: SubscriptionInfo,
) -> Result<Vec<SubscriptionInfo>, String> {
    normalize_provider(&mut fresh);
    let mut list = load_all(app_data_dir);
    if let Some(existing) = list.iter_mut().find(|s| s.id == fresh.id) {
        *existing = fresh;
    } else {
        list.push(fresh);
    }
    save_all(app_data_dir, &list)?;
    Ok(list)
}

pub fn add_manual_servers(
    app_data_dir: &Path,
    parsed: SubscriptionInfo,
) -> Result<Vec<SubscriptionInfo>, String> {
    let mut list = load_all(app_data_dir);
    let pos = match list.iter().position(|s| s.id == MANUAL_PROVIDER_ID) {
        Some(i) => i,
        None => {
            list.push(SubscriptionInfo {
                id: MANUAL_PROVIDER_ID.to_string(),
                url: String::new(),
                title: "Добавленные вручную".to_string(),
                is_active: true,
                is_unlimited: true,
                expire_timestamp: None,
                expire_label: "бессрочно".to_string(),
                upload_bytes: 0,
                download_bytes: 0,
                total_bytes: 0,
                devices_used: None,
                devices_limit: None,
                update_interval_hours: None,
                hwid: parsed.hwid.clone(),
                servers: Vec::new(),
                raw_amnezia_configs: Vec::new(),
                fetched_at: Utc::now().timestamp_millis(),
            });
            list.len() - 1
        }
    };

    let group = &mut list[pos];
    for srv in parsed.servers {
        if !group.servers.iter().any(|s| s.raw == srv.raw) {
            group.servers.push(srv);
        }
    }
    for cfg in parsed.raw_amnezia_configs {
        if !group.raw_amnezia_configs.iter().any(|c| c.content == cfg.content) {
            group.raw_amnezia_configs.push(cfg);
        }
    }
    normalize_provider(group);
    save_all(app_data_dir, &list)?;
    Ok(list)
}

pub fn remove_provider(
    app_data_dir: &Path,
    provider_id: &str,
) -> Result<Vec<SubscriptionInfo>, String> {
    let mut list = load_all(app_data_dir);
    list.retain(|s| s.id != provider_id);
    save_all(app_data_dir, &list)?;
    Ok(list)
}

fn refresh_expiry(info: &mut SubscriptionInfo) {
    let (active, unlimited, label) = format_expire_label(info.expire_timestamp);
    let used = info.upload_bytes.saturating_add(info.download_bytes);
    info.is_active = active && (info.total_bytes == 0 || used < info.total_bytes);
    info.is_unlimited = unlimited;
    info.expire_label = label;
}

pub fn clear(app_data_dir: &Path) -> Result<(), String> {
    let path = app_data_dir.join("subscription.json");
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn delete_server(app_data_dir: &Path, server_id: &str) -> Result<Vec<SubscriptionInfo>, String> {
    let mut list = load_all(app_data_dir);
    let mut target: Option<(usize, usize)> = None;
    for (pi, provider) in list.iter().enumerate() {
        if let Some(si) = provider.servers.iter().position(|s| s.id == server_id) {
            target = Some((pi, si));
            break;
        }
    }
    let Some((pi, si)) = target else {
        return Ok(list);
    };
    if list[pi].id != MANUAL_PROVIDER_ID {
        return Err("Серверы из подписки нельзя удалять по отдельности — удалите саму подписку".to_string());
    }
    let removed_raw = list[pi].servers.remove(si).raw;
    if !list[pi].servers.iter().any(|s| s.raw == removed_raw) {
        list[pi].raw_amnezia_configs.retain(|c| c.content != removed_raw);
    }
    if list[pi].servers.is_empty() {
        list.remove(pi);
    }
    save_all(app_data_dir, &list)?;
    Ok(list)
}

const FETCH_PROFILES: &[(&str, bool, Option<&str>)] = &[
    ("INCY/1.0 (Clonet.vpn Windows)", true, None),
    ("Happ/3.8.2/windows/x64", true, Some("3.8.2")),
    ("v2RayTun/2.5.0", true, Some("2.5.0")),
    ("Happ/2.5.0", true, None),
    ("v2rayNG/1.9.16", false, None),
    ("HiddifyNext/2.0.5", false, None),
    ("v2rayN/7.0", false, None),
];

pub async fn fetch(
    url: &str,
    device: &DeviceHeaders,
    log_dir: Option<&Path>,
) -> Result<SubscriptionInfo, String> {
    let mut last_err: Option<String> = None;
    let mut fallback_stub: Option<SubscriptionInfo> = None;

    for (ua, send_hwid, app_version) in FETCH_PROFILES {
        let (outcome, trace) = fetch_once(url, device, ua, *send_hwid, *app_version).await;
        if let Some(dir) = log_dir {
            crate::logs::append_sub_log(dir, &format!("UA={ua} -> {trace}"));
        }
        match outcome {
            FetchOutcome::Ok(info) => return Ok(info),
            FetchOutcome::Stub(info) => {
                if fallback_stub.is_none() {
                    fallback_stub = Some(info);
                }
            }
            FetchOutcome::Fatal(err) => return Err(err),
            FetchOutcome::Retryable(err) => {
                if last_err.is_none()
                    || err.contains("HTML")
                    || err.contains("YAML")
                    || err.contains("JSON")
                    || err.contains("неподдержива")
                {
                    last_err = Some(err);
                }
            }
        }
    }

    if let Some(stub) = fallback_stub {
        return Ok(stub);
    }

    Err(last_err.unwrap_or_else(|| "По ссылке нет ни одного сервера — прежний список сохранён".to_string()))
}

enum FetchOutcome {
    Ok(SubscriptionInfo),
    Stub(SubscriptionInfo),
    Retryable(String),
    Fatal(String),
}

fn is_unsupported_notice(name: &str) -> bool {
    let low = name.to_lowercase();
    [
        "не поддерживается",
        "неподдерживаем",
        "unsupported",
        "not supported",
        "используйте happ",
        "use happ",
        "скачайте",
        "download happ",
        "only happ",
        "только happ",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

fn is_dummy_endpoint(srv: &ServerProfile) -> bool {
    if srv.port <= 1 {
        return true;
    }
    let addr = srv.address.trim().to_lowercase();
    matches!(
        addr.as_str(),
        "" | "unknown"
            | "0.0.0.0"
            | "127.0.0.1"
            | "localhost"
            | "::1"
            | "::"
            | "example.com"
            | "none"
            | "null"
            | "1.1.1.1"
            | "8.8.8.8"
    )
}

fn is_placeholder_response(servers: &[ServerProfile]) -> bool {
    !servers.is_empty()
        && (servers.iter().any(|s| is_unsupported_notice(&s.name))
            || servers.iter().all(is_dummy_endpoint))
}

async fn fetch_once(
    url: &str,
    device: &DeviceHeaders,
    user_agent: &str,
    send_hwid: bool,
    app_version: Option<&str>,
) -> (FetchOutcome, String) {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .user_agent(user_agent)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Ошибка HTTP-клиента: {e}");
            return (FetchOutcome::Fatal(msg.clone()), format!("ошибка: {msg}"));
        }
    };

    let mut req = client.get(url);
    if send_hwid {
        req = req
            .header("x-hwid", &device.hwid)
            .header("x-device-os", &device.os)
            .header("x-ver-os", &device.os_version)
            .header("x-device-model", &device.model);
    }
    if let Some(ver) = app_version {
        req = req.header("x-app-version", ver);
    }

    let mut resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let msg = describe_fetch_error(&e);
            return (FetchOutcome::Fatal(msg.clone()), format!("ошибка: {msg}"));
        }
    };

    if resp
        .content_length()
        .is_some_and(|n| n > MAX_SUBSCRIPTION_BYTES as u64)
    {
        let msg = "Ответ сервера подписки слишком большой (больше 4 МБ)".to_string();
        return (FetchOutcome::Fatal(msg), "ошибка: ответ > 4 МБ".to_string());
    }

    let status = resp.status();
    let headers = resp.headers().clone();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = match resp.chunk().await {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Ошибка чтения ответа: {e}");
            return (FetchOutcome::Fatal(msg), "ошибка чтения тела".to_string());
        }
    } {
        if buf.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            let msg = "Ответ сервера подписки слишком большой (больше 4 МБ)".to_string();
            return (FetchOutcome::Fatal(msg), "ошибка: ответ > 4 МБ".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&buf).into_owned();

    if !status.is_success() {
        let msg = body.trim();
        let err = if msg.is_empty() || msg.starts_with('<') {
            format!("Сервер вернул ошибку HTTP {status}")
        } else {
            msg.chars().take(300).collect()
        };
        let trace = format!("HTTP {status} (ошибка)");
        if matches!(status.as_u16(), 400 | 401 | 403 | 406 | 422) {
            return (FetchOutcome::Retryable(err), trace);
        }
        return (FetchOutcome::Fatal(err), trace);
    }

    let info = parse_response(url, &headers, &body, &device.hwid);
    // Пустой ответ (заглушка провайдера, страница входа Wi-Fi) не должен стирать
    // уже сохранённые серверы.
    if info.servers.is_empty() {
        let reason = diagnose_empty_body(&body);
        let trace = format!("HTTP {status} (0 серверов: {reason})");
        return (FetchOutcome::Retryable(reason), trace);
    }
    let n = info.servers.len();
    if is_placeholder_response(&info.servers) {
        return (
            FetchOutcome::Stub(info),
            format!("HTTP {status} (заглушка: {n})"),
        );
    }
    let decoded = decode_body_if_base64(&body);
    let kind = if decoded.trim_start().starts_with('{') || decoded.trim_start().starts_with('[') {
        "JSON"
    } else {
        "URI"
    };
    (
        FetchOutcome::Ok(info),
        format!("HTTP {status} (ok {kind}: {n})"),
    )
}

fn diagnose_empty_body(body: &str) -> String {
    let decoded = decode_body_if_base64(body);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return "Сервер вернул пустой ответ — прежний список сохранён".to_string();
    }
    let low = trimmed.to_lowercase();
    if low.starts_with("<!doctype")
        || low.starts_with("<html")
        || low.starts_with("<head")
        || low.starts_with("<body")
        || trimmed.starts_with('<')
    {
        return "Сервер вернул HTML-страницу вместо списка серверов".to_string();
    }
    if (low.contains("\nproxies:") || low.starts_with("proxies:"))
        || (low.contains("proxy-groups:") && low.contains("rules:"))
    {
        return "Формат Clash (YAML) пока не поддерживается".to_string();
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return "Сервер вернул JSON-конфиг — этот формат пока не поддерживается".to_string();
    }
    let mut found_schemes: Vec<String> = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim().to_lowercase();
        if let Some((scheme, _)) = l.split_once("://") {
            if !scheme.is_empty()
                && scheme.len() <= 16
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
                && !found_schemes.contains(&scheme.to_string())
            {
                found_schemes.push(scheme.to_string());
                if found_schemes.len() >= 3 {
                    break;
                }
            }
        }
    }
    if !found_schemes.is_empty() {
        let list = found_schemes
            .iter()
            .map(|s| format!("{s}://"))
            .collect::<Vec<_>>()
            .join(", ");
        return format!("Найдены неподдерживаемые ссылки ({list})");
    }
    "По ссылке нет ни одного поддерживаемого сервера — прежний список сохранён".to_string()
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
    if trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || [
            "vless://",
            "trojan://",
            "ss://",
            "vmess://",
            "hysteria2://",
            "hy2://",
            "tuic://",
            "amneziawg://",
            "awg://",
            "wg://",
            "wireguard://",
            "vpn://",
            "[Interface]",
        ]
        .iter()
        .any(|marker| trimmed.contains(marker))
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
    [
        "vless://",
        "trojan://",
        "ss://",
        "vmess://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "amneziawg://",
        "awg://",
        "wg://",
        "wireguard://",
        "vpn://",
    ]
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
    if t.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("base64:")) {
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
        let rest = if trimmed
            .get(..15)
            .is_some_and(|p| p.eq_ignore_ascii_case("#profile-title:"))
        {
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

    // JSON-подписки: XRAY_JSON (массив или объект от Remnawave/Happ) и sing-box JSON.
    let decoded_start = decoded.trim_start();
    if decoded_start.starts_with('{') || decoded_start.starts_with('[') {
        servers.extend(parse_json_servers(decoded_start));
    }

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
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        }
    }

    // Extract URI lines (vless://, trojan://, ss://, vmess://, hysteria2://, hy2://, tuic://, amneziawg://, awg://, wg://, wireguard://, vpn://)
    for line in decoded.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("vless://") {
            let parsed = Url::parse(trimmed).ok();
            let addr = parsed
                .as_ref()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            let port = parsed.as_ref().and_then(|u| u.port()).unwrap_or(443);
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
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        } else if lower.starts_with("trojan://") {
            let parsed = Url::parse(trimmed).ok();
            let addr = parsed
                .as_ref()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            let port = parsed.as_ref().and_then(|u| u.port()).unwrap_or(443);
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("Trojan · {addr}")
            } else {
                label
            };
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Trojan,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        } else if lower.starts_with("ss://") {
            let (addr, port) = parse_ss_endpoint(trimmed).unwrap_or(("unknown".to_string(), 8388));
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("SS · {addr}")
            } else {
                label
            };
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Shadowsocks,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        } else if lower.starts_with("vmess://") {
            if let Some((addr, port, ps)) = parse_vmess_summary(trimmed) {
                let name = if ps.is_empty() {
                    format!("VMess · {addr}")
                } else {
                    ps
                };
                servers.push(ServerProfile {
                    id: make_server_id(trimmed),
                    name: name.clone(),
                    country: name,
                    protocol: ProtocolType::Vmess,
                    address: addr,
                    port,
                    raw: trimmed.to_string(),
                    manual: false,
                    transport: None,
                    unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
                });
            }
        } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
            let parsed = Url::parse(trimmed).ok();
            let addr = parsed
                .as_ref()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            let port = parsed.as_ref().and_then(|u| u.port()).unwrap_or(443);
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("Hy2 · {addr}")
            } else {
                label
            };
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Hysteria2,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        } else if lower.starts_with("tuic://") {
            let parsed = Url::parse(trimmed).ok();
            let addr = parsed
                .as_ref()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            let port = parsed.as_ref().and_then(|u| u.port()).unwrap_or(443);
            let label = decode_fragment(trimmed);
            let name = if label.is_empty() {
                format!("TUIC · {addr}")
            } else {
                label
            };
            servers.push(ServerProfile {
                id: make_server_id(trimmed),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Tuic,
                address: addr,
                port,
                raw: trimmed.to_string(),
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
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
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            });
        }
    }

    // Повторы одного ключа давали одинаковые строки в списке.
    let mut seen = std::collections::HashSet::new();
    servers.retain(|s: &ServerProfile| seen.insert(s.raw.clone()));
    enrich_server_support(&mut servers);

    let mut info = SubscriptionInfo {
        id: make_provider_id(url),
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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn json_str(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn json_u16(v: &serde_json::Value, key: &str) -> Option<u16> {
    match v.get(key) {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_u32(v: &serde_json::Value, key: &str) -> Option<u32> {
    match v.get(key) {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|p| u32::try_from(p).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_bool(v: &serde_json::Value, key: &str) -> bool {
    match v.get(key) {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
        Some(serde_json::Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn json_alpn(v: &serde_json::Value) -> Option<String> {
    match v.get("alpn") {
        Some(serde_json::Value::Array(arr)) => {
            let list: Vec<&str> = arr
                .iter()
                .filter_map(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            (!list.is_empty()).then(|| list.join(","))
        }
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        _ => None,
    }
}

fn is_generic_tag(tag: &str) -> bool {
    matches!(
        tag.trim().to_ascii_lowercase().as_str(),
        "" | "proxy" | "direct" | "block" | "dns" | "dns-out" | "auto" | "select" | "default" | "outbound"
    )
}

fn pick_node_name(doc_remark: Option<&str>, ob: &serde_json::Value, proto_label: &str, host: &str) -> String {
    if let Some(r) = doc_remark.map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_string();
    }
    if let Some(tag) = json_str(ob, "tag").filter(|t| !is_generic_tag(t)) {
        return tag;
    }
    format!("{proto_label} · {host}")
}

fn push_query(q: &mut Vec<String>, k: &str, v: Option<String>) {
    if let Some(val) = v {
        if !val.trim().is_empty() {
            q.push(format!("{k}={}", percent_encode(val.trim())));
        }
    }
}

fn parse_json_servers(decoded: &str) -> Vec<ServerProfile> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(decoded) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match val {
        serde_json::Value::Array(items) => {
            for item in &items {
                extract_servers_from_config(item, &mut out);
            }
        }
        serde_json::Value::Object(_) => {
            extract_servers_from_config(&val, &mut out);
        }
        _ => {}
    }
    out
}

fn extract_servers_from_config(doc: &serde_json::Value, out: &mut Vec<ServerProfile>) {
    let doc_remark = json_str(doc, "remarks").or_else(|| json_str(doc, "name"));
    let Some(outbounds) = doc.get("outbounds").and_then(|v| v.as_array()) else {
        return;
    };
    for ob in outbounds {
        if ob.get("protocol").is_some() {
            if let Some(srv) = xray_outbound_to_server(ob, doc_remark.as_deref()) {
                out.push(srv);
            }
        } else if ob.get("type").is_some() {
            if let Some(srv) = singbox_outbound_to_server(ob, doc_remark.as_deref()) {
                out.push(srv);
            }
        }
    }
}

fn extract_xray_stream_query(stream: Option<&serde_json::Value>, default_sec: &str) -> (String, String, Vec<String>, Option<String>, Option<String>, Option<String>, Option<String>) {
    let mut q = Vec::new();
    let Some(ss) = stream else {
        let mut q2 = Vec::new();
        if default_sec != "none" {
            push_query(&mut q2, "security", Some(default_sec.to_string()));
        }
        return ("tcp".to_string(), default_sec.to_string(), q2, None, None, None, None);
    };

    let raw_net = json_str(ss, "network").unwrap_or_else(|| "tcp".to_string()).to_lowercase();
    let net = if raw_net == "raw" { "tcp".to_string() } else { raw_net };
    let sec = json_str(ss, "security")
        .unwrap_or_else(|| default_sec.to_string())
        .to_lowercase();

    push_query(&mut q, "type", Some(net.clone()));
    if sec != "none" {
        push_query(&mut q, "security", Some(sec.clone()));
    }

    let mut sni_out = None;
    let mut fp_out = None;
    let mut alpn_out = None;
    let mut host_out = None;
    let mut path_out = None;

    if sec == "reality" {
        if let Some(rs) = ss.get("realitySettings") {
            let sni = json_str(rs, "serverName");
            let fp = json_str(rs, "fingerprint");
            sni_out = sni.clone();
            fp_out = fp.clone();
            push_query(&mut q, "sni", sni);
            push_query(&mut q, "fp", fp);
            push_query(&mut q, "pbk", json_str(rs, "publicKey"));
            push_query(&mut q, "sid", json_str(rs, "shortId"));
        }
    } else if sec == "tls" {
        if let Some(ts) = ss.get("tlsSettings") {
            let sni = json_str(ts, "serverName");
            let fp = json_str(ts, "fingerprint");
            let alpn = json_alpn(ts);
            sni_out = sni.clone();
            fp_out = fp.clone();
            alpn_out = alpn.clone();
            push_query(&mut q, "sni", sni);
            push_query(&mut q, "fp", fp);
            push_query(&mut q, "alpn", alpn);
            if json_bool(ts, "allowInsecure") {
                push_query(&mut q, "allowInsecure", Some("1".to_string()));
            }
        }
    }

    match net.as_str() {
        "ws" => {
            if let Some(ws) = ss.get("wsSettings") {
                let path = json_str(ws, "path");
                let host = json_str(ws, "host").or_else(|| {
                    ws.get("headers")
                        .and_then(|h| json_str(h, "Host").or_else(|| json_str(h, "host")))
                });
                path_out = path.clone();
                host_out = host.clone();
                push_query(&mut q, "path", path);
                push_query(&mut q, "host", host);
            }
        }
        "grpc" => {
            if let Some(gs) = ss.get("grpcSettings") {
                let sn = json_str(gs, "serviceName");
                path_out = sn.clone();
                push_query(&mut q, "serviceName", sn);
            }
        }
        "httpupgrade" => {
            if let Some(hu) = ss.get("httpupgradeSettings") {
                let path = json_str(hu, "path");
                let host = json_str(hu, "host");
                path_out = path.clone();
                host_out = host.clone();
                push_query(&mut q, "path", path);
                push_query(&mut q, "host", host);
            }
        }
        "http" | "h2" => {
            if let Some(hs) = ss.get("httpSettings") {
                let path = json_str(hs, "path");
                let host = match hs.get("host") {
                    Some(serde_json::Value::Array(arr)) => {
                        let list: Vec<&str> = arr
                            .iter()
                            .filter_map(|x| x.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect();
                        (!list.is_empty()).then(|| list.join(","))
                    }
                    Some(serde_json::Value::String(s)) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    }
                    _ => None,
                };
                path_out = path.clone();
                host_out = host.clone();
                push_query(&mut q, "path", path);
                push_query(&mut q, "host", host);
            }
        }
        _ => {}
    }

    (net, sec, q, sni_out, fp_out, alpn_out, host_out.map(|h| format!("{h}\0{}", path_out.clone().unwrap_or_default())).or_else(|| path_out.map(|p| format!("\0{p}"))))
}

fn split_host_path(packed: Option<String>) -> (String, String) {
    match packed {
        Some(s) => {
            let (h, p) = s.split_once('\0').unwrap_or((s.as_str(), ""));
            (h.to_string(), p.to_string())
        }
        None => (String::new(), String::new()),
    }
}

fn xray_outbound_to_server(ob: &serde_json::Value, doc_remark: Option<&str>) -> Option<ServerProfile> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let proto = json_str(ob, "protocol")?.to_lowercase();
    if matches!(
        proto.as_str(),
        "freedom" | "blackhole" | "direct" | "block" | "dns" | "loopback"
    ) {
        return None;
    }
    let settings = ob.get("settings")?;
    let stream = ob.get("streamSettings");

    match proto.as_str() {
        "vless" => {
            // Support both nested (vnext[0].users[0]) and flat Xray syntax.
            let (addr, port, uuid, flow, encryption) = if let Some(vnext) = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let user = vnext
                    .get("users")
                    .and_then(|u| u.as_array())
                    .and_then(|a| a.first())?;
                (
                    json_str(vnext, "address")?,
                    json_u16(vnext, "port").unwrap_or(443),
                    json_str(user, "id")?,
                    json_str(user, "flow"),
                    json_str(user, "encryption"),
                )
            } else {
                (
                    json_str(settings, "address")?,
                    json_u16(settings, "port").unwrap_or(443),
                    json_str(settings, "id")?,
                    json_str(settings, "flow"),
                    json_str(settings, "encryption"),
                )
            };
            let name = pick_node_name(doc_remark, ob, "VLESS", &addr);
            let (_, _, mut q, _, _, _, _) = extract_xray_stream_query(stream, "none");
            push_query(&mut q, "flow", flow);
            if let Some(enc) = encryption.filter(|e| !e.eq_ignore_ascii_case("none")) {
                push_query(&mut q, "encryption", Some(enc));
            }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let raw = format!(
                "vless://{}@{}{qs}#{}",
                percent_encode(&uuid),
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vless,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "trojan" => {
            let (addr, port, password) = if let Some(s) = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                (
                    json_str(s, "address")?,
                    json_u16(s, "port").unwrap_or(443),
                    json_str(s, "password")?,
                )
            } else {
                (
                    json_str(settings, "address")?,
                    json_u16(settings, "port").unwrap_or(443),
                    json_str(settings, "password")?,
                )
            };
            let name = pick_node_name(doc_remark, ob, "Trojan", &addr);
            let (_, _, q, _, _, _, _) = extract_xray_stream_query(stream, "tls");
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let raw = format!(
                "trojan://{}@{}{qs}#{}",
                percent_encode(&password),
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Trojan,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "shadowsocks" => {
            let (addr, port, method, password) = if let Some(s) = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                (
                    json_str(s, "address")?,
                    json_u16(s, "port").unwrap_or(8388),
                    json_str(s, "method")?,
                    json_str(s, "password")?,
                )
            } else {
                (
                    json_str(settings, "address")?,
                    json_u16(settings, "port").unwrap_or(8388),
                    json_str(settings, "method")?,
                    json_str(settings, "password")?,
                )
            };
            let name = pick_node_name(doc_remark, ob, "SS", &addr);
            let userinfo = STANDARD.encode(format!("{method}:{password}").as_bytes());
            let raw = format!(
                "ss://{userinfo}@{}#{}",
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Shadowsocks,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "vmess" => {
            let (addr, port, uuid, aid, scy) = if let Some(vnext) = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let user = vnext
                    .get("users")
                    .and_then(|u| u.as_array())
                    .and_then(|a| a.first())?;
                (
                    json_str(vnext, "address")?,
                    json_u16(vnext, "port").unwrap_or(443),
                    json_str(user, "id")?,
                    json_u32(user, "alterId").unwrap_or(0),
                    json_str(user, "security").unwrap_or_else(|| "auto".to_string()),
                )
            } else {
                (
                    json_str(settings, "address")?,
                    json_u16(settings, "port").unwrap_or(443),
                    json_str(settings, "id")?,
                    json_u32(settings, "alterId").unwrap_or(0),
                    json_str(settings, "security").unwrap_or_else(|| "auto".to_string()),
                )
            };
            let name = pick_node_name(doc_remark, ob, "VMess", &addr);
            let (net, sec, _, sni, fp, alpn, hp) = extract_xray_stream_query(stream, "none");
            let (host, path) = split_host_path(hp);
            let obj = serde_json::json!({
                "v": "2",
                "ps": name,
                "add": addr,
                "port": port.to_string(),
                "id": uuid,
                "aid": aid.to_string(),
                "scy": scy,
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": if sec == "tls" { "tls" } else { "" },
                "sni": sni.unwrap_or_default(),
                "alpn": alpn.unwrap_or_default(),
                "fp": fp.unwrap_or_default(),
            });
            let raw = format!("vmess://{}", STANDARD.encode(obj.to_string().as_bytes()));
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vmess,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        _ => None,
    }
}

fn push_singbox_tls_transport(
    ob: &serde_json::Value,
    q: &mut Vec<String>,
) -> (String, String, Option<String>, Option<String>, Option<String>, String, String) {
    let mut sec = "none".to_string();
    let mut sni_out = None;
    let mut fp_out = None;
    let mut alpn_out = None;
    if let Some(tls) = ob.get("tls").filter(|t| json_bool(t, "enabled")) {
        let reality = tls.get("reality").filter(|r| json_bool(r, "enabled"));
        sec = if reality.is_some() { "reality".to_string() } else { "tls".to_string() };
        push_query(q, "security", Some(sec.clone()));
        let sni = json_str(tls, "server_name");
        sni_out = sni.clone();
        push_query(q, "sni", sni);
        if let Some(fp) = tls.get("utls").and_then(|u| json_str(u, "fingerprint")) {
            fp_out = Some(fp.clone());
            push_query(q, "fp", Some(fp));
        }
        if let Some(r) = reality {
            push_query(q, "pbk", json_str(r, "public_key"));
            push_query(q, "sid", json_str(r, "short_id"));
        } else {
            let alpn = json_alpn(tls);
            alpn_out = alpn.clone();
            push_query(q, "alpn", alpn);
            if json_bool(tls, "insecure") {
                push_query(q, "insecure", Some("1".to_string()));
            }
        }
    }

    let mut net = "tcp".to_string();
    let mut host_out = String::new();
    let mut path_out = String::new();
    if let Some(tr) = ob.get("transport") {
        if let Some(t) = json_str(tr, "type") {
            net = t.to_lowercase();
            push_query(q, "type", Some(net.clone()));
            match net.as_str() {
                "ws" => {
                    if let Some(p) = json_str(tr, "path") {
                        path_out = p.clone();
                        push_query(q, "path", Some(p));
                    }
                    let h = json_str(tr, "host").or_else(|| {
                        tr.get("headers")
                            .and_then(|hd| json_str(hd, "Host").or_else(|| json_str(hd, "host")))
                    });
                    if let Some(hv) = h {
                        host_out = hv.clone();
                        push_query(q, "host", Some(hv));
                    }
                }
                "grpc" => {
                    if let Some(sn) = json_str(tr, "service_name") {
                        path_out = sn.clone();
                        push_query(q, "serviceName", Some(sn));
                    }
                }
                "httpupgrade" | "http" | "h2" => {
                    if let Some(p) = json_str(tr, "path") {
                        path_out = p.clone();
                        push_query(q, "path", Some(p));
                    }
                    let h = match tr.get("host") {
                        Some(serde_json::Value::Array(arr)) => {
                            let list: Vec<&str> = arr
                                .iter()
                                .filter_map(|x| x.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .collect();
                            (!list.is_empty()).then(|| list.join(","))
                        }
                        Some(serde_json::Value::String(s)) => {
                            let t = s.trim();
                            (!t.is_empty()).then(|| t.to_string())
                        }
                        _ => None,
                    };
                    if let Some(hv) = h {
                        host_out = hv.clone();
                        push_query(q, "host", Some(hv));
                    }
                }
                _ => {}
            }
        }
    }

    (sec, net, sni_out, fp_out, alpn_out, host_out, path_out)
}

fn singbox_outbound_to_server(ob: &serde_json::Value, doc_remark: Option<&str>) -> Option<ServerProfile> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let kind = json_str(ob, "type")?.to_lowercase();
    if matches!(
        kind.as_str(),
        "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return None;
    }
    let addr = json_str(ob, "server")?;
    let port = json_u16(ob, "server_port").unwrap_or(443);

    match kind.as_str() {
        "vless" => {
            let uuid = json_str(ob, "uuid")?;
            let name = pick_node_name(doc_remark, ob, "VLESS", &addr);
            let mut q = Vec::new();
            push_singbox_tls_transport(ob, &mut q);
            push_query(&mut q, "flow", json_str(ob, "flow"));
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let raw = format!(
                "vless://{}@{}{qs}#{}",
                percent_encode(&uuid),
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vless,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "trojan" => {
            let password = json_str(ob, "password")?;
            let name = pick_node_name(doc_remark, ob, "Trojan", &addr);
            let mut q = Vec::new();
            push_singbox_tls_transport(ob, &mut q);
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let raw = format!(
                "trojan://{}@{}{qs}#{}",
                percent_encode(&password),
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Trojan,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "shadowsocks" => {
            let method = json_str(ob, "method")?;
            let password = json_str(ob, "password")?;
            let name = pick_node_name(doc_remark, ob, "SS", &addr);
            let userinfo = STANDARD.encode(format!("{method}:{password}").as_bytes());
            let raw = format!(
                "ss://{userinfo}@{}#{}",
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Shadowsocks,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "vmess" => {
            let uuid = json_str(ob, "uuid")?;
            let aid = json_u32(ob, "alter_id").unwrap_or(0);
            let scy = json_str(ob, "security").unwrap_or_else(|| "auto".to_string());
            let name = pick_node_name(doc_remark, ob, "VMess", &addr);
            let mut q = Vec::new();
            let (sec, net, sni, fp, alpn, host, path) = push_singbox_tls_transport(ob, &mut q);
            let obj = serde_json::json!({
                "v": "2",
                "ps": name,
                "add": addr,
                "port": port.to_string(),
                "id": uuid,
                "aid": aid.to_string(),
                "scy": scy,
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": if sec == "tls" { "tls" } else { "" },
                "sni": sni.unwrap_or_default(),
                "alpn": alpn.unwrap_or_default(),
                "fp": fp.unwrap_or_default(),
            });
            let raw = format!("vmess://{}", STANDARD.encode(obj.to_string().as_bytes()));
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Vmess,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "hysteria2" => {
            let password = json_str(ob, "password")?;
            let name = pick_node_name(doc_remark, ob, "Hy2", &addr);
            let mut q = Vec::new();
            push_singbox_tls_transport(ob, &mut q);
            if let Some(obfs) = ob.get("obfs") {
                push_query(&mut q, "obfs", json_str(obfs, "type"));
                push_query(&mut q, "obfs-password", json_str(obfs, "password"));
            }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let raw = format!(
                "hysteria2://{}@{}{qs}#{}",
                percent_encode(&password),
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Hysteria2,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        "tuic" => {
            let uuid = json_str(ob, "uuid")?;
            let password = json_str(ob, "password").unwrap_or_default();
            let name = pick_node_name(doc_remark, ob, "TUIC", &addr);
            let mut q = Vec::new();
            push_singbox_tls_transport(ob, &mut q);
            push_query(&mut q, "congestion_control", json_str(ob, "congestion_control"));
            push_query(&mut q, "udp_relay_mode", json_str(ob, "udp_relay_mode"));
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let auth = if password.is_empty() {
                percent_encode(&uuid)
            } else {
                format!("{}:{}", percent_encode(&uuid), percent_encode(&password))
            };
            let raw = format!(
                "tuic://{auth}@{}{qs}#{}",
                format_host_port(&addr, port),
                percent_encode(&name)
            );
            Some(ServerProfile {
                id: make_server_id(&raw),
                name: name.clone(),
                country: name,
                protocol: ProtocolType::Tuic,
                address: addr,
                port,
                raw,
                manual: false,
                transport: None,
                unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
            })
        }
        _ => None,
    }
}

/// Вид «AmneziaWG · адрес»: с номером вместо адреса заголовком на экране была цифра «1».
fn default_awg_name(addr: &str, idx: usize) -> String {
    if addr.is_empty() {
        format!("AmneziaWG · Конфиг {}", idx + 1)
    } else {
        format!("AmneziaWG · {addr}")
    }
}

fn parse_ss_endpoint(uri: &str) -> Option<(String, u16)> {
    let rest = uri.split_once("://")?.1;
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag).trim();
    if let Some((_, hostport)) = no_query.rsplit_once('@') {
        return split_endpoint(hostport);
    }
    let decoded = crate::awg::decode_base64_any(no_query)
        .and_then(|b| String::from_utf8(b).ok())?;
    let (_, hostport) = decoded.rsplit_once('@')?;
    split_endpoint(hostport)
}

fn parse_vmess_summary(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri.split_once("://")?.1.trim();
    let b64 = rest.split('#').next().unwrap_or(rest).trim();
    let decoded = crate::awg::decode_base64_any(b64)
        .and_then(|b| String::from_utf8(b).ok())?;
    let v: serde_json::Value = serde_json::from_str(decoded.trim()).ok()?;
    let addr = v.get("add")?.as_str()?.trim().to_string();
    if addr.is_empty() {
        return None;
    }
    let port = match v.get("port") {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(443) as u16,
        Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(443),
        _ => 443,
    };
    let ps = v
        .get("ps")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Some((addr, port, ps))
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
        let dir = temp_store_dir("keep_manual");
        let manual = parse_manual(CONF, None, "h").unwrap();
        let list = add_manual_servers(&dir, manual).unwrap();
        assert_eq!(list.len(), 1);
        let fresh = parse_response("https://x", &HeaderMap::new(), VLESS, "h");
        let list = upsert_subscription(&dir, fresh).unwrap();
        assert_eq!(list.len(), 2);
        let total_servers: usize = list.iter().map(|s| s.servers.len()).sum();
        assert_eq!(total_servers, 2);
        let _ = fs::remove_dir_all(&dir);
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
        let sub = parse_response("https://example.invalid/sub", &HeaderMap::new(), VLESS, "h");
        let list = upsert_subscription(&dir, sub).unwrap();
        let sub_id = list[0].id.clone();
        let sub_srv_id = list[0].servers[0].id.clone();
        let list = add_manual_servers(&dir, manual).unwrap();
        assert_eq!(list.len(), 2);

        // Subscription server cannot be deleted individually
        assert!(delete_server(&dir, &sub_srv_id).is_err());

        // Delete the manual AWG key and verify manual group is removed
        let awg_id = list
            .iter()
            .find(|p| p.id == MANUAL_PROVIDER_ID)
            .unwrap()
            .servers[0]
            .id
            .clone();
        let after_del = delete_server(&dir, &awg_id).unwrap();
        assert_eq!(after_del.len(), 1);
        assert_eq!(after_del[0].raw_amnezia_configs.len(), 0);

        // Re-add manual AWG key, then remove only the URL subscription
        add_manual_servers(&dir, parse_manual(CONF, Some("Мой AWG"), "h").unwrap()).unwrap();
        let manual_only = remove_provider(&dir, &sub_id).unwrap();
        assert_eq!(manual_only.len(), 1);
        assert_eq!(manual_only[0].id, MANUAL_PROVIDER_ID);
        assert!(manual_only[0].servers[0].manual);
        assert!(manual_only[0].url.is_empty());
        assert_eq!(manual_only[0].raw_amnezia_configs.len(), 1);

        // Delete the last remaining server — clears storage and returns empty vec
        let last_id = manual_only[0].servers[0].id.clone();
        let empty = delete_server(&dir, &last_id).unwrap();
        assert!(empty.is_empty());
        assert!(!dir.join("subscription.json").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_roundtrip_and_migration() {
        let dir = std::env::temp_dir().join(format!("clonet_dpapi_test_{}", uuid::Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);

        let info = parse_manual(VLESS, Some("TestSub"), "hwid-1").unwrap();
        save_all(&dir, std::slice::from_ref(&info)).unwrap();

        let disk = fs::read_to_string(dir.join("subscription.json")).unwrap();
        assert!(disk.starts_with(DPAPI_PREFIX));
        assert!(!disk.contains("vless://"));

        let loaded = load_all(&dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].servers[0].raw, VLESS);

        // Simulate legacy plaintext subscription.json from v0.2.0 / v0.3.0
        let legacy_json = serde_json::to_string_pretty(&info).unwrap();
        fs::write(dir.join("subscription.json"), legacy_json).unwrap();
        let migrated = load_all(&dir);
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].servers[0].raw, VLESS);

        let disk_after = fs::read_to_string(dir.join("subscription.json")).unwrap();
        assert!(disk_after.starts_with(DPAPI_PREFIX));
        assert!(!disk_after.contains("vless://"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_extra_protocols_and_base64_body() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let trojan = "trojan://secret@tr.example.com:443?sni=tr.example.com#Germany";
        let ss_user = STANDARD.encode("aes-256-gcm:pass123");
        let ss = format!("ss://{ss_user}@ss.example.com:8388#Poland");
        let vmess_json = r#"{"v":"2","ps":"Finland","add":"vm.example.com","port":"443","id":"00000000-0000-0000-0000-000000000000","aid":"0","net":"ws","tls":"tls"}"#;
        let vmess = format!("vmess://{}", STANDARD.encode(vmess_json.as_bytes()));
        let hy2 = "hy2://mypass@hy.example.com:8443?sni=hy.example.com#Latvia";
        let tuic = "tuic://00000000-0000-0000-0000-000000000000:pw@tu.example.com:443?sni=tu.example.com#Estonia";

        let raw_list = format!("{trojan}\n{ss}\n{vmess}\n{hy2}\n{tuic}");
        let encoded = STANDARD.encode(raw_list.as_bytes());
        let info = parse_response("https://example.com/sub", &HeaderMap::new(), &encoded, "h");

        assert_eq!(info.servers.len(), 5);
        assert_eq!(info.servers[0].protocol, ProtocolType::Trojan);
        assert_eq!(info.servers[0].name, "Germany");
        assert_eq!(info.servers[1].protocol, ProtocolType::Shadowsocks);
        assert_eq!(info.servers[1].port, 8388);
        assert_eq!(info.servers[2].protocol, ProtocolType::Vmess);
        assert_eq!(info.servers[2].name, "Finland");
        assert_eq!(info.servers[3].protocol, ProtocolType::Hysteria2);
        assert_eq!(info.servers[3].name, "Latvia");
        assert_eq!(info.servers[4].protocol, ProtocolType::Tuic);
        assert_eq!(info.servers[4].name, "Estonia");
    }

    #[test]
    fn diagnoses_empty_or_unsupported_bodies() {
        assert!(diagnose_empty_body("").contains("пустой"));
        assert!(diagnose_empty_body("<!DOCTYPE html><html><body>Hi</body></html>").contains("HTML"));
        assert!(diagnose_empty_body("proxies:\n  - name: a\n    type: ss\n").contains("Clash"));
        assert!(diagnose_empty_body(r#"{"outbounds":[]}"#).contains("JSON"));
        assert!(diagnose_empty_body("ssr://abc123\nsnell://xyz").contains("ssr://"));
    }

    #[test]
    fn detects_placeholder_stub_servers() {
        let mk = |name: &str, address: &str, port: u16| ServerProfile {
            id: "id".to_string(),
            name: name.to_string(),
            country: name.to_string(),
            protocol: ProtocolType::Vless,
            address: address.to_string(),
            port,
            raw: String::new(),
            manual: false,
            transport: None,
            unsupported_reason: None,
                provider_id: String::new(),
                provider_title: String::new(),
        };

        // Multi-server bot stub where one entry has "не поддерживается" and another has a normal host
        let bot_stub = vec![
            mk("Приложение не поддерживается", "real.node.net", 443),
            mk("@PotatoFreeVPNbot", "real.node.net", 443),
        ];
        assert!(is_placeholder_response(&bot_stub));

        // All-dummy endpoints
        let all_dummy = vec![
            mk("Info 1", "127.0.0.1", 443),
            mk("Info 2", "example.com", 1),
        ];
        assert!(is_placeholder_response(&all_dummy));

        // Single real server
        let real = vec![mk("Нидерланды", "nl.example.net", 443)];
        assert!(!is_placeholder_response(&real));

        // Mixed: traffic info dummy + real server
        let mixed = vec![
            mk("Осталось 10 ГБ", "127.0.0.1", 1),
            mk("Нидерланды", "nl.example.net", 443),
        ];
        assert!(!is_placeholder_response(&mixed));
    }

    #[test]
    fn parses_xray_json_array_and_flat_outbounds() {
        let json = r#"[
          {
            "remarks": "🇩🇪 Германия",
            "outbounds": [
              {
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                  "vnext": [{
                    "address": "de.example.net",
                    "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision", "encryption": "none" }]
                  }]
                },
                "streamSettings": {
                  "network": "tcp",
                  "security": "reality",
                  "realitySettings": {
                    "serverName": "example.com",
                    "fingerprint": "chrome",
                    "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                    "shortId": "ab12"
                  }
                }
              },
              { "protocol": "freedom", "tag": "direct" }
            ]
          },
          {
            "remarks": "NL Flat WS",
            "outbounds": [
              {
                "protocol": "vless",
                "settings": {
                  "address": "nl.example.net",
                  "port": "8443",
                  "id": "00000000-0000-0000-0000-000000000002"
                },
                "streamSettings": {
                  "network": "ws",
                  "security": "tls",
                  "tlsSettings": { "serverName": "nl.example.net", "alpn": ["h2", "http/1.1"] },
                  "wsSettings": { "path": "/ws", "headers": { "Host": "nl.example.net" } }
                }
              }
            ]
          },
          {
            "remarks": "Trojan TR",
            "outbounds": [
              {
                "protocol": "trojan",
                "settings": { "servers": [{ "address": "tr.example.net", "port": 443, "password": "pw" }] },
                "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "tr.example.net" } }
              }
            ]
          },
          {
            "remarks": "SS PL",
            "outbounds": [
              {
                "protocol": "shadowsocks",
                "settings": { "servers": [{ "address": "pl.example.net", "port": 8388, "method": "aes-256-gcm", "password": "pw" }] }
              }
            ]
          },
          {
            "remarks": "VMess FI",
            "outbounds": [
              {
                "protocol": "vmess",
                "settings": {
                  "vnext": [{
                    "address": "fi.example.net",
                    "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000003", "alterId": 0, "security": "auto" }]
                  }]
                },
                "streamSettings": {
                  "network": "ws",
                  "security": "tls",
                  "tlsSettings": { "serverName": "fi.example.net" },
                  "wsSettings": { "path": "/vm", "host": "fi.example.net" }
                }
              }
            ]
          }
        ]"#;

        let info = parse_response("https://sub.example.net/api", &HeaderMap::new(), json, "h");
        assert_eq!(info.servers.len(), 5);
        assert_eq!(info.servers[0].name, "🇩🇪 Германия");
        assert_eq!(info.servers[0].protocol, ProtocolType::Vless);
        assert_eq!(info.servers[1].name, "NL Flat WS");
        assert_eq!(info.servers[2].protocol, ProtocolType::Trojan);
        assert_eq!(info.servers[3].protocol, ProtocolType::Shadowsocks);
        assert_eq!(info.servers[4].protocol, ProtocolType::Vmess);

        for srv in &info.servers {
            let cfg = crate::singbox_config::uri_to_singbox_tun_json(
                &srv.raw,
                &crate::singbox_config::SplitTunnelConfig::default(),
            )
            .unwrap_or_else(|e| panic!("failed to convert {}: {e}\nraw={}", srv.name, srv.raw));
            crate::guard::check_singbox(&cfg)
                .unwrap_or_else(|e| panic!("guard rejected {}: {e}\n{cfg}", srv.name));
        }
    }

    #[test]
    fn parses_singbox_json_outbounds() {
        let json = r#"{
          "outbounds": [
            {
              "type": "vless",
              "tag": "🇸🇪 Sweden",
              "server": "se.example.net",
              "server_port": 443,
              "uuid": "00000000-0000-0000-0000-000000000004",
              "flow": "xtls-rprx-vision",
              "tls": {
                "enabled": true,
                "server_name": "example.com",
                "utls": { "enabled": true, "fingerprint": "chrome" },
                "reality": { "enabled": true, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short_id": "abcd" }
              }
            },
            {
              "type": "hysteria2",
              "tag": "🇱🇻 Latvia Hy2",
              "server": "lv.example.net",
              "server_port": 8443,
              "password": "secret",
              "obfs": { "type": "salamander", "password": "opw" },
              "tls": { "enabled": true, "server_name": "lv.example.net", "insecure": true }
            },
            {
              "type": "tuic",
              "tag": "🇪🇪 Estonia TUIC",
              "server": "ee.example.net",
              "server_port": 443,
              "uuid": "00000000-0000-0000-0000-000000000005",
              "password": "tpw",
              "congestion_control": "bbr",
              "udp_relay_mode": "native",
              "tls": { "enabled": true, "server_name": "ee.example.net", "alpn": ["h3"] }
            },
            {
              "type": "shadowsocks",
              "tag": "🇵🇱 Poland SS",
              "server": "pl.example.net",
              "server_port": 8388,
              "method": "chacha20-ietf-poly1305",
              "password": "spw"
            },
            { "type": "direct", "tag": "direct" }
          ]
        }"#;

        let info = parse_response("https://sub.example.net/sb", &HeaderMap::new(), json, "h");
        assert_eq!(info.servers.len(), 4);
        assert_eq!(info.servers[0].protocol, ProtocolType::Vless);
        assert_eq!(info.servers[0].name, "🇸🇪 Sweden");
        assert_eq!(info.servers[1].protocol, ProtocolType::Hysteria2);
        assert_eq!(info.servers[2].protocol, ProtocolType::Tuic);
        assert_eq!(info.servers[3].protocol, ProtocolType::Shadowsocks);

        for srv in &info.servers {
            let cfg = crate::singbox_config::uri_to_singbox_tun_json(
                &srv.raw,
                &crate::singbox_config::SplitTunnelConfig::default(),
            )
            .unwrap_or_else(|e| panic!("failed to convert {}: {e}\nraw={}", srv.name, srv.raw));
            crate::guard::check_singbox(&cfg)
                .unwrap_or_else(|e| panic!("guard rejected {}: {e}\n{cfg}", srv.name));
        }
    }

    #[test]
    fn marks_xhttp_unsupported_and_keeps_valid_transports() {
        let body = [
            "vless://00000000-0000-0000-0000-000000000001@fi.example.net:443?security=tls&type=xhttp&path=/x#Finland",
            "vless://00000000-0000-0000-0000-000000000002@de.example.net:443?security=tls&type=grpc&serviceName=s#Germany",
            "vless://00000000-0000-0000-0000-000000000003@nl.example.net:443?security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&type=tcp#Netherlands",
        ]
        .join("\n");
        let info = parse_response("https://sub.example.net/list", &HeaderMap::new(), &body, "h");
        assert_eq!(info.servers.len(), 3);

        assert_eq!(info.servers[0].transport.as_deref(), Some("xhttp"));
        assert!(info.servers[0]
            .unsupported_reason
            .as_deref()
            .unwrap_or("")
            .contains("xhttp"));

        assert_eq!(info.servers[1].transport.as_deref(), Some("grpc"));
        assert!(info.servers[1].unsupported_reason.is_none());

        assert!(info.servers[2].transport.is_none());
        assert!(info.servers[2].unsupported_reason.is_none());
    }

    fn temp_store_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("clonet-sub-test-{}-{}", name, uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn migrates_legacy_mixed_v1_to_v2_store() {
        let dir = temp_store_dir("migrate");
        let legacy = SubscriptionInfo {
            id: String::new(),
            url: "https://provider-a.example.net/sub".to_string(),
            title: "Provider A".to_string(),
            is_active: true,
            is_unlimited: true,
            expire_timestamp: None,
            expire_label: "бессрочно".to_string(),
            upload_bytes: 0,
            download_bytes: 0,
            total_bytes: 0,
            devices_used: None,
            devices_limit: None,
            update_interval_hours: None,
            hwid: "h".to_string(),
            servers: vec![
                ServerProfile {
                    id: "old-1".to_string(),
                    name: "FI".to_string(),
                    country: "FI".to_string(),
                    protocol: ProtocolType::Vless,
                    address: "fi.example.net".to_string(),
                    port: 443,
                    raw: "vless://00000000-0000-0000-0000-000000000001@fi.example.net:443?security=tls#FI".to_string(),
                    manual: false,
                    transport: None,
                    unsupported_reason: None,
                    provider_id: String::new(),
                    provider_title: String::new(),
                },
                ServerProfile {
                    id: "old-2".to_string(),
                    name: "Manual DE".to_string(),
                    country: "Manual DE".to_string(),
                    protocol: ProtocolType::Vless,
                    address: "de.example.net".to_string(),
                    port: 443,
                    raw: "vless://00000000-0000-0000-0000-000000000002@de.example.net:443?security=tls#DE".to_string(),
                    manual: true,
                    transport: None,
                    unsupported_reason: None,
                    provider_id: String::new(),
                    provider_title: String::new(),
                },
            ],
            raw_amnezia_configs: Vec::new(),
            fetched_at: 1000,
        };
        let raw_json = serde_json::to_string_pretty(&legacy).unwrap();
        fs::write(dir.join("subscription.json"), raw_json).unwrap();

        let loaded = load_all(&dir);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].title, "Provider A");
        assert_eq!(loaded[0].servers.len(), 1);
        assert!(!loaded[0].servers[0].manual);
        assert_eq!(loaded[1].id, MANUAL_PROVIDER_ID);
        assert_eq!(loaded[1].servers.len(), 1);
        assert!(loaded[1].servers[0].manual);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_subscription_upsert_delete_and_manual_isolation() {
        let dir = temp_store_dir("crud");
        let sub_a = parse_response(
            "https://a.example.net/sub",
            &HeaderMap::new(),
            "vless://00000000-0000-0000-0000-000000000001@fi.example.net:443?security=tls#FI",
            "h",
        );
        let sub_b = parse_response(
            "https://b.example.net/sub",
            &HeaderMap::new(),
            "vless://00000000-0000-0000-0000-000000000001@fi.example.net:443?security=tls#FI",
            "h",
        );

        let list = upsert_subscription(&dir, sub_a).unwrap();
        assert_eq!(list.len(), 1);

        // Adding 2nd subscription preserves the 1st and scopes server IDs so identical keys don't collide.
        let list = upsert_subscription(&dir, sub_b).unwrap();
        assert_eq!(list.len(), 2);
        assert_ne!(list[0].servers[0].id, list[1].servers[0].id);

        // Updating existing subscription URL updates in place without duplicating.
        let mut sub_a_updated = parse_response(
            "https://a.example.net/sub",
            &HeaderMap::new(),
            "vless://00000000-0000-0000-0000-000000000003@se.example.net:443?security=tls#SE",
            "h",
        );
        sub_a_updated.title = "Provider A v2".to_string();
        let list = upsert_subscription(&dir, sub_a_updated).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].title, "Provider A v2");
        assert_eq!(list[0].servers[0].name, "SE");

        // Deleting a server from a URL subscription is rejected.
        let url_srv_id = list[0].servers[0].id.clone();
        assert!(delete_server(&dir, &url_srv_id).is_err());

        // Adding a manual key and deleting it works cleanly without touching URL subscriptions.
        let manual = parse_manual(
            "vless://00000000-0000-0000-0000-000000000004@nl.example.net:443?security=tls#NL",
            None,
            "h",
        )
        .unwrap();
        let list = add_manual_servers(&dir, manual).unwrap();
        assert_eq!(list.len(), 3);
        let manual_srv_id = list[2].servers[0].id.clone();
        let list = delete_server(&dir, &manual_srv_id).unwrap();
        assert_eq!(list.len(), 2);

        // Removing one provider keeps the other.
        let sub_a_id = list[0].id.clone();
        let list = remove_provider(&dir, &sub_a_id).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].url, "https://b.example.net/sub");

        let _ = fs::remove_dir_all(&dir);
    }
}
