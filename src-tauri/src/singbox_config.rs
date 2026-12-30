use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode {
    Bypass,
    OnlyProxy,
}

impl Default for SplitTunnelMode {
    fn default() -> Self {
        Self::Bypass
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppMatchMode {
    Path,
    Name,
}

impl Default for AppMatchMode {
    fn default() -> Self {
        Self::Path
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub match_mode: AppMatchMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SplitTunnelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: SplitTunnelMode,
    #[serde(default)]
    pub apps: Vec<AppRule>,
    #[serde(default)]
    pub bypass_ru: bool,
}

impl SplitTunnelConfig {
    pub fn has_app_rules(&self) -> bool {
        self.enabled && !self.apps.is_empty()
    }

    pub fn needs_router(&self) -> bool {
        self.has_app_rules() || self.bypass_ru
    }
}

/// Inspects a server profile's transport name and whether the bundled sing-box core supports it.
/// Returns `(transport, unsupported_reason)`.
pub fn inspect_server_support(
    protocol: &crate::subscription::ProtocolType,
    raw: &str,
) -> (Option<String>, Option<String>) {
    use crate::subscription::ProtocolType;
    match protocol {
        ProtocolType::Amneziawg => (None, None),
        ProtocolType::Unknown => (None, Some("Неподдерживаемый протокол".to_string())),
        ProtocolType::Vless
        | ProtocolType::Trojan
        | ProtocolType::Shadowsocks
        | ProtocolType::Vmess
        | ProtocolType::Hysteria2
        | ProtocolType::Tuic => {
            let transport = extract_transport(protocol, raw);
            let reason = uri_to_singbox_tun_json(raw, &SplitTunnelConfig::default()).err();
            (transport, reason)
        }
    }
}

fn extract_transport(protocol: &crate::subscription::ProtocolType, raw: &str) -> Option<String> {
    use crate::subscription::ProtocolType;
    let trimmed = raw.trim();
    match protocol {
        ProtocolType::Vless | ProtocolType::Trojan => {
            let url = Url::parse(trimmed).ok()?;
            let mut net = String::new();
            let mut header_type = String::new();
            for (k, v) in url.query_pairs() {
                let key = k.to_lowercase();
                let val = v.trim().to_lowercase();
                if key == "type" && !val.is_empty() {
                    net = val;
                } else if key == "headertype" && !val.is_empty() {
                    header_type = val;
                }
            }
            if net.is_empty() || net == "tcp" || net == "raw" {
                if !header_type.is_empty() && header_type != "none" {
                    Some("tcp+http".to_string())
                } else {
                    None
                }
            } else {
                Some(net)
            }
        }
        ProtocolType::Vmess => {
            use base64::{engine::general_purpose, Engine as _};
            let rest = trimmed
                .strip_prefix("vmess://")
                .or_else(|| trimmed.strip_prefix("VMESS://"))?;
            let b64 = rest.trim().trim_end_matches('=');
            let bytes = general_purpose::STANDARD_NO_PAD
                .decode(b64)
                .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(b64))
                .ok()?;
            let v: Value = serde_json::from_slice(&bytes).ok()?;
            let net = v
                .get("net")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            let header_type = v
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if net.is_empty() || net == "tcp" || net == "raw" {
                if header_type == "http" {
                    Some("tcp+http".to_string())
                } else {
                    None
                }
            } else {
                Some(net)
            }
        }
        _ => None,
    }
}

/// Converts a supported proxy URI (`vless://`, `trojan://`, `ss://`, `vmess://`,
/// `hysteria2://`/`hy2://`, `tuic://`) into a sing-box v1.12+ TUN config JSON.
pub fn uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let trimmed = uri.trim();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("vless://") {
        vless_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else if lower.starts_with("trojan://") {
        trojan_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else if lower.starts_with("ss://") {
        ss_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else if lower.starts_with("vmess://") {
        vmess_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        hysteria2_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else if lower.starts_with("tuic://") {
        tuic_uri_to_singbox_tun_json(trimmed, split_tunnel)
    } else {
        Err("Неподдерживаемая ссылка протокола".to_string())
    }
}

fn apply_tls_params(
    params: &HashMap<String, String>,
    allow_reality: bool,
    default_alpn: Option<&[&str]>,
) -> Result<Value, String> {
    let mut tls = json!({ "enabled": true });
    if let Some(sni) = params
        .get("sni")
        .or_else(|| params.get("servername"))
        .or_else(|| params.get("peer"))
    {
        tls["server_name"] = json!(sni);
    }
    let security = params
        .get("security")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "tls".to_string());
    let fp = params
        .get("fp")
        .map(String::as_str)
        .or((allow_reality && security == "reality").then_some("chrome"));
    if let Some(fp) = fp {
        tls["utls"] = json!({
            "enabled": true,
            "fingerprint": fp
        });
    }
    let insecure = ["allowinsecure", "insecure"]
        .iter()
        .filter_map(|k| params.get(*k))
        .any(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if insecure && security != "reality" {
        tls["insecure"] = json!(true);
    }
    if allow_reality && security == "reality" {
        let mut reality = json!({ "enabled": true });
        let pbk = params
            .get("pbk")
            .ok_or_else(|| "В ссылке Reality нет публичного ключа (pbk)".to_string())?;
        reality["public_key"] = json!(pbk);
        if let Some(sid) = params.get("sid") {
            reality["short_id"] = json!(sid);
        }
        tls["reality"] = reality;
    } else if let Some(alpn) = params.get("alpn") {
        let list: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            tls["alpn"] = json!(list);
        }
    } else if let Some(alpn) = default_alpn {
        tls["alpn"] = json!(alpn);
    }
    Ok(tls)
}

fn apply_transport(
    proxy: &mut Value,
    network: &str,
    params: &HashMap<String, String>,
) -> Result<(), String> {
    match network {
        "ws" => {
            let mut transport = json!({ "type": "ws" });
            if let Some(path) = params.get("path") {
                let (clean, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
                let early = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("ed="))
                    .and_then(|v| v.parse::<u32>().ok());
                if let Some(size) = early {
                    transport["path"] = json!(clean);
                    transport["max_early_data"] = json!(size);
                    transport["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                } else {
                    transport["path"] = json!(path);
                }
            }
            if let Some(h) = params.get("host") {
                transport["headers"] = json!({ "Host": h });
            }
            proxy["transport"] = transport;
        }
        "grpc" => {
            let mut transport = json!({ "type": "grpc" });
            if let Some(sn) = params.get("servicename") {
                transport["service_name"] = json!(sn);
            }
            proxy["transport"] = transport;
        }
        "httpupgrade" => {
            let mut transport = json!({ "type": "httpupgrade" });
            if let Some(path) = params.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(h) = params.get("host") {
                transport["host"] = json!(h);
            }
            proxy["transport"] = transport;
        }
        "http" | "h2" => {
            let mut transport = json!({ "type": "http" });
            if let Some(path) = params.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(h) = params.get("host") {
                let hosts: Vec<&str> = h.split(',').map(str::trim).collect();
                transport["host"] = json!(hosts);
            }
            proxy["transport"] = transport;
        }
        "tcp" | "raw" | "" => {
            if params.get("headertype").is_some_and(|h| h != "none") {
                return Err("Маскировка TCP под HTTP не поддерживается ядром".to_string());
            }
        }
        other => {
            return Err(format!("Транспорт {other} не поддерживается ядром sing-box"));
        }
    }
    Ok(())
}

pub fn trojan_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let url = Url::parse(uri.trim()).map_err(|e| format!("Некорректная Trojan ссылка: {e}"))?;
    if url.scheme() != "trojan" {
        return Err("Ожидалась ссылка с протоколом trojan://".to_string());
    }
    let password = crate::subscription::percent_decode(url.username());
    if password.is_empty() {
        return Err("В Trojan ссылке отсутствует пароль".to_string());
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "В Trojan ссылке отсутствует адрес сервера".to_string())?
        .trim_matches(|c| c == '[' || c == ']');
    let port = url.port().unwrap_or(443);

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();

    let mut proxy = json!({
        "type": "trojan",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": password,
    });

    let security = params
        .get("security")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "tls".to_string());
    if security != "none" {
        proxy["tls"] = apply_tls_params(&params, false, None)?;
    }

    let network = params
        .get("type")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    apply_transport(&mut proxy, &network, &params)?;

    build_singbox_tun_json(proxy, split_tunnel, &[])
}

pub fn ss_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("ss://")
        .or_else(|| trimmed.strip_prefix("SS://"))
        .ok_or_else(|| "Ожидалась ссылка с протоколом ss://".to_string())?;
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag).trim();

    let (userinfo, hostport) = if let Some((u, h)) = no_query.rsplit_once('@') {
        let decoded_user = if u.contains(':') {
            crate::subscription::percent_decode(u)
        } else {
            let clean_u = crate::subscription::percent_decode(u);
            crate::awg::decode_base64_any(&clean_u)
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or(clean_u)
        };
        (decoded_user, h.to_string())
    } else {
        let decoded = crate::awg::decode_base64_any(no_query)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| "Некорректная ссылка Shadowsocks (ss://)".to_string())?;
        let (u, h) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "В Shadowsocks ссылке отсутствует адрес сервера".to_string())?;
        (u.to_string(), h.to_string())
    };

    let (method, password) = userinfo
        .split_once(':')
        .ok_or_else(|| "В Shadowsocks ссылке не указаны метод шифрования и пароль".to_string())?;
    let method = method.trim();
    if method.is_empty() || password.is_empty() {
        return Err("В Shadowsocks ссылке пустой метод шифрования или пароль".to_string());
    }

    let (host, port_str) = hostport
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| "В Shadowsocks ссылке отсутствует порт".to_string())?;
    let host = host.trim().trim_matches(|c| c == '[' || c == ']');
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| "В Shadowsocks ссылке некорректный порт".to_string())?;
    if host.is_empty() {
        return Err("В Shadowsocks ссылке отсутствует адрес сервера".to_string());
    }

    let proxy = json!({
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    });
    build_singbox_tun_json(proxy, split_tunnel, &[])
}

pub fn vmess_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| "Ожидалась ссылка с протоколом vmess://".to_string())?;
    let b64 = rest.split('#').next().unwrap_or(rest).trim();
    let decoded = crate::awg::decode_base64_any(b64)
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| "Некорректная base64-кодировка VMess ссылки".to_string())?;
    let v: Value = serde_json::from_str(decoded.trim())
        .map_err(|e| format!("Некорректный JSON внутри VMess ссылки: {e}"))?;

    let str_field = |k: &str| -> String {
        v.get(k)
            .and_then(|x| match x {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .unwrap_or_default()
    };

    let host = str_field("add");
    if host.is_empty() {
        return Err("В VMess ссылке отсутствует адрес сервера (add)".to_string());
    }
    let port: u16 = str_field("port")
        .parse()
        .map_err(|_| "В VMess ссылке некорректный порт".to_string())?;
    let uuid = str_field("id");
    if uuid.is_empty() {
        return Err("В VMess ссылке отсутствует UUID (id)".to_string());
    }
    let alter_id: u32 = str_field("aid").parse().unwrap_or(0);
    let security = {
        let s = str_field("scy");
        if s.is_empty() {
            "auto".to_string()
        } else {
            s
        }
    };

    let mut proxy = json!({
        "type": "vmess",
        "tag": "proxy",
        "server": host.trim_matches(|c| c == '[' || c == ']'),
        "server_port": port,
        "uuid": uuid,
        "security": security,
        "alter_id": alter_id,
    });

    let mut params = HashMap::new();
    for (from, to) in [
        ("sni", "sni"),
        ("fp", "fp"),
        ("alpn", "alpn"),
        ("host", "host"),
        ("path", "path"),
    ] {
        let val = str_field(from);
        if !val.is_empty() {
            params.insert(to.to_string(), val);
        }
    }
    if str_field("tls").eq_ignore_ascii_case("tls") {
        proxy["tls"] = apply_tls_params(&params, false, None)?;
    }
    let network = {
        let n = str_field("net").to_lowercase();
        if n.is_empty() { "tcp".to_string() } else { n }
    };
    let hdr_type = str_field("type");
    if !hdr_type.is_empty() && hdr_type != "none" {
        params.insert("headertype".to_string(), hdr_type);
    }
    if network == "grpc" {
        let path = str_field("path");
        if !path.is_empty() {
            params.insert("servicename".to_string(), path);
        }
    }
    apply_transport(&mut proxy, &network, &params)?;

    build_singbox_tun_json(proxy, split_tunnel, &[])
}

pub fn hysteria2_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let url = Url::parse(uri.trim()).map_err(|e| format!("Некорректная Hysteria2 ссылка: {e}"))?;
    if !matches!(url.scheme(), "hysteria2" | "hy2") {
        return Err("Ожидалась ссылка hysteria2:// или hy2://".to_string());
    }
    let password = crate::subscription::percent_decode(url.username());
    if password.is_empty() {
        return Err("В Hysteria2 ссылке отсутствует пароль".to_string());
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "В Hysteria2 ссылке отсутствует адрес сервера".to_string())?
        .trim_matches(|c| c == '[' || c == ']');
    let port = url.port().unwrap_or(443);

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();

    let mut proxy = json!({
        "type": "hysteria2",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": apply_tls_params(&params, false, None)?,
    });

    if let Some(obfs) = params.get("obfs") {
        if obfs.eq_ignore_ascii_case("salamander") {
            let obfs_pw = params
                .get("obfs-password")
                .ok_or_else(|| "В Hysteria2 ссылке не указан obfs-password".to_string())?;
            proxy["obfs"] = json!({
                "type": "salamander",
                "password": obfs_pw,
            });
        }
    }

    build_singbox_tun_json(proxy, split_tunnel, &[])
}

pub fn tuic_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let url = Url::parse(uri.trim()).map_err(|e| format!("Некорректная TUIC ссылка: {e}"))?;
    if url.scheme() != "tuic" {
        return Err("Ожидалась ссылка с протоколом tuic://".to_string());
    }
    let uuid = crate::subscription::percent_decode(url.username());
    let password = url
        .password()
        .map(crate::subscription::percent_decode)
        .unwrap_or_default();
    if uuid.is_empty() {
        return Err("В TUIC ссылке отсутствует UUID".to_string());
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "В TUIC ссылке отсутствует адрес сервера".to_string())?
        .trim_matches(|c| c == '[' || c == ']');
    let port = url.port().unwrap_or(443);

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();

    let mut proxy = json!({
        "type": "tuic",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "password": password,
        "congestion_control": params.get("congestion_control").map(String::as_str).unwrap_or("bbr"),
        "tls": apply_tls_params(&params, false, Some(&["h3"]))?,
    });
    if let Some(mode) = params.get("udp_relay_mode") {
        proxy["udp_relay_mode"] = json!(mode);
    }

    build_singbox_tun_json(proxy, split_tunnel, &[])
}

/// Converts a `vless://uuid@host:port?...#name` URI into a sing-box v1.12+ TUN config JSON
/// with native Windows per-app split tunneling via `process_path` and `process_name`.
pub fn vless_uri_to_singbox_tun_json(
    uri: &str,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let url = Url::parse(uri.trim()).map_err(|e| format!("Некорректная VLESS ссылка: {e}"))?;
    if url.scheme() != "vless" {
        return Err("Ожидалась ссылка с протоколом vless://".to_string());
    }

    let uuid = crate::subscription::percent_decode(url.username());
    if uuid.is_empty() {
        return Err("В VLESS ссылке отсутствует UUID".to_string());
    }

    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "В VLESS ссылке отсутствует адрес сервера".to_string())?;
    // IPv6 в ссылке пишется в скобках, а sing-box ждёт адрес без них.
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let port = url.port().unwrap_or(443);

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();

    // sing-box знает только базовое имя потока.
    let flow = params
        .get("flow")
        .map(|f| f.trim_end_matches("-udp443").to_string())
        .unwrap_or_default();
    if let Some(enc) = params.get("encryption") {
        if !enc.eq_ignore_ascii_case("none") {
            return Err("Шифрование VLESS Encryption пока не поддерживается ядром".to_string());
        }
    }
    let network = params
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string())
        .to_lowercase();
    let security = params
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".to_string())
        .to_lowercase();

    let mut proxy = json!({
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
    });

    if !flow.is_empty() {
        proxy["flow"] = json!(flow);
    }

    if security == "reality" || security == "tls" {
        let mut tls = json!({
            "enabled": true,
        });
        if let Some(sni) = params.get("sni").or_else(|| params.get("servername")) {
            tls["server_name"] = json!(sni);
        }
        // Без uTLS sing-box отказывается запускать Reality, а параметр fp необязателен.
        let fp = params
            .get("fp")
            .map(String::as_str)
            .or((security == "reality").then_some("chrome"));
        if let Some(fp) = fp {
            tls["utls"] = json!({
                "enabled": true,
                "fingerprint": fp
            });
        }
        let insecure = ["allowinsecure", "insecure"]
            .iter()
            .filter_map(|k| params.get(*k))
            .any(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        if insecure && security == "tls" {
            tls["insecure"] = json!(true);
        }
        if security == "reality" {
            let mut reality = json!({
                "enabled": true,
            });
            let pbk = params
                .get("pbk")
                .ok_or_else(|| "В ссылке Reality нет публичного ключа (pbk)".to_string())?;
            reality["public_key"] = json!(pbk);
            if let Some(sid) = params.get("sid") {
                reality["short_id"] = json!(sid);
            }
            tls["reality"] = reality;
        } else if let Some(alpn) = params.get("alpn") {
            let list: Vec<&str> = alpn
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if !list.is_empty() {
                tls["alpn"] = json!(list);
            }
        }
        proxy["tls"] = tls;
    }

    match network.as_str() {
        "ws" => {
            let mut transport = json!({ "type": "ws" });
            if let Some(path) = params.get("path") {
                // «/путь?ed=2048» — ранние данные, а не часть пути.
                let (clean, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
                let early = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("ed="))
                    .and_then(|v| v.parse::<u32>().ok());
                if let Some(size) = early {
                    transport["path"] = json!(clean);
                    transport["max_early_data"] = json!(size);
                    transport["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                } else {
                    transport["path"] = json!(path);
                }
            }
            if let Some(h) = params.get("host") {
                transport["headers"] = json!({ "Host": h });
            }
            proxy["transport"] = transport;
        }
        "grpc" => {
            let mut transport = json!({ "type": "grpc" });
            if let Some(sn) = params.get("servicename") {
                transport["service_name"] = json!(sn);
            }
            proxy["transport"] = transport;
        }
        "httpupgrade" => {
            let mut transport = json!({ "type": "httpupgrade" });
            if let Some(path) = params.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(h) = params.get("host") {
                transport["host"] = json!(h);
            }
            proxy["transport"] = transport;
        }
        "http" | "h2" => {
            let mut transport = json!({ "type": "http" });
            if let Some(path) = params.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(h) = params.get("host") {
                let hosts: Vec<&str> = h.split(',').map(str::trim).collect();
                transport["host"] = json!(hosts);
            }
            proxy["transport"] = transport;
        }
        "tcp" | "raw" => {
            if params.get("headertype").is_some_and(|h| h != "none") {
                return Err("Маскировка TCP под HTTP не поддерживается ядром".to_string());
            }
        }
        // Раньше такие серверы «подключались» обычным TCP и интернет просто пропадал.
        other => {
            return Err(format!("Транспорт {other} не поддерживается ядром sing-box"));
        }
    }

    build_singbox_tun_json(proxy, split_tunnel, &[])
}

/// Extracts `Endpoint = host:port` entries from an AmneziaWG `.conf`, resolves hostnames
/// before the tunnel comes up, and returns unique `/32` or `/128` CIDRs so Windows routes
/// encrypted WireGuard UDP packets directly without looping through `clonet-tun`.
pub fn extract_awg_endpoint_cidrs(conf_text: &str) -> Vec<String> {
    use std::net::{IpAddr, ToSocketAddrs};

    let mut out: Vec<String> = Vec::new();
    let mut push_ip = |ip: IpAddr| {
        let cidr = match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        };
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    };

    for raw_line in conf_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("endpoint") {
            continue;
        }
        let endpoint = val.trim();
        if endpoint.is_empty() {
            continue;
        }

        // Direct IPv4 / bracketed IPv6 literal with port
        if let Ok(sock) = endpoint.parse::<std::net::SocketAddr>() {
            push_ip(sock.ip());
            continue;
        }
        // Bare IP without port
        if let Ok(ip) = endpoint.trim_matches(['[', ']']).parse::<IpAddr>() {
            push_ip(ip);
            continue;
        }
        // Hostname:port resolved via system DNS before TUN starts
        if let Ok(addrs) = endpoint.to_socket_addrs() {
            for sock in addrs {
                push_ip(sock.ip());
            }
        }
    }
    out
}

/// Builds a sing-box v1.12+ TUN config JSON routing traffic through a local SOCKS5 proxy
/// (used for AmneziaWG userspace `awg-wireproxy.exe`), while always keeping `awg-wireproxy.exe`
/// and its resolved endpoint IPs direct to prevent routing loops.
pub fn socks5_to_singbox_tun_json(
    host: &str,
    port: u16,
    split_tunnel: &SplitTunnelConfig,
    exclude_cidrs: &[String],
) -> Result<String, String> {
    let proxy = json!({
        "type": "socks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "version": "5"
    });
    build_singbox_tun_json_ex(
        proxy,
        split_tunnel,
        &["awg-wireproxy.exe"],
        exclude_cidrs,
        true,
    )
}

/// Prepares an AmneziaWG INI config for `awg-wireproxy.exe`:
/// - normalizes `on`/`off` booleans (`RandomTrailers`, `DisableCookies`) to `true`/`false`
///   because Go's `strconv.ParseBool` rejects `on`/`off`
/// - adds a safe default `MTU = 1280` to `[Interface]` if missing (avoids drops with AWG padding/trailers)
/// - replaces any existing `[Socks5]` section with the requested `BindAddress`.
pub fn prepare_awg_wireproxy_conf(conf_text: &str, bind_addr: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut skip_section = false;
    let mut in_interface = false;
    let mut has_mtu = false;
    let mut interface_insert_idx: Option<usize> = None;

    for raw_line in conf_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_interface && interface_insert_idx.is_none() {
                interface_insert_idx = Some(out_lines.len());
            }
            let section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            in_interface = section == "interface";
            // Свои [Socks5]/[http]/туннели из чужого конфига открыли бы лишние порты.
            skip_section = section != "interface" && section != "peer";
            if skip_section {
                continue;
            }
            out_lines.push(raw_line.to_string());
            continue;
        }
        if skip_section {
            continue;
        }

        if let Some((key, val)) = raw_line.split_once('=') {
            let key_lc = key.trim().to_ascii_lowercase();
            if is_script_key(&key_lc) {
                continue;
            }
            if in_interface && key_lc == "mtu" {
                has_mtu = true;
            }
            if key_lc == "randomtrailers" || key_lc == "disablecookies" {
                let val_lc = val.trim().to_ascii_lowercase();
                let normalized = match val_lc.as_str() {
                    "on" | "yes" | "1" | "true" => Some("true"),
                    "off" | "no" | "0" | "false" => Some("false"),
                    _ => None,
                };
                if let Some(norm) = normalized {
                    out_lines.push(format!("{} = {}", key.trim(), norm));
                    continue;
                }
            }
        }

        out_lines.push(raw_line.to_string());
    }

    if !has_mtu {
        if let Some(idx) = interface_insert_idx {
            let insert_at = if idx > 0 && out_lines[idx - 1].trim().is_empty() {
                idx - 1
            } else {
                idx
            };
            out_lines.insert(insert_at, "MTU = 1280".to_string());
        } else if in_interface {
            out_lines.push("MTU = 1280".to_string());
        }
    }

    let mut result = out_lines.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    result.push_str(&format!("\n[Socks5]\nBindAddress = {bind_addr}\n"));
    result
}

fn is_script_key(key: &str) -> bool {
    matches!(key, "preup" | "postup" | "predown" | "postdown")
}

/// Убирает из конфига команды PreUp/PostUp/PreDown/PostDown: на клиенте они не нужны,
/// а выполнялись бы с правами системы.
pub fn strip_scripts(conf_text: &str) -> String {
    let mut out: String = conf_text
        .lines()
        .filter(|l| {
            let key = l.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
            !is_script_key(&key)
        })
        .collect::<Vec<_>>()
        .join("\n");
    out.push('\n');
    out
}

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// sing-box сравнивает пути с учётом регистра, а Windows — нет: «Discord.exe» и
/// «discord.exe» — один файл. Поэтому правила строим регулярным выражением без регистра.
/// Папку вида `app-1.0.9163` (Discord, Slack) обобщаем: она меняется с каждым обновлением.
fn path_rule(path: &str) -> String {
    let parts: Vec<String> = path
        .replace('/', "\\")
        .split('\\')
        .map(|part| {
            let version = part
                .strip_prefix("app-")
                .is_some_and(|v| v.contains('.') && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
            if version {
                r"app-[0-9.]+".to_string()
            } else {
                regex_escape(part)
            }
        })
        .collect();
    format!("(?i)^{}$", parts.join(r"\\"))
}

fn name_rule(name: &str) -> String {
    format!(r"(?i)(^|[\\/]){}$", regex_escape(name))
}

fn build_singbox_tun_json(
    proxy: Value,
    split_tunnel: &SplitTunnelConfig,
    extra_direct_processes: &[&str],
) -> Result<String, String> {
    build_singbox_tun_json_ex(proxy, split_tunnel, extra_direct_processes, &[], false)
}

fn build_singbox_tun_json_ex(
    proxy: Value,
    split_tunnel: &SplitTunnelConfig,
    extra_direct_processes: &[&str],
    exclude_cidrs: &[String],
    reject_quic: bool,
) -> Result<String, String> {
    let mut rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    if !exclude_cidrs.is_empty() {
        rules.push(json!({
            "ip_cidr": exclude_cidrs,
            "outbound": "direct"
        }));
    }

    if !extra_direct_processes.is_empty() {
        rules.push(json!({
            "process_name": extra_direct_processes,
            "outbound": "direct"
        }));
    }

    let mut final_outbound = "proxy";
    // TCP DNS works reliably both over SOCKS5 (AWG router) and on nodes that block UDP-53.
    let dns_type = "tcp";

    let mut rule_sets: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();

    if split_tunnel.bypass_ru {
        rule_sets.extend([
            json!({
                "tag": "geosite-ru",
                "type": "local",
                "format": "binary",
                "path": "geosite-category-ru.srs"
            }),
            json!({
                "tag": "geosite-tld-ru",
                "type": "local",
                "format": "binary",
                "path": "geosite-tld-ru.srs"
            }),
            json!({
                "tag": "geosite-bank-ru",
                "type": "local",
                "format": "binary",
                "path": "geosite-category-bank-ru.srs"
            }),
            json!({
                "tag": "geoip-ru",
                "type": "local",
                "format": "binary",
                "path": "geoip-ru.srs"
            }),
        ]);
        dns_rules.push(json!({
            "rule_set": ["geosite-ru", "geosite-tld-ru", "geosite-bank-ru"],
            "server": "direct-dns"
        }));
        rules.push(json!({
            "rule_set": ["geosite-ru", "geosite-tld-ru", "geosite-bank-ru", "geoip-ru"],
            "outbound": "direct"
        }));
    }

    if reject_quic {
        // After RU direct rule so RU sites can still use HTTP/3 directly,
        // while proxied browser traffic falls back to TCP over SOCKS5 immediately.
        rules.push(json!({
            "protocol": "quic",
            "action": "reject"
        }));
    }

    if split_tunnel.has_app_rules() {
        let mut processes: Vec<String> = Vec::new();
        for app in &split_tunnel.apps {
            let trimmed_path = app.path.trim();
            let trimmed_name = app.name.trim();
            match app.match_mode {
                AppMatchMode::Path if !trimmed_path.is_empty() => {
                    processes.push(path_rule(trimmed_path));
                }
                _ if !trimmed_name.is_empty() => processes.push(name_rule(trimmed_name)),
                _ => {}
            }
        }
        if processes.is_empty() {
            return Err("В правилах нет ни одного подходящего приложения".to_string());
        }

        let target_outbound = match split_tunnel.mode {
            SplitTunnelMode::Bypass => {
                final_outbound = "proxy";
                "direct"
            }
            SplitTunnelMode::OnlyProxy => {
                final_outbound = "direct";
                // Сам Clonet One тоже через туннель: иначе «пинг» и «внешний IP»
                // измеряются мимо VPN.
                if let Ok(own) = std::env::current_exe() {
                    processes.push(path_rule(&own.to_string_lossy()));
                }
                "proxy"
            }
        };

        rules.push(json!({
            "process_path_regex": processes,
            "outbound": target_outbound
        }));
    }

    let mut dns_obj = json!({
        "servers": [
            {
                "tag": "remote",
                "type": dns_type,
                "server": "1.1.1.1",
                "detour": "proxy"
            },
            {
                "tag": "direct-dns",
                "type": "udp",
                "server": "77.88.8.8"
            }
        ],
        "final": "remote",
        "strategy": "ipv4_only"
    });
    if !dns_rules.is_empty() {
        dns_obj["rules"] = Value::Array(dns_rules);
    }

    let mut tun_inbound = json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "clonet-tun",
        "address": ["172.19.0.1/30"],
        "auto_route": true,
        "strict_route": false,
        "stack": "mixed"
    });
    if !exclude_cidrs.is_empty() {
        tun_inbound["route_exclude_address"] = json!(exclude_cidrs);
    }

    let mut route_obj = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": "direct-dns",
        "rules": rules,
        "final": final_outbound
    });
    if !rule_sets.is_empty() {
        route_obj["rule_set"] = Value::Array(rule_sets);
    }

    let config: Value = json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": dns_obj,
        "inbounds": [tun_inbound],
        "outbounds": [
            proxy,
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": route_obj
    });

    serde_json::to_string_pretty(&config).map_err(|e| format!("Ошибка сериализации конфига: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-0000-0000-000000000000";

    fn split_with_mode(mode: SplitTunnelMode, apps: Vec<AppRule>) -> SplitTunnelConfig {
        SplitTunnelConfig {
            enabled: !apps.is_empty(),
            mode,
            apps,
            bypass_ru: false,
        }
    }

    fn split(apps: Vec<AppRule>) -> SplitTunnelConfig {
        split_with_mode(SplitTunnelMode::OnlyProxy, apps)
    }

    fn app(name: &str, path: &str, match_mode: AppMatchMode) -> AppRule {
        AppRule { name: name.into(), path: path.into(), match_mode }
    }

    /// Каждый собранный конфиг обязан проходить и проверку службы.
    /// С `SING_BOX=путь` дополнительно проверяется настоящим ядром.
    fn verify(json: &str) {
        crate::guard::check_singbox(json).unwrap();
        if let Ok(exe) = std::env::var("SING_BOX") {
            let n = json.as_bytes().iter().map(|b| *b as u64).sum::<u64>();
            let file = std::env::temp_dir().join(format!("clonet-{n}-{}.json", json.len()));
            std::fs::write(&file, json).unwrap();
            let mut cmd = std::process::Command::new(&exe);
            cmd.args(["check", "-c"]).arg(&file);
            if let Some(parent) = std::path::Path::new(&exe).parent() {
                cmd.current_dir(parent);
            }
            let out = cmd.output().unwrap();
            let _ = std::fs::remove_file(&file);
            assert!(out.status.success(), "{}\n{json}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn supported_links() {
        let key = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        for q in [
            format!("security=reality&pbk={key}&sid=ab12&sni=a.com&flow=xtls-rprx-vision-udp443&type=tcp&headerType=none"),
            "security=tls&sni=a.com&fp=chrome&alpn=h2,http/1.1&type=ws&path=/x?ed=2048&host=a.com".into(),
            "security=tls&type=grpc&serviceName=s&allowInsecure=1".into(),
            "security=tls&type=httpupgrade&path=/u&host=a.com".into(),
            "security=tls&type=h2&path=/u&host=a.com".into(),
            "encryption=none&security=none&flow=&host=&sni=".into(),
        ] {
            for host in ["a.example.com", "[2001:db8::1]", "1.2.3.4"] {
                let uri = format!("vless://{ID}@{host}:443?{q}#x");
                verify(&vless_uri_to_singbox_tun_json(&uri, &split(vec![])).unwrap());
            }
        }
    }

    #[test]
    fn unsupported_links_fail_clearly() {
        for q in ["type=xhttp", "type=kcp", "type=tcp&headerType=http", "security=reality", "encryption=mlkem768x25519plus"] {
            let uri = format!("vless://{ID}@a.com:443?{q}");
            assert!(vless_uri_to_singbox_tun_json(&uri, &split(vec![])).is_err(), "{q}");
        }
    }

    #[test]
    fn split_rules() {
        let apps = vec![
            app("Discord.exe", r"C:\Users\Иван (1)\AppData\Local\Discord\app-1.0.9163\Discord.exe", AppMatchMode::Path),
            app("steam.exe", "", AppMatchMode::Name),
        ];
        let json = vless_uri_to_singbox_tun_json(&format!("vless://{ID}@a.com:443"), &split(apps.clone())).unwrap();
        verify(&json);
        verify(&socks5_to_singbox_tun_json("127.0.0.1", 47895, &split(apps), &[]).unwrap());
        assert_eq!(
            path_rule(r"C:\A (1)\app-1.2.3\D.exe"),
            r"(?i)^C:\\A \(1\)\\app-[0-9.]+\\D\.exe$"
        );
        assert_eq!(path_rule(r"C:\app-data\D.exe"), r"(?i)^C:\\app-data\\D\.exe$");
    }

    #[test]
    fn wireproxy_conf() {
        let src = "[Interface]\nPrivateKey = A=\nPostUp = calc\n\n[Peer]\nPublicKey = B=\n\n[http]\nBindAddress = 0.0.0.0:1\n";
        let conf = prepare_awg_wireproxy_conf(src, "127.0.0.1:47895");
        crate::guard::check_awg(&conf, Some("127.0.0.1:47895")).unwrap();
        assert!(conf.contains("MTU = 1280"));
        assert!(!strip_scripts(src).contains("PostUp"));
    }

    #[test]
    fn extra_protocol_builders_pass_guard() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let s = split(vec![]);
        verify(&uri_to_singbox_tun_json("trojan://pw@a.com:443?sni=a.com&type=ws&path=/ws", &s).unwrap());
        verify(&uri_to_singbox_tun_json(&format!("ss://{}@a.com:8388#nl", STANDARD.encode("aes-256-gcm:pw")), &s).unwrap());
        verify(&uri_to_singbox_tun_json(&format!("ss://{}", STANDARD.encode("chacha20-ietf-poly1305:pw@a.com:9000")), &s).unwrap());
        let vmess_json = r#"{"v":"2","ps":"de","add":"a.com","port":"443","id":"00000000-0000-0000-0000-000000000000","aid":"0","scy":"auto","net":"ws","host":"a.com","path":"/v","tls":"tls","sni":"a.com"}"#;
        verify(&uri_to_singbox_tun_json(&format!("vmess://{}", STANDARD.encode(vmess_json.as_bytes())), &s).unwrap());
        verify(&uri_to_singbox_tun_json("hysteria2://pw@a.com:443?sni=a.com&obfs=salamander&obfs-password=opw", &s).unwrap());
        verify(&uri_to_singbox_tun_json("hy2://pw@a.com:8443?insecure=1", &s).unwrap());
        verify(&uri_to_singbox_tun_json(&format!("tuic://{ID}:pw@a.com:443?sni=a.com&congestion_control=bbr"), &s).unwrap());
    }

    #[test]
    fn dns_uses_tcp_and_split_modes() {
        let apps = vec![app("chrome.exe", "", AppMatchMode::Name)];
        let only_json = vless_uri_to_singbox_tun_json(
            &format!("vless://{ID}@a.com:443?security=tls"),
            &split_with_mode(SplitTunnelMode::OnlyProxy, apps.clone()),
        )
        .unwrap();
        verify(&only_json);
        let only_cfg: Value = serde_json::from_str(&only_json).unwrap();
        assert_eq!(only_cfg["inbounds"][0]["strict_route"], false);
        assert_eq!(only_cfg["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(only_cfg["route"]["final"], "direct");
        assert_eq!(only_cfg["route"]["rules"].as_array().unwrap().last().unwrap()["outbound"], "proxy");

        let bypass_json = vless_uri_to_singbox_tun_json(
            &format!("vless://{ID}@a.com:443?security=tls"),
            &split_with_mode(SplitTunnelMode::Bypass, apps),
        )
        .unwrap();
        verify(&bypass_json);
        let bypass_cfg: Value = serde_json::from_str(&bypass_json).unwrap();
        assert_eq!(bypass_cfg["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(bypass_cfg["route"]["final"], "proxy");
        assert_eq!(bypass_cfg["route"]["rules"].as_array().unwrap().last().unwrap()["outbound"], "direct");
    }

    #[test]
    fn inspect_server_support_detects_xhttp_and_valid_transports() {
        use crate::subscription::ProtocolType;
        let (tr, err) = inspect_server_support(
            &ProtocolType::Vless,
            &format!("vless://{ID}@a.com:443?security=tls&type=xhttp&path=/x"),
        );
        assert_eq!(tr.as_deref(), Some("xhttp"));
        assert!(err.as_deref().unwrap_or("").contains("xhttp"));

        let (tr_grpc, err_grpc) = inspect_server_support(
            &ProtocolType::Vless,
            &format!("vless://{ID}@a.com:443?security=tls&type=grpc&serviceName=s"),
        );
        assert_eq!(tr_grpc.as_deref(), Some("grpc"));
        assert!(err_grpc.is_none());

        let (tr_tcp, err_tcp) = inspect_server_support(
            &ProtocolType::Vless,
            &format!("vless://{ID}@a.com:443?security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&type=tcp"),
        );
        assert!(tr_tcp.is_none());
        assert!(err_tcp.is_none());
    }

    #[test]
    fn bypass_ru_rules_and_dns_pass_guard_and_singbox() {
        let ru_only = SplitTunnelConfig {
            bypass_ru: true,
            ..SplitTunnelConfig::default()
        };
        assert!(ru_only.needs_router());
        let json = vless_uri_to_singbox_tun_json(&format!("vless://{ID}@a.com:443?security=tls"), &ru_only).unwrap();
        verify(&json);
        let cfg: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 4);
        assert_eq!(cfg["dns"]["rules"][0]["server"], "direct-dns");
        assert_eq!(cfg["route"]["default_domain_resolver"], "direct-dns");
        assert_eq!(cfg["dns"]["rules"][0]["rule_set"].as_array().unwrap().len(), 3);
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.get("rule_set").is_some() && r["outbound"] == "direct"));

        // Combined with OnlyProxy: RU direct rule must appear BEFORE process_path_regex rule
        let combo_only = SplitTunnelConfig {
            enabled: true,
            mode: SplitTunnelMode::OnlyProxy,
            apps: vec![app("chrome.exe", "", AppMatchMode::Name)],
            bypass_ru: true,
        };
        let combo_json = vless_uri_to_singbox_tun_json(&format!("vless://{ID}@a.com:443?security=tls"), &combo_only).unwrap();
        verify(&combo_json);
        let combo_cfg: Value = serde_json::from_str(&combo_json).unwrap();
        let rr = combo_cfg["route"]["rules"].as_array().unwrap();
        let ru_idx = rr.iter().position(|r| r.get("rule_set").is_some()).unwrap();
        let proc_idx = rr.iter().position(|r| r.get("process_path_regex").is_some()).unwrap();
        assert!(ru_idx < proc_idx);

        // Combined with Bypass and AmneziaWG router (with endpoint exclusion + QUIC reject)
        let combo_bypass = SplitTunnelConfig {
            enabled: true,
            mode: SplitTunnelMode::Bypass,
            apps: vec![app("steam.exe", "", AppMatchMode::Name)],
            bypass_ru: true,
        };
        let awg_cidrs = extract_awg_endpoint_cidrs(
            "[Interface]\nPrivateKey = A=\n[Peer]\n# Endpoint = 1.2.3.4:1111\nEndpoint = 203.0.113.10:51820\nEndpoint = [2001:db8::1]:51820\n",
        );
        assert_eq!(awg_cidrs, vec!["203.0.113.10/32", "2001:db8::1/128"]);
        let awg_json = socks5_to_singbox_tun_json("127.0.0.1", 47895, &combo_bypass, &awg_cidrs).unwrap();
        verify(&awg_json);
        let awg_cfg: Value = serde_json::from_str(&awg_json).unwrap();
        assert_eq!(
            awg_cfg["inbounds"][0]["route_exclude_address"],
            json!(["203.0.113.10/32", "2001:db8::1/128"])
        );
        let awg_rules = awg_cfg["route"]["rules"].as_array().unwrap();
        let ru_pos = awg_rules.iter().position(|r| r.get("rule_set").is_some()).unwrap();
        let quic_pos = awg_rules.iter().position(|r| r.get("protocol") == Some(&json!("quic"))).unwrap();
        assert!(ru_pos < quic_pos);
    }
}
