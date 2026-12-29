//! Приводит любой ключ AmneziaWG / WireGuard к тексту `.conf`.

use base64::{engine::general_purpose, Engine as _};
use serde_json::Value;
use std::io::Read;
use url::Url;

/// Максимум распакованного `vpn://`, чтобы испорченный ключ не съел память.
const MAX_UNPACKED: u64 = 8 * 1024 * 1024;

pub fn decode_base64_any(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = compact.trim_end_matches('=');
    general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .ok()
}

fn strip_scheme<'a>(text: &'a str, schemes: &[&str]) -> Option<&'a str> {
    let (scheme, rest) = text.split_once("://")?;
    schemes
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
        .then_some(rest)
}

/// Поддерживает `[Interface]`, `amneziawg://` / `awg://` (Base64), `vpn://` (Amnezia)
/// и `wireguard://` / `wg://` (ключ@сервер?параметры).
pub fn to_conf(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return Ok(trimmed.to_string());
    }
    let body = trimmed.split('#').next().unwrap_or(trimmed).trim();

    if let Some(payload) = strip_scheme(body, &["vpn"]) {
        return amnezia_share_to_conf(payload);
    }
    if strip_scheme(body, &["wireguard", "wg"]).is_some_and(|p| p.contains('@')) {
        return wireguard_uri_to_conf(body);
    }

    let payload = strip_scheme(body, &["amneziawg", "awg", "wireguard", "wg"]).unwrap_or(body);
    let bytes = decode_base64_any(payload)
        .ok_or_else(|| "Не удалось декодировать Base64 AmneziaWG".to_string())?;
    let text =
        String::from_utf8(bytes).map_err(|e| format!("Конфиг AmneziaWG не в UTF-8: {e}"))?;
    if !text.contains("[Interface]") {
        return Err("В декодированном ключе AmneziaWG нет секции [Interface]".to_string());
    }
    Ok(text.trim_start_matches('\u{feff}').trim().to_string())
}

/// `vpn://` из Amnezia: Base64 → 4 байта длины → zlib → JSON.
fn amnezia_share_to_conf(payload: &str) -> Result<String, String> {
    let bytes =
        decode_base64_any(payload).ok_or_else(|| "Ключ vpn:// повреждён".to_string())?;

    let mut text = String::new();
    let packed = bytes.len() > 4
        && flate2::read::ZlibDecoder::new(&bytes[4..])
            .take(MAX_UNPACKED)
            .read_to_string(&mut text)
            .is_ok();
    if !packed {
        text = String::from_utf8(bytes).map_err(|_| "Ключ vpn:// повреждён".to_string())?;
    }
    if text.contains("[Interface]") && !text.trim_start().starts_with('{') {
        return Ok(text.trim().to_string());
    }

    let json: Value =
        serde_json::from_str(&text).map_err(|_| "Ключ vpn:// повреждён".to_string())?;
    let conf = find_conf(&json, 0).ok_or_else(|| {
        if json.get("api_key").is_some() || json.get("auth_data").is_some() {
            "Этот ключ vpn:// работает только в приложении Amnezia (Premium/Free)".to_string()
        } else {
            "В ключе vpn:// нет подключения AmneziaWG или WireGuard".to_string()
        }
    })?;

    let dns = |key: &str, fallback: &str| {
        json.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback)
            .to_string()
    };
    Ok(conf
        .replace("$PRIMARY_DNS", &dns("dns1", "1.1.1.1"))
        .replace("$SECONDARY_DNS", &dns("dns2", "1.0.0.1"))
        .trim()
        .to_string())
}

/// Конфиг лежит глубоко: containers[].awg.last_config — JSON внутри строки JSON.
fn find_conf(v: &Value, depth: u8) -> Option<String> {
    if depth > 12 {
        return None;
    }
    match v {
        Value::String(s) if s.trim_start().starts_with('{') => {
            find_conf(&serde_json::from_str(s).ok()?, depth + 1)
        }
        Value::String(s) if s.contains("[Interface]") && s.contains("[Peer]") => Some(s.clone()),
        Value::Array(items) => items.iter().find_map(|i| find_conf(i, depth + 1)),
        Value::Object(map) => map.values().find_map(|i| find_conf(i, depth + 1)),
        _ => None,
    }
}

fn wireguard_uri_to_conf(uri: &str) -> Result<String, String> {
    let url = Url::parse(uri).map_err(|e| format!("Некорректная ссылка WireGuard: {e}"))?;
    let private_key = crate::subscription::percent_decode(url.username());
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "В ссылке WireGuard нет адреса сервера".to_string())?;
    let port = url.port().unwrap_or(51820);

    // '+' в ключах Base64 — это плюс, а не пробел, поэтому разбираем сами.
    let params: Vec<(String, String)> = url
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_lowercase(), crate::subscription::percent_decode(v)))
        .collect();
    let get = |names: &[&str]| {
        params
            .iter()
            .find(|(k, v)| names.contains(&k.as_str()) && !v.trim().is_empty())
            .map(|(_, v)| v.replace(['\r', '\n'], " ").trim().to_string())
    };

    let public_key = get(&["publickey", "public_key", "peer_public_key"])
        .ok_or_else(|| "В ссылке WireGuard нет publickey".to_string())?;
    let address = get(&["address", "ip", "local_address"])
        .ok_or_else(|| "В ссылке WireGuard нет address".to_string())?;

    let mut out = format!("[Interface]\nPrivateKey = {private_key}\nAddress = {address}\n");
    out += &format!("DNS = {}\n", get(&["dns"]).unwrap_or_else(|| "1.1.1.1".into()));
    if let Some(mtu) = get(&["mtu"]) {
        out += &format!("MTU = {mtu}\n");
    }
    for key in [
        "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3",
        "I4", "I5",
    ] {
        if let Some(v) = get(&[&key.to_lowercase()]) {
            out += &format!("{key} = {v}\n");
        }
    }
    out += &format!("\n[Peer]\nPublicKey = {public_key}\n");
    if let Some(psk) = get(&["presharedkey", "preshared_key", "psk"]) {
        out += &format!("PresharedKey = {psk}\n");
    }
    out += &format!(
        "AllowedIPs = {}\nEndpoint = {host}:{port}\n",
        get(&["allowedips", "allowed_ips"]).unwrap_or_else(|| "0.0.0.0/0, ::/0".into())
    );
    if let Some(ka) = get(&["keepalive", "persistentkeepalive", "persistent_keepalive"]) {
        out += &format!("PersistentKeepalive = {ka}\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const CONF: &str = "[Interface]\nPrivateKey = AAA=\nAddress = 10.8.1.2/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nJc = 4\n\n[Peer]\nPublicKey = BBB=\nEndpoint = 1.2.3.4:51820\n";

    #[test]
    fn amnezia_vpn_key() {
        let last = serde_json::json!({"config": CONF, "port": "51820"}).to_string();
        let json = serde_json::json!({
            "containers": [{"container": "amnezia-awg", "awg": {"last_config": last}}],
            "dns1": "9.9.9.9", "dns2": "", "hostName": "1.2.3.4"
        })
        .to_string();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(json.as_bytes()).unwrap();
        let mut data = (json.len() as u32).to_be_bytes().to_vec();
        data.extend(z.finish().unwrap());
        let key = format!("vpn://{}", general_purpose::URL_SAFE_NO_PAD.encode(data));
        let conf = to_conf(&key).unwrap();
        assert!(conf.contains("DNS = 9.9.9.9, 1.0.0.1"), "{conf}");
        assert!(conf.contains("Endpoint = 1.2.3.4:51820"));
        assert!(to_conf("vpn://AAAA").is_err());
    }

    #[test]
    fn wireguard_link() {
        let conf = to_conf("wireguard://a%2Bb%2Fc%3D@nl.example.com:123?publickey=x+y%3D&address=10.0.0.2%2F32&mtu=1280#NL").unwrap();
        assert!(conf.contains("PrivateKey = a+b/c="));
        assert!(conf.contains("PublicKey = x+y="));
        assert!(conf.contains("Address = 10.0.0.2/32"));
        assert!(conf.contains("Endpoint = nl.example.com:123"));
    }

    #[test]
    fn base64_and_plain() {
        let key = format!("awg://{}#Имя", general_purpose::STANDARD.encode(CONF));
        assert!(to_conf(&key).unwrap().starts_with("[Interface]"));
        assert!(to_conf(&format!("\u{feff}{CONF}")).unwrap().starts_with("[Interface]"));
    }
}
