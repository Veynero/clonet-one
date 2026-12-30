//! Проверка конфигов перед запуском от имени SYSTEM.
//!
//! Служба слушает локальный порт, поэтому запрос к ней может прислать любая
//! программа на компьютере. Без проверки чужой конфиг позволял бы писать файлы
//! или выполнять команды с правами системы. Разрешаем ровно то, что собирает
//! сам Clonet One.

use serde_json::Value;

const MAX_LEN: usize = 1024 * 1024;

fn only_keys(v: &Value, allowed: &[&str], place: &str) -> Result<(), String> {
    let obj = v
        .as_object()
        .ok_or_else(|| format!("Конфиг отклонён службой: раздел {place} не объект"))?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "Конфиг отклонён службой: недопустимое поле {place}.{key}"
            ));
        }
    }
    Ok(())
}

fn list<'a>(v: &'a Value, place: &str) -> Result<&'a Vec<Value>, String> {
    v.as_array()
        .ok_or_else(|| format!("Конфиг отклонён службой: {place} не список"))
}

fn check_tls(tls: &Value) -> Result<(), String> {
    only_keys(
        tls,
        &["enabled", "server_name", "insecure", "alpn", "utls", "reality"],
        "tls",
    )
}

fn check_transport(t: &Value) -> Result<(), String> {
    only_keys(
        t,
        &[
            "type", "path", "host", "headers", "service_name", "max_early_data",
            "early_data_header_name",
        ],
        "transport",
    )
}

pub fn check_singbox(config_json: &str) -> Result<(), String> {
    if config_json.len() > MAX_LEN {
        return Err("Конфиг отклонён службой: слишком большой".to_string());
    }
    let cfg: Value = serde_json::from_str(config_json)
        .map_err(|e| format!("Конфиг отклонён службой: {e}"))?;
    only_keys(&cfg, &["log", "dns", "inbounds", "outbounds", "route"], "config")?;
    if let Some(log) = cfg.get("log") {
        // `output` писал бы файл от имени SYSTEM в произвольное место.
        only_keys(log, &["level", "timestamp"], "log")?;
    }
    if let Some(dns) = cfg.get("dns") {
        only_keys(dns, &["servers", "final", "strategy"], "dns")?;
        for s in list(&dns["servers"], "dns.servers")? {
            only_keys(s, &["tag", "type", "server", "detour"], "dns.servers")?;
        }
    }
    for i in list(&cfg["inbounds"], "inbounds")? {
        if i["type"] != "tun" {
            return Err("Конфиг отклонён службой: разрешён только TUN".to_string());
        }
        only_keys(
            i,
            &[
                "type", "tag", "interface_name", "address", "auto_route", "strict_route", "stack",
            ],
            "inbounds",
        )?;
    }
    for o in list(&cfg["outbounds"], "outbounds")? {
        match o["type"].as_str() {
            Some("direct") => only_keys(o, &["type", "tag"], "outbounds")?,
            Some("socks") => only_keys(
                o,
                &["type", "tag", "server", "server_port", "version"],
                "outbounds",
            )?,
            Some("vless") => {
                only_keys(
                    o,
                    &[
                        "type", "tag", "server", "server_port", "uuid", "flow", "tls", "transport",
                    ],
                    "outbounds",
                )?;
                if let Some(tls) = o.get("tls") {
                    check_tls(tls)?;
                }
                if let Some(t) = o.get("transport") {
                    check_transport(t)?;
                }
            }
            Some("trojan") => {
                only_keys(
                    o,
                    &["type", "tag", "server", "server_port", "password", "tls", "transport"],
                    "outbounds",
                )?;
                if let Some(tls) = o.get("tls") {
                    check_tls(tls)?;
                }
                if let Some(t) = o.get("transport") {
                    check_transport(t)?;
                }
            }
            Some("shadowsocks") => only_keys(
                o,
                &["type", "tag", "server", "server_port", "method", "password"],
                "outbounds",
            )?,
            Some("vmess") => {
                only_keys(
                    o,
                    &[
                        "type", "tag", "server", "server_port", "uuid", "security", "alter_id",
                        "tls", "transport",
                    ],
                    "outbounds",
                )?;
                if let Some(tls) = o.get("tls") {
                    check_tls(tls)?;
                }
                if let Some(t) = o.get("transport") {
                    check_transport(t)?;
                }
            }
            Some("hysteria2") => {
                only_keys(
                    o,
                    &["type", "tag", "server", "server_port", "password", "obfs", "tls"],
                    "outbounds",
                )?;
                if let Some(obfs) = o.get("obfs") {
                    only_keys(obfs, &["type", "password"], "obfs")?;
                }
                if let Some(tls) = o.get("tls") {
                    check_tls(tls)?;
                }
            }
            Some("tuic") => {
                only_keys(
                    o,
                    &[
                        "type", "tag", "server", "server_port", "uuid", "password",
                        "congestion_control", "udp_relay_mode", "tls",
                    ],
                    "outbounds",
                )?;
                if let Some(tls) = o.get("tls") {
                    check_tls(tls)?;
                }
            }
            _ => return Err("Конфиг отклонён службой: неизвестный тип подключения".to_string()),
        }
    }
    if let Some(route) = cfg.get("route") {
        only_keys(
            route,
            &["auto_detect_interface", "default_domain_resolver", "rules", "final"],
            "route",
        )?;
        for r in list(&route["rules"], "route.rules")? {
            only_keys(
                r,
                &[
                    "action", "protocol", "ip_is_private", "process_name", "process_path",
                    "process_path_regex", "network", "port", "outbound",
                ],
                "route.rules",
            )?;
        }
    }
    Ok(())
}

/// Конфиг AmneziaWG / awg-wireproxy. `socks_addr` — единственный адрес, который
/// можно открыть; `None` — секция `[Socks5]` запрещена совсем.
pub fn check_awg(conf: &str, socks_addr: Option<&str>) -> Result<(), String> {
    if conf.len() > MAX_LEN {
        return Err("Конфиг отклонён службой: слишком большой".to_string());
    }
    let mut section = String::new();
    for raw in conf.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_ascii_lowercase();
            let ok = matches!(section.as_str(), "interface" | "peer")
                || (section == "socks5" && socks_addr.is_some());
            if !ok {
                return Err(format!("Конфиг отклонён службой: секция [{section}]"));
            }
            continue;
        }
        let (key, val) = line.split_once('=').unwrap_or((line, ""));
        let key = key.trim().to_ascii_lowercase();
        // Эти ключи выполняют команды с правами службы туннеля.
        if matches!(key.as_str(), "preup" | "postup" | "predown" | "postdown") {
            return Err(format!(
                "Конфиг содержит команду {key} — такие конфиги не запускаем"
            ));
        }
        if section == "socks5" && (key != "bindaddress" || Some(val.trim()) != socks_addr) {
            return Err("Конфиг отклонён службой: посторонний адрес SOCKS5".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dangerous_configs() {
        let bad_log = r#"{"log":{"output":"C:\\Windows\\x"},"inbounds":[],"outbounds":[]}"#;
        assert!(check_singbox(bad_log).is_err());
        let bad_exp = r#"{"experimental":{"cache_file":{"path":"C:\\x"}},"inbounds":[],"outbounds":[]}"#;
        assert!(check_singbox(bad_exp).is_err());
        let bad_in = r#"{"inbounds":[{"type":"mixed"}],"outbounds":[]}"#;
        assert!(check_singbox(bad_in).is_err());
        let bad_tls = r#"{"inbounds":[],"outbounds":[{"type":"vless","tls":{"certificate_path":"C:\\x"}}]}"#;
        assert!(check_singbox(bad_tls).is_err());
        let bad_hy2 = r#"{"inbounds":[],"outbounds":[{"type":"hysteria2","obfs":{"type":"salamander","extra":1}}]}"#;
        assert!(check_singbox(bad_hy2).is_err());
        let bad_tr = r#"{"inbounds":[],"outbounds":[{"type":"trojan","tls":{"certificate_path":"C:\\x"}}]}"#;
        assert!(check_singbox(bad_tr).is_err());

        let head = "[Interface]\nPrivateKey = a\n";
        assert!(check_awg(&format!("{head}PostUp = calc\n[Peer]\n"), None).is_err());
        assert!(check_awg(&format!("{head}[Peer]\nEndpoint = 1.1.1.1:1\n"), None).is_ok());
        assert!(check_awg(&format!("{head}[Socks5]\nBindAddress = 0.0.0.0:1\n"), Some("127.0.0.1:1")).is_err());
        assert!(check_awg(&format!("{head}[http]\nBindAddress = 0.0.0.0:1\n"), Some("127.0.0.1:1")).is_err());
        assert!(check_awg(&format!("{head}[Socks5]\nBindAddress = 127.0.0.1:1\n"), Some("127.0.0.1:1")).is_ok());
    }
}
