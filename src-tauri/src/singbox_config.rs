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

/// Builds a sing-box v1.12+ TUN config JSON routing traffic through a local SOCKS5 proxy
/// (used for AmneziaWG userspace `awg-wireproxy.exe`), while always keeping `awg-wireproxy.exe`
/// direct to prevent routing loops.
pub fn socks5_to_singbox_tun_json(
    host: &str,
    port: u16,
    split_tunnel: &SplitTunnelConfig,
) -> Result<String, String> {
    let proxy = json!({
        "type": "socks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "version": "5"
    });
    build_singbox_tun_json(proxy, split_tunnel, &["awg-wireproxy.exe"])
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
    let mut rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    if !extra_direct_processes.is_empty() {
        rules.push(json!({
            "process_name": extra_direct_processes,
            "outbound": "direct"
        }));
    }

    let mut final_outbound = "proxy";
    // Через SOCKS5 надёжен только TCP, поэтому и DNS отправляем по TCP.
    let dns_type = if proxy["type"] == "socks" { "tcp" } else { "udp" };

    if split_tunnel.enabled && !split_tunnel.apps.is_empty() {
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

    let config: Value = json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": {
            "servers": [
                {
                    "tag": "remote",
                    "type": dns_type,
                    "server": "1.1.1.1",
                    "detour": "proxy"
                },
                {
                    "tag": "local",
                    "type": "local"
                }
            ],
            "final": "remote",
            "strategy": "ipv4_only"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "clonet-tun",
                "address": ["172.19.0.1/30"],
                "auto_route": true,
                "strict_route": true,
                "stack": "mixed"
            }
        ],
        "outbounds": [
            proxy,
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
            "rules": rules,
            "final": final_outbound
        }
    });

    serde_json::to_string_pretty(&config).map_err(|e| format!("Ошибка сериализации конфига: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-0000-0000-000000000000";

    fn split(apps: Vec<AppRule>) -> SplitTunnelConfig {
        SplitTunnelConfig { enabled: !apps.is_empty(), mode: SplitTunnelMode::OnlyProxy, apps }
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
            let out = std::process::Command::new(exe).args(["check", "-c"]).arg(&file).output().unwrap();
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
        verify(&socks5_to_singbox_tun_json("127.0.0.1", 47895, &split(apps)).unwrap());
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
}
