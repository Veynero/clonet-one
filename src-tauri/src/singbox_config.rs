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

    let uuid = url.username();
    if uuid.is_empty() {
        return Err("В VLESS ссылке отсутствует UUID".to_string());
    }

    let host = url
        .host_str()
        .ok_or_else(|| "В VLESS ссылке отсутствует адрес сервера".to_string())?;
    let port = url.port().unwrap_or(443);

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.to_string()))
        .collect();

    let flow = params.get("flow").cloned().unwrap_or_default();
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
            if !sni.is_empty() {
                tls["server_name"] = json!(sni);
            }
        }
        if let Some(fp) = params.get("fp") {
            if !fp.is_empty() {
                tls["utls"] = json!({
                    "enabled": true,
                    "fingerprint": fp
                });
            }
        }
        if security == "reality" {
            let mut reality = json!({
                "enabled": true,
            });
            if let Some(pbk) = params.get("pbk") {
                reality["public_key"] = json!(pbk);
            }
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
                transport["path"] = json!(path);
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
        _ => {}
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
            skip_section = section == "socks5";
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

    if split_tunnel.enabled && !split_tunnel.apps.is_empty() {
        let mut process_paths: Vec<String> = Vec::new();
        let mut process_names: Vec<String> = Vec::new();

        for app in &split_tunnel.apps {
            let trimmed_path = app.path.trim();
            let trimmed_name = app.name.trim();
            match app.match_mode {
                AppMatchMode::Path if !trimmed_path.is_empty() => {
                    process_paths.push(trimmed_path.to_string());
                }
                _ if !trimmed_name.is_empty() => {
                    process_names.push(trimmed_name.to_string());
                }
                _ => {}
            }
        }

        let target_outbound = match split_tunnel.mode {
            SplitTunnelMode::Bypass => {
                final_outbound = "proxy";
                "direct"
            }
            SplitTunnelMode::OnlyProxy => {
                final_outbound = "direct";
                "proxy"
            }
        };

        if !process_paths.is_empty() {
            rules.push(json!({
                "process_path": process_paths,
                "outbound": target_outbound
            }));
        }
        if !process_names.is_empty() {
            rules.push(json!({
                "process_name": process_names,
                "outbound": target_outbound
            }));
        }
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
                    "type": "udp",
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
