use serde::Serialize;

/// Cumulative byte counters summed over Clonet's own virtual adapters
/// (`clonet-tun` for sing-box, `clonet-awg` for the kernel AmneziaWG tunnel).
#[derive(Debug, Clone, Serialize, Default)]
pub struct TrafficSample {
    /// Bytes received through the tunnel since the adapter appeared.
    pub rx_bytes: u64,
    /// Bytes sent through the tunnel since the adapter appeared.
    pub tx_bytes: u64,
    /// `true` if at least one Clonet adapter was found.
    pub adapter_found: bool,
}

/// Windows заводит для каждого адаптера ещё и записи фильтров вида
/// «clonet-tun-WFP Native MAC Layer LightWeight Filter-0000» с теми же счётчиками.
/// Берём только сам адаптер, иначе трафик и скорость завышаются в разы.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_clonet_adapter(alias: &str) -> bool {
    ["clonet-tun", "clonet-awg"].iter().any(|base| {
        alias
            .strip_prefix(base)
            .map(|rest| rest.trim().chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    })
}

#[cfg(target_os = "windows")]
pub fn read_vpn_traffic() -> TrafficSample {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
    };

    let mut sample = TrafficSample::default();
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return sample;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if (row.InterfaceAndOperStatusFlags._bitfield & 0x02) != 0 {
                continue;
            }
            let len = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
            let alias = String::from_utf16_lossy(&row.Alias[..len]).to_lowercase();
            if is_clonet_adapter(&alias) {
                sample.rx_bytes = sample.rx_bytes.saturating_add(row.InOctets);
                sample.tx_bytes = sample.tx_bytes.saturating_add(row.OutOctets);
                sample.adapter_found = true;
            }
        }
        FreeMibTable(table as *const _);
    }
    sample
}

#[cfg(not(target_os = "windows"))]
pub fn read_vpn_traffic() -> TrafficSample {
    TrafficSample::default()
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_foreign_vpn_adapter(alias: &str, description: &str) -> bool {
    let a = alias.trim().to_lowercase();
    let d = description.trim().to_lowercase();
    if is_clonet_adapter(&a) {
        return false;
    }
    if a.contains("filter")
        || d.contains("filter")
        || a.contains("qos")
        || d.contains("qos")
        || a.contains("npcap")
        || d.contains("npcap")
        || a.contains("packet driver")
        || d.contains("packet driver")
        || d.contains("lightweight")
        || d.contains("mux")
    {
        return false;
    }
    d.contains("wintun")
        || d.contains("wireguard")
        || d.contains("amneziawg")
        || a.starts_with("tun_")
        || a == "sing-tun"
        || a.starts_with("sing-tun ")
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn active_foreign_vpn_adapter() -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let mut found = None;
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if (row.InterfaceAndOperStatusFlags._bitfield & 0x02) != 0 {
                continue;
            }
            if row.OperStatus != IfOperStatusUp {
                continue;
            }
            let alen = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
            let alias = String::from_utf16_lossy(&row.Alias[..alen]);
            let dlen = row
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Description.len());
            let desc = String::from_utf16_lossy(&row.Description[..dlen]);
            if is_foreign_vpn_adapter(&alias, &desc) {
                found = Some(alias);
                break;
            }
        }
        FreeMibTable(table as *const _);
        found
    }
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn active_foreign_vpn_adapter() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::{is_clonet_adapter, is_foreign_vpn_adapter};

    #[test]
    fn ignores_filter_layers() {
        assert!(is_clonet_adapter("clonet-tun"));
        assert!(is_clonet_adapter("clonet-awg 2"));
        assert!(!is_clonet_adapter("clonet-tun-wfp native mac layer lightweight filter-0000"));
        assert!(!is_clonet_adapter("ethernet"));
    }

    #[test]
    fn detects_foreign_vpn_adapters_without_false_positives() {
        assert!(is_foreign_vpn_adapter("tun_incy", "Wintun Tunnel"));
        assert!(is_foreign_vpn_adapter("sing-tun", "Wintun Userspace Tunnel"));
        assert!(is_foreign_vpn_adapter("wg0", "WireGuard Tunnel"));
        assert!(is_foreign_vpn_adapter("amnezia0", "AmneziaWG Tunnel"));
        assert!(!is_foreign_vpn_adapter("clonet-tun", "Wintun Tunnel"));
        assert!(!is_foreign_vpn_adapter("clonet-awg", "AmneziaWG Tunnel"));
        assert!(!is_foreign_vpn_adapter(
            "tun_incy-WFP Native MAC Layer LightWeight Filter-0000",
            "Wintun Tunnel"
        ));
        assert!(!is_foreign_vpn_adapter(
            "tun_incy-Npcap Packet Driver (NPCAP)-0000",
            "Wintun Tunnel"
        ));
        assert!(!is_foreign_vpn_adapter(
            "tun_incy-Npcap Packet Driver (NPCAP)-0000",
            "Npcap Packet Driver (NPCAP)"
        ));
        assert!(!is_foreign_vpn_adapter(
            "vEthernet (WSL (Hyper-V firewall))",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(!is_foreign_vpn_adapter(
            "Беспроводная сеть",
            "Intel(R) Wi-Fi 6 AX201 160MHz"
        ));
    }
}
