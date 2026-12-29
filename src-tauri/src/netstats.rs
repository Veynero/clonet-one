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

#[cfg(test)]
mod tests {
    use super::is_clonet_adapter;

    #[test]
    fn ignores_filter_layers() {
        assert!(is_clonet_adapter("clonet-tun"));
        assert!(is_clonet_adapter("clonet-awg 2"));
        assert!(!is_clonet_adapter("clonet-tun-wfp native mac layer lightweight filter-0000"));
        assert!(!is_clonet_adapter("ethernet"));
    }
}
