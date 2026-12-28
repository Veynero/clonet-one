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
            if alias.starts_with("clonet-") {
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
