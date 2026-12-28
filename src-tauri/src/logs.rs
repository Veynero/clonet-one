use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    pub source: String,
    pub text: String,
}

/// (source label, file name)
const LOG_FILES: &[(&str, &str)] = &[
    ("singbox", "singbox-err.log"),
    ("singbox", "singbox-out.log"),
    ("awg-router", "singbox-awg-err.log"),
    ("awg-router", "singbox-awg-out.log"),
    ("awg", "awg-wireproxy.log"),
    ("awg", "awg-err.log"),
];

const MAX_LINES_PER_FILE: usize = 120;

fn log_dirs(app_data_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(program_data) = std::env::var("PROGRAMDATA") {
        dirs.push(PathBuf::from(program_data).join("ClonetVpn"));
    }
    dirs.push(app_data_dir.to_path_buf());
    dirs
}

/// Noise emitted by the userspace WireGuard engine at DEBUG level.
fn is_noise(line: &str) -> bool {
    line.contains("Routine:") || line.contains("UAPI:") || line.contains("Sending keepalive")
}

/// Returns raw (unmasked) log tails from every Clonet core. Masking of keys / IPs
/// is applied in the UI before display or copy.
pub fn read_logs(app_data_dir: &Path) -> Vec<LogLine> {
    let mut out: Vec<LogLine> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();

    for dir in log_dirs(app_data_dir) {
        for (source, file) in LOG_FILES {
            let path = dir.join(file);
            if seen.contains(&path) || !path.exists() {
                continue;
            }
            seen.push(path.clone());
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !is_noise(l))
                .collect();
            let start = lines.len().saturating_sub(MAX_LINES_PER_FILE);
            for l in &lines[start..] {
                out.push(LogLine {
                    source: (*source).to_string(),
                    text: (*l).to_string(),
                });
            }
        }
    }
    out
}
