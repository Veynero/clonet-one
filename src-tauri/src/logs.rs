use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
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
    ("awg", "awg-wireproxy-err.log"),
    ("awg", "awg-err.log"),
    ("sub", "subscription-fetch.log"),
];

const MAX_SUB_LOG_BYTES: u64 = 64 * 1024;

/// Appends a safe diagnostic line (no URLs, tokens, keys, or IPs) for subscription fetches.
pub fn append_sub_log(app_data_dir: &Path, message: &str) {
    use std::io::Write;
    let _ = std::fs::create_dir_all(app_data_dir);
    let path = app_data_dir.join("subscription-fetch.log");
    let truncate = std::fs::metadata(&path)
        .map(|m| m.len() >= MAX_SUB_LOG_BYTES)
        .unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    if let Ok(mut file) = opts.open(path) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        let _ = writeln!(file, "[{ts}] {message}");
    }
}

const MAX_LINES_PER_FILE: usize = 120;
/// Журнал за долгую сессию вырастает до сотен мегабайт — читаем только хвост.
const TAIL_BYTES: u64 = 256 * 1024;

fn read_tail(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let skip = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(skip)).ok()?;
    let mut bytes = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    // Первая строка хвоста почти наверняка обрезана.
    if skip > 0 {
        text.split_once('\n').map(|(_, rest)| rest.to_string())
    } else {
        Some(text)
    }
}

/// Убирает цветовые коды терминала.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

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
            let Some(text) = read_tail(&path) else {
                continue;
            };
            let lines: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !is_noise(l))
                .collect();
            let start = lines.len().saturating_sub(MAX_LINES_PER_FILE);
            for l in &lines[start..] {
                out.push(LogLine {
                    source: (*source).to_string(),
                    text: strip_ansi(l),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_and_tail() {
        assert_eq!(strip_ansi("\u{1b}[31mFATAL\u{1b}[0m x"), "FATAL x");
        let f = std::env::temp_dir().join("clonet-tail-test.log");
        std::fs::write(&f, "строка журнала\n".repeat(40_000)).unwrap();
        let t = read_tail(&f).unwrap();
        assert!(t.len() as u64 <= TAIL_BYTES && t.starts_with("строка"));
    }
}
