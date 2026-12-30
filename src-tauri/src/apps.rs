use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredApp {
    pub label: String,
    pub name: String,
    pub path: String,
    pub running: bool,
}

#[cfg(target_os = "windows")]
pub fn discover_apps() -> Result<Vec<DiscoveredApp>, String> {
    // Fast PowerShell scan:
    // 1. Running processes with a real executable path (marked running = true).
    // 2. Installed apps from App Paths & Uninstall registry keys.
    // Excludes Windows system binaries and uninstallers/updaters.
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$seen = @{}
$result = New-Object System.Collections.Generic.List[object]

function Add-AppItem([string]$label, [string]$rawPath, [bool]$running) {
    if ([string]::IsNullOrWhiteSpace($rawPath)) { return }
    $p = [Environment]::ExpandEnvironmentVariables($rawPath.Trim())
    # "C:\App\app.exe",0 — номер значка в конце; запятая в имени папки не мешает
    $p = ($p -replace ',\s*-?\d+\s*$', '').Trim().Trim('"')
    if ($p -notmatch '\.exe$') { return }
    $key = $p.ToLowerInvariant()
    if ($key -match '\\windows\\(system32|syswow64|winsxs)\\') { return }
    if ($key -match 'unins|uninstall|setup\.exe$|updater|\\update\.exe$|crashhandler|vc_redist') { return }
    if ($seen.ContainsKey($key)) {
        if ($running) { $seen[$key].running = $true }
        return
    }
    $exe = [System.IO.Path]::GetFileName($p)
    if ([string]::IsNullOrWhiteSpace($exe)) { return }
    $disp = if ([string]::IsNullOrWhiteSpace($label)) { [System.IO.Path]::GetFileNameWithoutExtension($exe) } else { $label.Trim() }
    $item = [pscustomobject]@{
        label = $disp
        name = $exe
        path = $p
        running = $running
    }
    $seen[$key] = $item
    $result.Add($item) | Out-Null
}

# 1. Running processes
Get-Process | ForEach-Object {
    try {
        if ($_.Path) {
            $desc = $_.Description
            if ([string]::IsNullOrWhiteSpace($desc)) {
                $desc = $_.ProcessName
                # Help identify helper binaries (e.g. antigravity\resources\bin\language_server.exe)
                $parent = Split-Path $_.Path -Parent
                if ($parent -match '\\([^\\]+)\\resources\\bin$') {
                    $desc = "$desc ($($Matches[1]))"
                } elseif ($parent -match '\\Programs\\([^\\]+)') {
                    $desc = "$desc ($($Matches[1]))"
                }
            }
            Add-AppItem $desc $_.Path $true
        }
    } catch {}
}

# 2. App Paths registry
$appPathsRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*'
)
foreach ($root in $appPathsRoots) {
    Get-ItemProperty -Path $root | ForEach-Object {
        $exePath = $_.'(default)'
        if ($exePath) {
            $name = Split-Path $_.PSPath -Leaf
            $lbl = [System.IO.Path]::GetFileNameWithoutExtension($name)
            Add-AppItem $lbl $exePath $false
        }
    }
}

# 3. Uninstall registry DisplayIcon
$uninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($root in $uninstallRoots) {
    Get-ItemProperty -Path $root | ForEach-Object {
        if ($_.DisplayIcon -and $_.DisplayName) {
            Add-AppItem $_.DisplayName $_.DisplayIcon $false
        }
    }
}

# 4. Start Menu shortcuts (.lnk) for closed/portable apps not in App Paths/Uninstall
$startMenuDirs = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
    "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs"
)
$wsh = New-Object -ComObject WScript.Shell
foreach ($dir in $startMenuDirs) {
    if (Test-Path $dir) {
        Get-ChildItem -Path $dir -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $lnk = $wsh.CreateShortcut($_.FullName)
                $target = $lnk.TargetPath
                if ($target -and $target -match '\\Update\.exe$' -and $lnk.Arguments -match '--processStart\s+"?([^"\s]+\.exe)"?') {
                    $realExeName = $Matches[1]
                    $updateDir = Split-Path $target -Parent
                    $resolved = Get-ChildItem -Path $updateDir -Directory -Filter 'app-*' -ErrorAction SilentlyContinue |
                        Sort-Object Name -Descending |
                        ForEach-Object { Join-Path $_.FullName $realExeName } |
                        Where-Object { Test-Path $_ } |
                        Select-Object -First 1
                    if ($resolved) { $target = $resolved }
                }
                if ($target -and $target -match '\.exe$') {
                    Add-AppItem $_.BaseName $target $false
                }
            } catch {}
        }
    }
}

# 5. Helper binaries inside <app_dir>\resources\bin\*.exe (e.g. Antigravity's language_server.exe)
$baseSnapshot = $result.ToArray()
foreach ($app in $baseSnapshot) {
    try {
        $appDir = Split-Path $app.path -Parent
        if (-not $appDir) { continue }
        $helperDir = Join-Path $appDir 'resources\bin'
        if (Test-Path $helperDir) {
            $parentName = Split-Path $appDir -Leaf
            Get-ChildItem -Path $helperDir -Filter '*.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 8 | ForEach-Object {
                $helperLabel = "$($_.BaseName) ($parentName)"
                Add-AppItem $helperLabel $_.FullName $false
            }
        }
    } catch {}
}

$sorted = $result | Sort-Object -Property @{ Expression = { -not $_.running } }, @{ Expression = { $_.label.ToLowerInvariant() } }
$sorted | ConvertTo-Json -Compress -Depth 2
"#;

    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось просканировать приложения: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    if stdout.is_empty() {
        return Ok(vec![]);
    }

    // PowerShell ConvertTo-Json outputs an object (not array) if there is only 1 item
    if stdout.starts_with('{') {
        let single: DiscoveredApp = serde_json::from_str(&stdout)
            .map_err(|e| format!("Ошибка разбора списка приложений: {e}"))?;
        return Ok(vec![single]);
    }

    serde_json::from_str::<Vec<DiscoveredApp>>(&stdout)
        .map_err(|e| format!("Ошибка разбора списка приложений: {e}"))
}

#[cfg(not(target_os = "windows"))]
pub fn discover_apps() -> Result<Vec<DiscoveredApp>, String> {
    Ok(vec![])
}

static ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_BATCH_PATHS: usize = 100;

fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn get_app_icons(paths: Vec<String>) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    let mut seen_missing = std::collections::HashSet::new();

    {
        let cache = icon_cache().lock().unwrap_or_else(|e| e.into_inner());
        for raw in &paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_lowercase();
            if let Some(cached) = cache.get(&key) {
                if let Some(url) = cached {
                    result.insert(key, url.clone());
                }
                continue;
            }
            if missing.len() >= MAX_BATCH_PATHS || !seen_missing.insert(key.clone()) {
                continue;
            }
            if key.ends_with(".exe") && Path::new(trimmed).is_file() {
                missing.push(trimmed.to_string());
            }
        }
    }

    if missing.is_empty() {
        return result;
    }

    let extracted = extract_icons_windows(&missing);

    {
        let mut cache = icon_cache().lock().unwrap_or_else(|e| e.into_inner());
        for path in &missing {
            let key = path.to_lowercase();
            let val = extracted.get(&key).cloned();
            if let Some(ref url) = val {
                result.insert(key.clone(), url.clone());
            }
            if cache.len() < MAX_CACHE_ENTRIES {
                cache.insert(key, val);
            }
        }
    }

    result
}

#[cfg(target_os = "windows")]
fn extract_icons_windows(paths: &[String]) -> HashMap<String, String> {
    let ps_script = r#"
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'SilentlyContinue'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$out = @{}
while (($p = [Console]::In.ReadLine()) -ne $null) {
    $p = $p.Trim()
    if (-not $p -or -not [System.IO.File]::Exists($p)) { continue }
    try {
        $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($p)
        if ($ico) {
            $bmp = $ico.ToBitmap()
            $ms = New-Object System.IO.MemoryStream
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            $out[$p.ToLowerInvariant()] = 'data:image/png;base64,' + [Convert]::ToBase64String($ms.ToArray())
            $ms.Dispose(); $bmp.Dispose(); $ico.Dispose()
        }
    } catch {}
}
if ($out.Count -eq 0) { '{}' } else { $out | ConvertTo-Json -Compress }
"#;

    let mut child = match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return HashMap::new(),
    };

    if let Some(mut stdin) = child.stdin.take() {
        for p in paths {
            let _ = writeln!(stdin, "{p}");
        }
        drop(stdin);
    }

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => return HashMap::new(),
    };

    let stdout = String::from_utf8_lossy(&output.stdout)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    if stdout.is_empty() || stdout == "{}" {
        return HashMap::new();
    }

    serde_json::from_str::<HashMap<String, String>>(&stdout).unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
fn extract_icons_windows(_paths: &[String]) -> HashMap<String, String> {
    HashMap::new()
}
