use crate::models::{
    AllowlistConfig, AppSettings, PersistenceEntry, PersistenceKind, QuarantineRecord,
    ScanHistoryConfig, ScanHistoryEntry, ScanReport,
};
use crate::win32::current_timestamp;
use crate::win32::persistence::delete_registry_run_entry;
use crate::win32::process::terminate_process_by_pid;
use std::fs;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("SolusVeil");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn quarantine_dir() -> PathBuf {
    let dir = data_dir().join("quarantine");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn reports_dir() -> PathBuf {
    let dir = data_dir().join("reports");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn load_settings() -> AppSettings {
    let path = data_dir().join("settings.toml");
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(cfg) = toml::from_str::<AppSettings>(&text) {
            return cfg;
        }
    }
    AppSettings::default()
}

pub fn save_settings(cfg: &AppSettings) {
    let path = data_dir().join("settings.toml");
    if let Ok(text) = toml::to_string_pretty(cfg) {
        let _ = fs::write(path, text);
    }
}

pub fn load_scan_history() -> Vec<ScanHistoryEntry> {
    let path = data_dir().join("history.toml");
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(cfg) = toml::from_str::<ScanHistoryConfig>(&text) {
            return cfg.entries;
        }
    }
    Vec::new()
}

pub fn append_scan_history(entry: ScanHistoryEntry) -> Vec<ScanHistoryEntry> {
    let mut entries = load_scan_history();
    entries.insert(0, entry);
    if entries.len() > 25 {
        entries.truncate(25);
    }
    let cfg = ScanHistoryConfig {
        entries: entries.clone(),
    };
    let path = data_dir().join("history.toml");
    if let Ok(text) = toml::to_string_pretty(&cfg) {
        let _ = fs::write(path, text);
    }
    entries
}

pub fn clear_scan_history() {
    let path = data_dir().join("history.toml");
    let _ = fs::remove_file(path);
}

pub fn open_data_dir() -> Result<(), String> {
    let dir = data_dir();
    Command::new("explorer.exe")
        .arg(dir.to_string_lossy().as_ref())
        .spawn()
        .map_err(|e| format!("Could not open SolusVeil data folder: {}", e))?;
    Ok(())
}

pub fn build_diagnostic_summary(report: &ScanReport, live_shield_on: bool) -> String {
    let (score, grade) = report.security_score(live_shield_on);
    let mut s = String::new();
    s.push_str(&format!(
        "SolusVeil Security Summary ({})\nPosture Score: {}/100 ({}) | Admin: {} | Live Shield: {}\n",
        report.timestamp,
        score,
        grade,
        if report.is_admin { "Yes" } else { "No" },
        if live_shield_on { "On" } else { "Paused" }
    ));
    s.push_str(&format!(
        "Scanned: {} processes, {} modules, {} drivers, {} startup items, {} keyboard devices ({:.1}s)\n",
        report.total_processes_scanned,
        report.total_modules_scanned,
        report.total_drivers_scanned,
        report.total_persistence_scanned,
        report.input_devices.len(),
        report.duration_ms as f64 / 1000.0
    ));
    s.push_str(&format!(
        "Findings: {} threat(s), {} warning(s)\n",
        report.threat_count(),
        report.warning_count()
    ));
    if let Some(hp) = &report.hook_probe {
        s.push_str(&format!(
            "Active Hook Probe [{}]: {} — median {:.0} us, P95 {:.0} us, {} suspect(s)\n",
            hp.mode_label, hp.health_grade, hp.median_latency_us, hp.p95_latency_us, hp.suspects.len()
        ));
    }
    s
}

pub fn load_allowlist() -> AllowlistConfig {
    let path = data_dir().join("allowlist.toml");
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(cfg) = toml::from_str::<AllowlistConfig>(&text) {
            return cfg;
        }
    }
    // Seamless one-time migration from legacy %LOCALAPPDATA%\KeyGuard\allowlist.toml if present
    if let Ok(base) = std::env::var("LOCALAPPDATA") {
        let legacy = PathBuf::from(base).join("KeyGuard").join("allowlist.toml");
        if let Ok(text) = fs::read_to_string(&legacy) {
            if let Ok(cfg) = toml::from_str::<AllowlistConfig>(&text) {
                let _ = save_allowlist(&cfg);
                return cfg;
            }
        }
    }
    AllowlistConfig::default()
}

pub fn save_allowlist(cfg: &AllowlistConfig) -> Result<(), String> {
    let path = data_dir().join("allowlist.toml");
    let text = toml::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| e.to_string())
}

pub fn quarantine_file(
    original_path: &str,
    pid: Option<u32>,
    blake3_hash: &str,
    reason: &str,
) -> Result<QuarantineRecord, String> {
    if original_path.is_empty() || !Path::new(original_path).is_file() {
        return Err("Target file does not exist on disk.".to_string());
    }
    let lower = original_path.to_ascii_lowercase();
    if lower.starts_with("c:\\windows\\system32\\") || lower.starts_with("c:\\windows\\syswow64\\") {
        return Err(
            "Refusing to quarantine a file inside Windows System32/SysWOW64 for system safety."
                .to_string(),
        );
    }

    if let Some(p) = pid {
        let _ = terminate_process_by_pid(p);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    let id = format!(
        "q_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let qdir = quarantine_dir();
    let vault_path = qdir.join(format!("{}.svq", id));
    let meta_path = qdir.join(format!("{}.toml", id));

    fs::copy(original_path, &vault_path)
        .map_err(|e| format!("Failed to copy file to quarantine vault: {}", e))?;

    if let Err(e) = fs::remove_file(original_path) {
        let _ = fs::remove_file(&vault_path);
        return Err(format!(
            "Copied to vault, but could not remove original file (may be locked or require Admin): {}",
            e
        ));
    }

    let rec = QuarantineRecord {
        id,
        original_path: original_path.to_string(),
        vault_path,
        blake3_hash: blake3_hash.to_string(),
        quarantined_at: current_timestamp(),
        reason: reason.to_string(),
    };

    let meta_text = toml::to_string_pretty(&rec).map_err(|e| e.to_string())?;
    fs::write(meta_path, meta_text).map_err(|e| e.to_string())?;

    Ok(rec)
}

pub fn list_quarantine() -> Vec<QuarantineRecord> {
    let mut records = Vec::new();
    let qdir = quarantine_dir();
    if let Ok(entries) = fs::read_dir(qdir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("toml") {
                if let Ok(text) = fs::read_to_string(&p) {
                    if let Ok(rec) = toml::from_str::<QuarantineRecord>(&text) {
                        records.push(rec);
                    }
                }
            }
        }
    }
    records.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
    records
}

pub fn restore_quarantine(rec: &QuarantineRecord) -> Result<(), String> {
    if !rec.vault_path.is_file() {
        return Err("Quarantined payload file is missing.".to_string());
    }
    if let Some(parent) = Path::new(&rec.original_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::copy(&rec.vault_path, &rec.original_path)
        .map_err(|e| format!("Failed to restore file: {}", e))?;
    let _ = fs::remove_file(&rec.vault_path);
    let _ = fs::remove_file(quarantine_dir().join(format!("{}.toml", rec.id)));
    Ok(())
}

pub fn delete_quarantine(rec: &QuarantineRecord) -> Result<(), String> {
    if rec.vault_path.is_file() {
        fs::remove_file(&rec.vault_path).map_err(|e| e.to_string())?;
    }
    let meta = quarantine_dir().join(format!("{}.toml", rec.id));
    if meta.is_file() {
        fs::remove_file(meta).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn disable_persistence_entry(entry: &PersistenceEntry) -> Result<String, String> {
    match &entry.source_kind {
        PersistenceKind::RegistryRun {
            hive,
            subkey,
            value_name,
        } => {
            delete_registry_run_entry(hive, subkey, value_name)?;
            Ok(format!("Removed registry startup entry '{}'.", value_name))
        }
        PersistenceKind::StartupFolder { file_path } => {
            fs::remove_file(file_path).map_err(|e| format!("Failed to remove startup item: {}", e))?;
            Ok(format!("Removed startup shortcut/file '{}'.", entry.name))
        }
        PersistenceKind::ImageFileExecutionOptions { subkey } => {
            delete_registry_run_entry("HKLM", subkey, "Debugger")?;
            Ok(format!("Removed IFEO Debugger hijack for '{}'.", entry.name))
        }
        _ => Err(
            "For system safety, please review and disable this system-level entry manually (e.g., via Task Scheduler, Services, or Regedit as Administrator)."
                .to_string(),
        ),
    }
}

pub fn open_in_explorer(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("No file path available.".to_string());
    }
    Command::new("explorer.exe")
        .arg(format!("/select,{}", path))
        .spawn()
        .map_err(|e| format!("Could not open Explorer: {}", e))?;
    Ok(())
}

/// Opens a native Windows file picker dialog via STA PowerShell (call from a background thread).
pub fn pick_file_dialog() -> Option<String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = 'Select a file to inspect with SolusVeil'
$dlg.Filter = 'Executables & Scripts (*.exe;*.dll;*.scr;*.py;*.pyw;*.ps1;*.vbs;*.js;*.ahk;*.bat;*.cmd)|*.exe;*.dll;*.scr;*.py;*.pyw;*.ps1;*.vbs;*.js;*.ahk;*.bat;*.cmd|All files (*.*)|*.*'
if ($dlg.ShowDialog() -eq 'OK') { [Console]::Out.Write($dlg.FileName) }
"#;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Opens a native Windows folder picker dialog via STA PowerShell (call from a background thread).
pub fn pick_folder_dialog() -> Option<String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select a folder to scan with SolusVeil'
$dlg.ShowNewFolderButton = $false
if ($dlg.ShowDialog() -eq 'OK') { [Console]::Out.Write($dlg.SelectedPath) }
"#;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn user_downloads_dir() -> Option<String> {
    let profile = std::env::var("USERPROFILE").ok()?;
    let p = PathBuf::from(profile).join("Downloads");
    if p.is_dir() {
        Some(p.to_string_lossy().into_owned())
    } else {
        None
    }
}

pub fn user_temp_dir() -> String {
    std::env::temp_dir().to_string_lossy().into_owned()
}

pub fn user_startup_dir() -> Option<String> {
    let appdata = std::env::var("APPDATA").ok()?;
    let p = PathBuf::from(appdata)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");
    if p.is_dir() {
        Some(p.to_string_lossy().into_owned())
    } else {
        None
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

/// Computes the standard FIPS 180-4 SHA-256 hex digest of a file (capped at 64 MB for responsiveness).
pub fn compute_sha256_file(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    if meta.len() > 64 * 1024 * 1024 {
        return String::new();
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hasher.finalize_hex()
}

#[cfg(test)]
pub fn compute_sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Compact pure-Rust SHA-256 implementation (zero external crates).
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            let take = need.min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            for b in &mut self.buffer[self.buffer_len..64] {
                *b = 0;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }
        for b in &mut self.buffer[self.buffer_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            out.push_str(&format!("{:08x}", word));
        }
        out
    }
}

pub fn export_report_markdown(report: &ScanReport) -> Result<PathBuf, String> {
    let filename = format!(
        "solusveil_report_{}.md",
        report.timestamp.replace([':', ' '], "_")
    );
    let out_path = reports_dir().join(filename);

    let mut md = String::new();
    md.push_str("# SolusVeil Security Scan Report\n\n");
    md.push_str(&format!("- **Timestamp:** {}\n", report.timestamp));
    md.push_str(&format!("- **Scan Duration:** {} ms\n", report.duration_ms));
    md.push_str(&format!("- **Elevated (Admin):** {}\n", report.is_admin));
    md.push_str(&format!("- **Processes Scanned:** {}\n", report.total_processes_scanned));
    md.push_str(&format!("- **Modules Scanned:** {}\n", report.total_modules_scanned));
    md.push_str(&format!("- **Drivers Audited:** {}\n", report.total_drivers_scanned));
    md.push_str(&format!("- **Persistence Entries Audited:** {}\n", report.total_persistence_scanned));
    md.push_str(&format!("- **Threats (High/Critical):** {}\n", report.threat_count()));
    md.push_str(&format!("- **Warnings (Medium):** {}\n\n", report.warning_count()));

    if let Some(hp) = &report.hook_probe {
        md.push_str("## Active Hook Probe\n\n");
        md.push_str(&format!("- **Verdict:** {} ({})\n", hp.verdict, hp.risk_level.label()));
        md.push_str(&format!(
            "- **Mode:** {} ({} rounds, {}/{} events)\n",
            hp.mode_label, hp.rounds, hp.probe_events_received, hp.probe_events_sent
        ));
        md.push_str(&format!(
            "- **Latency:** Avg {:.0} µs | P95 {:.0} µs | Max {:.0} µs\n\n",
            hp.avg_latency_us, hp.p95_latency_us, hp.max_latency_us
        ));
    }

    md.push_str("## Flagged Processes\n\n");
    let flagged: Vec<_> = report
        .processes
        .iter()
        .filter(|p| !p.is_trusted_by_user && p.risk_score >= 15)
        .collect();
    if flagged.is_empty() {
        md.push_str("No suspicious processes detected.\n\n");
    } else {
        for p in flagged {
            md.push_str(&format!(
                "### {} (PID {}) — {} (Score {}/100)\n",
                p.name,
                p.pid,
                p.risk_level.label(),
                p.risk_score
            ));
            md.push_str(&format!("- **Path:** `{}`\n", p.path));
            md.push_str(&format!("- **Signature:** {}\n", p.signature.short_label()));
            md.push_str(&format!("- **BLAKE3:** `{}`\n", p.blake3_hash));
            if !p.command_line.is_empty() {
                md.push_str(&format!("- **Command Line:** `{}`\n", p.command_line));
            }
            for ev in &p.evidence {
                md.push_str(&format!("  - **[{} / +{}]** {}: {}\n", ev.category, ev.weight, ev.tag, ev.detail));
            }
            md.push('\n');
        }
    }

    md.push_str("## Kernel Drivers & Keyboard Filters\n\n");
    for d in report.drivers.iter().filter(|d| d.risk_score >= 15 || d.filter_class.is_some()) {
        md.push_str(&format!(
            "- **{}** ({}) — {} — `{}` — {}\n",
            d.name,
            d.filter_class.as_deref().unwrap_or("Loaded Driver"),
            d.risk_level.label(),
            d.path,
            d.reason
        ));
    }

    md.push_str("\n## Persistence & Startup Audit\n\n");
    for e in report.persistence.iter().filter(|e| e.risk_score >= 15) {
        md.push_str(&format!(
            "- **{}** [{}] — {} (Score {}) — `{}` — {}\n",
            e.name,
            e.location,
            e.risk_level.label(),
            e.risk_score,
            e.target_path,
            e.summary
        ));
    }

    fs::write(&out_path, md).map_err(|e| e.to_string())?;
    Ok(out_path)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn export_report_json(report: &ScanReport) -> Result<PathBuf, String> {
    let filename = format!(
        "solusveil_report_{}.json",
        report.timestamp.replace([':', ' '], "_")
    );
    let out_path = reports_dir().join(filename);
    let json = format_report_json(report);
    fs::write(&out_path, json).map_err(|e| e.to_string())?;
    Ok(out_path)
}

pub fn format_report_json(report: &ScanReport) -> String {
    let mut j = String::new();
    j.push_str("{\n");
    j.push_str(&format!("  \"timestamp\": {},\n", json_escape(&report.timestamp)));
    j.push_str(&format!("  \"duration_ms\": {},\n", report.duration_ms));
    j.push_str(&format!("  \"is_admin\": {},\n", report.is_admin));
    j.push_str(&format!("  \"threats\": {},\n", report.threat_count()));
    j.push_str(&format!("  \"warnings\": {},\n", report.warning_count()));
    j.push_str(&format!("  \"overall_risk\": {},\n", json_escape(report.highest_risk().label())));
    j.push_str(&format!("  \"totals\": {{ \"processes\": {}, \"modules\": {}, \"drivers\": {}, \"persistence\": {} }},\n",
        report.total_processes_scanned,
        report.total_modules_scanned,
        report.total_drivers_scanned,
        report.total_persistence_scanned
    ));

    // Flagged processes
    let flagged: Vec<_> = report
        .processes
        .iter()
        .filter(|p| !p.is_trusted_by_user && p.risk_score >= 15)
        .collect();
    j.push_str("  \"flagged_processes\": [\n");
    for (idx, p) in flagged.iter().enumerate() {
        j.push_str("    {\n");
        j.push_str(&format!("      \"pid\": {},\n", p.pid));
        j.push_str(&format!("      \"parent_pid\": {},\n", p.parent_pid));
        j.push_str(&format!("      \"name\": {},\n", json_escape(&p.name)));
        j.push_str(&format!("      \"path\": {},\n", json_escape(&p.path)));
        j.push_str(&format!("      \"signature\": {},\n", json_escape(&p.signature.short_label())));
        j.push_str(&format!("      \"blake3\": {},\n", json_escape(&p.blake3_hash)));
        j.push_str(&format!("      \"risk_score\": {},\n", p.risk_score));
        j.push_str(&format!("      \"risk_level\": {},\n", json_escape(p.risk_level.label())));
        j.push_str(&format!("      \"summary\": {},\n", json_escape(&p.summary)));
        j.push_str("      \"evidence\": [");
        for (eidx, ev) in p.evidence.iter().enumerate() {
            if eidx > 0 {
                j.push_str(", ");
            }
            j.push_str(&format!(
                "{{\"category\": {}, \"tag\": {}, \"weight\": {}, \"detail\": {}}}",
                json_escape(&ev.category),
                json_escape(&ev.tag),
                ev.weight,
                json_escape(&ev.detail)
            ));
        }
        j.push_str("]\n    }");
        if idx + 1 < flagged.len() {
            j.push(',');
        }
        j.push('\n');
    }
    j.push_str("  ],\n");

    // Hook probe
    if let Some(hp) = &report.hook_probe {
        j.push_str("  \"hook_probe\": {\n");
        j.push_str(&format!("    \"timestamp\": {},\n", json_escape(&hp.timestamp)));
        j.push_str(&format!("    \"mode\": {},\n", json_escape(&hp.mode_label)));
        j.push_str(&format!("    \"rounds\": {},\n", hp.rounds));
        j.push_str(&format!("    \"avg_latency_us\": {:.1},\n", hp.avg_latency_us));
        j.push_str(&format!("    \"p95_latency_us\": {:.1},\n", hp.p95_latency_us));
        j.push_str(&format!("    \"max_latency_us\": {:.1},\n", hp.max_latency_us));
        j.push_str(&format!("    \"risk_level\": {},\n", json_escape(hp.risk_level.label())));
        j.push_str(&format!("    \"verdict\": {},\n", json_escape(&hp.verdict)));
        j.push_str(&format!("    \"suspect_count\": {}\n", hp.suspects.len()));
        j.push_str("  }\n");
    } else {
        j.push_str("  \"hook_probe\": null\n");
    }

    j.push_str("}\n");
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_test_vector() {
        // FIPS 180-4 test vector for "abc"
        assert_eq!(
            compute_sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Empty input vector
        assert_eq!(
            compute_sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn format_bytes_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
    }
}
