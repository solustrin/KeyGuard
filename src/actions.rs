use crate::models::{
    AllowlistConfig, PersistenceEntry, PersistenceKind, QuarantineRecord, ScanReport,
};
use crate::win32::current_timestamp;
use crate::win32::persistence::delete_registry_run_entry;
use crate::win32::process::terminate_process_by_pid;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("KeyGuard");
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

pub fn load_allowlist() -> AllowlistConfig {
    let path = data_dir().join("allowlist.toml");
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(cfg) = toml::from_str::<AllowlistConfig>(&text) {
            return cfg;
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
    let vault_path = qdir.join(format!("{}.kgq", id));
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

pub fn export_report_markdown(report: &ScanReport) -> Result<PathBuf, String> {
    let filename = format!(
        "keyguard_report_{}.md",
        report.timestamp.replace([':', ' '], "_")
    );
    let out_path = reports_dir().join(filename);

    let mut md = String::new();
    md.push_str("# KeyGuard Security Scan Report\n\n");
    md.push_str(&format!("- **Timestamp:** {}\n", report.timestamp));
    md.push_str(&format!("- **Scan Duration:** {} ms\n", report.duration_ms));
    md.push_str(&format!("- **Elevated (Admin):** {}\n", report.is_admin));
    md.push_str(&format!("- **Processes Scanned:** {}\n", report.total_processes_scanned));
    md.push_str(&format!("- **Modules Scanned:** {}\n", report.total_modules_scanned));
    md.push_str(&format!("- **Drivers Audited:** {}\n", report.total_drivers_scanned));
    md.push_str(&format!("- **Persistence Entries Audited:** {}\n", report.total_persistence_scanned));
    md.push_str(&format!("- **Threats (High/Critical):** {}\n", report.threat_count()));
    md.push_str(&format!("- **Warnings (Medium):** {}\n\n", report.warning_count()));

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
