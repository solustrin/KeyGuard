use crate::models::PersistenceKind;
use crate::win32::drivers::read_reg_string;
use crate::win32::{extract_executable_from_cmdline, from_wide_slice, normalize_windows_path, to_wide};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
    REG_SZ,
};

#[derive(Debug, Clone)]
pub struct RawPersistenceItem {
    pub id: String,
    pub location: String,
    pub kind: PersistenceKind,
    pub name: String,
    pub raw_value: String,
    pub target_path: String,
    pub extra_note: Option<String>,
}

pub fn collect_persistence_items() -> Vec<RawPersistenceItem> {
    let mut items = Vec::new();

    // 1. Classic Run / RunOnce Registry Keys
    let run_keys: &[(&str, HKEY, &str)] = &[
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    ];

    for &(hive_name, hive, subkey) in run_keys {
        for (val_name, raw_val) in enum_reg_string_values(hive, subkey) {
            let target = extract_executable_from_cmdline(&raw_val);
            items.push(RawPersistenceItem {
                id: format!("reg:{}\\{}\\{}", hive_name, subkey, val_name),
                location: format!("{}\\{}", hive_name, subkey),
                kind: PersistenceKind::RegistryRun {
                    hive: hive_name.to_string(),
                    subkey: subkey.to_string(),
                    value_name: val_name.clone(),
                },
                name: val_name,
                raw_value: raw_val,
                target_path: target,
                extra_note: None,
            });
        }
    }

    // 2. Winlogon Userinit / Shell hijacks
    let winlogon_key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    for (val_name, expected_sub) in [("Userinit", "userinit.exe"), ("Shell", "explorer.exe")] {
        if let Some(raw_val) = read_reg_string(HKEY_LOCAL_MACHINE, winlogon_key, val_name) {
            let parts: Vec<&str> = raw_val
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            for part in parts {
                if !part.to_ascii_lowercase().contains(expected_sub) {
                    let target = extract_executable_from_cmdline(part);
                    items.push(RawPersistenceItem {
                        id: format!("winlogon:{}:{}", val_name, part),
                        location: format!("HKLM\\{}\\{}", winlogon_key, val_name),
                        kind: PersistenceKind::Winlogon {
                            subkey: winlogon_key.to_string(),
                            value_name: val_name.to_string(),
                        },
                        name: format!("Winlogon {} hijack", val_name),
                        raw_value: raw_val.clone(),
                        target_path: target,
                        extra_note: Some("Non-standard Winlogon execution entry (common rootkit/keylogger persistence)".to_string()),
                    });
                }
            }
        }
    }

    // 3. AppInit_DLLs (global DLL injection into every user32.dll process — only active when LoadAppInit_DLLs == 1)
    for subkey in [
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
    ] {
        if let Some(raw_dlls) = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "AppInit_DLLs") {
            let trimmed = raw_dlls.trim();
            let load_flag = read_reg_dword(HKEY_LOCAL_MACHINE, subkey, "LoadAppInit_DLLs").unwrap_or(0);
            if !trimmed.is_empty() && load_flag != 0 {
                for dll in trimmed.split(|c| c == ',' || c == ' ').filter(|s| !s.trim().is_empty()) {
                    let target = normalize_windows_path(dll);
                    items.push(RawPersistenceItem {
                        id: format!("appinit:{}:{}", subkey, dll),
                        location: format!("HKLM\\{}\\AppInit_DLLs", subkey),
                        kind: PersistenceKind::AppInitDlls,
                        name: format!("AppInit_DLL ({})", dll),
                        raw_value: format!("{} (LoadAppInit_DLLs={})", trimmed, load_flag),
                        target_path: target,
                        extra_note: Some(
                            "AppInit_DLLs injects this DLL into every GUI application on Windows — a classic global keylogger technique".to_string(),
                        ),
                    });
                }
            }
        }
    }

    // 4. Image File Execution Options (IFEO Debugger hijacks)
    let ifeo_key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    for sub in enum_reg_subkeys(HKEY_LOCAL_MACHINE, ifeo_key) {
        let full = format!("{}\\{}", ifeo_key, sub);
        if let Some(dbg) = read_reg_string(HKEY_LOCAL_MACHINE, &full, "Debugger") {
            let trimmed = dbg.trim();
            if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().contains("vsjitdebugger") {
                let target = extract_executable_from_cmdline(trimmed);
                items.push(RawPersistenceItem {
                    id: format!("ifeo:{}", sub),
                    location: format!("HKLM\\{}\\Debugger", full),
                    kind: PersistenceKind::ImageFileExecutionOptions { subkey: full },
                    name: format!("IFEO Debugger for {}", sub),
                    raw_value: dbg,
                    target_path: target,
                    extra_note: Some(format!(
                        "Intercepts launches of '{}' with a custom debugger binary",
                        sub
                    )),
                });
            }
        }
    }

    // 5. Startup Folders (Current User & All Users)
    let mut startup_dirs = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        startup_dirs.push((
            "User Startup Folder",
            format!("{}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", appdata),
        ));
    }
    if let Ok(progdata) = std::env::var("ProgramData") {
        startup_dirs.push((
            "Common Startup Folder",
            format!("{}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", progdata),
        ));
    }

    for (label, dir) in startup_dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let path_str = path.to_string_lossy().into_owned();
                let target = if fname.to_ascii_lowercase().ends_with(".lnk") {
                    extract_lnk_target_hint(&path).unwrap_or_else(|| path_str.clone())
                } else {
                    path_str.clone()
                };
                items.push(RawPersistenceItem {
                    id: format!("startup:{}", path_str),
                    location: label.to_string(),
                    kind: PersistenceKind::StartupFolder {
                        file_path: path_str.clone(),
                    },
                    name: fname,
                    raw_value: path_str,
                    target_path: target,
                    extra_note: None,
                });
            }
        }
    }

    // 6. Scheduled Tasks (non-Microsoft XML tasks under C:\Windows\System32\Tasks)
    let tasks_dir = Path::new("C:\\Windows\\System32\\Tasks");
    if tasks_dir.is_dir() {
        for entry in WalkDir::new(tasks_dir).max_depth(4).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let p_str = p.to_string_lossy();
            if p_str.to_ascii_lowercase().contains("\\tasks\\microsoft\\windows\\") {
                continue;
            }
            if let Ok(bytes) = fs::read(p) {
                let xml = decode_task_xml(&bytes);
                if let Some(cmd) = extract_xml_tag(&xml, "Command") {
                    let args = extract_xml_tag(&xml, "Arguments").unwrap_or_default();
                    let raw = if args.is_empty() {
                        cmd.clone()
                    } else {
                        format!("{} {}", cmd, args)
                    };
                    let target = extract_executable_from_cmdline(&cmd);
                    let rel_name = p
                        .strip_prefix(tasks_dir)
                        .map(|r| r.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| p_str.to_string());
                    items.push(RawPersistenceItem {
                        id: format!("task:{}", rel_name),
                        location: format!("Scheduled Task\\{}", rel_name),
                        kind: PersistenceKind::ScheduledTask {
                            task_file: p_str.into_owned(),
                        },
                        name: rel_name,
                        raw_value: raw,
                        target_path: target,
                        extra_note: None,
                    });
                }
            }
        }
    }

    // 7. Suspicious Auto-Start Services (only non-system32 auto-start user-mode services to stay fast & focused)
    let svc_root = "SYSTEM\\CurrentControlSet\\Services";
    for svc in enum_reg_subkeys(HKEY_LOCAL_MACHINE, svc_root) {
        let full = format!("{}\\{}", svc_root, svc);
        let start = read_reg_dword(HKEY_LOCAL_MACHINE, &full, "Start").unwrap_or(99);
        let svc_type = read_reg_dword(HKEY_LOCAL_MACHINE, &full, "Type").unwrap_or(0);
        // Start == 2 (Automatic), Type 0x10 or 0x20 (Win32 service)
        if start == 2 && (svc_type == 0x10 || svc_type == 0x20) {
            if let Some(img) = read_reg_string(HKEY_LOCAL_MACHINE, &full, "ImagePath") {
                let target = extract_executable_from_cmdline(&img);
                let lower = target.to_ascii_lowercase();
                // Skip built-in svchost/System32 Microsoft services unless in weird paths
                if !lower.starts_with("c:\\windows\\system32\\")
                    && !lower.starts_with("c:\\windows\\syswow64\\")
                    && !lower.is_empty()
                {
                    items.push(RawPersistenceItem {
                        id: format!("svc:{}", svc),
                        location: format!("Windows Service ({})", svc),
                        kind: PersistenceKind::Service {
                            service_name: svc.clone(),
                        },
                        name: svc,
                        raw_value: img,
                        target_path: target,
                        extra_note: None,
                    });
                }
            }
        }
    }

    items
}

pub fn delete_registry_run_entry(hive_name: &str, subkey: &str, value_name: &str) -> Result<(), String> {
    let root = match hive_name {
        "HKCU" => HKEY_CURRENT_USER,
        "HKLM" => HKEY_LOCAL_MACHINE,
        _ => return Err(format!("Unsupported hive: {}", hive_name)),
    };
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
        if rc != 0 {
            return Err(format!(
                "Cannot open registry key {}\\{} for write (error {}). Run as Administrator for HKLM.",
                hive_name, subkey, rc
            ));
        }
        let wide_val = to_wide(value_name);
        let del = RegDeleteValueW(hkey, wide_val.as_ptr());
        RegCloseKey(hkey);
        if del != 0 {
            Err(format!("Failed to delete value '{}' (error {}).", value_name, del))
        } else {
            Ok(())
        }
    }
}

fn enum_reg_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return out;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 512];
        let mut data_buf = [0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut typ = 0u32;
            let rc = RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut typ,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if rc != 0 {
                break;
            }
            if (typ == REG_SZ || typ == REG_EXPAND_SZ) && data_len >= 2 {
                let name = from_wide_slice(&name_buf[..name_len as usize]);
                let u16_slice = std::slice::from_raw_parts(
                    data_buf.as_ptr() as *const u16,
                    (data_len as usize) / 2,
                );
                let val = from_wide_slice(u16_slice);
                out.push((name, val));
            }
            idx += 1;
        }
        RegCloseKey(hkey);
    }
    out
}

fn enum_reg_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return out;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if rc != 0 {
                break;
            }
            out.push(from_wide_slice(&name_buf[..name_len as usize]));
            idx += 1;
        }
        RegCloseKey(hkey);
    }
    out
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let wide_val = to_wide(value_name);
        let mut typ = 0u32;
        let mut val = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            &mut val as *mut _ as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if ok == 0 && typ == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let content = xml[start..end].trim();
    if content.is_empty() {
        None
    } else {
        Some(content.to_string())
    }
}

/// Best-effort extraction of an executable/script path embedded in a Windows .lnk shortcut binary.
fn extract_lnk_target_hint(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;

    // 1. Check ASCII runs
    if let Some(found) = find_windows_path_in_text(&String::from_utf8_lossy(&bytes)) {
        return Some(found);
    }

    // 2. Check UTF-16LE runs (common in modern Windows shortcuts)
    let mut utf16_ascii = String::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            utf16_ascii.push(lo as char);
        } else {
            utf16_ascii.push('\0');
        }
        i += 2;
    }
    find_windows_path_in_text(&utf16_ascii)
}

fn find_windows_path_in_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".py", ".pyw", ".ahk"] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(ext) {
            let pos = search_from + rel;
            let end = pos + ext.len();
            let slice = &text[..end];
            if let Some(drive_idx) = slice.rfind(":\\") {
                if drive_idx >= 1 {
                    let candidate = &text[drive_idx - 1..end];
                    if candidate
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_alphabetic())
                        .unwrap_or(false)
                        && !candidate.contains('\0')
                        && Path::new(candidate).is_file()
                    {
                        return Some(candidate.to_string());
                    }
                }
            }
            search_from = end;
        }
    }
    None
}
