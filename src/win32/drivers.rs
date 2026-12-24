use crate::models::{DriverFinding, RiskLevel, SignatureStatus};
use crate::win32::signature::verify_file_signature;
use crate::win32::{from_wide_slice, normalize_windows_path, to_wide};
use std::collections::HashSet;
use windows_sys::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_SZ,
};

const KBD_CLASS_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}";
const HID_CLASS_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{745a17a0-74d3-11d0-b6fe-00a0c90f57da}";

pub fn audit_kernel_drivers() -> (Vec<DriverFinding>, usize) {
    let mut findings = Vec::new();
    let mut seen_paths = HashSet::new();

    // 1. Audit Keyboard Class UpperFilters & LowerFilters (primary kernel keylogger vector!)
    audit_class_filters(KBD_CLASS_KEY, "Keyboard Class", &["kbdclass"], &mut findings, &mut seen_paths);

    // 2. Audit HID Class UpperFilters & LowerFilters
    audit_class_filters(HID_CLASS_KEY, "HID Class", &["hidclass", "mshidkmdf"], &mut findings, &mut seen_paths);

    // 3. Audit all loaded kernel drivers via EnumDeviceDrivers
    let loaded = enumerate_loaded_drivers();
    let total_loaded = loaded.len();

    for (name, path) in loaded {
        let lower_path = path.to_ascii_lowercase();
        if seen_paths.contains(&lower_path) {
            continue;
        }
        seen_paths.insert(lower_path.clone());

        let sig = verify_file_signature(&path);
        let in_system_drivers = lower_path.contains("\\windows\\system32\\drivers\\")
            || lower_path.contains("\\windows\\system32\\driverstore\\")
            || lower_path.contains("\\windows\\system32\\");

        let mut score: u32 = 0;
        let mut reasons = Vec::new();

        match &sig {
            SignatureStatus::InvalidOrTampered { reason } => {
                score += 85;
                reasons.push(format!("Invalid/tampered kernel driver signature: {}", reason));
            }
            SignatureStatus::Unsigned => {
                score += 70;
                reasons.push("Unsigned kernel driver loaded in kernel space".to_string());
            }
            SignatureStatus::Unknown => {
                if !in_system_drivers {
                    score += 40;
                    reasons.push("Kernel driver file could not be verified on disk".to_string());
                }
            }
            SignatureStatus::TrustedSigned { publisher } => {
                if !in_system_drivers {
                    score += 10;
                    reasons.push(format!("Third-party driver ({}) loaded outside System32\\drivers", publisher));
                }
            }
            SignatureStatus::MicrosoftSigned { .. } => {}
        }

        if !in_system_drivers && !sig.is_valid() {
            score += 20;
            reasons.push("Unsigned driver loaded from non-standard directory".to_string());
        }

        let name_lower = name.to_ascii_lowercase();
        if (name_lower.contains("kbd") || name_lower.contains("keylog") || name_lower.contains("hook"))
            && !sig.is_microsoft()
        {
            if sig.is_valid() {
                score = score.max(16);
                reasons.push("Signed third-party keyboard/input driver (informational)".to_string());
            } else {
                score += 25;
                reasons.push("Unsigned keyboard/hook-related kernel driver".to_string());
            }
        }

        // Validly signed third-party drivers (not attached to Keyboard UpperFilters) should stay Low
        if sig.is_valid() && !sig.is_microsoft() && score > 24 {
            score = 24;
        }

        let risk_level = RiskLevel::from_score(score);
        if risk_level >= RiskLevel::Low || !sig.is_microsoft() {
            findings.push(DriverFinding {
                name,
                path,
                filter_class: None,
                signature: sig,
                risk_score: score.min(100),
                risk_level,
                reason: if reasons.is_empty() {
                    "Signed third-party kernel driver".to_string()
                } else {
                    reasons.join("; ")
                },
            });
        }
    }

    findings.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| a.name.cmp(&b.name)));
    (findings, total_loaded)
}

fn audit_class_filters(
    subkey: &str,
    class_label: &str,
    expected_defaults: &[&str],
    findings: &mut Vec<DriverFinding>,
    seen_paths: &mut HashSet<String>,
) {
    for value_name in ["UpperFilters", "LowerFilters"] {
        let entries = read_reg_multi_sz(HKEY_LOCAL_MACHINE, subkey, value_name);
        for filter_name in entries {
            let filter_lower = filter_name.to_ascii_lowercase();
            let is_default = expected_defaults
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&filter_lower));

            let svc_path = resolve_driver_service_path(&filter_name);
            if !svc_path.is_empty() {
                seen_paths.insert(svc_path.to_ascii_lowercase());
            }

            let sig = if svc_path.is_empty() {
                SignatureStatus::Unknown
            } else {
                verify_file_signature(&svc_path)
            };

            let mut score = 0u32;
            let mut reasons = Vec::new();

            if is_default {
                if !sig.is_microsoft() && !svc_path.is_empty() {
                    score += 85;
                    reasons.push(format!(
                        "Default {} filter '{}' is NOT Microsoft-signed (possible driver replacement!)",
                        class_label, filter_name
                    ));
                }
            } else {
                // Non-standard keyboard/HID class filter driver!
                match &sig {
                    SignatureStatus::InvalidOrTampered { reason } => {
                        score += 95;
                        reasons.push(format!(
                            "CRITICAL: Non-standard {} {} '{}' has invalid signature ({})",
                            class_label, value_name, filter_name, reason
                        ));
                    }
                    SignatureStatus::Unsigned => {
                        score += 90;
                        reasons.push(format!(
                            "CRITICAL: Unsigned {} {} '{}' intercepts raw hardware keystrokes",
                            class_label, value_name, filter_name
                        ));
                    }
                    SignatureStatus::Unknown => {
                        score += 75;
                        reasons.push(format!(
                            "Non-standard {} {} '{}' with unverified backing binary",
                            class_label, value_name, filter_name
                        ));
                    }
                    SignatureStatus::TrustedSigned { publisher } => {
                        // Legitimate laptop/gaming/AV keyboard filters (e.g. Logitech, Razer, ASUS, Kaspersky)
                        score += 20;
                        reasons.push(format!(
                            "Third-party {} {} signed by {} — intercepts keystrokes at kernel level (verify you recognize this vendor)",
                            class_label, value_name, publisher
                        ));
                    }
                    SignatureStatus::MicrosoftSigned { .. } => {
                        score += 5;
                        reasons.push(format!("Microsoft-signed {} {}", class_label, value_name));
                    }
                }
            }

            findings.push(DriverFinding {
                name: filter_name,
                path: if svc_path.is_empty() {
                    "(service image path not found)".to_string()
                } else {
                    svc_path
                },
                filter_class: Some(format!("{} ({})", class_label, value_name)),
                signature: sig,
                risk_score: score.min(100),
                risk_level: RiskLevel::from_score(score.min(100)),
                reason: if reasons.is_empty() {
                    format!("Standard Windows {} filter", class_label)
                } else {
                    reasons.join("; ")
                },
            });
        }
    }
}

fn resolve_driver_service_path(service_name: &str) -> String {
    let key_path = format!("SYSTEM\\CurrentControlSet\\Services\\{}", service_name);
    if let Some(raw) = read_reg_string(HKEY_LOCAL_MACHINE, &key_path, "ImagePath") {
        let norm = normalize_windows_path(&raw);
        if std::path::Path::new(&norm).is_file() {
            return norm;
        }
    }
    let fallback = format!("C:\\Windows\\System32\\drivers\\{}.sys", service_name);
    if std::path::Path::new(&fallback).is_file() {
        return fallback;
    }
    String::new()
}

fn enumerate_loaded_drivers() -> Vec<(String, String)> {
    let mut out = Vec::new();
    unsafe {
        let mut needed = 0u32;
        if EnumDeviceDrivers(std::ptr::null_mut(), 0, &mut needed) == 0 || needed == 0 {
            return out;
        }
        let count = needed as usize / std::mem::size_of::<*mut core::ffi::c_void>();
        let mut bases = vec![std::ptr::null_mut(); count + 32];
        let mut needed2 = 0u32;
        if EnumDeviceDrivers(
            bases.as_mut_ptr(),
            (bases.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32,
            &mut needed2,
        ) == 0
        {
            return out;
        }
        let actual = (needed2 as usize / std::mem::size_of::<*mut core::ffi::c_void>()).min(bases.len());
        let mut buf = [0u16; 1024];

        for &base in &bases[..actual] {
            if base.is_null() {
                continue;
            }
            let len = GetDeviceDriverFileNameW(base, buf.as_mut_ptr(), buf.len() as u32);
            if len > 0 {
                let raw = from_wide_slice(&buf[..len as usize]);
                let path = normalize_windows_path(&raw);
                let name = std::path::Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or(raw);
                out.push((name, path));
            }
        }
    }
    out
}

pub fn read_reg_multi_sz(root: HKEY, subkey: &str, value_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return out;
        }
        let wide_val = to_wide(value_name);
        let mut typ = 0u32;
        let mut size = 0u32;
        if RegQueryValueExW(
            hkey,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut size,
        ) == 0
            && size > 0
            && (typ == REG_MULTI_SZ || typ == REG_SZ || typ == REG_EXPAND_SZ)
        {
            let mut buf = vec![0u16; (size as usize / 2) + 2];
            if RegQueryValueExW(
                hkey,
                wide_val.as_ptr(),
                std::ptr::null_mut(),
                &mut typ,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            ) == 0
            {
                let mut start = 0;
                for i in 0..buf.len() {
                    if buf[i] == 0 {
                        if i > start {
                            let s = from_wide_slice(&buf[start..i]);
                            if !s.trim().is_empty() {
                                out.push(s);
                            }
                        } else if typ == REG_MULTI_SZ {
                            break;
                        }
                        start = i + 1;
                    }
                }
            }
        }
        RegCloseKey(hkey);
    }
    out
}

pub fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let wide_val = to_wide(value_name);
        let mut typ = 0u32;
        let mut size = 0u32;
        let mut result = None;
        if RegQueryValueExW(
            hkey,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut size,
        ) == 0
            && size > 0
            && (typ == REG_SZ || typ == REG_EXPAND_SZ)
        {
            let mut buf = vec![0u16; (size as usize / 2) + 2];
            if RegQueryValueExW(
                hkey,
                wide_val.as_ptr(),
                std::ptr::null_mut(),
                &mut typ,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            ) == 0
            {
                result = Some(from_wide_slice(&buf));
            }
        }
        RegCloseKey(hkey);
        result
    }
}
