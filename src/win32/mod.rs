pub mod devices;
pub mod drivers;
pub mod network;
pub mod persistence;
pub mod process;
pub mod signature;

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn from_wide_slice(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    OsString::from_wide(&slice[..len])
        .to_string_lossy()
        .into_owned()
}

pub fn current_timestamp() -> String {
    unsafe {
        let mut st = std::mem::zeroed();
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Normalizes Windows NT / kernel / environment paths into standard drive paths.
pub fn normalize_windows_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').to_string();
    if s.is_empty() {
        return s;
    }

    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());

    if let Some(rest) = strip_prefix_ignore_case(&s, "\\??\\") {
        s = rest.to_string();
    } else if let Some(rest) = strip_prefix_ignore_case(&s, "\\\\?\\") {
        s = rest.to_string();
    } else if let Some(rest) = strip_prefix_ignore_case(&s, "\\SystemRoot\\") {
        s = format!("{}\\{}", win_dir.trim_end_matches('\\'), rest);
    } else if let Some(rest) = strip_prefix_ignore_case(&s, "System32\\") {
        s = format!("{}\\System32\\{}", win_dir.trim_end_matches('\\'), rest);
    } else if let Some(rest) = strip_prefix_ignore_case(&s, "SysWOW64\\") {
        s = format!("{}\\SysWOW64\\{}", win_dir.trim_end_matches('\\'), rest);
    }

    // Expand common environment variables like %APPDATA%, %LOCALAPPDATA%, %SystemRoot%, %ProgramFiles%
    if s.contains('%') {
        s = expand_env_vars(&s);
    }

    // Resolve bare Windows system command names (e.g. "sc.exe", "cmd.exe" in Scheduled Tasks)
    if !s.contains('\\') && !s.contains('/') && s.to_ascii_lowercase().ends_with(".exe") {
        let sys_candidate = format!("{}\\System32\\{}", win_dir.trim_end_matches('\\'), s);
        if Path::new(&sys_candidate).is_file() {
            s = sys_candidate;
        }
    }

    s
}

pub fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let mut var_name = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '%' {
                    closed = true;
                    break;
                }
                var_name.push(next);
            }
            if closed && !var_name.is_empty() {
                if let Ok(val) = std::env::var(&var_name) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(&var_name);
                    out.push('%');
                }
            } else {
                out.push('%');
                out.push_str(&var_name);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extracts the executable path from a command line string (handles quoted and unquoted paths with spaces).
pub fn extract_executable_from_cmdline(cmdline: &str) -> String {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return normalize_windows_path(&rest[..end]);
        }
    }

    // Unquoted: try progressive prefixes ending at spaces to handle "C:\Program Files\...\app.exe --arg"
    let normalized_full = normalize_windows_path(trimmed);
    if Path::new(&normalized_full).is_file() {
        return normalized_full;
    }

    // Look for known executable/script extensions
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py", ".pyw", ".ahk", ".lnk", ".scr"] {
        if let Some(idx) = lower.find(ext) {
            let end = idx + ext.len();
            if end == trimmed.len() || trimmed.as_bytes()[end].is_ascii_whitespace() {
                return normalize_windows_path(&trimmed[..end]);
            }
        }
    }

    // Fallback: first whitespace token
    let first = trimmed.split_whitespace().next().unwrap_or("");
    normalize_windows_path(first)
}

pub fn is_user_writable_location(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("\\appdata\\")
        || p.contains("\\temp\\")
        || p.contains("\\tmp\\")
        || p.contains("\\downloads\\")
        || p.contains("\\desktop\\")
        || p.contains("\\users\\public\\")
        || p.contains("\\programdata\\")
        || p.contains("\\documents\\")
        || p.contains("\\recycle.bin\\")
}

pub fn is_windows_system_dir(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.starts_with("c:\\windows\\system32\\")
        || p.starts_with("c:\\windows\\syswow64\\")
        || p.starts_with("c:\\windows\\winsxs\\")
        || p.starts_with("c:\\windows\\explorer.exe")
        || p.starts_with("c:\\windows\\systemapps\\")
        || p.starts_with("c:\\windows\\shellcomponents\\")
        || p.starts_with("c:\\windows\\shellexperiences\\")
}

/// Relaunches the current SolusVeil executable with a Windows UAC elevation prompt.
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Could not locate executable: {}", e))?;
    let exe_str = exe.to_string_lossy();
    let verb = to_wide("runas");
    let file = to_wide(&exe_str);
    unsafe {
        let res = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize;
        if res <= 32 {
            Err("Elevation was cancelled or blocked by Windows.".to_string())
        } else {
            Ok(())
        }
    }
}

/// Opens a URL in the user's default browser via Windows ShellExecuteW.
pub fn open_url(url: &str) -> Result<(), String> {
    let verb = to_wide("open");
    let target = to_wide(url);
    unsafe {
        let res = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize;
        if res <= 32 {
            Err("Failed to launch default browser.".to_string())
        } else {
            Ok(())
        }
    }
}
