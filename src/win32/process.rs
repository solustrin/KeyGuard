use crate::models::ClipboardStatus;
use crate::win32::from_wide_slice;
use std::collections::{HashMap, HashSet};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, RECT};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardOwner, GetOpenClipboardWindow, OpenClipboard,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows_sys::Win32::System::Threading::{
    GetProcessIoCounters, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    TerminateProcess, IO_COUNTERS, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowRect, GetWindowThreadProcessId, IsWindowVisible,
};

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: isize,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: isize,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
struct UnicodeString64 {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: u64,
}

#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    pub modules: Vec<(String, String)>,
    pub unbacked_rwx_regions: usize,
    pub is_elevated_or_protected: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessActivitySample {
    pub cpu_time_100ns: u64,
    pub io_write_bytes: u64,
    pub io_write_ops: u64,
}

pub fn enumerate_processes(deep_memory_scan: bool) -> Vec<RawProcessInfo> {
    let mut results = Vec::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return results;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let parent_pid = entry.th32ParentProcessID;
                let name = from_wide_slice(&entry.szExeFile);

                if pid > 4 {
                    let info = inspect_process(pid, parent_pid, name, deep_memory_scan);
                    results.push(info);
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snap);
    }

    results
}

fn inspect_process(
    pid: u32,
    parent_pid: u32,
    name: String,
    deep_memory_scan: bool,
) -> RawProcessInfo {
    unsafe {
        let mut is_protected = false;
        let mut handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        let has_vm_read = !handle.is_null();

        if handle.is_null() {
            handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                is_protected = true;
            }
        }

        let mut path = String::new();
        let mut command_line = String::new();
        let mut modules = Vec::new();
        let mut unbacked_rwx_regions = 0;

        if !handle.is_null() {
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
                path = from_wide_slice(&buf[..size as usize]);
            }

            if has_vm_read {
                command_line = read_process_cmdline(handle).unwrap_or_default();
                modules = enumerate_modules_with_handle(handle, pid);
                if deep_memory_scan {
                    unbacked_rwx_regions = count_unbacked_exec_regions(handle);
                }
            } else {
                is_protected = true;
            }

            CloseHandle(handle);
        }

        RawProcessInfo {
            pid,
            parent_pid,
            name,
            path,
            command_line,
            modules,
            unbacked_rwx_regions,
            is_elevated_or_protected: is_protected,
        }
    }
}

unsafe fn read_process_cmdline(handle: HANDLE) -> Option<String> {
    let mut pbi: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            0, // ProcessBasicInformation
            &mut pbi as *mut _ as *mut _,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status != 0 || pbi.peb_base_address == 0 {
        return None;
    }

    // On x64 Windows, PEB + 0x20 is ProcessParameters pointer (RTL_USER_PROCESS_PARAMETERS*)
    let mut proc_params_ptr: u64 = 0;
    let mut bytes_read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            (pbi.peb_base_address + 0x20) as *const _,
            &mut proc_params_ptr as *mut _ as *mut _,
            std::mem::size_of::<u64>(),
            &mut bytes_read,
        )
    };
    if ok == 0 || proc_params_ptr == 0 {
        return None;
    }

    // On x64 Windows, RTL_USER_PROCESS_PARAMETERS + 0x70 is CommandLine (UNICODE_STRING)
    let mut cmd_us: UnicodeString64 = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            (proc_params_ptr as usize + 0x70) as *const _,
            &mut cmd_us as *mut _ as *mut _,
            std::mem::size_of::<UnicodeString64>(),
            &mut bytes_read,
        )
    };
    if ok == 0 || cmd_us.length == 0 || cmd_us.buffer == 0 {
        return None;
    }

    let char_count = ((cmd_us.length as usize) / 2).min(8192);
    let mut buf = vec![0u16; char_count];
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            cmd_us.buffer as *const _,
            buf.as_mut_ptr() as *mut _,
            char_count * 2,
            &mut bytes_read,
        )
    };
    if ok == 0 {
        return None;
    }

    Some(from_wide_slice(&buf))
}

unsafe fn enumerate_modules_with_handle(handle: HANDLE, pid: u32) -> Vec<(String, String)> {
    let mut mods = Vec::new();
    let mut hmods = vec![std::ptr::null_mut(); 512];
    let mut needed = 0u32;

    let ok = unsafe {
        EnumProcessModulesEx(
            handle,
            hmods.as_mut_ptr(),
            (hmods.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        )
    };

    if ok != 0 {
        let count = (needed as usize / std::mem::size_of::<*mut core::ffi::c_void>()).min(hmods.len());
        let mut path_buf = [0u16; 1024];
        for &hmod in &hmods[..count] {
            if hmod.is_null() {
                continue;
            }
            let len = unsafe {
                GetModuleFileNameExW(handle, hmod, path_buf.as_mut_ptr(), path_buf.len() as u32)
            };
            if len > 0 {
                let full_path = from_wide_slice(&path_buf[..len as usize]);
                let name = std::path::Path::new(&full_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                mods.push((name, full_path));
            }
        }
        return mods;
    }

    // Fallback to ToolHelp snapshot
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return mods;
    }
    let mut me: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    if unsafe { Module32FirstW(snap, &mut me) } != 0 {
        loop {
            let name = from_wide_slice(&me.szModule);
            let path = from_wide_slice(&me.szExePath);
            mods.push((name, path));
            if unsafe { Module32NextW(snap, &mut me) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    mods
}

/// Scans private memory regions for unbacked RWX or large RX executable memory (shellcode / reflective DLL injection).
unsafe fn count_unbacked_exec_regions(handle: HANDLE) -> usize {
    let mut addr: usize = 0x10000;
    let max_addr: usize = 0x0000_7FFF_FFFE_0000;
    let mut count = 0usize;
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    let mut iterations = 0usize;

    while addr < max_addr && iterations < 4096 {
        iterations += 1;
        let ret = unsafe { VirtualQueryEx(handle, addr as *const _, &mut mbi, mbi_size) };
        if ret == 0 {
            break;
        }
        let region_size = mbi.RegionSize;
        if region_size == 0 {
            break;
        }

        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
            let prot = mbi.Protect & 0xFF;
            if prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY {
                // RWX private memory is a strong indicator of shellcode / reflective injection (or JIT)
                count += 1;
            } else if prot == PAGE_EXECUTE_READ && region_size >= 64 * 1024 {
                // Large private RX regions can indicate manually mapped DLLs
                count += 1;
            }
        }

        match addr.checked_add(region_size) {
            Some(next) => addr = next,
            None => break,
        }
    }

    count
}

pub fn get_visible_window_pids() -> HashSet<u32> {
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            if IsWindowVisible(hwnd) != 0 {
                let mut rect: RECT = std::mem::zeroed();
                if GetWindowRect(hwnd, &mut rect) != 0 {
                    let w = rect.right - rect.left;
                    let h = rect.bottom - rect.top;
                    if w > 10 && h > 10 {
                        let mut pid = 0u32;
                        GetWindowThreadProcessId(hwnd, &mut pid);
                        if pid != 0 {
                            let set = &mut *(lparam as *mut HashSet<u32>);
                            set.insert(pid);
                        }
                    }
                }
            }
            1
        }
    }

    let mut pids = HashSet::new();
    unsafe {
        EnumWindows(Some(enum_cb), &mut pids as *mut _ as LPARAM);
    }
    pids
}

pub fn sample_all_process_activity(pids: &[u32]) -> HashMap<u32, ProcessActivitySample> {
    let mut map = HashMap::with_capacity(pids.len());
    for &pid in pids {
        if let Some(sample) = sample_process_activity(pid) {
            map.insert(pid, sample);
        }
    }
    map
}

pub fn sample_process_activity(pid: u32) -> Option<ProcessActivitySample> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut create_t: FILETIME = std::mem::zeroed();
        let mut exit_t: FILETIME = std::mem::zeroed();
        let mut kernel_t: FILETIME = std::mem::zeroed();
        let mut user_t: FILETIME = std::mem::zeroed();

        let mut cpu_100ns = 0u64;
        if GetProcessTimes(handle, &mut create_t, &mut exit_t, &mut kernel_t, &mut user_t) != 0 {
            let k = ((kernel_t.dwHighDateTime as u64) << 32) | (kernel_t.dwLowDateTime as u64);
            let u = ((user_t.dwHighDateTime as u64) << 32) | (user_t.dwLowDateTime as u64);
            cpu_100ns = k.saturating_add(u);
        }

        let mut io: IO_COUNTERS = std::mem::zeroed();
        let mut io_write_bytes = 0u64;
        let mut io_write_ops = 0u64;
        if GetProcessIoCounters(handle, &mut io) != 0 {
            io_write_bytes = io.WriteTransferCount;
            io_write_ops = io.WriteOperationCount;
        }

        CloseHandle(handle);
        Some(ProcessActivitySample {
            cpu_time_100ns: cpu_100ns,
            io_write_bytes,
            io_write_ops,
        })
    }
}

pub fn inspect_clipboard(pid_lookup: &HashMap<u32, (String, String)>) -> ClipboardStatus {
    unsafe {
        let owner_hwnd = GetClipboardOwner();
        let mut owner_pid = None;
        if !owner_hwnd.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(owner_hwnd, &mut pid);
            if pid != 0 {
                owner_pid = Some(pid);
            }
        }

        let open_hwnd = GetOpenClipboardWindow();
        let mut open_pid = None;
        if !open_hwnd.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(open_hwnd, &mut pid);
            if pid != 0 {
                open_pid = Some(pid);
            }
        }

        let (owner_name, owner_path) = owner_pid
            .and_then(|p| pid_lookup.get(&p))
            .map(|(n, path)| (Some(n.clone()), Some(path.clone())))
            .unwrap_or((None, None));

        let suspicious = open_pid.is_some();
        let note = if let Some(opid) = open_pid {
            let oname = pid_lookup
                .get(&opid)
                .map(|(n, _)| n.as_str())
                .unwrap_or("unknown");
            format!(
                "Clipboard is currently held open by {} (PID {}). Persistent clipboard locking can indicate a clipboard monitor or crypto/credential hijacker.",
                oname, opid
            )
        } else if let Some(ref name) = owner_name {
            format!("Last clipboard copy owned by {} (normal).", name)
        } else {
            "No active clipboard lock or suspicious owner detected.".to_string()
        };

        ClipboardStatus {
            owner_pid,
            owner_name,
            owner_path,
            open_window_pid: open_pid,
            suspicious,
            note,
        }
    }
}

/// Safely empties the Windows clipboard to remove any copied passwords or sensitive data.
pub fn clear_clipboard() -> Result<(), String> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err(
                "Could not open the Windows clipboard (another app may be holding it open)."
                    .to_string(),
            );
        }
        let ok = EmptyClipboard();
        CloseClipboard();
        if ok == 0 {
            Err("Failed to clear the Windows clipboard.".to_string())
        } else {
            Ok(())
        }
    }
}

pub fn terminate_process_by_pid(pid: u32) -> Result<(), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("Refusing to terminate system or self process.".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(format!(
                "Unable to open PID {} for termination (try running SolusVeil as Administrator).",
                pid
            ));
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        if ok == 0 {
            Err(format!("TerminateProcess failed for PID {}.", pid))
        } else {
            Ok(())
        }
    }
}
