<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-wordmark-light.svg" />
    <img alt="KeyGuard — Windows Keylogger Detector" src="assets/logo-wordmark-light.svg" height="76" />
  </picture>
</p>

**KeyGuard** is a native Windows keylogger detector written in Rust. It combines static PE/IAT analysis, memory and module inspection, Authenticode/Windows Catalog trust verification, kernel keyboard filter auditing, persistence sweeping, an active behavioral hook probe, and real-time background monitoring inside a calm, standalone desktop application.

---

## Why KeyGuard?

Modern Windows keyloggers rarely rely on a single technique. Some install low-level `SetWindowsHookEx` hooks, others poll `GetAsyncKeyState`, register background Raw Input sinks, inject unsigned DLLs into `explorer.exe`, hide inside PowerShell `-EncodedCommand` or Python scripts, or attach a kernel-level filter driver above `kbdclass.sys`.

KeyGuard inspects all of these layers together and correlates multiple signals—digital signatures, execution paths, window visibility, loaded modules, memory protections, startup persistence, and outbound network connections—so real threats stand out clearly without flooding you with false positives from genuine Windows services or signed desktop apps.

---

## How Detection Works

KeyGuard runs a **9-layer detection pipeline**:

1. **PE Import & Delay-Load Table Analysis (`src/detector/pe_analyzer.rs`)**
   - Parses 32-bit and 64-bit PE binaries directly (both standard and delay-load import tables) for keylogging API families:
     - **Global & low-level hooks:** `SetWindowsHookExW/A`, `CallNextHookEx`, `SetWinEventHook`
     - **Keystate polling & translation:** `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardState`, `ToUnicode/Ex`, `ToAscii/Ex`, `MapVirtualKey/Ex`
     - **Raw Input / HID / DirectInput:** `RegisterRawInputDevices`, `GetRawInputData`, `GetRawInputBuffer`, `DirectInput8Create`, `HidD_GetInputReport`
     - **Context & spyware combos:** clipboard monitoring (`AddClipboardFormatListener`, `SetClipboardViewer`, `GetClipboardData`), active window title tracking (`GetForegroundWindow` + `GetWindowText`), and screen capture (`BitBlt`, `CreateCompatibleBitmap`).

2. **Dynamic API Evasion, Packing & Exfiltration Signatures (`src/detector/pe_analyzer.rs`)**
   - Scans unsigned/non-Microsoft binaries (ASCII and UTF-16LE) with Aho-Corasick for dynamically resolved hook APIs (when absent from the IAT, indicating `GetProcAddress` evasion), `RIDEV_INPUTSINK`, known keylogger frameworks (`pynput`, `keyboard`, `pyWinhook`, `InputHook`, `WH_KEYBOARD_LL`), and embedded exfiltration channels (Discord/Slack webhooks, Telegram Bot API, SMTP).
   - Computes per-section Shannon entropy and detects common packers (`UPX`, `VMProtect`, `Themida`, `ASPack`, `MPRESS`, etc.).

3. **Script Host & Base64 Command-Line Inspection (`src/win32/process.rs`, `src/detector/pe_analyzer.rs`)**
   - Reads process command lines directly from the Windows PEB (`NtQueryInformationProcess` + `ReadProcessMemory`) for script interpreters (`python.exe`, `pythonw.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `AutoHotkey`, `mshta.exe`, `node.exe`).
   - Scans referenced `.py`/`.pyw`/`.ps1`/`.vbs`/`.js`/`.ahk` files directly and **Base64-decodes PowerShell `-EncodedCommand` / `-enc` payloads** in memory.

4. **DLL Injection & Global Hook DLL Detection (`src/detector/engine.rs`)**
   - Enumerates loaded modules in every accessible process (`EnumProcessModulesEx` / `TH32CS_SNAPMODULE`) to flag unsigned foreign DLLs loaded from outside a process's directory or user-writable folders (`AppData`, `Temp`, `Downloads`, `ProgramData`), especially DLLs importing keyboard hook APIs or injected into Microsoft system processes.

5. **Unbacked Executable Memory & Process Masquerading (`src/win32/process.rs`, `src/detector/engine.rs`)**
   - Uses `VirtualQueryEx` during deep scans to locate private, non-file-backed executable memory regions (`MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` / large `PAGE_EXECUTE_READ`) that indicate shellcode or reflective DLL injection (while excluding known JIT runtimes such as browsers, .NET, Node, and JVM).
   - Verifies canonical Windows paths for core OS processes (`svchost.exe`, `winlogon.exe`, `conhost.exe`, `lsass.exe`, `ctfmon.exe`, `spoolsv.exe`, `explorer.exe`, etc.) to catch masquerading binaries.

6. **Authenticode & Windows Catalog Signature Verification (`src/win32/signature.rs`)**
   - Verifies both embedded Authenticode signatures (`WinVerifyTrust`) and Windows Catalog signatures (`CryptCATAdminAcquireContext2` with `DRIVER_ACTION_VERIFY`, SHA-256 and SHA-1 catalogs) so genuine Microsoft OS binaries and validly signed software are cryptographically distinguished from unsigned or tampered files.

7. **Kernel Keyboard & HID Filter Driver Audit (`src/win32/drivers.rs`)**
   - Inspects `UpperFilters` and `LowerFilters` on the Windows Keyboard Class (`{4d36e96b-e325-11ce-bfc1-08002be10318}`) and HID Class (`{745a17a0-74d3-11d0-b6fe-00a0c90f57da}`), where kernel-mode keyloggers attach alongside `kbdclass`.
   - Audits all loaded kernel drivers via `EnumDeviceDrivers` for missing/invalid signatures or non-standard paths.

8. **Persistence & Autorun Sweeper (`src/win32/persistence.rs`)**
   - Audits `HKCU`/`HKLM`/`WOW6432Node` `Run` & `RunOnce`, `Winlogon` (`Userinit`/`Shell`), `AppInit_DLLs`, `Image File Execution Options` (`Debugger`), User & Common Startup folders (resolving `.lnk` shortcut targets), non-Microsoft Scheduled Tasks, and auto-start Services, scoring every referenced target with the same signature and PE/script engine.

9. **Active Behavioral Hook Probe, Network/Clipboard & Live Shield (`src/detector/hook_probe.rs`, `src/win32/network.rs`, `src/detector/monitor.rs`)**
   - **Active Hook Probe:** Safely sends harmless unassigned virtual key events (`VK_NONAME`, `0xFC`) that traverse the Windows low-level hook chain without typing characters or triggering hotkeys, measuring dispatch latency (`avg`/`p95`/`max` µs) and comparing process CPU and disk-write deltas against a quiet baseline to spot hidden processes reacting synchronously to keystrokes.
   - **Network & Clipboard Correlation:** Maps active TCP/UDP connections (`GetExtendedTcpTable` / `GetExtendedUdpTable`) to owning PIDs (highlighting SMTP, FTP, IRC, and common RAT/C2 ports) and checks active clipboard locks (`GetClipboardOwner` / `GetOpenClipboardWindow`).
   - **Live Shield:** Optional background monitor that checks newly launched processes, startup registry changes, and keyboard class filter modifications in real time.

---

## Features

- **Clean Native Desktop UI:** Built with `egui`/`eframe` using native Windows Segoe UI typography, a calm warm-charcoal dark theme + soft-paper light theme, left sidebar navigation, hairline-divided lists, and a slide-in process inspector.
- **Safe Remediation:**
  - Terminate suspicious processes (with confirmation)
  - Move binaries to a locked **Quarantine Vault** (`%LOCALAPPDATA%\KeyGuard\quarantine`) with one-click **Restore** or permanent deletion
  - Disable suspicious Registry Run / Startup / IFEO entries
  - Maintain a persistent **Trusted Allowlist** (`%LOCALAPPDATA%\KeyGuard\allowlist.toml`)
  - Export detailed Markdown scan reports (`%LOCALAPPDATA%\KeyGuard\reports`)
- **CLI Mode:** Run headless scans or inspect individual files directly from a terminal.

---

## Building & Running

### Prerequisites
- Windows 10 / 11 (x64)
- [Rust toolchain](https://rustup.rs/) (`x86_64-pc-windows-msvc`)
- Visual Studio 2022 Build Tools (Desktop development with C++)

### Build
```powershell
cargo build --release
```

The standalone executable is written to:
```
target\release\keyguard.exe
```

### Run
- **Desktop GUI:** Double-click `target\release\keyguard.exe` *(recommended: right-click → **Run as administrator** so KeyGuard can inspect elevated and protected processes).*
- **CLI Full Deep Scan + Active Hook Probe:**
  ```powershell
  .\target\release\keyguard.exe --scan --deep --probe
  ```
- **Inspect a Single File or Script:**
  ```powershell
  .\target\release\keyguard.exe --scan-file "C:\path\to\suspect.exe"
  ```

### Run Tests
```powershell
cargo test
```

---

## Project Structure

```text
src/
├── main.rs                 # App entry point (GUI + optional CLI flags)
├── models.rs               # Scan reports, findings, risk levels, allowlist & vault types
├── actions.rs              # Quarantine vault, allowlist persistence, remediation & report export
├── win32/
│   ├── mod.rs              # Path normalization, privilege checks, Win32 string helpers
│   ├── signature.rs        # Authenticode & Windows Catalog (CatRoot) verification
│   ├── process.rs          # Process/module enumeration, PEB cmdlines, RWX memory, clipboard
│   ├── network.rs          # TCP/UDP endpoint-to-PID mapping
│   ├── drivers.rs          # Keyboard/HID class filters & loaded kernel driver audit
│   └── persistence.rs      # Run/RunOnce, Winlogon, AppInit_DLLs, IFEO, Startup, Tasks, Services
├── detector/
│   ├── pe_analyzer.rs      # PE IAT/delay-load parser, entropy/packers, Aho-Corasick & script scanner
│   ├── engine.rs           # Multi-layer correlation and risk scoring engine
│   ├── hook_probe.rs       # Active VK_NONAME latency & CPU/IO behavioral probe
│   └── monitor.rs          # Real-time Live Shield background watchdog
└── ui/
    ├── theme.rs            # Warm charcoal dark & soft-paper light themes, typography & widgets
    └── app.rs              # Main egui/eframe application views
```

---

## Limitations & Security Notes

- Running without Administrator privileges limits visibility into protected/elevated system processes (`OpenProcess` access restrictions).
- KeyGuard operates entirely in user-mode using documented Windows APIs; it does not install a custom kernel driver. Advanced kernel rootkits that hook Windows APIs themselves require offline or kernel-level remediation.
- Legitimate accessibility tools, macro utilities, or game overlays may register keyboard hooks; use the **Trust** button to add tools you recognize to your local allowlist.
