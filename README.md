<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-wordmark-light.svg" />
    <img alt="SolusVeil — Windows Input Privacy & Keylogger Inspector" src="assets/logo-wordmark-light.svg" height="76" />
  </picture>
</p>

**SolusVeil** is a minimalist, native Windows input privacy and keylogger inspector written in Rust. It combines PE/IAT static analysis, memory and module inspection, Authenticode & Windows Catalog trust verification, kernel keyboard filter & hardware HID auditing, persistence sweeping, an active behavioral hook probe, drag-and-drop file/folder scanning, and real-time background monitoring inside a calm, standalone desktop interface.

---

## Why SolusVeil?

Modern Windows keyloggers rarely rely on a single technique. Some install low-level `SetWindowsHookEx` hooks, others poll `GetAsyncKeyState`, register background `RIDEV_INPUTSINK` Raw Input sinks, inject unsigned DLLs into `explorer.exe`, hide inside PowerShell `-EncodedCommand` or Python scripts, or attach a kernel-level filter driver above `kbdclass.sys`.

SolusVeil correlates all of these layers together—digital signatures, execution paths, window visibility, loaded modules, memory protections, hardware keyboard devices, startup persistence, and Internet vs. LAN connections—so genuine threats stand out clearly without false alarms on legitimate Windows services, EV-signed open-source tools, or normal desktop apps and games.

---

## Detection Architecture

SolusVeil runs a **10-layer defense-in-depth pipeline**:

1. **PE Import & Delay-Load Table Analysis (`src/detector/pe_analyzer.rs`)**
   - Parses 32-bit and 64-bit PE binaries (standard + delay-load import tables) for global hooks (`SetWindowsHookExW/A`), keystate polling (`GetAsyncKeyState`, `GetKeyboardState`, `ToUnicode/Ex`), Raw Input (`RegisterRawInputDevices`, `GetRawInputData`, `RIDEV_INPUTSINK`), clipboard capture, active window tracking, and screen capture.

2. **Dynamic API Evasion, Code-Section Entropy & Exfiltration Signatures (`src/detector/pe_analyzer.rs`)**
   - Scans binaries (ASCII & UTF-16LE) with Aho-Corasick for dynamically resolved hook APIs (verified alongside `GetProcAddress`/`LoadLibrary` imports), keylogger frameworks (`pynput`, `keyboard`, `pyWinhook`, `InputHook`), and embedded exfiltration endpoints (Discord/Slack webhooks, Telegram Bot API, SMTP).
   - Computes Shannon entropy specifically on executable/code sections (skipping `.rsrc`/`.reloc` asset sections to prevent false positives) and detects common packers (`UPX`, `VMProtect`, `Themida`, `ASPack`, `MPRESS`).

3. **Script Host & Base64 Command-Line Inspection (`src/win32/process.rs`, `src/detector/pe_analyzer.rs`)**
   - Reads process command lines from the Windows PEB (`NtQueryInformationProcess` + `ReadProcessMemory`) for script interpreters (`python`, `pythonw`, `powershell`, `pwsh`, `wscript`, `cscript`, `AutoHotkey`, `mshta`, `node`).
   - Scans referenced `.py`/`.pyw`/`.ps1`/`.vbs`/`.js`/`.ahk` files directly and Base64-decodes PowerShell `-EncodedCommand` payloads in memory.

4. **DLL Injection & Global Hook DLL Detection (`src/detector/engine.rs`)**
   - Enumerates loaded modules (`EnumProcessModulesEx` / `TH32CS_SNAPMODULE`) to flag unsigned foreign DLLs outside an app's own directory tree or injected into Microsoft system processes.

5. **Unbacked Executable Memory & Process Masquerading (`src/win32/process.rs`, `src/detector/engine.rs`)**
   - Uses `VirtualQueryEx` during Deep Scans to locate private, non-file-backed RWX memory regions (with a modern JIT runtime allowlist for browsers, Electron, .NET, JVM, and game engines).
   - Verifies canonical Windows paths for core OS processes (`svchost.exe`, `winlogon.exe`, `lsass.exe`, `explorer.exe`, etc.).

6. **Authenticode & Windows Catalog Signature Verification (`src/win32/signature.rs`)**
   - Verifies embedded Authenticode signatures (`WinVerifyTrust`, with automatic intermediate CA chain resolution fallback) and Windows Catalog signatures (`CryptCATAdminAcquireContext2` with `DRIVER_ACTION_VERIFY`, SHA-256 and SHA-1 catalogs), distinguishing real cryptographic tampering from uncached intermediate certs or MSIX Store app aliases.

7. **Kernel Keyboard/HID Filter Drivers & Hardware Input Device Inventory (`src/win32/drivers.rs`, `src/win32/devices.rs`)**
   - Audits `UpperFilters`/`LowerFilters` on Windows Keyboard Class (`kbdclass`) and HID Class, plus all loaded kernel `.sys` drivers.
   - Enumerates all registered physical USB/Bluetooth/PS2 and virtual keyboard interfaces via Windows Raw Input (`GetRawInputDeviceList`) to help spot rogue USB HID injectors or unexpected virtual keyboards.

8. **Persistence & Autorun Sweeper (`src/win32/persistence.rs`)**
   - Audits `HKCU`/`HKLM`/`WOW6432Node` `Run`/`RunOnce`, `Winlogon`, active `AppInit_DLLs`, `IFEO Debugger`, Startup folders, non-Microsoft Scheduled Tasks, and auto-start Services.

9. **Active Behavioral Hook Probe (`src/detector/hook_probe.rs`)**
   - Dispatches harmless invisible `VK_NONAME` (`0xFC`) events across selectable Quick/Standard/Thorough alternating quiet-vs-burst rounds.
   - Measures median (`P50`), average, `P95`, jitter/spread, and peak latency with an interactive per-round timeline chart, while correlating per-process CPU and disk-write deltas against quiet baselines.

10. **Clipboard Guard, Network Correlation, File Scanner & Live Shield (`src/win32/network.rs`, `src/detector/monitor.rs`)**
    - Maps active TCP/UDP endpoints to PIDs while cleanly separating Internet connections from RFC 1918 / Tailscale LAN traffic.
    - Inspects clipboard ownership with one-click **Clear Clipboard**, supports global **drag-and-drop File & Folder Scanning** with SHA-256/BLAKE3 + VirusTotal lookup, and runs a customizable real-time **Live Shield**.

---

## Features

- **Minimalist Frost UI:** Light-first **Minimalist Frost** + toggleable **Soft Ink Dark** theme, electric indigo accents, a live **0–100 Security Posture Ring**, grouped navigation rail, and **`Ctrl+K` Quick Actions** command palette.
- **Safe Remediation:** Terminate processes, move files to a locked **Quarantine Vault** (`%LOCALAPPDATA%\SolusVeil\quarantine`) with Restore/Delete, disable startup hijacks, manage a persistent **Trusted Allowlist**, one-click **Restart as Administrator (UAC)**, and export **Markdown** or **JSON** reports.
- **CLI Mode:** Run headless scans, active hook probes, or single-file inspections directly from PowerShell.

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
target\release\solusveil.exe
```

### Run
- **Desktop GUI:** Double-click `target\release\solusveil.exe` *(or click **Elevate** inside the app to restart as Administrator for full protected-process memory inspection).*
- **CLI Deep Scan + Active Hook Probe:**
  ```powershell
  .\target\release\solusveil.exe --scan --deep --probe
  ```
- **Inspect a Single File or Script:**
  ```powershell
  .\target\release\solusveil.exe --scan-file "C:\path\to\suspect.exe"
  ```

### Run Tests
```powershell
cargo test
```
