use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Safe => "Safe",
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        }
    }

    pub fn from_score(score: u32) -> Self {
        match score {
            0..=14 => RiskLevel::Safe,
            15..=34 => RiskLevel::Low,
            35..=59 => RiskLevel::Medium,
            60..=79 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    MicrosoftSigned { publisher: String },
    TrustedSigned { publisher: String },
    Unsigned,
    InvalidOrTampered { reason: String },
    Unknown,
}

impl SignatureStatus {
    pub fn is_valid(&self) -> bool {
        matches!(
            self,
            SignatureStatus::MicrosoftSigned { .. } | SignatureStatus::TrustedSigned { .. }
        )
    }

    pub fn is_microsoft(&self) -> bool {
        matches!(self, SignatureStatus::MicrosoftSigned { .. })
    }

    pub fn short_label(&self) -> String {
        match self {
            SignatureStatus::MicrosoftSigned { .. } => "Microsoft Signed".to_string(),
            SignatureStatus::TrustedSigned { publisher } => {
                if publisher.is_empty() {
                    "Signed".to_string()
                } else {
                    format!("Signed ({publisher})")
                }
            }
            SignatureStatus::Unsigned => "Unsigned".to_string(),
            SignatureStatus::InvalidOrTampered { .. } => "Invalid Signature".to_string(),
            SignatureStatus::Unknown => "Unverified".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub category: String,
    pub tag: String,
    pub weight: i32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedModuleInfo {
    pub name: String,
    pub path: String,
    pub signature: SignatureStatus,
    pub keylog_apis: Vec<String>,
    pub suspicious_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub pid: u32,
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub is_external: bool,
    #[serde(default)]
    pub is_lan: bool,
    pub suspicious_port_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputDeviceInfo {
    pub device_path: String,
    pub friendly_name: String,
    pub vendor_id: String,
    pub product_id: String,
    pub bus_type: String,
    pub key_count: u32,
    pub function_key_count: u32,
    pub is_virtual_or_rdp: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAnalysisSummary {
    pub hook_apis: Vec<String>,
    pub polling_apis: Vec<String>,
    pub raw_input_apis: Vec<String>,
    pub clipboard_apis: Vec<String>,
    pub window_tracking_apis: Vec<String>,
    pub screen_capture_apis: Vec<String>,
    pub dynamic_resolve_apis: Vec<String>,
    pub matched_signatures: Vec<String>,
    pub exfil_indicators: Vec<String>,
    pub max_section_entropy: f64,
    pub packer_names: Vec<String>,
    pub has_input_sink_pattern: bool,
    pub scanned_script_path: Option<String>,
    pub script_matches: Vec<String>,
}

impl Default for PeAnalysisSummary {
    fn default() -> Self {
        Self {
            hook_apis: Vec::new(),
            polling_apis: Vec::new(),
            raw_input_apis: Vec::new(),
            clipboard_apis: Vec::new(),
            window_tracking_apis: Vec::new(),
            screen_capture_apis: Vec::new(),
            dynamic_resolve_apis: Vec::new(),
            matched_signatures: Vec::new(),
            exfil_indicators: Vec::new(),
            max_section_entropy: 0.0,
            packer_names: Vec::new(),
            has_input_sink_pattern: false,
            scanned_script_path: None,
            script_matches: Vec::new(),
        }
    }
}

impl PeAnalysisSummary {
    pub fn has_any_keylog_capability(&self) -> bool {
        !self.hook_apis.is_empty()
            || !self.polling_apis.is_empty()
            || !self.raw_input_apis.is_empty()
            || !self.script_matches.is_empty()
            || !self.matched_signatures.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessFinding {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    pub blake3_hash: String,
    pub signature: SignatureStatus,
    pub has_visible_window: bool,
    pub is_elevated_or_protected: bool,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub pe_summary: PeAnalysisSummary,
    pub suspicious_modules: Vec<LoadedModuleInfo>,
    pub total_modules: usize,
    pub unbacked_rwx_regions: usize,
    pub connections: Vec<NetworkConnection>,
    pub is_clipboard_owner: bool,
    pub is_trusted_by_user: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverFinding {
    pub name: String,
    pub path: String,
    pub filter_class: Option<String>,
    pub signature: SignatureStatus,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub id: String,
    pub location: String,
    pub source_kind: PersistenceKind,
    pub name: String,
    pub raw_value: String,
    pub target_path: String,
    pub signature: SignatureStatus,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub evidence: Vec<Evidence>,
    pub summary: String,
    #[serde(default)]
    pub is_trusted_by_user: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceKind {
    RegistryRun { hive: String, subkey: String, value_name: String },
    Winlogon { subkey: String, value_name: String },
    AppInitDlls,
    ImageFileExecutionOptions { subkey: String },
    StartupFolder { file_path: String },
    ScheduledTask { task_file: String },
    Service { service_name: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeMode {
    Quick,
    Standard,
    Thorough,
}

impl Default for ProbeMode {
    fn default() -> Self {
        ProbeMode::Standard
    }
}

impl ProbeMode {
    pub fn label(self) -> &'static str {
        match self {
            ProbeMode::Quick => "Quick (2 rounds)",
            ProbeMode::Standard => "Standard (3 rounds)",
            ProbeMode::Thorough => "Thorough (5 rounds)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            ProbeMode::Quick => "Quick",
            ProbeMode::Standard => "Standard",
            ProbeMode::Thorough => "Thorough",
        }
    }

    pub fn rounds(self) -> usize {
        match self {
            ProbeMode::Quick => 2,
            ProbeMode::Standard => 3,
            ProbeMode::Thorough => 5,
        }
    }

    pub fn events_per_round(self) -> u32 {
        match self {
            ProbeMode::Quick => 20,
            ProbeMode::Standard => 25,
            ProbeMode::Thorough => 30,
        }
    }

    pub fn est_seconds(self) -> &'static str {
        match self {
            ProbeMode::Quick => "~0.8 s",
            ProbeMode::Standard => "~1.3 s",
            ProbeMode::Thorough => "~2.3 s",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRoundSummary {
    pub round: usize,
    pub events_sent: u32,
    pub events_received: u32,
    pub avg_latency_us: f64,
    pub p95_latency_us: f64,
    pub max_latency_us: f64,
}

#[derive(Debug, Clone)]
pub struct ProbeProgress {
    pub stage: String,
    pub detail: String,
    pub round: usize,
    pub total_rounds: usize,
    pub fraction: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookProbeSuspect {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub is_signed: bool,
    pub signature_label: String,
    pub confidence: String,
    pub quiet_cpu_ms: f64,
    pub cpu_delta_ms: f64,
    pub quiet_io_ops: u64,
    pub io_write_bytes_delta: u64,
    pub io_write_ops_delta: u64,
    pub correlated_io_rounds: usize,
    pub correlated_cpu_rounds: usize,
    pub total_rounds: usize,
    pub has_keylog_apis: bool,
    pub keylog_apis: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookProbeResult {
    pub timestamp: String,
    pub mode_label: String,
    pub rounds: usize,
    pub events_per_round: u32,
    pub duration_ms: u64,
    pub monitored_processes: usize,
    pub probe_events_sent: u32,
    pub probe_events_received: u32,
    pub avg_latency_us: f64,
    pub median_latency_us: f64,
    pub p95_latency_us: f64,
    pub max_latency_us: f64,
    pub jitter_us: f64,
    pub health_grade: String,
    pub latency_anomaly: bool,
    pub latency_samples_us: Vec<f64>,
    pub round_summaries: Vec<ProbeRoundSummary>,
    pub suspects: Vec<HookProbeSuspect>,
    pub verdict: String,
    pub what_happened: Vec<String>,
    pub recommendations: Vec<String>,
    pub risk_level: RiskLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanItem {
    pub path: String,
    pub file_name: String,
    pub file_size: u64,
    pub blake3_hash: String,
    pub sha256_hash: String,
    pub signature: SignatureStatus,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub pe_summary: PeAnalysisSummary,
    pub is_trusted_by_user: bool,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanProgress {
    pub scanned: usize,
    pub total: usize,
    pub current_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub dark_mode: bool,
    #[serde(default = "default_true")]
    pub live_shield_enabled: bool,
    #[serde(default = "default_true")]
    pub watch_processes: bool,
    #[serde(default = "default_true")]
    pub watch_persistence: bool,
    #[serde(default = "default_true")]
    pub watch_drivers: bool,
    #[serde(default = "default_true")]
    pub auto_scan_on_startup: bool,
    #[serde(default)]
    pub probe_mode: ProbeMode,
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            // Minimalist Frost light-first default (user can switch to Soft Ink Dark anytime)
            dark_mode: false,
            live_shield_enabled: true,
            watch_processes: true,
            watch_persistence: true,
            watch_drivers: true,
            auto_scan_on_startup: true,
            probe_mode: ProbeMode::Standard,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub timestamp: String,
    pub scan_type: String,
    pub duration_ms: u64,
    pub processes_scanned: usize,
    pub threats: usize,
    pub warnings: usize,
    pub probe_p95_us: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanHistoryConfig {
    #[serde(default)]
    pub entries: Vec<ScanHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardStatus {
    pub owner_pid: Option<u32>,
    pub owner_name: Option<String>,
    pub owner_path: Option<String>,
    pub open_window_pid: Option<u32>,
    pub suspicious: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub timestamp: String,
    pub duration_ms: u64,
    pub is_admin: bool,
    pub processes: Vec<ProcessFinding>,
    pub drivers: Vec<DriverFinding>,
    pub persistence: Vec<PersistenceEntry>,
    #[serde(default)]
    pub input_devices: Vec<InputDeviceInfo>,
    pub clipboard: ClipboardStatus,
    pub hook_probe: Option<HookProbeResult>,
    pub total_processes_scanned: usize,
    pub total_modules_scanned: usize,
    pub total_drivers_scanned: usize,
    pub total_persistence_scanned: usize,
}

impl ScanReport {
    /// Computes an overall 0..=100 security posture score + concise status grade.
    pub fn security_score(&self, live_shield_enabled: bool) -> (u32, &'static str) {
        let mut score: i32 = 100;
        let threats = self.threat_count() as i32;
        let warnings = self.warning_count() as i32;

        score -= (threats * 28).min(70);
        score -= (warnings * 9).min(27);

        if self.clipboard.suspicious {
            score -= 10;
        }
        if let Some(hp) = &self.hook_probe {
            match hp.risk_level {
                RiskLevel::Critical => score -= 30,
                RiskLevel::High => score -= 22,
                RiskLevel::Medium => score -= 8,
                _ => {}
            }
        }
        if !live_shield_enabled {
            score -= 4;
        }
        if !self.is_admin && threats == 0 {
            score -= 2;
        }

        let clamped = score.clamp(5, 100) as u32;
        let grade = match clamped {
            92..=100 => "Excellent",
            75..=91 => "Good",
            50..=74 => "Review",
            _ => "At Risk",
        };
        (clamped, grade)
    }
    pub fn process_attention_count(&self) -> usize {
        self.processes
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::Medium)
            .count()
    }

    pub fn audit_attention_count(&self) -> usize {
        let d = self
            .drivers
            .iter()
            .filter(|x| x.risk_level >= RiskLevel::Medium)
            .count();
        let r = self
            .persistence
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::Medium)
            .count();
        d + r
    }

    pub fn threat_count(&self) -> usize {
        let p = self
            .processes
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::High)
            .count();
        let d = self
            .drivers
            .iter()
            .filter(|x| x.risk_level >= RiskLevel::High)
            .count();
        let r = self
            .persistence
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::High)
            .count();
        p + d + r
    }

    pub fn warning_count(&self) -> usize {
        let p = self
            .processes
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level == RiskLevel::Medium)
            .count();
        let d = self
            .drivers
            .iter()
            .filter(|x| x.risk_level == RiskLevel::Medium)
            .count();
        let r = self
            .persistence
            .iter()
            .filter(|x| !x.is_trusted_by_user && x.risk_level == RiskLevel::Medium)
            .count();
        p + d + r
    }

    pub fn highest_risk(&self) -> RiskLevel {
        let p = self
            .processes
            .iter()
            .filter(|x| !x.is_trusted_by_user)
            .map(|x| x.risk_level)
            .max()
            .unwrap_or(RiskLevel::Safe);
        let d = self
            .drivers
            .iter()
            .map(|x| x.risk_level)
            .max()
            .unwrap_or(RiskLevel::Safe);
        let r = self
            .persistence
            .iter()
            .filter(|x| !x.is_trusted_by_user)
            .map(|x| x.risk_level)
            .max()
            .unwrap_or(RiskLevel::Safe);
        let h = self
            .hook_probe
            .as_ref()
            .map(|x| x.risk_level)
            .unwrap_or(RiskLevel::Safe);
        p.max(d).max(r).max(h)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAlert {
    pub timestamp: String,
    pub risk_level: RiskLevel,
    pub title: String,
    pub detail: String,
    pub pid: Option<u32>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllowlistConfig {
    pub trusted_hashes: HashSet<String>,
    pub trusted_paths: HashSet<String>,
}

impl AllowlistConfig {
    pub fn is_trusted(&self, path: &str, hash: &str) -> bool {
        let norm = path.to_ascii_lowercase();
        (!hash.is_empty() && self.trusted_hashes.contains(hash))
            || (!norm.is_empty() && self.trusted_paths.contains(&norm))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub vault_path: PathBuf,
    pub blake3_hash: String,
    pub quarantined_at: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub stage: String,
    pub fraction: f32,
}
