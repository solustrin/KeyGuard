use crate::detector::engine::evaluate_process;
use crate::models::{AllowlistConfig, LiveAlert, RiskLevel};
use crate::win32::current_timestamp;
use crate::win32::drivers::read_reg_multi_sz;
use crate::win32::network::get_connections_by_pid;
use crate::win32::persistence::collect_persistence_items;
use crate::win32::process::{enumerate_processes, get_visible_window_pids};
use parking_lot::RwLock;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

const KBD_CLASS_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}";

pub struct LiveMonitorHandle {
    enabled: Arc<AtomicBool>,
    watch_processes: Arc<AtomicBool>,
    watch_persistence: Arc<AtomicBool>,
    watch_drivers: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
}

impl LiveMonitorHandle {
    pub fn start(
        initial_enabled: bool,
        watch_processes: bool,
        watch_persistence: bool,
        watch_drivers: bool,
        allowlist: Arc<RwLock<AllowlistConfig>>,
        tx: Sender<LiveAlert>,
    ) -> Self {
        let enabled = Arc::new(AtomicBool::new(initial_enabled));
        let watch_procs = Arc::new(AtomicBool::new(watch_processes));
        let watch_pers = Arc::new(AtomicBool::new(watch_persistence));
        let watch_drvs = Arc::new(AtomicBool::new(watch_drivers));
        let shutdown = Arc::new(AtomicBool::new(false));

        let enabled_bg = Arc::clone(&enabled);
        let wp_bg = Arc::clone(&watch_procs);
        let wpers_bg = Arc::clone(&watch_pers);
        let wdrv_bg = Arc::clone(&watch_drvs);
        let shutdown_bg = Arc::clone(&shutdown);

        std::thread::Builder::new()
            .name("solusveil-live-shield".to_string())
            .spawn(move || {
                monitor_loop(
                    enabled_bg,
                    wp_bg,
                    wpers_bg,
                    wdrv_bg,
                    shutdown_bg,
                    allowlist,
                    tx,
                );
            })
            .ok();

        Self {
            enabled,
            watch_processes: watch_procs,
            watch_persistence: watch_pers,
            watch_drivers: watch_drvs,
            shutdown,
        }
    }

    pub fn set_enabled(&self, value: bool) {
        self.enabled.store(value, Ordering::Relaxed);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_watch_processes(&self, value: bool) {
        self.watch_processes.store(value, Ordering::Relaxed);
    }

    pub fn is_watching_processes(&self) -> bool {
        self.watch_processes.load(Ordering::Relaxed)
    }

    pub fn set_watch_persistence(&self, value: bool) {
        self.watch_persistence.store(value, Ordering::Relaxed);
    }

    pub fn is_watching_persistence(&self) -> bool {
        self.watch_persistence.load(Ordering::Relaxed)
    }

    pub fn set_watch_drivers(&self, value: bool) {
        self.watch_drivers.store(value, Ordering::Relaxed);
    }

    pub fn is_watching_drivers(&self) -> bool {
        self.watch_drivers.load(Ordering::Relaxed)
    }
}

impl Drop for LiveMonitorHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn monitor_loop(
    enabled: Arc<AtomicBool>,
    watch_processes: Arc<AtomicBool>,
    watch_persistence: Arc<AtomicBool>,
    watch_drivers: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    allowlist: Arc<RwLock<AllowlistConfig>>,
    tx: Sender<LiveAlert>,
) {
    let self_pid = std::process::id();
    let mut known_pids: HashSet<u32> = HashSet::new();
    let mut known_persistence: HashSet<String> = HashSet::new();
    let mut known_kbd_filters: HashSet<String> = HashSet::new();
    let mut initialized = false;
    let mut tick: u64 = 0;

    while !shutdown.load(Ordering::Relaxed) {
        if !enabled.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }

        let procs = enumerate_processes(false);
        if !initialized {
            for p in &procs {
                known_pids.insert(p.pid);
            }
            for item in collect_persistence_items() {
                known_persistence.insert(item.id);
            }
            for f in read_reg_multi_sz(HKEY_LOCAL_MACHINE, KBD_CLASS_KEY, "UpperFilters") {
                known_kbd_filters.insert(f.to_ascii_lowercase());
            }
            initialized = true;
            let _ = tx.send(LiveAlert {
                timestamp: current_timestamp(),
                risk_level: RiskLevel::Safe,
                title: "Live Shield Armed".to_string(),
                detail: format!(
                    "Monitoring {} processes, startup entries, and keyboard class filters.",
                    known_pids.len()
                ),
                pid: None,
                path: None,
            });
            std::thread::sleep(Duration::from_millis(2000));
            continue;
        }

        let current_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
        if watch_processes.load(Ordering::Relaxed) {
            let new_procs: Vec<_> = procs
                .iter()
                .filter(|p| p.pid != self_pid && !known_pids.contains(&p.pid))
                .collect();

            if !new_procs.is_empty() {
                let visible_pids = get_visible_window_pids();
                let net_map = get_connections_by_pid();
                let al = allowlist.read().clone();
                let empty_persisted = HashSet::new();

                for raw in new_procs {
                    let finding = evaluate_process(
                        raw,
                        visible_pids.contains(&raw.pid),
                        net_map.get(&raw.pid).cloned().unwrap_or_default(),
                        false,
                        &empty_persisted,
                        &al,
                    );

                    if !finding.is_trusted_by_user && finding.risk_level >= RiskLevel::Medium {
                        let _ = tx.send(LiveAlert {
                            timestamp: current_timestamp(),
                            risk_level: finding.risk_level,
                            title: format!(
                                "New {} Process: {} (Score {})",
                                finding.risk_level.label(),
                                finding.name,
                                finding.risk_score
                            ),
                            detail: finding.summary,
                            pid: Some(finding.pid),
                            path: Some(finding.path),
                        });
                    }
                }
            }
        }

        known_pids = current_pids;

        // Every ~10 seconds (every 4 ticks), check persistence & keyboard class filter tampering
        tick = tick.wrapping_add(1);
        if tick % 4 == 0 {
            if watch_drivers.load(Ordering::Relaxed) {
                let current_filters: HashSet<String> = read_reg_multi_sz(
                    HKEY_LOCAL_MACHINE,
                    KBD_CLASS_KEY,
                    "UpperFilters",
                )
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();

                for added in current_filters.difference(&known_kbd_filters) {
                    let _ = tx.send(LiveAlert {
                        timestamp: current_timestamp(),
                        risk_level: RiskLevel::Critical,
                        title: format!("New Keyboard Filter Driver Added: {}", added),
                        detail: "HKLM Keyboard Class UpperFilters was modified while Live Shield was running!".to_string(),
                        pid: None,
                        path: None,
                    });
                }
                known_kbd_filters = current_filters;
            }

            if watch_persistence.load(Ordering::Relaxed) {
                let current_persist = collect_persistence_items();
                let mut next_ids = HashSet::with_capacity(current_persist.len());
                for item in current_persist {
                    if !known_persistence.contains(&item.id) {
                        let _ = tx.send(LiveAlert {
                            timestamp: current_timestamp(),
                            risk_level: RiskLevel::High,
                            title: format!("New Startup Entry: {}", item.name),
                            detail: format!("Added to {} -> {}", item.location, item.raw_value),
                            pid: None,
                            path: Some(item.target_path),
                        });
                    }
                    next_ids.insert(item.id);
                }
                known_persistence = next_ids;
            }
        }

        std::thread::sleep(Duration::from_millis(2500));
    }
}
