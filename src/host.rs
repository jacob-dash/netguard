//! Host-level tripwires for what remote-access trojans do after landing: make themselves
//! start automatically, switch off or blind the machine's defences, and open ways back in.

use crate::alerts::Alert;
use crate::rules::Severity;
use crate::{Shared, now};
use serde::Serialize;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::types::FromRegValue;

/// A set of named things that should not change behind your back.
struct Source {
    /// Key prefix; also identifies which stored entries this source owns.
    id: &'static str,
    label: &'static str,
    /// Alert raised when an entry appears.
    rule: &'static str,
    /// Alert raised when an existing entry's value changes; None = only additions matter.
    changed_rule: Option<&'static str>,
    severity: Severity,
    added: &'static str,
    /// None = could not be read this round (leave stored entries alone).
    items: Option<Vec<(String, String)>>,
}

/// Something on this machine that weakens it right now. Shown on the dashboard.
#[derive(Clone, Serialize)]
pub struct Issue {
    pub label: String,
    /// "bad" for a disabled defence, "warn" for something merely worth knowing.
    pub level: &'static str,
}

fn reg_values(hive: &RegKey, path: &str, only: Option<&[&str]>) -> Option<Vec<(String, String)>> {
    match hive.open_subkey_with_flags(path, KEY_READ) {
        Ok(key) => Some(
            key.enum_values()
                .flatten()
                .filter(|(name, _)| only.is_none_or(|o| o.iter().any(|n| n.eq_ignore_ascii_case(name))))
                .map(|(name, value)| {
                    let text = String::from_reg_value(&value).unwrap_or_else(|_| value.to_string());
                    (name, text)
                })
                .collect(),
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

/// One value (`value`) from every subkey that has it: services, per-program debuggers.
fn subkey_values(hive: &RegKey, path: &str, value: &str, skip: fn(&str) -> bool) -> Option<Vec<(String, String)>> {
    let root = match hive.open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut out = Vec::new();
    for name in root.enum_keys().flatten() {
        if skip(&name) {
            continue;
        }
        if let Ok(sub) = root.open_subkey_with_flags(&name, KEY_READ) {
            if let Ok(v) = sub.get_value::<String, _>(value) {
                out.push((name, v));
            }
        }
    }
    Some(out)
}

/// Windows clones some services per login session as `Name_1a2b3c`; the suffix changes every sign-in.
fn per_session_service(name: &str) -> bool {
    name.rsplit_once('_').is_some_and(|(_, tail)| (4..=8).contains(&tail.len()) && tail.chars().all(|c| c.is_ascii_hexdigit()))
}

fn dir_files(dir: &Path, recursive: bool) -> Option<Vec<(String, String)>> {
    fn walk(base: &Path, dir: &Path, recursive: bool, out: &mut Vec<(String, String)>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                if recursive {
                    let _ = walk(base, &path, recursive, out); // unreadable subfolders are skipped, not fatal
                }
            } else if !entry.file_name().eq_ignore_ascii_case("desktop.ini") {
                let name = path.strip_prefix(base).unwrap_or(&path).display().to_string();
                out.push((name, path.display().to_string()));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    match walk(dir, dir, recursive, &mut out) {
        Ok(()) => Some(out),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(out),
        Err(_) => None,
    }
}

fn collect(autostart: bool, defender: bool, system: bool) -> Vec<Source> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut sources = Vec::new();

    if autostart {
        const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
        const RUN_32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
        const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
        let reg = |id, label, hive: &RegKey, path, severity, only| Source {
            id,
            label,
            rule: "autostart-added",
            changed_rule: Some("autostart-changed"),
            severity,
            added: "New entry that runs automatically",
            items: reg_values(hive, path, only),
        };
        sources.push(reg("run:hkcu", "Run key (your account)", &hkcu, RUN, Severity::Medium, None));
        sources.push(reg("run:hklm", "Run key (all users)", &hklm, RUN, Severity::Medium, None));
        sources.push(reg("run:hklm32", "Run key (all users, 32-bit)", &hklm, RUN_32, Severity::Medium, None));
        sources.push(reg("runonce:hkcu", "RunOnce key (your account)", &hkcu, RUN_ONCE, Severity::Low, None));
        sources.push(reg("runonce:hklm", "RunOnce key (all users)", &hklm, RUN_ONCE, Severity::Low, None));
        let logon: &[&str] = &["Shell", "Userinit"];
        sources.push(reg("winlogon:hklm", "Winlogon", &hklm, WINLOGON, Severity::High, Some(logon)));
        sources.push(reg("winlogon:hkcu", "Winlogon (your account)", &hkcu, WINLOGON, Severity::High, Some(logon)));

        let folder = |id, label, var: &str, tail: &str, recursive, severity| Source {
            id,
            label,
            rule: "autostart-added",
            changed_rule: None,
            severity,
            added: "New entry that runs automatically",
            items: std::env::var_os(var).and_then(|base| dir_files(&Path::new(&base).join(tail), recursive)),
        };
        const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
        sources.push(folder("startup:user", "Startup folder (your account)", "APPDATA", STARTUP, false, Severity::Medium));
        sources.push(folder("startup:all", "Startup folder (all users)", "ProgramData", STARTUP, false, Severity::Medium));
        sources.push(folder("task", "Scheduled task", "SystemRoot", r"System32\Tasks", true, Severity::Low));

        sources.push(Source {
            id: "service",
            label: "Windows service",
            rule: "service-added",
            changed_rule: Some("service-changed"),
            severity: Severity::Medium,
            added: "New service or driver installed. Expected right after installing software; otherwise a common way for malware to survive reboots. Runs",
            items: subkey_values(&hklm, r"SYSTEM\CurrentControlSet\Services", "ImagePath", per_session_service),
        });
    }

    if defender {
        for (id, label, sub) in [
            ("defx:path", "Defender exclusion (folder or file)", "Paths"),
            ("defx:proc", "Defender exclusion (process)", "Processes"),
            ("defx:ext", "Defender exclusion (file type)", "Extensions"),
        ] {
            sources.push(Source {
                id,
                label,
                rule: "defender-exclusion-added",
                changed_rule: None,
                severity: Severity::High,
                added: "Microsoft Defender was told to stop scanning this. Malware adds exclusions to hide itself",
                // Readable only when elevated; otherwise the source is skipped.
                items: reg_values(&hklm, &format!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\{sub}"), None)
                    .map(|v| v.into_iter().map(|(name, _)| (name.clone(), name)).collect()),
            });
        }
    }

    if system {
        sources.push(Source {
            id: "ifeo",
            label: "Program launch hijack",
            rule: "debugger-hijack",
            changed_rule: Some("debugger-hijack"),
            severity: Severity::High,
            added: "Windows was told to start a different program whenever this one is launched. Almost never legitimate outside software development. Launches",
            items: subkey_values(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger", |_| false),
        });
        let proxy: &[&str] = &["ProxyEnable", "ProxyServer", "AutoConfigURL"];
        sources.push(Source {
            id: "proxy",
            label: "System proxy",
            rule: "proxy-changed",
            changed_rule: Some("proxy-changed"),
            severity: Severity::Medium,
            added: "A proxy setting appeared. A proxy can read and alter your web traffic; expected if you just set up a VPN or proxy tool. Value",
            items: reg_values(&hkcu, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", Some(proxy)),
        });
        sources.push(Source {
            id: "hosts",
            label: "Hosts file",
            rule: "hosts-file-changed",
            changed_rule: Some("hosts-file-changed"),
            severity: Severity::Medium,
            added: "The hosts file appeared. It can silently redirect websites and block security updates. State",
            items: std::env::var_os("SystemRoot").map(|root| {
                let path = Path::new(&root).join(r"System32\drivers\etc\hosts");
                match std::fs::read(&path) {
                    Ok(bytes) => vec![("hosts".to_string(), crate::tls::hosts_fingerprint(&bytes))],
                    Err(_) => Vec::new(),
                }
            }),
        });
    }
    sources
}

fn dword(path: &str, name: &str) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ).ok()?.get_value::<u32, _>(name).ok()
}

/// Some(true/false) when Defender's real-time protection state can be read.
fn defender_realtime() -> Option<bool> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows Defender", KEY_READ).ok()?;
    let on = |path: &str, name: &str| dword(path, name).is_some_and(|v| v != 0);
    let disabled = on(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring")
        || on(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring")
        || on(r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware")
        || on(r"SOFTWARE\Microsoft\Windows Defender", "DisableAntiSpyware");
    Some(!disabled)
}

struct Setting {
    id: &'static str,
    rule: &'static str,
    severity: Severity,
    subject: &'static str,
    /// Shown on the dashboard while the weak state lasts.
    issue: &'static str,
    level: &'static str,
    message: &'static str,
    weak: bool,
}

fn settings() -> Vec<Setting> {
    const FW: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let firewall_off = ["StandardProfile", "PublicProfile"].iter().any(|p| dword(&format!(r"{FW}\{p}"), "EnableFirewall") == Some(0));
    vec![
        Setting {
            id: "firewall",
            rule: "firewall-disabled",
            severity: Severity::High,
            subject: "Windows Firewall",
            issue: "Windows Firewall is off",
            level: "bad",
            message: "Windows Firewall is switched off for at least one network type, so other machines can reach programs listening on this PC. If you did not do this, treat it as a sign of compromise",
            weak: firewall_off,
        },
        Setting {
            id: "uac",
            rule: "uac-disabled",
            severity: Severity::High,
            subject: "User Account Control",
            issue: "UAC is off",
            level: "bad",
            message: "User Account Control is switched off, so any program can take administrator rights without asking. Malware does this to work silently",
            weak: dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") == Some(0),
        },
        Setting {
            id: "rdp",
            rule: "remote-desktop-enabled",
            severity: Severity::Medium,
            subject: "Remote Desktop",
            issue: "Remote Desktop is on",
            level: "warn",
            message: "Remote Desktop was switched on: this PC now accepts remote logins. Fine if you enabled it; attackers also enable it to keep a way back in",
            weak: dword(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == Some(0),
        },
    ]
}

/// Whether a Defender exclusion names something strictly inside one of the user's own project folders. Only a plain
/// full path counts: a wildcard, a "..", a bare program name or the folder itself can cover far more than one project.
fn in_own_folder(excluded: &str, own: &[String]) -> bool {
    let clean = |p: &str| p.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let path = clean(excluded);
    if path.contains(['*', '?', '%']) || path.split('\\').any(|part| part == "..") {
        return false;
    }
    own.iter().any(|folder| {
        let folder = clean(&crate::keys::expand(folder.trim()).to_string_lossy());
        // At least a drive and a folder: an entry like "C:\" must not quiet the whole disk.
        folder.contains(":\\") && path.strip_prefix(&folder).is_some_and(|rest| rest.starts_with('\\'))
    })
}

fn host_alert(rule: &str, severity: Severity, subject: String, message: String, dedupe: String) -> Alert {
    Alert { rule: rule.into(), severity, action: "flagged".into(), subject, exe: None, pid: 0, remote_ip: String::new(), remote_port: 0, message, dedupe }
}

fn short(s: &str) -> String {
    if s.chars().count() > 260 { s.chars().take(260).collect::<String>() + "…" } else { s.to_string() }
}

pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let mut defender_was: Option<bool> = None;
        loop {
            let (autostart, defender, system, own_folders) = {
                let c = shared.cfg.read().unwrap();
                (c.detect.autostart, c.detect.defender, c.detect.system, c.detect.own_folders.clone())
            };
            let t = now();
            let known = shared.db.lock().unwrap().load_autostart().unwrap_or_default();
            let mut current: HashMap<String, String> = HashMap::new();
            let mut watched = 0usize;

            for src in collect(autostart, defender, system) {
                let prefix = format!("{}|", src.id);
                let Some(items) = src.items else {
                    // Unreadable this round (usually: not elevated). Keep what we knew, so it is not re-alerted later.
                    current.extend(known.iter().filter(|(k, _)| k.starts_with(&prefix)).map(|(k, v)| (k.clone(), v.clone())));
                    continue;
                };
                // The first successful read of a source is its baseline: recorded, not alerted.
                let meta_key = format!("host_source:{}", src.id);
                let baselined = shared.db.lock().unwrap().meta(&meta_key).is_some();
                if !baselined {
                    let _ = shared.db.lock().unwrap().set_meta(&meta_key, "1");
                }
                for (name, value) in items {
                    watched += 1;
                    let key = format!("{prefix}{name}");
                    let before = known.get(&key);
                    if baselined {
                        let subject = format!("{}: {}", src.label, name);
                        let (severity, added) = if src.rule == "defender-exclusion-added" && in_own_folder(&name, &own_folders) {
                            (Severity::Medium, "Microsoft Defender no longer scans this. It is in one of your own project folders, so probably you or a coding agent added it. It stays unscanned until you remove the exclusion")
                        } else {
                            (src.severity, src.added)
                        };
                        match (before, src.changed_rule) {
                            (None, _) => shared.raise(host_alert(src.rule, severity, subject, format!("{added}: {}", short(&value)), key.clone())),
                            (Some(old), Some(rule)) if *old != value => shared.raise(host_alert(
                                rule,
                                src.severity,
                                subject,
                                format!("Changed to: {}  (was: {})", short(&value), short(old)),
                                key.clone(),
                            )),
                            _ => {}
                        }
                    }
                    if before != Some(&value) {
                        let _ = shared.db.lock().unwrap().set_autostart(&key, &value, t);
                    }
                    current.insert(key, value);
                }
            }
            {
                let db = shared.db.lock().unwrap();
                for gone in known.keys().filter(|k| !current.contains_key(*k)) {
                    let _ = db.del_autostart(gone);
                }
            }

            let mut issues: Vec<Issue> = Vec::new();

            let realtime = if defender { defender_realtime() } else { None };
            if realtime == Some(false) {
                issues.push(Issue { label: "Defender real-time protection is off".into(), level: "bad" });
                if defender_was != Some(false) {
                    shared.raise(host_alert(
                        "defender-disabled",
                        Severity::High,
                        "Microsoft Defender".into(),
                        "Real-time protection is switched off. If you did not do this (and no other antivirus replaced it), treat it as a sign of compromise".into(),
                        "realtime".into(),
                    ));
                }
            }
            defender_was = realtime;

            if system {
                for s in settings() {
                    // Remembered across restarts: alert when a defence goes down, not every time netguard starts.
                    let meta_key = format!("setting:{}", s.id);
                    let was_weak = shared.db.lock().unwrap().meta(&meta_key).as_deref() == Some("weak");
                    if s.weak {
                        issues.push(Issue { label: s.issue.into(), level: s.level });
                        if !was_weak {
                            shared.raise(host_alert(s.rule, s.severity, s.subject.into(), s.message.into(), s.id.into()));
                        }
                    }
                    if s.weak != was_weak {
                        let _ = shared.db.lock().unwrap().set_meta(&meta_key, if s.weak { "weak" } else { "ok" });
                    }
                }
            }

            {
                let mut live = shared.live.lock().unwrap();
                live.defender = realtime;
                live.watched = watched;
                live.issues = issues;
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{in_own_folder, per_session_service};

    #[test]
    fn exclusions_in_own_folders() {
        let own = vec![r"C:\dev\projects".to_string(), r"C:\".to_string(), String::new()];
        for inside in [r"C:\dev\projects\app\target\release\app.exe", r"c:\DEV\Projects\app\", "C:/dev/projects/app"] {
            assert!(in_own_folder(inside, &own), "{inside}");
        }
        for outside in [
            r"C:\dev\projects", r"C:\dev\projects\", r"C:\dev\projects-evil\a.exe", r"C:\dev\projects\..\..\Windows\a.exe",
            r"C:\dev\projects\*", r"C:\Users\Public\a.exe", r"C:\", "app.exe", ".exe", "",
        ] {
            assert!(!in_own_folder(outside, &own), "{outside}");
        }
        assert!(!in_own_folder(r"C:\dev\projects\app", &[]));
    }

    #[test]
    fn per_session_services() {
        assert!(per_session_service("CDPUserSvc_1a2b3c"));
        assert!(per_session_service("OneSyncSvc_5f3e1"));
        assert!(!per_session_service("gupdate"));
        assert!(!per_session_service("my_service"));
        assert!(!per_session_service("clr_optimization_v4.0.30319_64"));
    }
}
