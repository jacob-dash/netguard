//! Host-level tripwires for what remote-access trojans do after landing: make themselves
//! start automatically, switch off or blind the machine's defences, and open ways back in.

use crate::alerts::Alert;
use crate::rules::Severity;
use crate::{Shared, now};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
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
    changed_severity: Severity,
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

/// One value (`value`) from every subkey that has it.
fn subkey_values(hive: &RegKey, path: &str, value: &str) -> Option<Vec<(String, String)>> {
    let root = match hive.open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut out = Vec::new();
    for name in root.enum_keys().flatten() {
        if let Ok(sub) = root.open_subkey_with_flags(&name, KEY_READ) {
            if let Ok(v) = sub.get_value::<String, _>(value) {
                out.push((name, v));
            }
        }
    }
    Some(out)
}

/// Windows clones some services per login session as `Name_1a2b3c`; the suffix changes every sign-in.
/// Returns the name of the service it would be a clone of.
fn session_copy_of(name: &str) -> Option<&str> {
    name.rsplit_once('_').filter(|(_, tail)| (4..=8).contains(&tail.len()) && tail.chars().all(|c| c.is_ascii_hexdigit())).map(|(base, _)| base)
}

/// Every service with what it runs, leaving out Windows' own per-session copies. Anything can call itself
/// `Name_1a2b3c`, so a copy is only left out when the original exists and it runs exactly the same thing.
fn services(hive: &RegKey, path: &str) -> Option<Vec<(String, String)>> {
    let root = hive.open_subkey_with_flags(path, KEY_READ).ok()?;
    let runs = |name: &str| -> Option<(String, Option<String>)> {
        let key = root.open_subkey_with_flags(name, KEY_READ).ok()?;
        // svchost takes the library from either place.
        let library = key.open_subkey_with_flags("Parameters", KEY_READ).ok().and_then(|p| p.get_value::<String, _>("ServiceDll").ok()).or_else(|| key.get_value("ServiceDll").ok());
        Some((key.get_value::<String, _>("ImagePath").ok()?, library))
    };
    let mut out = Vec::new();
    for name in root.enum_keys().flatten() {
        let Some(original) = session_copy_of(&name) else {
            if let Some(image) = root.open_subkey_with_flags(&name, KEY_READ).ok().and_then(|k| k.get_value::<String, _>("ImagePath").ok()) {
                out.push((name, image));
            }
            continue;
        };
        let Some((image, library)) = runs(&name) else { continue };
        if let Some((their_image, their_library)) = runs(original) {
            // The copy has its paths written out where the original says %SystemRoot%.
            let same = |a: &str, b: &str| crate::keys::expand(a).to_string_lossy().eq_ignore_ascii_case(&crate::keys::expand(b).to_string_lossy());
            if same(&image, &their_image) && (library.is_none() || library == their_library) {
                continue;
            }
        }
        out.push((name, match library {
            Some(library) => format!("{image} · library {library}"),
            None => image,
        }));
    }
    Some(out)
}

/// Between a file's path and what was found inside it.
const INSIDE: &str = " · ";
const UNREADABLE: &str = "(could not be read)";

/// Before file contents were watched, only the path was stored. That, or a file that could not be read then, is a
/// missing baseline and not a change.
fn no_baseline(old: &str, value: &str) -> bool {
    old == UNREADABLE || value.strip_prefix(old).is_some_and(|rest| rest.starts_with(INSIDE))
}

/// Only these sources ever stored a bare path: anywhere else that would let a value grow a tail unnoticed.
fn has_contents(source: &str) -> bool {
    source == "task" || source.starts_with("startup:")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A Startup file: which contents it has.
fn startup_file(path: &Path) -> Option<String> {
    let mut hash = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path).ok()?, &mut hash).ok()?;
    Some(format!("SHA-256 {}", hex(&hash.finalize())))
}

/// A scheduled task: what it runs and as whom. Windows rewrites some task files all the time (next start, last
/// author), so only those two parts count.
fn task_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let text = match bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some(rest) => String::from_utf16_lossy(&rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        None => String::from_utf8_lossy(&bytes).into_owned(),
    };
    fn between<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
        text.split(open).skip(1).filter_map(|rest| rest.split_once(close).map(|(inner, _)| inner)).collect()
    }
    let (actions, principals) = (between(&text, "<Actions", "</Actions>"), between(&text, "<Principals", "</Principals>"));
    let mut hash = Sha256::new();
    if actions.is_empty() {
        hash.update(&bytes); // not a task as we know them: any change counts
    }
    for part in actions.iter().chain(&principals) {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let mut runs = Vec::new();
    for exec in actions.iter().flat_map(|a| between(a, "<Exec", "</Exec>")) {
        let field = |tag: &str| between(exec, &format!("<{tag}>"), &format!("</{tag}>")).first().map(|s| s.trim().to_string()).unwrap_or_default();
        runs.push(format!("{} {}", field("Command"), field("Arguments")).trim().to_string());
    }
    for class in actions.iter().flat_map(|a| between(a, "<ClassId>", "</ClassId>")) {
        runs.push(format!("component {class}"));
    }
    let field = |tag: &str| principals.iter().flat_map(|p| between(p, &format!("<{tag}>"), &format!("</{tag}>"))).next().unwrap_or_default();
    let who = if field("UserId").is_empty() { field("GroupId") } else { field("UserId") };
    let high = if field("RunLevel") == "HighestAvailable" { ", as administrator" } else { "" };
    Some(format!("runs {}{INSIDE}as {}{high}{INSIDE}{}", runs.join(" and "), if who.is_empty() { "the signed-in user" } else { who }, &hex(&hash.finalize())[..16]))
}

/// What was found inside watched files, so that an unchanged file is not read every 30 seconds.
#[derive(Default)]
struct Contents {
    seen: HashMap<PathBuf, ((u64, Option<SystemTime>), String)>,
    /// Rounds in a row a file we could read before could not be read.
    shut: HashMap<String, u32>,
    round: u32,
}

impl Contents {
    /// Size and time can be put back after a change: every tenth round (five minutes) everything is read again.
    fn next_round(&mut self) {
        self.round += 1;
        if self.round % 10 == 0 {
            self.seen.clear();
        }
    }

    fn of(&mut self, path: &Path, read: fn(&Path) -> Option<String>) -> String {
        let stamp = std::fs::metadata(path).map(|m| (m.len(), m.modified().ok())).unwrap_or_default();
        if let Some((_, known)) = self.seen.get(path).filter(|(s, _)| *s == stamp) {
            return known.clone();
        }
        let Some(inside) = read(path) else { return UNREADABLE.into() };
        let value = format!("{}{INSIDE}{inside}", path.display());
        self.seen.insert(path.to_path_buf(), (stamp, value.clone()));
        value
    }
}

fn dir_files(dir: &Path, recursive: bool, contents: &mut Contents, read: fn(&Path) -> Option<String>) -> Option<Vec<(String, String)>> {
    fn walk(base: &Path, dir: &Path, recursive: bool, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                if recursive {
                    let _ = walk(base, &path, recursive, out); // unreadable subfolders are skipped, not fatal
                }
            } else if !entry.file_name().eq_ignore_ascii_case("desktop.ini") {
                let name = path.strip_prefix(base).unwrap_or(&path).display().to_string();
                out.push((name, path));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    match walk(dir, dir, recursive, &mut out) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    Some(out.into_iter().map(|(name, path)| (name, contents.of(&path, read))).collect())
}

fn collect(autostart: bool, defender: bool, system: bool, contents: &mut Contents) -> Vec<Source> {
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
            changed_severity: severity,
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

        contents.next_round();
        let mut folder = |id, label, var: &str, tail: &str, recursive, severity, read| Source {
            id,
            label,
            rule: "autostart-added",
            changed_rule: Some("autostart-changed"),
            severity,
            // New tasks come with every program. An existing one that starts running something else does not.
            changed_severity: Severity::Medium,
            added: "New entry that runs automatically",
            items: std::env::var_os(var).and_then(|base| dir_files(&Path::new(&base).join(tail), recursive, contents, read)),
        };
        const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
        sources.push(folder("startup:user", "Startup folder (your account)", "APPDATA", STARTUP, false, Severity::Medium, startup_file));
        sources.push(folder("startup:all", "Startup folder (all users)", "ProgramData", STARTUP, false, Severity::Medium, startup_file));
        sources.push(folder("task", "Scheduled task", "SystemRoot", r"System32\Tasks", true, Severity::Low, task_file));

        sources.push(Source {
            id: "service",
            label: "Windows service",
            rule: "service-added",
            changed_rule: Some("service-changed"),
            severity: Severity::Medium,
            changed_severity: Severity::Medium,
            added: "New service or driver installed. Expected right after installing software; otherwise a common way for malware to survive reboots. Runs",
            items: services(&hklm, r"SYSTEM\CurrentControlSet\Services"),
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
                changed_severity: Severity::High,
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
            changed_severity: Severity::High,
            added: "Windows was told to start a different program whenever this one is launched. Almost never legitimate outside software development. Launches",
            items: subkey_values(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger"),
        });
        let proxy: &[&str] = &["ProxyEnable", "ProxyServer", "AutoConfigURL"];
        sources.push(Source {
            id: "proxy",
            label: "System proxy",
            rule: "proxy-changed",
            changed_rule: Some("proxy-changed"),
            severity: Severity::Medium,
            changed_severity: Severity::Medium,
            added: "A proxy setting appeared. A proxy can read and alter your web traffic; expected if you just set up a VPN or proxy tool. Value",
            items: reg_values(&hkcu, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", Some(proxy)),
        });
        sources.push(Source {
            id: "hosts",
            label: "Hosts file",
            rule: "hosts-file-changed",
            changed_rule: Some("hosts-file-changed"),
            severity: Severity::Medium,
            changed_severity: Severity::Medium,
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
    Alert { rule: rule.into(), severity, action: "flagged".into(), subject, exe: None, pid: 0, remote_ip: String::new(), remote_port: 0, message, dedupe, owner: None, quiet_for: None }
}

fn short(s: &str) -> String {
    if s.chars().count() > 260 { s.chars().take(260).collect::<String>() + "…" } else { s.to_string() }
}

pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let mut defender_was: Option<bool> = None;
        let mut contents = Contents::default();
        loop {
            let (autostart, defender, system, own_folders) = {
                let c = shared.cfg.read().unwrap();
                (c.detect.autostart, c.detect.defender, c.detect.system, c.detect.own_folders.clone())
            };
            let t = now();
            let known = shared.db.lock().unwrap().load_autostart().unwrap_or_default();
            let mut current: HashMap<String, String> = HashMap::new();
            let mut watched = 0usize;

            for src in collect(autostart, defender, system, &mut contents) {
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
                    if let (UNREADABLE, Some(old)) = (value.as_str(), before) {
                        let rounds = contents.shut.entry(key.clone()).or_default();
                        *rounds += 1;
                        // A file being written is locked for a moment. One that stays shut hides what it runs now.
                        if *rounds == 4 && shared.elevated && old.contains(INSIDE) {
                            let message = format!("Can no longer be read, not even as Administrator, so a change to it would go unseen. It was: {}", short(old));
                            shared.raise(host_alert(src.changed_rule.unwrap_or(src.rule), Severity::Medium, format!("{}: {}", src.label, name), message, format!("{key}|{UNREADABLE}")));
                        }
                        current.insert(key, old.clone()); // compare again once it can be read
                        continue;
                    }
                    contents.shut.remove(&key);
                    if baselined {
                        let subject = format!("{}: {}", src.label, name);
                        let (severity, added) = if src.rule == "defender-exclusion-added" && in_own_folder(&name, &own_folders) {
                            (Severity::Medium, "Microsoft Defender no longer scans this. It is in one of your own project folders, so probably you or a coding agent added it. It stays unscanned until you remove the exclusion")
                        } else {
                            (src.severity, src.added)
                        };
                        match (before, src.changed_rule) {
                            (None, _) => shared.raise(host_alert(src.rule, severity, subject, format!("{added}: {}", short(&value)), key.clone())),
                            (Some(old), Some(rule)) if *old != value && !(has_contents(src.id) && no_baseline(old, &value)) => shared.raise(host_alert(
                                rule,
                                src.changed_severity,
                                subject,
                                format!("Changed to: {}  (was: {})", short(&value), short(old)),
                                format!("{key}|{value}"), // a second change moments later is news too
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
    use super::*;

    #[test]
    fn a_changed_startup_or_task_file_gets_a_new_value() {
        let dir = std::env::temp_dir().join(format!("netguard-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("helper.lnk"), "runs good.exe").unwrap();
        let mut contents = Contents::default();
        let before = dir_files(&dir, false, &mut contents, startup_file).unwrap();
        std::fs::write(dir.join("helper.lnk"), "runs other.exe").unwrap();
        let after = dir_files(&dir, false, &mut contents, startup_file).unwrap();
        // The same size and time as before: found when everything is read again.
        let time = std::fs::metadata(dir.join("helper.lnk")).unwrap().modified().unwrap();
        std::fs::write(dir.join("helper.lnk"), "runs OTHER.exe").unwrap();
        std::fs::File::options().write(true).open(dir.join("helper.lnk")).unwrap().set_modified(time).unwrap();
        (0..10).for_each(|_| contents.next_round());
        let put_back = dir_files(&dir, false, &mut contents, startup_file).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_ne!(before, after);
        assert_ne!(after, put_back);
        let path = dir.join("helper.lnk").display().to_string();
        assert!(no_baseline(&path, &after[0].1)); // what earlier versions stored
        assert!(!no_baseline(&before[0].1, &after[0].1));
        assert!(has_contents("startup:user") && has_contents("task") && !has_contents("run:user") && !has_contents("service"));
    }

    #[test]
    fn a_task_changes_when_what_it_runs_changes_and_not_when_it_is_rewritten() {
        let file = std::env::temp_dir().join(format!("netguard-task-{}", std::process::id()));
        let value = |start: &str, command: &str, user: &str| {
            let xml = format!(
                "<Task><Triggers><TimeTrigger><StartBoundary>{start}</StartBoundary></TimeTrigger></Triggers>\
                 <Principals><Principal id=\"A\"><UserId>{user}</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\
                 <Actions Context=\"A\"><Exec><Command>{command}</Command><Arguments>/q</Arguments></Exec></Actions></Task>"
            );
            let bytes: Vec<u8> = [0xFF, 0xFE].into_iter().chain(xml.encode_utf16().flat_map(u16::to_le_bytes)).collect();
            std::fs::write(&file, bytes).unwrap();
            task_file(&file).unwrap()
        };
        let first = value("2026-01-01", "good.exe", "S-1-5-18");
        assert!(first.starts_with("runs good.exe /q · as S-1-5-18, as administrator"), "{first}");
        assert_eq!(first, value("2026-02-02", "good.exe", "S-1-5-18"));
        assert_ne!(first, value("2026-01-01", "evil.exe", "S-1-5-18"));
        assert_ne!(first, value("2026-01-01", "good.exe", "S-1-5-21-1"));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_service_named_like_a_session_copy_is_not_hidden() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\netguard-test-{}", std::process::id());
        let (key, _) = hkcu.create_subkey(&path).unwrap();
        let service = |name: &str, image: &str| key.create_subkey(name).unwrap().0.set_value("ImagePath", &image.to_string()).unwrap();
        service("CDPUserSvc", r"%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup");
        let written_out = crate::keys::expand(r"%SystemRoot%\System32\svchost.exe -k UnistackSvcGroup");
        service("CDPUserSvc_1a2b3c", &written_out.to_string_lossy()); // Windows' own per-session copy
        service("CDPUserSvc_deadbeef", r"C:\Users\Public\evil.exe"); // borrowed name, own program
        service("Update_00de", r"C:\Users\Public\evil.exe"); // nothing it could be a copy of
        let found = services(&hkcu, &path).unwrap();
        hkcu.delete_subkey_all(&path).unwrap();
        let mut names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["CDPUserSvc", "CDPUserSvc_deadbeef", "Update_00de"]);
    }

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
        assert_eq!(session_copy_of("CDPUserSvc_1a2b3c"), Some("CDPUserSvc"));
        assert_eq!(session_copy_of("OneSyncSvc_5f3e1"), Some("OneSyncSvc"));
        assert_eq!(session_copy_of("gupdate"), None);
        assert_eq!(session_copy_of("my_service"), None);
        assert_eq!(session_copy_of("clr_optimization_v4.0.30319_64"), None);
    }
}
