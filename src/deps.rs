//! Dependency vulnerability watch over local project folders.
//!
//! Every subfolder of a configured path is a project. Its dependency files are read where they lie
//! (never run, never changed), the exact versions in them are matched against OSV, and findings are kept
//! in the database. Only findings not seen before are told: one grouped message per scan, left in Nova's
//! Discord outbox (the folder her bridge posts from, the same one relays and the gateway use), plus one
//! dashboard alert per project. Report only: nothing is ever updated or installed.
use crate::alerts::Alert;
use crate::config::Deps as Cfg;
use crate::repositories::{Lookup, Package, Transport, identifier, inventory, osv};
use crate::rules::Severity;
use crate::store::{DepRow, Store, trust_key};
use crate::{Shared, now};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const RULE: &str = "vulnerable-dependency";
const MAX_FILE_BYTES: u64 = 20_000_000;
const MAX_PACKAGES_PER_FILE: usize = 20_000;
const MAX_DEPTH: usize = 12;
/// One Discord post holds 2000 characters; stay under it so a scan is always one message.
const MAX_MESSAGE: usize = 1900;
const PACKAGES_PER_LINE: usize = 3;

/// What the dashboard shows (`GET /api/deps`). Paths never leave this process: projects are named by
/// folder, dependency files by their place inside the project.
#[derive(Clone, Default, Serialize)]
pub struct State {
    pub enabled: bool,
    pub running: bool,
    pub started: i64,
    pub completed: i64,
    pub interval_hours: u32,
    pub min_severity: String,
    pub projects: usize,
    pub files: usize,
    pub packages: usize,
    pub error: Option<String>,
    pub notes: Vec<String>,
    pub findings: Vec<DepRow>,
    pub notify: Notify,
}

#[derive(Clone, Default, Serialize)]
pub struct Notify {
    /// An outbox folder is set (where it is stays private).
    pub configured: bool,
    pub last_sent: i64,
    pub last_status: String,
}

pub struct Project {
    pub name: String,
    pub root: PathBuf,
}

/// Results of reading and matching every project.
#[derive(Default)]
pub struct Report {
    pub projects: usize,
    pub files: usize,
    pub packages: usize,
    pub notes: Vec<String>,
    pub findings: Vec<DepRow>,
}

/// What one scan did, for the caller to show.
pub struct Outcome {
    pub report: Report,
    pub message: Option<String>,
    pub status: String,
}

fn skipped(name: &str, skip: &[String]) -> bool {
    let name = name.to_lowercase();
    skip.iter().any(|pattern| {
        let p = pattern.to_lowercase();
        match (p.strip_prefix('*'), p.strip_suffix('*')) {
            (Some(rest), _) if rest.ends_with('*') => name.contains(rest.trim_end_matches('*')),
            (Some(rest), _) => name.ends_with(rest),
            (None, Some(rest)) => name.starts_with(rest),
            _ => name == p,
        }
    })
}

/// Short name for a project folder: "crm.spherein.space" reads as "crm".
fn short_name(folder: &str) -> String {
    let name = folder.strip_suffix(".spherein.space").or_else(|| folder.strip_suffix("-spherein-space")).unwrap_or(folder);
    name.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(60).collect()
}

/// Every project under the configured paths, each folder once even when several links reach it. A
/// project inside another one (a link to a nested folder) is covered by the outer one.
pub fn projects(cfg: &Cfg) -> Vec<Project> {
    let mut found: Vec<(PathBuf, Project)> = Vec::new();
    for base in &cfg.paths {
        let Ok(entries) = std::fs::read_dir(crate::keys::expand(base)) else { continue };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let folder = entry.file_name().to_string_lossy().to_string();
            if skipped(&folder, &cfg.skip) || !std::fs::metadata(entry.path()).is_ok_and(|m| m.is_dir()) { continue; }
            let Ok(real) = std::fs::canonicalize(entry.path()) else { continue };
            if found.iter().any(|(seen, _)| real.starts_with(seen)) { continue; }
            found.retain(|(seen, _)| !seen.starts_with(&real));
            let name = short_name(&folder);
            if !name.is_empty() { found.push((real.clone(), Project { name, root: real })); }
        }
    }
    found.into_iter().map(|(_, p)| p).collect()
}

/// The parser for a file, given the other names in its folder: a lockfile wins over the manifest
/// beside it, since only a lockfile says exactly what is installed.
fn kind_of(name: &str, siblings: &HashSet<String>) -> Option<&'static str> {
    let has = |n: &str| siblings.contains(n);
    Some(match name {
        "Cargo.lock" => "cargo",
        "package-lock.json" | "npm-shrinkwrap.json" => "npm",
        "package.json" if !["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"].iter().any(|n| has(n)) => "packagejson",
        "uv.lock" => "uv",
        "poetry.lock" => "poetry",
        "Pipfile.lock" => "pipfile",
        "pyproject.toml" if !["uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock"].iter().any(|n| has(n)) => "pyproject",
        "go.mod" => "gomod",
        "go.sum" if !has("go.mod") => "gosum",
        n if n.starts_with("requirements") && n.ends_with(".txt") => "requirements",
        _ => return None,
    })
}

/// Dependency files under a project, as (path inside the project, kind). Links below the project root
/// are not followed: they lead to data folders or to other projects.
pub fn dependency_files(root: &Path, skip: &[String]) -> Vec<(PathBuf, &'static str)> {
    fn walk(dir: &Path, depth: usize, skip: &[String], out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_symlink() { continue; }
            if kind.is_dir() {
                if depth < MAX_DEPTH && !skipped(&entry.file_name().to_string_lossy(), skip) { walk(&entry.path(), depth + 1, skip, out); }
            } else if kind.is_file() {
                out.push(entry.path());
            }
        }
    }
    let mut files = Vec::new();
    walk(root, 0, skip, &mut files);
    let mut by_dir: BTreeMap<PathBuf, HashSet<String>> = BTreeMap::new();
    for f in &files {
        if let (Some(dir), Some(name)) = (f.parent(), f.file_name()) {
            by_dir.entry(dir.to_path_buf()).or_default().insert(name.to_string_lossy().to_string());
        }
    }
    let mut out: Vec<_> = by_dir.iter().flat_map(|(dir, names)| {
        names.iter().filter_map(|n| kind_of(n, names).map(|k| (dir.join(n), k))).collect::<Vec<_>>()
    }).filter_map(|(path, kind)| Some((path.strip_prefix(root).ok()?.to_path_buf(), kind))).collect();
    out.sort();
    out
}

/// Plain comparison of version strings: numbers by value, other parts by text.
fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |s: &str| s.split(['.', '-', '+', '_']).map(str::to_string).collect::<Vec<_>>();
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).map_or("0", String::as_str), b.get(i).map_or("0", String::as_str));
        let order = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if order.is_ne() { return order; }
    }
    std::cmp::Ordering::Equal
}

/// The first release that fixes `installed`, out of every fixed version an advisory lists.
fn first_fix(installed: &str, fixed: &[String]) -> Option<String> {
    fixed.iter().filter(|f| compare(f, installed).is_gt()).min_by(|a, b| compare(a, b)).cloned()
}

fn safe(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-_~".contains(&b))
}

pub fn rank(severity: &str) -> u8 {
    match severity { "critical" => 4, "high" => 3, "medium" | "unknown" => 2, "low" => 1, _ => 0 }
}

/// The name people know an advisory by: its CVE, else its GHSA, else OSV's own id.
fn display_id(id: &str, aliases: &[String]) -> String {
    aliases.iter().find(|a| a.starts_with("CVE-")).or_else(|| aliases.iter().find(|a| a.starts_with("GHSA-"))).map_or(id, String::as_str).to_string()
}

/// Read every project and match its exact versions against OSV.
pub fn scan(cfg: &Cfg, lookup: &mut Lookup) -> Result<Report, String> {
    let projects = projects(cfg);
    let mut report = Report { projects: projects.len(), ..Report::default() };
    let mut used: Vec<(String, String, Package)> = Vec::new(); // project, file, package
    for project in &projects {
        for (rel, kind) in dependency_files(&project.root, &cfg.skip) {
            let shown = format!("{}/{}", project.name, rel.to_string_lossy().replace('\\', "/"));
            let path = project.root.join(&rel);
            if std::fs::metadata(&path).map_or(true, |m| m.len() > MAX_FILE_BYTES) { report.notes.push(format!("{shown}: too large, not read")); continue; }
            let Ok(bytes) = std::fs::read(&path) else { report.notes.push(format!("{shown}: could not be read")); continue };
            match inventory(kind, &bytes) {
                Ok(inv) if inv.packages.len() > MAX_PACKAGES_PER_FILE => report.notes.push(format!("{shown}: more than {MAX_PACKAGES_PER_FILE} packages, not checked")),
                Ok(inv) => {
                    if inv.packages.is_empty() && matches!(kind, "packagejson" | "pyproject") { continue; }
                    report.files += 1;
                    let file = rel.to_string_lossy().replace('\\', "/");
                    used.extend(inv.packages.into_iter().map(|p| (project.name.clone(), file.clone(), p)));
                }
                Err(e) if matches!(kind, "packagejson" | "pyproject") => { let _ = e; }
                Err(e) => report.notes.push(format!("{shown}: {e}")),
            }
        }
    }
    let mut distinct: Vec<Package> = used.iter().map(|(_, _, p)| p.clone()).collect();
    distinct.sort();
    distinct.dedup();
    report.packages = distinct.len();
    lookup.query(&distinct)?;

    // One finding per project, package and advisory, however many files and versions show it. Records
    // that share any id (a GHSA and the RUSTSEC or PYSEC entry for the same flaw) are one advisory.
    let mut merged: BTreeMap<(String, String), Vec<(DepRow, Vec<String>)>> = BTreeMap::new();
    for (project, file, package) in &used {
        for f in lookup.findings(package, file) {
            if f.informational { continue; }
            let fixed: Vec<String> = f.fixed.iter().filter(|v| safe(v)).cloned().collect();
            let fix = first_fix(&package.version, &fixed).unwrap_or_default();
            let group = merged.entry((project.clone(), package.name.clone())).or_default();
            let at = match group.iter().position(|(row, _)| row.aliases.iter().any(|a| f.aliases.contains(a))) {
                Some(i) => i,
                None => {
                    group.push((DepRow {
                        project: project.clone(), package: package.name.clone(), ecosystem: package.ecosystem.clone(),
                        severity: f.severity.clone(), title: f.title.chars().take(300).collect(), ..DepRow::default()
                    }, Vec::new()));
                    group.len() - 1
                }
            };
            let (row, versions) = &mut group[at];
            if rank(&f.severity) > rank(&row.severity) || row.severity == "unknown" && f.severity != "unknown" { row.severity = f.severity.clone(); }
            if !versions.contains(&package.version) { versions.push(package.version.clone()); }
            if !row.manifests.contains(file) { row.manifests.push(file.clone()); }
            // The release that fixes every installed version of it.
            if row.fixed.is_empty() || !fix.is_empty() && compare(&fix, &row.fixed).is_gt() { row.fixed = fix; }
            for alias in f.aliases { if !row.aliases.contains(&alias) { row.aliases.push(alias); } }
        }
    }
    report.findings = merged.into_values().flatten().filter_map(|(mut row, mut versions)| {
        versions.sort_by(|a, b| compare(a, b));
        row.version = versions.join(", ");
        row.aliases.sort();
        row.advisory = display_id(row.aliases.first()?, &row.aliases);
        identifier(&row.advisory).then_some(row)
    }).collect();
    report.findings.sort_by(|a, b| (&a.project, &a.package, &a.advisory).cmp(&(&b.project, &b.package, &b.advisory)));
    report.findings.dedup_by(|a, b| (&a.project, &a.package, &a.advisory) == (&b.project, &b.package, &b.advisory));
    Ok(report)
}

/// A Go pseudo-version ("0.58.1-0.20261009181718-2f1f834330b2", a commit before 0.58.1) read as a release line.
fn release(version: &str) -> String {
    match version.split_once("-0.") {
        Some((base, commit)) if commit.split('-').next().is_some_and(|t| t.len() == 14 && t.bytes().all(|b| b.is_ascii_digit())) => format!("{base} pre-release"),
        _ => version.to_string(),
    }
}

/// Markdown characters escaped so names come through as typed.
fn plain(s: &str) -> String {
    s.chars().flat_map(|c| if "_*~`|>\\".contains(c) { vec!['\\', c] } else { vec![c] }).collect()
}

/// One message for a scan's new findings: a heading, then one line per project, most severe first.
pub fn message(rows: &[DepRow]) -> String {
    let mut by_project: BTreeMap<&str, Vec<&DepRow>> = BTreeMap::new();
    for r in rows { by_project.entry(&r.project).or_default().push(r); }
    let mut projects: Vec<_> = by_project.into_iter().collect();
    let worst = |rows: &[&DepRow]| rows.iter().map(|r| rank(&r.severity)).max().unwrap_or(0);
    projects.sort_by(|a, b| worst(&b.1).cmp(&worst(&a.1)).then(a.0.cmp(b.0)));
    let total = rows.len();
    let mut text = format!("NetGuard: {total} new vulnerable {} in {} {}",
        if total == 1 { "dependency" } else { "dependencies" }, projects.len(), if projects.len() == 1 { "project" } else { "projects" });
    for (shown, (project, rows)) in projects.iter().enumerate() {
        // One part per package, led by its worst advisory: "lodash 4.17.20 has CVE-1 (high) and 1 more, fixed in 4.17.21".
        let mut packages: BTreeMap<(&str, &str), Vec<&DepRow>> = BTreeMap::new();
        for r in rows { packages.entry((&r.package, &r.version)).or_default().push(r); }
        let mut packages: Vec<_> = packages.into_iter().collect();
        packages.sort_by(|a, b| worst(&b.1).cmp(&worst(&a.1)).then(a.0.cmp(&b.0)));
        let mut parts: Vec<String> = packages.iter().take(PACKAGES_PER_LINE).map(|((name, version), advisories)| {
            let mut advisories = advisories.clone();
            advisories.sort_by(|a, b| rank(&b.severity).cmp(&rank(&a.severity)).then(a.advisory.cmp(&b.advisory)));
            let first = advisories[0];
            let more = if advisories.len() > 1 { format!(" and {} more", advisories.len() - 1) } else { String::new() };
            let ids = format!("{} ({}){more}", first.advisory, if first.severity == "unknown" { "unrated" } else { &first.severity });
            let fix = advisories.iter().map(|a| a.fixed.as_str()).filter(|f| !f.is_empty()).max_by(|a, b| compare(a, b));
            let fix = fix.map(release);
            let fix = match fix.as_deref() {
                Some(f) if advisories.iter().all(|a| !a.fixed.is_empty()) => format!("fixed in {f}"),
                Some(f) => format!("partly fixed in {f}"),
                None => "no fixed version yet".into(),
            };
            format!("{} {} has {ids}, {}", plain(name), plain(version), plain(&fix))
        }).collect();
        match packages.len().saturating_sub(PACKAGES_PER_LINE) {
            0 => {}
            1 => parts.push("and 1 more package".into()),
            n => parts.push(format!("and {n} more packages")),
        }
        let line = format!("\n{}: {}", plain(project), parts.join("; "));
        let rest = projects.len() - shown;
        let tail = format!("\nand {rest} more projects; see the NetGuard dashboard");
        if text.len() + line.len() + tail.len() > MAX_MESSAGE && shown > 0 {
            text.push_str(&tail);
            break;
        }
        text.push_str(&line.chars().take(MAX_MESSAGE - text.len().min(MAX_MESSAGE)).collect::<String>());
    }
    text
}

/// Leave a message in Nova's Discord outbox, in the format her bridge reads (waifu app/discord_outbox.py):
/// `msg-<milliseconds><counter>.json` holding {"text","kind","at"}, written as .tmp and renamed so the
/// bridge never reads half a file.
pub fn tell_owner(outbox: &Path, text: &str) -> Result<PathBuf, String> {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if !outbox.is_dir() { return Err("the outbox folder does not exist".into()); }
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let name = format!("msg-{ms}{:03}", SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 1000);
    let body = serde_json::json!({"text": text, "kind": "netguard", "at": ms as f64 / 1000.0}).to_string();
    let (tmp, file) = (outbox.join(format!("{name}.tmp")), outbox.join(format!("{name}.json")));
    std::fs::write(&tmp, body).map_err(|e| format!("could not write to the outbox: {e}"))?;
    std::fs::rename(&tmp, &file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not write to the outbox: {e}")
    })?;
    Ok(file)
}

/// One full pass: scan, record, and tell what is new. `trusted` says a project's findings were set to
/// "always allow" on the dashboard; `raise` files a dashboard alert. The database lock is never held
/// while files are read or OSV is asked.
pub fn run_once(cfg: &Cfg, cooldown: i64, db: &Mutex<Store>, transport: Transport, trusted: &dyn Fn(&str) -> bool, raise: &dyn Fn(Alert)) -> Result<Outcome, String> {
    let mut lookup = Lookup::default();
    lookup.transport = transport;
    lookup.details = db.lock().unwrap().osv_cache().unwrap_or_default();
    let result = scan(cfg, &mut lookup);
    // Advisory records fetched before a failure are still worth keeping.
    let fetched: Vec<_> = lookup.fetched.iter().filter_map(|id| lookup.details.get(id).map(|v| (id.clone(), v.clone()))).collect();
    let _ = db.lock().unwrap().osv_cache_put(&fetched, now());
    let report = result?;

    let t = now();
    let pending: Vec<DepRow> = {
        let db = db.lock().unwrap();
        db.dep_record(&report.findings, t).map_err(|e| format!("could not save findings: {e}"))?;
        db.set_meta("deps_scan", &t.to_string()).map_err(|e| e.to_string())?;
        db.dep_current(t).map_err(|e| e.to_string())?.into_iter()
            .filter(|r| !r.notified && rank(&r.severity) >= rank(&cfg.min_severity) && !trusted(&r.project)).collect()
    };
    if pending.is_empty() {
        return Ok(Outcome { report, message: None, status: "nothing new".into() });
    }
    let last = db.lock().unwrap().meta("deps_notified").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    if t - last < cooldown {
        return Ok(Outcome { report, message: None, status: format!("{} new held: the last message went out under {cooldown} s ago", pending.len()) });
    }
    let text = message(&pending);
    let status = if cfg.outbox.trim().is_empty() {
        "dashboard only (no outbox set)".to_string()
    } else {
        let file = tell_owner(&crate::keys::expand(cfg.outbox.trim()), &text)?;
        format!("sent as {}", file.file_name().unwrap_or_default().to_string_lossy())
    };
    {
        let db = db.lock().unwrap();
        db.dep_mark_notified(&pending).map_err(|e| e.to_string())?;
        db.set_meta("deps_notified", &t.to_string()).map_err(|e| e.to_string())?;
    }
    let mut by_project: BTreeMap<&str, Vec<&DepRow>> = BTreeMap::new();
    for r in &pending { by_project.entry(&r.project).or_default().push(r); }
    for (project, rows) in by_project {
        let worst = rows.iter().map(|r| rank(&r.severity)).max().unwrap_or(0);
        let line = message(&rows.iter().map(|r| (*r).clone()).collect::<Vec<_>>());
        raise(Alert {
            rule: RULE.into(),
            severity: if worst >= 3 { Severity::High } else if worst == 2 { Severity::Medium } else { Severity::Low },
            action: "flag".into(),
            subject: project.into(),
            exe: None,
            pid: 0,
            remote_ip: String::new(),
            remote_port: 0,
            message: line.split_once('\n').map_or(line.as_str(), |(_, rest)| rest).replace('\\', ""),
            dedupe: project.into(),
            owner: None,
            quiet_for: None,
        });
    }
    Ok(Outcome { report, message: Some(text), status })
}

pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let mut state = State::default();
        {
            let db = shared.db.lock().unwrap();
            let last = db.meta("deps_scan").and_then(|v| v.parse::<i64>().ok());
            state.completed = last.unwrap_or(0);
            state.findings = last.and_then(|t| db.dep_current(t).ok()).unwrap_or_default();
            state.notify.last_sent = db.meta("deps_notified").and_then(|v| v.parse().ok()).unwrap_or(0);
        }
        let (mut last_cfg, mut last_attempt): (Option<Cfg>, i64) = (None, 0);
        loop {
            let (cfg, cooldown) = { let c = shared.cfg.read().unwrap(); (c.deps.clone(), c.settings.alert_cooldown_secs) };
            state.enabled = cfg.enabled;
            state.interval_hours = cfg.interval_hours;
            state.min_severity = cfg.min_severity.clone();
            state.notify.configured = !cfg.outbox.trim().is_empty();
            let asked = shared.deps_refresh.swap(false, std::sync::atomic::Ordering::Relaxed);
            let changed = last_cfg.as_ref() != Some(&cfg);
            let due = asked || changed || now() - last_attempt >= cfg.interval_hours.max(1) as i64 * 3600;
            if cfg.enabled && due {
                last_cfg = Some(cfg.clone());
                last_attempt = now();
                state.running = true;
                state.started = now();
                *shared.deps.write().unwrap() = state.clone();
                let trusted = |project: &str| shared.trusted.read().unwrap().contains_key(&trust_key(RULE, project));
                let raise = |a: Alert| shared.raise(a);
                match run_once(&cfg, cooldown, &shared.db, osv, &trusted, &raise) {
                    Ok(outcome) => {
                        let r = outcome.report;
                        (state.projects, state.files, state.packages) = (r.projects, r.files, r.packages);
                        state.notes = r.notes.into_iter().take(50).collect();
                        state.completed = now();
                        state.error = None;
                        if outcome.message.is_some() { state.notify.last_sent = now(); }
                        state.notify.last_status = outcome.status;
                        let db = shared.db.lock().unwrap();
                        if let Some(t) = db.meta("deps_scan").and_then(|v| v.parse::<i64>().ok()) { state.findings = db.dep_current(t).unwrap_or_default(); }
                        println!("[deps] {} projects, {} dependency files, {} packages, {} findings; {}", state.projects, state.files, state.packages, state.findings.len(), state.notify.last_status);
                    }
                    // Previous findings stay on show; nothing is told from a failed scan.
                    Err(e) => {
                        println!("[deps] scan failed: {e}");
                        state.error = Some(e);
                    }
                }
                state.running = false;
            } else if !cfg.enabled {
                last_cfg = None;
            }
            *shared.deps.write().unwrap() = state.clone();
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

/// `netguard deps`: one pass from a terminal, with the same database and outbox as the running copy.
pub fn check_once(cfg: &crate::config::Config) -> Result<(), String> {
    if cfg.deps.paths.is_empty() { return Err("set [deps].paths in the config first".into()); }
    let db = Mutex::new(Store::open(&cfg.settings.database).map_err(|e| format!("cannot open database {}: {e}", cfg.settings.database))?);
    let trusted: HashMap<String, Option<String>> = db.lock().unwrap().trusted_keys().unwrap_or_default().into_iter().collect();
    let raise = |a: Alert| {
        let _ = db.lock().unwrap().insert_alert(&crate::store::NewAlert {
            ts: now(), rule: &a.rule, severity: a.severity.as_str(), action: &a.action, process: &a.subject, exe: None,
            pid: 0, remote_ip: "", remote_port: 0, message: &a.message, owner: None, dedupe: &format!("{}|{}", a.rule, a.dedupe),
        });
    };
    let outcome = run_once(&cfg.deps, cfg.settings.alert_cooldown_secs, &db, osv, &|p| trusted.contains_key(&trust_key(RULE, p)), &raise)?;
    let r = &outcome.report;
    println!("{} projects, {} dependency files, {} distinct package versions, {} findings", r.projects, r.files, r.packages, r.findings.len());
    for f in &r.findings {
        println!("  {:<8} {}: {} {} {}{}", f.severity, f.project, f.package, f.version, f.advisory,
            if f.fixed.is_empty() { String::new() } else { format!(" (fixed in {})", f.fixed) });
    }
    for note in &r.notes { println!("  note: {note}"); }
    println!("notification: {}", outcome.status);
    if let Some(text) = outcome.message { println!("--- message ---\n{text}"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// Canned OSV: lodash 4.17.20 has one advisory (rated high), everything else is clean.
    fn fake_osv(path: &str, input: Option<Value>) -> Result<Value, String> {
        if path == "v1/querybatch" {
            let queries = input.unwrap()["queries"].as_array().unwrap().clone();
            let results: Vec<Value> = queries.iter().map(|q| {
                if q["package"]["name"] == "lodash" && q["version"] == "4.17.20" {
                    json!({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm", "modified": "2026-01-01T00:00:00Z"}, {"id": "OSV-2021-1", "modified": "2026-01-01T00:00:00Z"}]})
                } else if q["package"]["name"] == "time" && q["package"]["ecosystem"] == "crates.io" {
                    json!({"vulns": [{"id": "RUSTSEC-2020-0071", "modified": "2026-01-01T00:00:00Z"}]})
                } else { json!({}) }
            }).collect();
            return Ok(json!({"results": results}));
        }
        match path {
            "v1/vulns/GHSA-35jh-r3h4-6jhm" => Ok(json!({
                "id": "GHSA-35jh-r3h4-6jhm", "modified": "2026-01-01T00:00:00Z", "summary": "Command Injection in lodash",
                "aliases": ["CVE-2021-23337"], "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]})),
            // The same flaw under another database's id: merged with the one above, not told twice.
            "v1/vulns/OSV-2021-1" => Ok(json!({
                "id": "OSV-2021-1", "modified": "2026-01-01T00:00:00Z", "aliases": ["GHSA-35jh-r3h4-6jhm"],
                "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]})),
            // An informational notice is not a vulnerability and must not be told.
            "v1/vulns/RUSTSEC-2020-0071" => Ok(json!({
                "id": "RUSTSEC-2020-0071", "modified": "2026-01-01T00:00:00Z", "summary": "unmaintained",
                "affected": [{"package": {"ecosystem": "crates.io", "name": "time"}, "database_specific": {"informational": "unmaintained"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]})),
            _ => Err(format!("unexpected request {path}")),
        }
    }

    fn sample(dir: &Path) {
        let crm = dir.join("crm.spherein.space");
        std::fs::create_dir_all(crm.join("web")).unwrap();
        std::fs::write(crm.join("web").join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{
            "":{"name":"crm"},
            "node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
            "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#).unwrap();
        // The manifest beside a lockfile is not read twice.
        std::fs::write(crm.join("web").join("package.json"), r#"{"dependencies":{"lodash":"4.17.20"}}"#).unwrap();
        // Skipped folders: installed copies and archives.
        for skipped in ["node_modules/x", "old-archive"] {
            std::fs::create_dir_all(crm.join(skipped)).unwrap();
            std::fs::write(crm.join(skipped).join("package-lock.json"), r#"{"packages":{"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash"}}}"#).unwrap();
        }
        let tool = dir.join("tool");
        std::fs::create_dir_all(&tool).unwrap();
        std::fs::write(tool.join("Cargo.lock"), "[[package]]\nname = \"time\"\nversion = \"0.1.45\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n").unwrap();
        std::fs::write(tool.join("requirements.txt"), "requests==2.31.0\nflask>=2\n").unwrap();
        std::fs::write(tool.join("go.mod"), "module example.com/tool\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/text v0.3.7\n\texample.com/local v1.0.0 // indirect\n)\n\nreplace example.com/local => ../local\n").unwrap();
    }

    fn config(dir: &Path, outbox: &Path) -> Cfg {
        Cfg { enabled: true, paths: vec![dir.to_string_lossy().into()], outbox: outbox.to_string_lossy().into(), min_severity: "medium".into(), ..Cfg::default() }
    }

    #[test]
    fn a_scan_of_a_sample_lockfile_tells_each_new_finding_once() {
        let dir = std::env::temp_dir().join(format!("netguard-deps-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (projects, outbox) = (dir.join("projects"), dir.join("outbox"));
        std::fs::create_dir_all(&outbox).unwrap();
        sample(&projects);
        let cfg = config(&projects, &outbox);

        let found = super::projects(&cfg);
        assert_eq!(found.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["crm", "tool"]);
        let files: Vec<_> = dependency_files(&found[0].root, &cfg.skip).into_iter().map(|(p, k)| (p.to_string_lossy().replace('\\', "/"), k)).collect();
        assert_eq!(files, [("web/package-lock.json".to_string(), "npm")], "skipped folders and the manifest beside the lockfile are not read");

        let db = Mutex::new(Store::open(dir.join("test.db").to_str().unwrap()).unwrap());
        let alerts = Mutex::new(Vec::new());
        let raise = |a: Alert| alerts.lock().unwrap().push((a.subject, a.message));
        let first = run_once(&cfg, 600, &db, fake_osv, &|_| false, &raise).unwrap();
        assert_eq!(first.report.projects, 2);
        assert_eq!(first.report.files, 4, "package-lock, Cargo.lock, requirements.txt, go.mod");
        assert_eq!(first.report.findings.len(), 1, "the informational notice is left out and the alias merged");
        let f = &first.report.findings[0];
        assert_eq!((f.project.as_str(), f.package.as_str(), f.version.as_str(), f.advisory.as_str(), f.severity.as_str(), f.fixed.as_str()),
            ("crm", "lodash", "4.17.20", "CVE-2021-23337", "high", "4.17.21"));
        let text = first.message.unwrap();
        assert_eq!(text, "NetGuard: 1 new vulnerable dependency in 1 project\ncrm: lodash 4.17.20 has CVE-2021-23337 (high), fixed in 4.17.21");

        let queued: Vec<_> = std::fs::read_dir(&outbox).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(queued.len(), 1);
        let name = queued[0].file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("msg-") && name.ends_with(".json"));
        let body: Value = serde_json::from_slice(&std::fs::read(&queued[0]).unwrap()).unwrap();
        assert_eq!(body["text"], text.as_str());
        assert_eq!(body["kind"], "netguard");
        assert!(!body["text"].as_str().unwrap().contains(&*dir.to_string_lossy()), "no paths in the message");
        assert_eq!(alerts.lock().unwrap().as_slice(), [("crm".to_string(), "crm: lodash 4.17.20 has CVE-2021-23337 (high), fixed in 4.17.21".to_string())]);

        // The same findings again, even after the cooldown: nothing is told twice.
        db.lock().unwrap().set_meta("deps_notified", "0").unwrap();
        let second = run_once(&cfg, 600, &db, fake_osv, &|_| false, &raise).unwrap();
        assert!(second.message.is_none());
        assert_eq!(std::fs::read_dir(&outbox).unwrap().count(), 1);
        assert_eq!(alerts.lock().unwrap().len(), 1);
        // Cached advisory records are used instead of being fetched again.
        assert!(db.lock().unwrap().osv_cache().unwrap().contains_key("GHSA-35jh-r3h4-6jhm"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_finding_inside_the_cooldown_waits_for_the_next_scan() {
        let dir = std::env::temp_dir().join(format!("netguard-deps-cooldown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (projects, outbox) = (dir.join("projects"), dir.join("outbox"));
        std::fs::create_dir_all(&outbox).unwrap();
        sample(&projects);
        let db = Mutex::new(Store::open(dir.join("test.db").to_str().unwrap()).unwrap());
        db.lock().unwrap().set_meta("deps_notified", &now().to_string()).unwrap();
        let held = run_once(&config(&projects, &outbox), 600, &db, fake_osv, &|_| false, &|_| {}).unwrap();
        assert!(held.message.is_none() && held.status.contains("held"));
        db.lock().unwrap().set_meta("deps_notified", "0").unwrap();
        let sent = run_once(&config(&projects, &outbox), 600, &db, fake_osv, &|_| false, &|_| {}).unwrap();
        assert!(sent.message.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_projects_and_low_findings_are_not_told() {
        let dir = std::env::temp_dir().join(format!("netguard-deps-quiet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (projects, outbox) = (dir.join("projects"), dir.join("outbox"));
        std::fs::create_dir_all(&outbox).unwrap();
        sample(&projects);
        let db = Mutex::new(Store::open(dir.join("test.db").to_str().unwrap()).unwrap());
        let trusted = run_once(&config(&projects, &outbox), 0, &db, fake_osv, &|p| p == "crm", &|_| {}).unwrap();
        assert!(trusted.message.is_none());
        let mut strict = config(&projects, &outbox);
        strict.min_severity = "critical".into();
        assert!(run_once(&strict, 0, &db, fake_osv, &|_| false, &|_| {}).unwrap().message.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages_group_by_project_and_fit_one_post() {
        let row = |project: &str, package: &str, advisory: &str, severity: &str, fixed: &str| DepRow {
            project: project.into(), package: package.into(), version: "1.0.0".into(), advisory: advisory.into(),
            severity: severity.into(), fixed: fixed.into(), ..DepRow::default()
        };
        let text = message(&[row("crm", "lodash", "CVE-2", "medium", "1.2.0"), row("crm", "lodash", "CVE-1", "critical", "1.1.0"),
            row("west", "typing_extensions", "GHSA-x", "unknown", ""), row("crm", "minimist", "CVE-3", "low", "1.0.1")]);
        assert_eq!(text, "NetGuard: 4 new vulnerable dependencies in 2 projects\n\
            crm: lodash 1.0.0 has CVE-1 (critical) and 1 more, fixed in 1.2.0; minimist 1.0.0 has CVE-3 (low), fixed in 1.0.1\n\
            west: typing\\_extensions 1.0.0 has GHSA-x (unrated), no fixed version yet");
        let many: Vec<_> = (0..400).map(|i| row(&format!("project{i}"), "package-with-a-long-name", &format!("CVE-2026-{i:05}"), "high", "2.0.0")).collect();
        let text = message(&many);
        assert!(text.len() <= 2000 && text.ends_with("see the NetGuard dashboard"));
    }

    #[test]
    fn versions_compare_by_number_and_the_first_fix_is_chosen() {
        assert!(compare("4.17.21", "4.17.3").is_gt());
        assert_eq!(first_fix("1.5.0", &["1.2.0".into(), "2.0.1".into(), "1.6.2".into()]).as_deref(), Some("1.6.2"));
        assert_eq!(first_fix("3.0.0", &["1.2.0".into()]), None);
        assert!(skipped("Old-Archive", &Cfg::default().skip) && skipped("node_modules.before-audit", &Cfg::default().skip) && !skipped("src", &Cfg::default().skip));
        assert_eq!(short_name("crm.spherein.space"), "crm");
        assert_eq!(short_name("music-spherein-space"), "music");
        assert_eq!(release("0.58.1-0.20261009181718-2f1f834330b2"), "0.58.1 pre-release");
        assert_eq!(release("1.0.0-beta.1"), "1.0.0-beta.1");
    }

    /// Live check against the real OSV API with the sample lockfile (network; run by hand).
    #[test]
    #[ignore]
    fn live_osv_finds_the_sample_lodash_advisory() {
        let dir = std::env::temp_dir().join(format!("netguard-deps-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        sample(&dir.join("projects"));
        let mut lookup = Lookup::default();
        let report = scan(&Cfg { paths: vec![dir.join("projects").to_string_lossy().into()], ..Cfg::default() }, &mut lookup).unwrap();
        for f in &report.findings { println!("{} {} {} {} {} fixed {}", f.project, f.package, f.version, f.advisory, f.severity, f.fixed); }
        assert!(report.findings.iter().any(|f| f.package == "lodash" && f.advisory == "CVE-2021-23337" && f.fixed == "4.17.21"));
        assert!(report.findings.iter().any(|f| f.ecosystem == "Go" && f.package == "golang.org/x/text"), "Go versions are matched without their v");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
