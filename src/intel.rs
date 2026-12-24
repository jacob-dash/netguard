//! Threat-intelligence address lists: any connection touching a listed address is a high-severity alert.

use crate::alerts::Alert;
use crate::rules::{self, Cidr, Scope, Severity};
use crate::store::Store;
use crate::{Shared, config, now};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
pub struct Intel {
    hosts: HashMap<IpAddr, usize>,
    nets: Vec<(Cidr, usize)>,
    pub sources: Vec<String>,
    pub count: usize,
    pub updated: i64,
    pub error: Option<String>,
    /// Counts loads, so whoever checked something against the list knows when to check again.
    pub generation: u64,
}

impl Intel {
    #[cfg(test)]
    pub fn from_text(name: &str, text: &str) -> Intel {
        let mut intel = Intel { sources: vec![name.to_string()], generation: 1, ..Intel::default() };
        parse(text, 0, &mut intel);
        intel
    }

    /// The list that names this address, if any.
    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        let i = self.hosts.get(&ip).copied().or_else(|| self.nets.iter().find(|(n, _)| n.contains(ip)).map(|(_, i)| *i))?;
        self.sources.get(i).map(String::as_str)
    }
}

fn fetch(url: &str) -> Result<String, String> {
    let out = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "30", "--proto", "=https,http", "--", url])
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("download failed for {url}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn parse(text: &str, source: usize, into: &mut Intel) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';', '/']) {
            continue;
        }
        let mut token = line.split([' ', '\t', ',', ';']).next().unwrap_or("");
        // "1.2.3.4:443" style entries: keep the address.
        if token.matches(':').count() == 1 {
            token = token.split(':').next().unwrap_or(token);
        }
        let Ok(net) = Cidr::parse(token) else { continue };
        match net.single() {
            // A feed must never be able to flag the local network.
            Some(ip) if rules::classify(ip) == Scope::Public => {
                into.hosts.insert(ip, source);
            }
            Some(_) => continue,
            None => into.nets.push((net, source)),
        }
        into.count += 1;
    }
}

/// The alert for a contact with a listed address. `age` is how long ago the contact began when it was only
/// recognised afterwards, because the list arrived or changed later.
#[allow(clippy::too_many_arguments)]
pub fn c2_alert(source: &str, outbound: bool, process: String, exe: Option<String>, pid: u32, ip: String, port: u16, age: Option<i64>) -> Alert {
    let dir = if outbound { "Connected to" } else { "Accepted a connection from" };
    let late = match age {
        Some(s) if s >= 7200 => format!(". This began {} hours before the address was on the list netguard had", s / 3600),
        Some(s) if s >= 60 => format!(". This began {} minutes before the address was on the list netguard had", s / 60),
        _ => String::new(),
    };
    Alert {
        rule: "known-c2".into(),
        severity: Severity::High,
        action: "flagged".into(),
        message: format!("{dir} an address on a malware command-and-control blocklist ({source}){late}"),
        dedupe: format!("{}|{ip}|{port}", exe.as_deref().unwrap_or(&process)),
        subject: process,
        exe,
        pid,
        remote_ip: ip,
        remote_port: port,
        owner: None,
        quiet_for: None,
    }
}

/// Contacts since a moment with addresses that are listed now, and that nobody was told about.
fn missed(intel: &Intel, db: &Store, since: i64, t: i64) -> rusqlite::Result<Vec<Alert>> {
    let mut out = Vec::new();
    for c in db.contacts_since(since)? {
        let Some(source) = c.remote_ip.parse().ok().and_then(|ip| intel.lookup(ip)) else { continue };
        if !db.told_c2(&c)? {
            out.push(c2_alert(source, c.outbound, c.process, c.exe, c.pid, c.remote_ip, c.remote_port, Some(t - c.last)));
        }
    }
    Ok(out)
}

/// Build the list. `text_of` gives the text of one source (its name, and whether it is a URL), and optionally why
/// that text is not the latest.
fn load(cfg: &config::Intel, text_of: impl Fn(&str, bool) -> Result<(String, Option<String>), String>) -> Intel {
    let mut intel = Intel { updated: now(), ..Intel::default() };
    let mut errors = Vec::new();
    for (name, is_url) in cfg.urls.iter().map(|u| (u, true)).chain(cfg.files.iter().map(|f| (f, false))) {
        match text_of(name, is_url) {
            Ok((t, old)) => {
                errors.extend(old);
                intel.sources.push(name.clone());
                parse(&t, intel.sources.len() - 1, &mut intel);
            }
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        intel.error = Some(errors.join("; "));
    }
    intel
}

fn read(name: &str) -> Result<(String, Option<String>), String> {
    std::fs::read_to_string(name).map(|t| (t, None)).map_err(|e| format!("cannot read {name}: {e}"))
}

/// The latest text of a source: downloaded and kept, or the kept copy when the download fails.
fn latest(shared: &Shared, name: &str, is_url: bool) -> Result<(String, Option<String>), String> {
    if !is_url {
        return read(name);
    }
    let key = format!("intel:{name}");
    match fetch(name) {
        Ok(text) => {
            let _ = shared.db.lock().unwrap().set_meta(&key, &text);
            Ok((text, None))
        }
        Err(e) => match shared.db.lock().unwrap().meta(&key) {
            Some(text) => Ok((text, Some(format!("{e} (using the copy from the last download)")))),
            None => Err(e),
        },
    }
}

pub fn start(shared: Arc<Shared>) {
    // Yesterday's list now is better than today's in a minute: the first connections are made before a download ends.
    let cfg = shared.cfg.read().unwrap().intel.clone();
    let mut kept = load(&cfg, |name, is_url| {
        if !is_url {
            return read(name);
        }
        shared.db.lock().unwrap().meta(&format!("intel:{name}")).map(|t| (t, None)).ok_or_else(|| "not downloaded yet".into())
    });
    if kept.count > 0 {
        (kept.generation, kept.error) = (1, None);
        *shared.intel.write().unwrap() = kept;
    }
    std::thread::spawn(move || {
        let mut last_cfg: Option<config::Intel> = None;
        let mut last_load = 0i64;
        loop {
            let cfg = shared.cfg.read().unwrap().intel.clone();
            let due = now() - last_load >= cfg.refresh_hours.max(1) as i64 * 3600;
            if due || last_cfg.as_ref() != Some(&cfg) {
                let mut fresh = load(&cfg, |name, is_url| latest(&shared, name, is_url));
                if let Some(e) = &fresh.error {
                    eprintln!("threat feed: {e}");
                }
                let mut current = shared.intel.write().unwrap();
                // A failed refresh keeps the addresses we already had rather than going blind.
                if fresh.count == 0 && fresh.error.is_some() && current.count > 0 {
                    current.error = fresh.error.take();
                } else {
                    println!("threat feed: {} known-malicious addresses loaded", fresh.count);
                    fresh.generation = current.generation + 1;
                    *current = fresh;
                }
                drop(current);
                last_cfg = Some(cfg);
                last_load = now();
                look_back(&shared);
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
}

/// Check the connections of the last two days against the list as it is now. Open ones are the monitor's job, but a
/// contact that was over before the list arrived is only found here.
fn look_back(shared: &Shared) {
    if shared.intel.read().unwrap().count == 0 {
        return;
    }
    let (database, t) = (shared.cfg.read().unwrap().settings.database.clone(), now());
    let found = Store::open_reader(&database).and_then(|db| missed(&shared.intel.read().unwrap(), &db, t - 2 * 86_400, t));
    match found {
        Ok(alerts) => alerts.into_iter().for_each(|a| shared.raise(a)),
        Err(e) => eprintln!("threat feed: cannot check earlier connections: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::NewConn;

    #[test]
    fn a_contact_that_ended_before_the_list_arrived_is_told_once() {
        let shared = Shared::for_test();
        for (started, ip) in [(1_000, "93.184.216.34"), (2_000, "93.184.216.34"), (2_000, "93.184.216.35")] {
            let db = shared.db.lock().unwrap();
            let id = db
                .insert_conn(&NewConn { started, pid: 9, process: "evil.exe", exe: Some(r"C:\x\evil.exe"), direction: "out", scope: "public", local_port: 1, remote_ip: ip, remote_port: 443, flag: None, proto: "tcp" })
                .unwrap();
            db.close_conn(id, started + 1).unwrap();
        }
        let intel = Intel::from_text("test list", "93.184.216.34\n");
        let look = || missed(&intel, &shared.db.lock().unwrap(), 500, 20_000).unwrap();
        let found = look();
        assert_eq!(found.len(), 1);
        assert!(found[0].message.contains("5 hours before"), "{}", found[0].message);
        found.into_iter().for_each(|a| shared.raise(a));
        assert!(look().is_empty());
    }
}
