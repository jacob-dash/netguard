//! Threat-intelligence address lists: any connection touching a listed address is a high-severity alert.

use crate::rules::{self, Cidr, Scope};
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
}

impl Intel {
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

fn load(cfg: &config::Intel) -> Intel {
    let mut intel = Intel { updated: now(), ..Intel::default() };
    let mut errors = Vec::new();
    for (name, is_url) in cfg.urls.iter().map(|u| (u, true)).chain(cfg.files.iter().map(|f| (f, false))) {
        let text = if is_url { fetch(name) } else { std::fs::read_to_string(name).map_err(|e| format!("cannot read {name}: {e}")) };
        match text {
            Ok(t) => {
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

pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let mut last_cfg: Option<config::Intel> = None;
        let mut last_load = 0i64;
        loop {
            let cfg = shared.cfg.read().unwrap().intel.clone();
            let due = now() - last_load >= cfg.refresh_hours.max(1) as i64 * 3600;
            if due || last_cfg.as_ref() != Some(&cfg) {
                let mut fresh = load(&cfg);
                if let Some(e) = &fresh.error {
                    eprintln!("threat feed: {e}");
                }
                let mut current = shared.intel.write().unwrap();
                // A failed refresh keeps the addresses we already had rather than going blind.
                if fresh.count == 0 && fresh.error.is_some() && current.count > 0 {
                    current.error = fresh.error.take();
                } else {
                    println!("threat feed: {} known-malicious addresses loaded", fresh.count);
                    *current = fresh;
                }
                drop(current);
                last_cfg = Some(cfg);
                last_load = now();
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
}
