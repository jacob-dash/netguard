//! Friendly names for what the connection table only gives as numbers: the Windows service
//! running inside each svchost.exe, and the DNS name a remote address was looked up as.
//! Both come from Windows itself; nothing is sent to the network to get them.

use crate::{Shared, block, now};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
pub struct Names {
    /// Process id -> display names of the services it hosts.
    pub services: HashMap<u32, String>,
    /// Remote address -> the name this PC most recently resolved to it.
    pub hosts: HashMap<String, String>,
}

impl Names {
    /// The service behind a process, for the one program whose own name says nothing.
    pub fn service(&self, process: &str, pid: u32) -> Option<&str> {
        process.eq_ignore_ascii_case("svchost.exe").then(|| self.services.get(&pid)).flatten().map(String::as_str)
    }
}

const SCRIPT: &str = r#"Get-CimInstance Win32_Service -Filter 'ProcessId > 0' | ForEach-Object { "S`t$($_.ProcessId)`t$($_.DisplayName)" }
Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | ForEach-Object { "D`t$($_.Data)`t$($_.Entry)" }"#;

/// Per-user services carry a session suffix ("Clipboard User Service_134186c") that means nothing to a reader.
fn tidy_service(name: &str) -> &str {
    match name.rsplit_once('_') {
        Some((base, suffix)) if suffix.len() >= 4 && suffix.chars().all(|c| c.is_ascii_hexdigit()) => base,
        _ => name,
    }
}

fn parse(out: &str) -> (HashMap<u32, String>, Vec<(String, String)>) {
    let mut by_pid: HashMap<u32, Vec<&str>> = HashMap::new();
    let mut hosts = Vec::new();
    for line in out.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(kind), Some(a), Some(b)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let b = b.trim();
        match kind {
            "S" => {
                if let (Ok(pid), false) = (a.trim().parse::<u32>(), b.is_empty()) {
                    by_pid.entry(pid).or_default().push(tidy_service(b));
                }
            }
            "D" => {
                let name = b.trim_end_matches('.').to_lowercase();
                // Normalise the address the same way connections are written; skip names that are just addresses.
                if let (Ok(ip), false) = (a.trim().parse::<IpAddr>(), name.is_empty() || name.parse::<IpAddr>().is_ok()) {
                    hosts.push((ip.to_canonical().to_string(), name));
                }
            }
            _ => {}
        }
    }
    let services = by_pid
        .into_iter()
        .map(|(pid, mut names)| {
            names.sort_unstable();
            let extra = names.len().saturating_sub(2);
            let mut text = names[..names.len().min(2)].join(", ");
            if extra > 0 {
                text.push_str(&format!(" +{extra}"));
            }
            (pid, text)
        })
        .collect();
    (services, hosts)
}

pub fn start(shared: Arc<Shared>) {
    if let Ok(rows) = shared.db.lock().unwrap().load_hosts() {
        shared.names.write().unwrap().hosts.extend(rows);
    }
    std::thread::spawn(move || {
        loop {
            if let Ok(out) = block::powershell(SCRIPT, &[]) {
                let (services, hosts) = parse(&out);
                let t = now();
                let mut fresh = Vec::new();
                {
                    let mut names = shared.names.write().unwrap();
                    names.services = services;
                    for (ip, name) in hosts {
                        if names.hosts.get(&ip) != Some(&name) {
                            names.hosts.insert(ip.clone(), name.clone());
                            fresh.push((ip, name));
                        }
                    }
                }
                if !fresh.is_empty() {
                    let db = shared.db.lock().unwrap();
                    for (ip, name) in fresh {
                        let _ = db.save_host(&ip, &name, t);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(20));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn parses_services_and_hosts() {
        let out = "S\t2904\tDNS Client\nS\t3808\tConnected Devices Platform User Service_134186c\nS\t900\tB\nS\t900\tA\nS\t900\tC\n\
                   D\t140.82.112.3\tGitHub.com.\nD\t2606:4700:0000::1111\tone.one.one.one\nD\t10.0.0.1\t10.0.0.1\nnoise";
        let (services, hosts) = parse(out);
        assert_eq!(services[&2904], "DNS Client");
        assert_eq!(services[&3808], "Connected Devices Platform User Service");
        assert_eq!(services[&900], "A, B +1");
        assert_eq!(hosts, vec![("140.82.112.3".to_string(), "github.com".to_string()), ("2606:4700::1111".to_string(), "one.one.one.one".to_string())]);
    }
}
