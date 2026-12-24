//! Friendly names for what the connection table only gives as numbers: the Windows service
//! running inside each svchost.exe, and the DNS name a remote address was looked up as.
//! Both come from Windows itself; nothing is sent to the network to get them.

use crate::{Shared, now, win};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Addresses with a name held in memory. The database keeps the most recent 20,000.
const MOST_HOSTS: usize = 40_000;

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

/// Per-user services carry a session suffix ("Clipboard User Service_134186c") that means nothing to a reader.
fn tidy_service(name: &str) -> &str {
    match name.rsplit_once('_') {
        Some((base, suffix)) if suffix.len() >= 4 && suffix.chars().all(|c| c.is_ascii_hexdigit()) => base,
        _ => name,
    }
}

/// One short label per process: the first two services it hosts, and how many more.
fn label(services: Vec<(u32, String)>) -> HashMap<u32, String> {
    win::by_process(services)
        .into_iter()
        .map(|(pid, names)| {
            let mut names: Vec<&str> = names.iter().map(|n| tidy_service(n)).collect();
            names.sort_unstable();
            let extra = names.len().saturating_sub(2);
            let mut text = names[..names.len().min(2)].join(", ");
            if extra > 0 {
                text.push_str(&format!(" +{extra}"));
            }
            (pid, text)
        })
        .collect()
}

impl Shared {
    /// Remember which name each address was looked up as. Only changes are written.
    pub fn learn_names(&self, found: impl IntoIterator<Item = (IpAddr, String)>) {
        let mut fresh = Vec::new();
        {
            let mut names = self.names.write().unwrap();
            for (ip, name) in found {
                let name = name.trim_end_matches('.').to_lowercase();
                // An address "looked up" as itself is not a name.
                if name.is_empty() || name.parse::<IpAddr>().is_ok() || ip.is_unspecified() {
                    continue;
                }
                // Written the same way connections are.
                let ip = ip.to_canonical().to_string();
                if names.hosts.get(&ip) != Some(&name) {
                    names.hosts.insert(ip.clone(), name.clone());
                    fresh.push((ip, name));
                }
            }
        }
        if fresh.is_empty() {
            return;
        }
        let t = now();
        let kept = {
            let db = self.db.lock().unwrap();
            let _ = db.save_hosts(&fresh, t);
            (self.names.read().unwrap().hosts.len() > MOST_HOSTS).then(|| db.load_hosts().unwrap_or_default())
        };
        if let Some(kept) = kept {
            self.names.write().unwrap().hosts = kept.into_iter().collect();
        }
    }
}

pub fn start(shared: Arc<Shared>) {
    if let Ok(rows) = shared.db.lock().unwrap().load_hosts() {
        shared.names.write().unwrap().hosts.extend(rows);
    }
    std::thread::spawn(move || {
        loop {
            if let Ok(services) = win::services() {
                shared.names.write().unwrap().services = label(services);
            }
            shared.learn_names(win::dns_cache());
            std::thread::sleep(Duration::from_secs(20));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_labelled_per_process() {
        let list = [(2904, "DNS Client"), (3808, "Connected Devices Platform User Service_134186c"), (900, "B"), (900, "A"), (900, "C")];
        let services = label(list.map(|(pid, name)| (pid, name.to_string())).to_vec());
        assert_eq!(services[&2904], "DNS Client");
        assert_eq!(services[&3808], "Connected Devices Platform User Service");
        assert_eq!(services[&900], "A, B +1");
    }

    #[test]
    fn names_are_tidied_and_only_changes_are_kept() {
        let shared = Shared::for_test();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        shared.learn_names([
            (ip("140.82.112.3"), "GitHub.com.".to_string()),
            (ip("2606:4700:0000::1111"), "one.one.one.one".to_string()),
            (ip("::ffff:1.2.3.4"), "mapped.example".to_string()),
            (ip("10.0.0.1"), "10.0.0.1".to_string()),
        ]);
        let hosts = shared.names.read().unwrap().hosts.clone();
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts["140.82.112.3"], "github.com");
        assert_eq!(hosts["2606:4700::1111"], "one.one.one.one");
        assert_eq!(hosts["1.2.3.4"], "mapped.example");
        assert_eq!(shared.db.lock().unwrap().load_hosts().unwrap().len(), 3);
    }
}
