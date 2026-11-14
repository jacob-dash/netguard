use crate::alerts::Alert;
use crate::config::{self, Config};
use crate::rules::{self, Action, ConnInfo, Rule, Scope, Severity};
use crate::sigs::{self, SigReq};
use crate::store::NewConn;
use crate::{Shared, block, now};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState, get_sockets_info};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const LEARNING_SECS: i64 = 120;
const SAMPLE_SECS: i64 = 10;
/// First port of the range Windows hands out for temporary sockets.
const EPHEMERAL: u16 = 49152;

#[derive(Clone, Serialize)]
pub struct ConnView {
    pub pid: u32,
    pub process: String,
    pub exe: Option<String>,
    pub direction: &'static str,
    pub scope: &'static str,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub started: i64,
    pub flag: Option<String>,
    pub severity: Option<Severity>,
}

type Key = (u32, u16, IpAddr, u16);

struct Active {
    db_id: i64,
    view: ConnView,
}

pub struct Monitor {
    shared: Arc<Shared>,
    cfg_path: PathBuf,
    cfg_mtime: Option<SystemTime>,
    cfg: Config,
    rules: Vec<Rule>,
    networks: Option<Networks>,
    sys: System,
    procs: HashMap<u32, (String, Option<String>)>,
    active: HashMap<Key, Active>,
    listeners: HashSet<(u32, u16)>,
    /// (program, address, port) -> recent connection start times, for beacon detection.
    contacts: HashMap<String, Vec<i64>>,
    learning_until: i64,
}

/// Mean interval if these start times look machine-timed: evenly spaced, 10 s to 1 h apart.
fn beacon_interval(times: &[i64]) -> Option<f64> {
    if times.len() < 6 {
        return None;
    }
    let gaps: Vec<f64> = times.windows(2).map(|w| (w[1] - w[0]) as f64).collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if !(10.0..=3600.0).contains(&mean) {
        return None;
    }
    let variance = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    (variance.sqrt() / mean <= 0.12).then_some(mean)
}

impl Monitor {
    pub fn new(shared: Arc<Shared>, cfg_path: PathBuf, cfg: Config, rules: Vec<Rule>) -> Result<Monitor, String> {
        let fresh = shared.db.lock().unwrap().seen_count().unwrap_or(0) == 0;
        let cfg_mtime = mtime(&cfg_path);
        let networks = Networks::new_with_refreshed_list().map_err(|e| format!("cannot read network adapters: {e}"))?;
        Ok(Monitor {
            shared,
            cfg_path,
            cfg_mtime,
            cfg,
            rules,
            networks: Some(networks),
            sys: System::new().map_err(|e| format!("cannot query processes: {e}"))?,
            procs: HashMap::new(),
            active: HashMap::new(),
            listeners: HashSet::new(),
            contacts: HashMap::new(),
            learning_until: if fresh { now() + LEARNING_SECS } else { 0 },
        })
    }

    pub fn run(mut self) -> ! {
        let mut nets = self.networks.take().expect("run is called once");
        let mut last_net = Instant::now();
        let mut first_sample = true;
        let (mut acc_rx, mut acc_tx, mut acc_slot) = (0u64, 0u64, now() / SAMPLE_SECS);
        let mut last_prune = 0i64;

        loop {
            self.reload_config();
            self.poll_connections();

            // System-wide throughput. Virtual switches would double-count traffic already seen on the physical adapter.
            nets.refresh(true);
            let secs = last_net.elapsed().as_secs_f64().max(0.001);
            last_net = Instant::now();
            let (mut rx, mut tx) = (0u64, 0u64);
            for (name, data) in nets.iter() {
                let n = name.to_string_lossy().to_lowercase();
                if n.contains("loopback") || n.contains("vethernet") || n.contains("virtual") {
                    continue;
                }
                rx += data.received();
                tx += data.transmitted();
            }
            if first_sample {
                first_sample = false;
                (rx, tx) = (0, 0);
            }
            let t = now();
            if t / SAMPLE_SECS != acc_slot {
                let _ = self.shared.db.lock().unwrap().add_throughput(acc_slot * SAMPLE_SECS, acc_rx, acc_tx);
                (acc_rx, acc_tx, acc_slot) = (0, 0, t / SAMPLE_SECS);
            }
            acc_rx += rx;
            acc_tx += tx;

            {
                let mut live = self.shared.live.lock().unwrap();
                live.rx_rate = rx as f64 / secs;
                live.tx_rate = tx as f64 / secs;
                live.conns = self.active.values().map(|a| a.view.clone()).collect();
                live.learning = t < self.learning_until;
            }

            if t - last_prune > 3600 {
                last_prune = t;
                let _ = self.shared.db.lock().unwrap().prune(t - self.cfg.settings.retention_days as i64 * 86400);
                let keep = self.cfg.settings.alert_cooldown_secs;
                self.shared.cooldown.lock().unwrap().retain(|_, (_, last)| t - *last <= keep);
                self.contacts.retain(|_, times| times.last().is_some_and(|l| t - *l <= 2 * 3600));
            }

            std::thread::sleep(Duration::from_millis(self.cfg.settings.poll_ms));
        }
    }

    fn reload_config(&mut self) {
        let m = mtime(&self.cfg_path);
        if m == self.cfg_mtime {
            return;
        }
        self.cfg_mtime = m;
        let result = config::load(&self.cfg_path).and_then(|c| rules::compile(&c.rules).map(|r| (c, r)));
        match result {
            Ok((cfg, rules)) => {
                println!("config reloaded: {} rules", rules.len());
                *self.shared.cfg.write().unwrap() = cfg.clone();
                let mut live = self.shared.live.lock().unwrap();
                live.rules = rules.clone();
                live.config_error = None;
                self.cfg = cfg;
                self.rules = rules;
            }
            Err(e) => {
                eprintln!("config error (keeping previous settings): {e}");
                self.shared.live.lock().unwrap().config_error = Some(e);
            }
        }
    }

    fn poll_connections(&mut self) {
        let sockets = match get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cannot read connection table: {e}");
                return;
            }
        };
        let t = now();

        // A connection whose local port has a listener was accepted, not initiated.
        let mut listening: HashSet<u16> = HashSet::new();
        let mut exposed: HashSet<(u32, u16)> = HashSet::new();
        for s in &sockets {
            if let ProtocolSocketInfo::Tcp(tcp) = &s.protocol_socket_info {
                if tcp.state == TcpState::Listen {
                    listening.insert(tcp.local_port);
                    if !tcp.local_addr.is_loopback() {
                        exposed.insert((s.associated_pids.first().copied().unwrap_or(0), tcp.local_port));
                    }
                }
            }
        }
        for &(pid, port) in &exposed {
            if self.listeners.insert((pid, port)) {
                self.on_new_listener(pid, port, t);
            }
        }
        self.listeners.retain(|l| exposed.contains(l));

        let mut seen: HashSet<Key> = HashSet::new();
        for s in &sockets {
            let ProtocolSocketInfo::Tcp(tcp) = &s.protocol_socket_info else { continue };
            if matches!(tcp.state, TcpState::Listen | TcpState::Closed | TcpState::TimeWait | TcpState::DeleteTcb | TcpState::Unknown) {
                continue;
            }
            let remote = tcp.remote_addr.to_canonical();
            if remote.is_loopback() || remote.is_unspecified() || tcp.remote_port == 0 {
                continue;
            }
            let pid = s.associated_pids.first().copied().unwrap_or(0);
            let key: Key = (pid, tcp.local_port, remote, tcp.remote_port);
            if !seen.insert(key) || self.active.contains_key(&key) {
                continue;
            }
            let outbound = !listening.contains(&tcp.local_port);
            self.on_new(key, outbound, t);
        }

        let gone: Vec<Key> = self.active.keys().filter(|k| !seen.contains(k)).copied().collect();
        if !gone.is_empty() {
            let db = self.shared.db.lock().unwrap();
            for k in gone {
                if let Some(a) = self.active.remove(&k) {
                    let _ = db.close_conn(a.db_id, t);
                }
            }
            drop(db);
            // Forget process identities with no live connection so a reused PID is looked up afresh.
            let live_pids: HashSet<u32> = self.active.keys().map(|k| k.0).collect();
            self.procs.retain(|pid, _| live_pids.contains(pid));
        }
    }

    fn on_new_listener(&mut self, pid: u32, port: u16, t: i64) {
        if !self.cfg.detect.new_listener || pid == 0 || pid == 4 {
            return;
        }
        let (process, exe) = self.process_of(pid);
        let program = exe.clone().unwrap_or_else(|| process.clone()).to_lowercase();
        // Temporary ports change on every launch; remember "this program listens on temporary ports" once.
        let slot = if port >= EPHEMERAL { "ephemeral".to_string() } else { port.to_string() };
        let first = self.shared.db.lock().unwrap().mark_seen(&format!("listen|{program}|{slot}"), t).unwrap_or(false);
        if first && t >= self.learning_until {
            self.shared.raise(Alert {
                rule: "new-listener".into(),
                severity: Severity::Low,
                action: "flagged".into(),
                subject: process,
                exe,
                pid,
                remote_ip: String::new(),
                remote_port: 0,
                message: format!("Started accepting connections from other machines on TCP port {port} for the first time"),
                dedupe: format!("{program}|{slot}"),
            });
        }
    }

    fn on_new(&mut self, key: Key, outbound: bool, t: i64) {
        let (pid, local_port, remote, remote_port) = key;
        let (process, exe) = self.process_of(pid);
        let scope = rules::classify(remote);
        let ip_text = remote.to_string();
        let program = exe.clone().unwrap_or_else(|| process.clone());
        let per_conn = format!("{program}|{ip_text}|{remote_port}");

        let alert = |rule: &str, severity, action: String, message: String, dedupe: &str| Alert {
            rule: rule.into(),
            severity,
            action,
            subject: process.clone(),
            exe: exe.clone(),
            pid,
            remote_ip: ip_text.clone(),
            remote_port,
            message,
            dedupe: dedupe.into(),
        };
        let mut hits: Vec<Alert> = Vec::new();

        // Known command-and-control address: either direction counts.
        if let Some(source) = self.shared.intel.read().unwrap().lookup(remote) {
            let dir = if outbound { "Connected to" } else { "Accepted a connection from" };
            hits.push(alert("known-c2", Severity::High, "flagged".into(), format!("{dir} an address on a malware command-and-control blocklist ({source})"), &per_conn));
        }

        if outbound {
            let info = ConnInfo { process: &process, exe: exe.as_deref(), remote_ip: remote, remote_port, scope };
            let matched: Vec<Rule> = self.rules.iter().filter(|r| r.matches(&info)).cloned().collect();
            for r in matched {
                let action = match r.action {
                    Action::Flag => "flagged".to_string(),
                    Action::Block => self.enforce(&r.name, &process, exe.as_deref(), &ip_text, t),
                };
                let message = if r.description.is_empty() { format!("Matched rule {}", r.name) } else { r.description.clone() };
                hits.push(alert(&r.name, r.severity, action, message, &per_conn));
            }
        }

        if outbound && scope == Scope::Public {
            if self.cfg.detect.new_process {
                let first = self.shared.db.lock().unwrap().mark_seen(&program.to_lowercase(), t).unwrap_or(false);
                if first && t >= self.learning_until {
                    hits.push(alert("new-process", Severity::Low, "flagged".into(), "First time this program has made an internet connection".into(), &program));
                }
            }

            if self.cfg.detect.unsigned {
                if let Some(exe) = &exe {
                    sigs::request(&self.shared, SigReq { exe: exe.clone(), process: process.clone(), pid, remote_ip: ip_text.clone(), remote_port, quiet: false });
                }
            }

            if self.cfg.detect.beaconing {
                let times = self.contacts.entry(per_conn.clone()).or_default();
                if times.last() != Some(&t) {
                    times.push(t);
                    if times.len() > 8 {
                        times.remove(0);
                    }
                }
                if let Some(every) = beacon_interval(times) {
                    // A validly signed program polling on a timer is usually telemetry or sync; anything else is worth a look.
                    let signed = exe.as_ref().and_then(|e| self.shared.sigs.lock().unwrap().get(&e.to_lowercase()).map(|s| s.trusted())).unwrap_or(false);
                    let severity = if signed { Severity::Low } else { Severity::Medium };
                    let pace = if every < 90.0 { format!("{every:.0} seconds") } else { format!("{:.1} minutes", every / 60.0) };
                    hits.push(alert(
                        "beaconing",
                        severity,
                        "flagged".into(),
                        format!("Reconnects to this address every {pace} like clockwork. Remote-access tools check in with their controller this way; so do some updaters and sync clients"),
                        &per_conn,
                    ));
                }
            }
        }

        let top = hits.iter().max_by_key(|h| h.severity);
        let view = ConnView {
            pid,
            process: process.clone(),
            exe: exe.clone(),
            direction: if outbound { "out" } else { "in" },
            scope: if scope == Scope::Public { "public" } else { "private" },
            local_port,
            remote_ip: ip_text.clone(),
            remote_port,
            started: t,
            flag: top.map(|h| h.rule.clone()),
            severity: top.map(|h| h.severity),
        };

        let db_id = self
            .shared
            .db
            .lock()
            .unwrap()
            .insert_conn(&NewConn {
                started: t,
                pid,
                process: &process,
                exe: exe.as_deref(),
                direction: view.direction,
                scope: view.scope,
                local_port,
                remote_ip: &ip_text,
                remote_port,
                flag: view.flag.as_deref(),
            })
            .unwrap_or(0);

        for h in hits {
            self.shared.raise(h);
        }
        self.active.insert(key, Active { db_id, view });
    }

    /// Apply a block rule. Returns the outcome text stored with the alert.
    fn enforce(&mut self, rule: &str, process: &str, exe: Option<&str>, ip: &str, t: i64) -> String {
        if !self.shared.elevated {
            return "block failed: netguard is not running as Administrator".into();
        }
        let name = block::rule_name(process, ip);
        if self.shared.db.lock().unwrap().has_block(&name).unwrap_or(false) {
            return "blocked".into();
        }
        match block::add(&name, &format!("rule '{rule}'"), exe, Some(ip)) {
            Ok(()) => {
                let _ = self.shared.db.lock().unwrap().add_block(&name, t, &format!("rule '{rule}'"), exe, Some(ip));
                "blocked".into()
            }
            Err(e) => format!("block failed: {e}"),
        }
    }

    fn process_of(&mut self, pid: u32) -> (String, Option<String>) {
        if pid == 0 || pid == 4 {
            return ("System".into(), None);
        }
        if let Some(p) = self.procs.get(&pid) {
            return p.clone();
        }
        let spid = Pid::from_u32(pid);
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[spid]),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let found = match self.sys.process(spid) {
            Some(p) => (p.name().to_string_lossy().into_owned(), p.exe().map(|e| e.display().to_string()).filter(|e| !e.is_empty())),
            None => ("(exited)".to_string(), None), // gone before we could look: connection outlived by its owner
        };
        self.procs.insert(pid, found.clone());
        found
    }
}

fn mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

#[cfg(test)]
mod tests {
    use super::beacon_interval;

    #[test]
    fn beacons() {
        assert_eq!(beacon_interval(&[0, 60, 120, 180, 240, 300]), Some(60.0));
        assert!(beacon_interval(&[0, 59, 121, 180, 241, 300, 360]).is_some()); // 1 s sampling jitter
        assert!(beacon_interval(&[0, 5, 140, 150, 400, 410, 900]).is_none()); // human browsing
        assert!(beacon_interval(&[0, 2, 4, 6, 8, 10]).is_none()); // too fast: a burst, not a timer
        assert!(beacon_interval(&[0, 60, 120]).is_none()); // too few to call
    }
}
