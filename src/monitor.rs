use crate::alerts::Alert;
use crate::config::{self, Config};
use crate::rules::{self, Action, ConnInfo, Rule, Scope, Severity};
use crate::sigs::{self, SigReq};
use crate::store::NewConn;
use crate::win::{self, Process, TICKS_PER_SEC, TcpKind, Ticks};
use crate::{Shared, block, etw, now};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime};

const LEARNING_SECS: i64 = 120;
const SAMPLE_SECS: i64 = 10;
/// First port of the range Windows hands out for temporary sockets.
const EPHEMERAL: u16 = 49152;
/// How often the connection table is read while event tracing reports connections as they happen: only to catch
/// attempts nobody answers and anything the trace had to drop.
const CHECK_SECS: u64 = 5;
/// A UDP flow with nothing sent for this long is over.
const UDP_IDLE_SECS: i64 = 60;
const BEACON_QUIET: i64 = crate::alerts::LONGEST_QUIET;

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
    /// "tcp" or "udp".
    pub proto: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    udp: bool,
    pid: u32,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
}

struct Active {
    db_id: i64,
    view: ConnView,
    /// UDP only: when the flow was last known to be in use.
    used: i64,
}

/// The program behind a connection.
#[derive(Clone, Default)]
struct Owner {
    name: String,
    exe: Option<String>,
    /// What it runs, for interpreters: node.exe says nothing, its script does.
    script: Option<String>,
}

struct KnownProcess {
    owner: Owner,
    created: Ticks,
    /// Last moment this process was seen to exist: up to then the id is certainly its own.
    alive: Ticks,
}

/// Contacts of one program with one address and port.
#[derive(Default)]
struct Contacts {
    times: Vec<i64>,
    /// Hits not yet added to the check-in list, and when they last were.
    hits: i64,
    noted: i64,
    /// The program's signature was being checked at an earlier contact.
    waited: bool,
}

pub struct Monitor {
    shared: Arc<Shared>,
    cfg_path: PathBuf,
    cfg_mtime: Option<SystemTime>,
    cfg: Config,
    rules: Vec<Rule>,
    trace: Option<etw::Trace>,
    /// When tracing began, and when to try again if it is off.
    trace_since: i64,
    trace_retry: i64,
    procs: HashMap<u32, KnownProcess>,
    active: HashMap<Key, Active>,
    listeners: HashSet<(u32, u16)>,
    /// (program and script, address, port) -> recent contacts, for beacon detection.
    contacts: HashMap<String, Contacts>,
    /// Which load of the threat list open connections were last checked against.
    intel_checked: u64,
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
        Ok(Monitor {
            shared,
            cfg_path,
            cfg_mtime,
            cfg,
            rules,
            trace: None,
            trace_since: 0,
            trace_retry: 0,
            procs: HashMap::new(),
            active: HashMap::new(),
            listeners: HashSet::new(),
            contacts: HashMap::new(),
            intel_checked: 0,
            learning_until: if fresh { now() + LEARNING_SECS } else { 0 },
        })
    }

    pub fn run(mut self) -> ! {
        let mut adapters = win::Adapters::default();
        let mut last_net = Instant::now();
        let (mut acc_rx, mut acc_tx, mut acc_slot) = (0u64, 0u64, now() / SAMPLE_SECS);
        let mut last_prune = 0i64;
        let mut last_poll: Option<Instant> = None;

        loop {
            let tick = Instant::now();
            self.reload_config();
            self.start_trace();
            let every = if self.trace.is_some() { CHECK_SECS } else { 0 };
            if last_poll.is_none_or(|at| at.elapsed() >= Duration::from_secs(every)) {
                last_poll = Some(tick);
                self.poll_connections();
            }
            self.recheck_intel(now());

            // System-wide throughput.
            let (rx, tx) = adapters.moved();
            let secs = last_net.elapsed().as_secs_f64().max(0.001);
            last_net = Instant::now();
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
                live.tracing = self.trace.is_some();
            }

            if t - last_prune > 3600 {
                last_prune = t;
                let _ = self.shared.db.lock().unwrap().prune(t - self.cfg.settings.retention_days as i64 * 86400);
                self.shared.tidy_repeats(t);
                self.contacts.retain(|_, c| c.times.last().is_some_and(|l| t - *l <= 2 * 3600));
                if let Some(trace) = &self.trace {
                    let (lost, dropped) = (trace.lost(), trace.counters.dropped.load(std::sync::atomic::Ordering::Relaxed));
                    if lost > 0 || dropped > 0 {
                        println!("event tracing: {lost} events lost by Windows, {dropped} dropped here since it started");
                    }
                }
            }

            self.take_events(tick + Duration::from_millis(self.cfg.settings.poll_ms));
        }
    }

    /// Switch event tracing on when the settings ask for it, and off when they no longer do.
    fn start_trace(&mut self) {
        if !self.cfg.settings.event_tracing {
            self.trace = None;
            self.trace_retry = 0;
            return;
        }
        if self.trace.is_some() || !self.shared.elevated || now() < self.trace_retry {
            return;
        }
        self.trace_retry = now() + 300;
        match etw::start(etw::SESSION) {
            Ok(trace) => {
                println!("watching connections through Windows event tracing");
                self.trace = Some(trace);
                self.trace_since = now();
            }
            Err(e) => eprintln!("{e}: reading the connection table every {} ms instead", self.cfg.settings.poll_ms),
        }
    }

    /// Handle traced events until the moment the next tick is due; without a trace, just wait for it.
    fn take_events(&mut self, until: Instant) {
        let begun = Instant::now();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let Some(trace) = &self.trace else {
                std::thread::sleep(left);
                return;
            };
            match trace.events.recv_timeout(left) {
                Ok(event) => self.on_event(event),
                Err(RecvTimeoutError::Timeout) => return,
                Err(RecvTimeoutError::Disconnected) => {
                    eprintln!("event tracing stopped: reading the connection table instead, and trying again in a minute");
                    self.trace = None;
                    self.trace_retry = now() + 60;
                }
            }
            // Behind: work the queue off, but let a tick run now and then.
            if left.is_zero() && begun.elapsed() > Duration::from_secs(2) {
                return;
            }
        }
    }

    fn on_event(&mut self, event: etw::Event) {
        let secs = |at: Ticks| at / TICKS_PER_SEC - 11_644_473_600;
        match event {
            etw::Event::Opened { pid, local_port, remote, remote_port, outbound, at } => {
                let key = Key { udp: false, pid, local_port, remote, remote_port };
                if !self.active.contains_key(&key) {
                    let owner = self.owner_of(pid, at);
                    self.on_new(key, outbound, secs(at), owner);
                }
            }
            etw::Event::Closed { pid, local_port, remote, remote_port, at } => {
                if let Some(a) = self.active.remove(&Key { udp: false, pid, local_port, remote, remote_port }) {
                    let _ = self.shared.db.lock().unwrap().close_conn(a.db_id, secs(at).max(a.view.started));
                }
            }
            etw::Event::Udp { pid, local_port, remote, remote_port, at } => {
                let key = Key { udp: true, pid, local_port, remote, remote_port };
                if let Some(a) = self.active.get_mut(&key) {
                    a.used = secs(at);
                    return;
                }
                // UDP has no "accepted": a fixed low port here answering a temporary one there is a server replying.
                let outbound = !(local_port < 32768 && remote_port >= 32768);
                let owner = self.owner_of(pid, at);
                self.on_new(key, outbound, secs(at), owner);
            }
            etw::Event::Name { host, addresses } => {
                self.shared.learn_names(addresses.into_iter().map(|a| (a, host.clone())));
            }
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
        let rows = match win::tcp_table() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("cannot read connection table: {e}");
                return;
            }
        };
        let t = now();

        // A connection whose local port has a listener was accepted, not initiated.
        let mut listening: HashSet<u16> = HashSet::new();
        let mut exposed: HashSet<(u32, u16)> = HashSet::new();
        for r in rows.iter().filter(|r| r.kind == TcpKind::Listening) {
            listening.insert(r.local_port);
            if !r.local.is_loopback() {
                exposed.insert((r.pid, r.local_port));
            }
        }
        for &(pid, port) in &exposed {
            if self.listeners.insert((pid, port)) {
                self.on_new_listener(pid, port, t);
            }
        }
        self.listeners.retain(|l| exposed.contains(l));

        let mut seen: HashSet<Key> = HashSet::new();
        for r in rows.iter().filter(|r| matches!(r.kind, TcpKind::Open | TcpKind::Closing)) {
            if r.remote.is_loopback() || r.remote.is_unspecified() || r.remote_port == 0 {
                continue;
            }
            let key = Key { udp: false, pid: r.pid, local_port: r.local_port, remote: r.remote, remote_port: r.remote_port };
            if !seen.insert(key) || self.active.contains_key(&key) {
                continue;
            }
            // The trace has reported this one's end already; taking its last moments for a new connection would count
            // it twice.
            if r.kind == TcpKind::Closing && self.trace.is_some() {
                continue;
            }
            let owner = self.owner_of(r.pid, r.created);
            self.on_new(key, !listening.contains(&r.local_port), t, owner);
        }

        let gone: Vec<(Key, i64)> = self
            .active
            .iter()
            .filter_map(|(k, a)| match k.udp {
                false => (!seen.contains(k)).then_some((*k, t)),
                true => (t - a.used > UDP_IDLE_SECS).then_some((*k, a.used)),
            })
            .collect();
        if !gone.is_empty() {
            let db = self.shared.db.lock().unwrap();
            for (k, ended) in gone {
                if let Some(a) = self.active.remove(&k) {
                    let _ = db.close_conn(a.db_id, ended);
                }
            }
        }
        let old = win::ticks_now() - 600 * TICKS_PER_SEC;
        self.procs.retain(|_, p| p.alive > old);
    }

    /// Check open connections against a threat list that arrived after they were made.
    fn recheck_intel(&mut self, t: i64) {
        const RULE: &str = "known-c2";
        let hits: Vec<(Key, String)> = {
            let intel = self.shared.intel.read().unwrap();
            if intel.generation == self.intel_checked {
                return;
            }
            self.intel_checked = intel.generation;
            self.active
                .iter()
                .filter(|(_, a)| a.view.flag.as_deref() != Some(RULE))
                .filter_map(|(k, _)| Some((*k, intel.lookup(k.remote)?.to_string())))
                .collect()
        };
        for (key, source) in hits {
            let Some(a) = self.active.get_mut(&key) else { continue };
            a.view.flag = Some(RULE.into());
            a.view.severity = Some(Severity::High);
            let _ = self.shared.db.lock().unwrap().flag_conn(a.db_id, RULE);
            let v = a.view.clone();
            self.shared.raise(crate::intel::c2_alert(&source, v.direction == "out", v.process, v.exe, v.pid, v.remote_ip, v.remote_port, Some(t - v.started)));
        }
    }

    fn on_new_listener(&mut self, pid: u32, port: u16, t: i64) {
        if !self.cfg.detect.new_listener || pid == 0 || pid == 4 {
            return;
        }
        let Owner { name: process, exe, .. } = self.owner_of(pid, win::ticks_now());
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
                owner: None,
                quiet_for: None,
            });
        }
    }

    fn on_new(&mut self, key: Key, outbound: bool, t: i64, by: Owner) {
        let Key { udp, pid, local_port, remote, remote_port } = key;
        let Owner { name: process, exe, script } = by;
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
            owner: None,
            quiet_for: None,
        };
        let mut hits: Vec<Alert> = Vec::new();

        // Known command-and-control address: either direction counts.
        if let Some(source) = self.shared.intel.read().unwrap().lookup(remote) {
            hits.push(crate::intel::c2_alert(source, outbound, process.clone(), exe.clone(), pid, ip_text.clone(), remote_port, None));
        }

        if outbound {
            let info = ConnInfo { process: &process, exe: exe.as_deref(), remote_ip: remote, remote_port, scope, udp };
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
                hits.extend(self.beacon(&program, &process, exe.as_ref(), script.as_deref(), &ip_text, remote_port, t).map(|b| Alert {
                    owner: Some(b.owner),
                    quiet_for: Some(BEACON_QUIET),
                    ..alert("beaconing", b.severity, "flagged".into(), b.message, &b.dedupe)
                }));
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
            proto: if udp { "udp" } else { "tcp" },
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
                proto: view.proto,
            })
            .unwrap_or(0);

        for h in hits {
            self.shared.raise(h);
        }
        self.active.insert(key, Active { db_id, view, used: t });
    }

    /// Note a contact, and say what to tell when this program contacts this address on a timer.
    ///
    /// A signed program that polls a hundred sites is one alert with a list, because a hundred alerts would hide
    /// everything else. What would be hidden in such a list gets its own alert: every unsigned program, every
    /// interpreter running something from a place nobody installs to, and every interpreter contacting an address
    /// this PC never looked up a name for.
    fn beacon(&mut self, program: &str, process: &str, exe: Option<&String>, script: Option<&str>, ip: &str, port: u16, t: i64) -> Option<Beacon> {
        let owner = match script {
            Some(s) => format!("{program} running {s}"),
            None => program.to_string(),
        };
        let c = self.contacts.entry(format!("{owner}|{ip}|{port}")).or_default();
        if c.times.last() != Some(&t) {
            c.times.push(t);
            if c.times.len() > 8 {
                c.times.remove(0);
            }
        }
        let every = beacon_interval(&c.times)?;
        c.hits += 1;
        let host = self.shared.names.read().unwrap().hosts.get(ip).cloned();
        let dest = host.as_deref().unwrap_or(ip);
        if t - c.noted >= 600 {
            let db = self.shared.db.lock().unwrap();
            if db.note_beacon(&owner, dest, port, every, c.hits, t).unwrap_or(false) {
                let _ = db.reopen_beacons(&owner); // reviewed was the list without this one
            }
            drop(db);
            (c.hits, c.noted) = (0, t);
        }

        // A validly signed program polling on a timer is usually telemetry or sync; anything else is worth a look.
        let signature = exe.and_then(|e| self.shared.sigs.lock().unwrap().get(&e.to_lowercase()).map(|s| (s.trusted(), s.status == "Checking")));
        if signature.is_some_and(|(_, checking)| checking) && !std::mem::replace(&mut c.waited, true) {
            // The next contact comes soon enough, with the verdict in. Only once: a program that touches its own file
            // before every contact is always being checked.
            return None;
        }
        let signed = signature.is_some_and(|(trusted, _)| trusted);
        let interpreter = win::is_host(process);
        let names_known = self.trace.is_some() && t - self.trace_since > 600;
        let odd = if !signed {
            Some("")
        } else if interpreter && script.is_some_and(from_odd_place) {
            Some(" It is a script run from a temporary or shared place, or given on the command line.")
        } else if interpreter && host.is_none() && names_known {
            Some(" This PC never looked up a name for that address: whatever runs here has it written in.")
        } else {
            None
        };
        let pace = if every < 90.0 { format!("{every:.0} seconds") } else { format!("{:.1} minutes", every / 60.0) };
        let what = script.map(|s| format!("{s} reconnects")).unwrap_or_else(|| "Reconnects".into());
        Some(match odd {
            Some(why) => Beacon {
                severity: Severity::Medium,
                message: format!("{what} to {dest} every {pace} like clockwork.{why} Remote-access tools check in with their controller this way; so do some updaters and sync clients"),
                dedupe: format!("{owner}|{dest}|{port}"),
                owner,
            },
            None => Beacon {
                severity: Severity::Low,
                message: format!("{what} to one or more addresses on a timer, the first seen being {dest} every {pace}. Usual for updaters, sync clients and feed readers. The details list every address"),
                dedupe: format!("{owner}|all"),
                owner,
            },
        })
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

    /// The program that had this process id at that moment. Ids are reused within moments of a program exiting, and
    /// connections outlive their program: a program that started later is never named, "(exited)" is.
    fn owner_of(&mut self, pid: u32, at: Ticks) -> Owner {
        if pid == 0 || pid == 4 {
            return Owner { name: "System".into(), ..Owner::default() };
        }
        let now = win::ticks_now();
        let at = if at == 0 { now } else { at };
        if let Some(k) = self.procs.get(&pid).filter(|k| k.created <= at && at <= k.alive) {
            return k.owner.clone();
        }
        let running = win::process(pid);
        let traced = self.trace.as_ref().and_then(|t| t.lives.lock().unwrap().at(pid, at));
        // Clocks of the two sources can differ by one timer step.
        let step = TICKS_PER_SEC / 50;
        let Some(found) = traced.or_else(|| running.clone().filter(|p| p.created <= at + step)) else {
            return Owner { name: "(exited)".into(), ..Owner::default() };
        };
        let still_there = running.as_ref().is_some_and(|p: &Process| p.created == found.created);
        if let Some(k) = self.procs.get_mut(&pid).filter(|k| k.created == found.created) {
            if still_there {
                k.alive = now;
            }
            return k.owner.clone();
        }
        let script = if still_there && win::is_host(&found.name) { win::script_of(pid) } else { None };
        // What Windows says of a running program is exact; the trace's path can be on a drive we have no letter for.
        let found = if still_there { running.unwrap_or(found) } else { found };
        let owner = Owner { name: found.name, exe: found.exe, script };
        if still_there {
            self.procs.insert(pid, KnownProcess { owner: owner.clone(), created: found.created, alive: now });
        }
        owner
    }
}

struct Beacon {
    severity: Severity,
    message: String,
    dedupe: String,
    owner: String,
}

/// A script nobody installed there: temporary and shared folders, or no file at all.
fn from_odd_place(script: &str) -> bool {
    let s = script.to_lowercase();
    s.starts_with("code given") || ["\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\"].iter().any(|d| s.contains(d))
}

fn mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = r"C:\not here\node.exe";

    fn monitor(shared: &Arc<Shared>) -> Monitor {
        Monitor::new(shared.clone(), PathBuf::from("none.toml"), Config::default(), Vec::new()).unwrap()
    }

    fn alerts(shared: &Shared, rule: &str) -> Vec<serde_json::Value> {
        shared.db.lock().unwrap().review(0, 0).unwrap().window.into_iter().filter(|a| a["rule"] == rule).collect()
    }

    fn by(exe: &str, script: Option<&str>) -> Owner {
        Owner { name: win::file_name(exe).into(), exe: Some(exe.into()), script: script.map(Into::into) }
    }

    fn sign(shared: &Shared, exe: &str) {
        let sig = sigs::Sig { stamp: String::new(), status: "Valid".into(), signer: "Someone".into(), hash: "-".into() };
        shared.sigs.lock().unwrap().insert(exe.to_lowercase(), sig);
    }

    /// Eight contacts a minute apart with each address.
    fn poll_hosts(m: &mut Monitor, owner: &Owner, hosts: std::ops::RangeInclusive<u8>, from: i64) {
        for round in 0..8 {
            for host in hosts.clone() {
                let key = Key { udp: false, pid: 50, local_port: 50_000 + round as u16 * 300 + host as u16, remote: IpAddr::from([93, 184, 216, host]), remote_port: 443 };
                m.on_new(key, true, from + round * 60, owner.clone());
            }
        }
    }

    #[test]
    fn one_program_polling_many_addresses_is_one_beacon_alert() {
        let shared = Shared::for_test();
        let mut m = monitor(&shared);
        sign(&shared, NODE);
        let feeds = by(NODE, Some(r"C:\apps\feeds\server.js"));
        poll_hosts(&mut m, &feeds, 1..=40, 1_000);
        let found = alerts(&shared, "beaconing");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["priority"], "routine");
        // ...and none of the forty is lost.
        assert_eq!(shared.db.lock().unwrap().beacons_of(found[0]["owner"].as_str().unwrap(), 0).unwrap()["total"], 40);
    }

    #[test]
    fn a_beacon_worth_seeing_is_not_hidden_in_the_group() {
        let shared = Shared::for_test();
        let mut m = monitor(&shared);
        sign(&shared, NODE);
        poll_hosts(&mut m, &by(NODE, Some(r"C:\apps\feeds\server.js")), 1..=40, 1_000);
        poll_hosts(&mut m, &by(NODE, Some(r"C:\Users\a\AppData\Local\Temp\x\run.js")), 50..=50, 1_000);
        poll_hosts(&mut m, &by(NODE, Some(r"C:\apps\other\index.js")), 51..=51, 1_000); // another app: its own entry
        poll_hosts(&mut m, &by(r"C:\x\unsigned.exe", None), 52..=53, 1_000);
        let mut found: Vec<(String, String)> =
            alerts(&shared, "beaconing").iter().map(|a| (a["process"].as_str().unwrap().to_string(), a["severity"].as_str().unwrap().to_string())).collect();
        found.sort();
        let e = |p: &str, s: &str| (p.to_string(), s.to_string());
        assert_eq!(found, [e("node.exe", "low"), e("node.exe", "low"), e("node.exe", "medium"), e("unsigned.exe", "medium"), e("unsigned.exe", "medium")]);
    }

    #[test]
    fn a_connection_older_than_the_threat_list_is_checked_against_it() {
        let shared = Shared::for_test();
        let mut m = monitor(&shared);
        let key = Key { udp: false, pid: 50, local_port: 50_000, remote: IpAddr::from([93, 184, 216, 34]), remote_port: 443 };
        m.on_new(key, true, 1_000, by(r"C:\x\evil.exe", None));
        assert!(alerts(&shared, "known-c2").is_empty());
        *shared.intel.write().unwrap() = crate::intel::Intel::from_text("test list", "93.184.216.34\n");
        m.recheck_intel(1_005);
        m.recheck_intel(1_006);
        assert_eq!(alerts(&shared, "known-c2").len(), 1);
        assert_eq!(m.active[&key].view.flag.as_deref(), Some("known-c2"));
    }

    #[test]
    fn a_program_that_started_after_the_connection_is_not_blamed_for_it() {
        let shared = Shared::for_test();
        let mut m = monitor(&shared);
        let before = win::ticks_now() - 3600 * TICKS_PER_SEC;
        let mut child = std::process::Command::new("ping.exe").args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        // The child was given an id that a program an hour ago had too.
        let then = m.owner_of(child.id(), before);
        let now = m.owner_of(child.id(), win::ticks_now() + TICKS_PER_SEC);
        let then_again = m.owner_of(child.id(), before);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!((then.name.as_str(), then_again.name.as_str()), ("(exited)", "(exited)"));
        assert_eq!(now.name.to_lowercase(), "ping.exe");
        assert!(now.exe.is_some());
    }

    #[test]
    fn udp_flows_are_kept_apart_and_end_when_quiet() {
        let shared = Shared::for_test();
        let mut m = monitor(&shared);
        let at = win::ticks_now() - 300 * TICKS_PER_SEC;
        let remote = IpAddr::from([142, 250, 1, 1]);
        m.on_event(etw::Event::Udp { pid: 4, local_port: 60_000, remote, remote_port: 443, at });
        assert_eq!(m.active.values().next().unwrap().view.proto, "udp");
        assert_eq!(m.active.values().next().unwrap().view.direction, "out");
        m.poll_connections();
        assert!(!m.active.keys().any(|k| k.udp));
    }

    #[test]
    fn beacons() {
        assert_eq!(beacon_interval(&[0, 60, 120, 180, 240, 300]), Some(60.0));
        assert!(beacon_interval(&[0, 59, 121, 180, 241, 300, 360]).is_some()); // 1 s sampling jitter
        assert!(beacon_interval(&[0, 5, 140, 150, 400, 410, 900]).is_none()); // human browsing
        assert!(beacon_interval(&[0, 2, 4, 6, 8, 10]).is_none()); // too fast: a burst, not a timer
        assert!(beacon_interval(&[0, 60, 120]).is_none()); // too few to call
    }
}
