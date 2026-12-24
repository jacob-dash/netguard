mod alerts;
mod block;
mod capture;
mod config;
mod decode;
mod deps;
mod etw;
mod history;
mod host;
mod intel;
mod keys;
mod monitor;
mod names;
mod rules;
mod repositories;
mod sigs;
mod store;
mod tls;
mod threats;
mod web;
mod win;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Shared {
    pub db: Mutex<store::Store>,
    /// The same database again, for the dashboard's questions: they can take a second, and the monitor must not wait.
    pub reader: Mutex<store::Store>,
    pub live: Mutex<Live>,
    pub elevated: bool,
    pub started: i64,
    /// Current settings; replaced when netguard.toml is edited.
    pub cfg: RwLock<config::Config>,
    /// Alert de-duplication, by alert key.
    pub cooldown: Mutex<HashMap<String, alerts::Repeat>>,
    /// "Always allow" exceptions: detection + program pairs that never raise an alert,
    /// each optionally pinned to the hash of the file that was allowed.
    pub trusted: RwLock<HashMap<String, Option<String>>>,
    /// Code-signature verdicts by lowercased executable path.
    pub sigs: Mutex<HashMap<String, sigs::Sig>>,
    pub sig_tx: Mutex<mpsc::Sender<sigs::SigReq>>,
    pub intel: RwLock<intel::Intel>,
    pub threats: RwLock<serde_json::Value>,
    pub repositories: RwLock<repositories::Scan>,
    pub repository_refresh: std::sync::atomic::AtomicBool,
    pub keys: RwLock<keys::Health>,
    pub keys_refresh: std::sync::atomic::AtomicBool,
    pub deps: RwLock<deps::State>,
    pub deps_refresh: std::sync::atomic::AtomicBool,
    pub names: RwLock<names::Names>,
    /// Live packet capture; off until started from the dashboard.
    pub capture: capture::Capture,
}

#[derive(Default)]
pub struct Live {
    pub conns: Vec<monitor::ConnView>,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rules: Vec<rules::Rule>,
    pub config_error: Option<String>,
    pub learning: bool,
    /// Connections are reported by Windows as they happen, rather than found by polling.
    pub tracing: bool,
    /// Microsoft Defender real-time protection, when its state can be read.
    pub defender: Option<bool>,
    /// Autostart entries, services and system settings under watch.
    pub watched: usize,
    /// Defences that are down right now.
    pub issues: Vec<host::Issue>,
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

const USAGE: &str = "netguard - outbound traffic monitor

USAGE:
    netguard [run] [--config <file>]   monitor traffic and serve the dashboard (default)
    netguard open [--config <file>]    open the dashboard of a running netguard as an app window
    netguard check [--config <file>]   validate the config and list its rules
    netguard keys [--config <file>]    check every API key once and print the verdicts (never the keys)
    netguard deps [--config <file>]    scan project dependencies once ([deps] section), print the findings and
                                       tell new ones the same way the running copy does
    netguard compact [--config <file>] fold old connections into daily summaries and shrink the database file
                                       (stop netguard first)
    netguard trace [--seconds <n>] [--out <file>]  follow connections through event tracing for a while and report
                                       what it costs (run as Administrator)
    netguard unblock [--config <file>] remove every Windows Firewall block netguard created (run as Administrator)
    netguard https-remove [--config <file>]  undo the https setup: hosts-file line and trusted certificate (run as Administrator)

The config file defaults to netguard.toml in the current directory and is created on first run.";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg_path = PathBuf::from("netguard.toml");
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            fail("--config needs a file path");
        }
        cfg_path = PathBuf::from(args.remove(i + 1));
        args.remove(i);
    }
    let result = match args.first().map(String::as_str) {
        None | Some("run") => run(cfg_path),
        Some("check") => check(cfg_path),
        Some("keys") => config::load(&cfg_path).or_else(|_| Ok::<_, String>(config::Config::default())).map(|cfg| keys::check_once(&cfg.keys)),
        Some("deps") => config::load(&cfg_path).and_then(|cfg| deps::check_once(&cfg)),
        Some("compact") => compact(cfg_path),
        Some("trace") => measure_trace(&args[1..]),
        Some("open") => config::load(&cfg_path).map(|cfg| {
            let s = &cfg.settings;
            open_window(&tls::ready_url(&s.hostname, &s.https_listen, &data_dir(&s.database)).unwrap_or_else(|| plain_url(&s.listen)))
        }),
        Some("https-remove") => https_remove(cfg_path),
        Some("unblock") => unblock(cfg_path),
        Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };
    if let Err(e) = result {
        fail(&e);
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

fn load(cfg_path: &PathBuf) -> Result<(config::Config, Vec<rules::Rule>), String> {
    let cfg = config::load(cfg_path)?;
    let rules = rules::compile(&cfg.rules)?;
    Ok((cfg, rules))
}

fn run(cfg_path: PathBuf) -> Result<(), String> {
    if !cfg_path.exists() {
        std::fs::write(&cfg_path, config::DEFAULT_CONFIG).map_err(|e| format!("cannot create {}: {e}", cfg_path.display()))?;
        println!("created default config at {}", cfg_path.display());
    }
    let (cfg, rules) = load(&cfg_path)?;
    let db = store::Store::open(&cfg.settings.database).map_err(|e| format!("cannot open database {}: {e}", cfg.settings.database))?;
    let reader = store::Store::open_reader(&cfg.settings.database).map_err(|e| format!("cannot open database {} for reading: {e}", cfg.settings.database))?;
    let elevated = block::is_elevated();
    let trusted: HashMap<String, Option<String>> = db.trusted_keys().unwrap_or_default().into_iter().collect();
    let (sig_tx, sig_rx) = mpsc::channel();

    let shared = Arc::new(Shared {
        db: Mutex::new(db),
        reader: Mutex::new(reader),
        live: Mutex::new(Live { rules: rules.clone(), ..Live::default() }),
        elevated,
        started: now(),
        cfg: RwLock::new(cfg.clone()),
        cooldown: Mutex::new(HashMap::new()),
        trusted: RwLock::new(trusted),
        sigs: Mutex::new(HashMap::new()),
        sig_tx: Mutex::new(sig_tx),
        intel: RwLock::new(intel::Intel::default()),
        threats: RwLock::new(threats::Threats::default().snapshot()),
        repositories: RwLock::new(repositories::Scan::default()),
        repository_refresh: std::sync::atomic::AtomicBool::new(false),
        keys: RwLock::new(keys::Health::default()),
        keys_refresh: std::sync::atomic::AtomicBool::new(false),
        deps: RwLock::new(deps::State::default()),
        deps_refresh: std::sync::atomic::AtomicBool::new(false),
        names: RwLock::new(names::Names::default()),
        capture: capture::Capture::default(),
    });
    shared.load_repeats();
    let https = https_setup(&shared, &cfg.settings);
    let (ready, name) = (https.as_ref().is_some_and(|h| h.setup.named && h.setup.trusted), cfg.settings.hostname.clone());
    let https_url = web::start(shared.clone(), &cfg.settings.listen, https)?;
    // Send people to the https address only once a browser will open it without complaint.
    let url = https_url.clone().filter(|_| ready).unwrap_or_else(|| plain_url(&cfg.settings.listen));
    sigs::start(shared.clone(), sig_rx);
    intel::start(shared.clone());
    threats::start(shared.clone(), data_dir(&cfg.settings.database).join("netguard-threats.json"));
    repositories::start(shared.clone(), data_dir(&cfg.settings.database).join("netguard-repositories.json"));
    keys::start(shared.clone());
    deps::start(shared.clone());
    host::start(shared.clone());
    names::start(shared.clone());
    history::start(shared.clone());

    let enabled = rules.iter().filter(|r| r.enabled).count();
    println!("netguard is watching connections, autostart entries and Defender ({enabled} rules active)");
    println!("dashboard: {url}");
    if https_url.is_some() && !ready {
        println!("note: to finish setting up https://{name}/, start netguard once as Administrator (it adds the name to the hosts file and trusts its certificate)");
    }
    if !elevated {
        println!("note: not running as Administrator - block rules cannot be enforced and some system process paths are hidden");
        if cfg.settings.open_window {
            open_window(&url);
        }
    } else if cfg.settings.open_window {
        // A browser should never inherit administrator rights from us.
        println!("to open the dashboard window, run `netguard open` from a normal (non-Administrator) terminal");
    }
    monitor::Monitor::new(shared, cfg_path, cfg, rules)?.run()
}

/// Show the dashboard in a chromeless Edge window sized like a desktop app; fall back to the default browser.
fn open_window(url: &str) {
    let edge = ["ProgramFiles(x86)", "ProgramFiles"]
        .iter()
        .filter_map(|var| std::env::var_os(var))
        .map(|base| PathBuf::from(base).join(r"Microsoft\Edge\Application\msedge.exe"))
        .find(|p| p.exists());
    let started = match edge {
        Some(edge) => std::process::Command::new(edge).arg(format!("--app={url}")).arg("--window-size=1280,820").spawn(),
        None => std::process::Command::new("cmd").args(["/c", "start", "", url]).spawn(),
    };
    if let Err(e) = started {
        eprintln!("could not open the dashboard window ({e}); browse to {url}");
    }
}

fn plain_url(listen: &str) -> String {
    format!("http://{}", listen.replace("0.0.0.0", "127.0.0.1"))
}

/// Where the database lives: certificates are kept beside it.
fn data_dir(database: &str) -> PathBuf {
    Path::new(database).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf()
}

/// Certificate, trust and hosts entry for https://<hostname>/. Failing here only costs https.
fn https_setup(shared: &Shared, s: &config::Settings) -> Option<web::Https> {
    if s.hostname.is_empty() {
        return None;
    }
    let addr: std::net::SocketAddr = s.https_listen.parse().ok()?;
    match tls::prepare(&s.hostname, addr.ip(), &data_dir(&s.database), shared.elevated) {
        Ok(setup) => {
            if let Some(state) = &setup.hosts_state {
                println!("added '{} {}' to the hosts file", addr.ip(), s.hostname);
                // Our own edit is not news: move the hosts-file tripwire's baseline along with it.
                let _ = shared.db.lock().unwrap().set_autostart("hosts|hosts", state, now());
            }
            Some(web::Https { name: s.hostname.clone(), addr, setup })
        }
        Err(e) => {
            eprintln!("https is off: {e}");
            None
        }
    }
}

fn https_remove(cfg_path: PathBuf) -> Result<(), String> {
    let (cfg, _) = load(&cfg_path)?;
    let s = &cfg.settings;
    let state = tls::remove(&s.hostname, &data_dir(&s.database))?;
    if let (Some(state), Ok(db)) = (state, store::Store::open(&s.database)) {
        let _ = db.set_autostart("hosts|hosts", &state, now());
    }
    println!("removed the hosts-file line and the trusted certificate for '{}'. Set hostname = \"\" in the config to keep https off", s.hostname);
    Ok(())
}

fn check(cfg_path: PathBuf) -> Result<(), String> {
    let (cfg, rules) = load(&cfg_path)?;
    println!("{} is valid: {} rules, new-process detection {}", cfg_path.display(), rules.len(), if cfg.detect.new_process { "on" } else { "off" });
    for r in &rules {
        println!(
            "  {:<8} {:<6} {:<5} {}{}",
            if r.enabled { "enabled" } else { "disabled" },
            r.severity.as_str(),
            if r.action == rules::Action::Block { "block" } else { "flag" },
            r.name,
            if r.description.is_empty() { String::new() } else { format!(" - {}", r.description) }
        );
    }
    Ok(())
}

/// Do at once what the running copy does bit by bit, and give the freed space back to the disk.
fn compact(cfg_path: PathBuf) -> Result<(), String> {
    let (cfg, _) = load(&cfg_path)?;
    let path = &cfg.settings.database;
    let mb = || std::fs::metadata(path).map(|m| m.len() / 1_000_000).unwrap_or(0);
    let (before, begun) = (mb(), std::time::Instant::now());
    let fail = |e: rusqlite::Error| format!("cannot compact {path}: {e}");
    let db = store::Store::open(path).map_err(fail)?;
    let beacons = db.fold_old_beacons().map_err(fail)?;
    let mut hours = 0;
    while db.fold_hour(now() - cfg.settings.detail_hours as i64 * 3600).map_err(fail)? {
        hours += 1;
    }
    db.shrink().map_err(fail)?;
    drop(db);
    println!("{path}: {before} MB -> {} MB in {} s ({beacons} repeated check-in alerts and {hours} hours of connections folded)", mb(), begun.elapsed().as_secs());
    Ok(())
}

/// Run the trace on its own and say what it saw and what it cost. Reads nothing but events; changes nothing.
fn measure_trace(args: &[String]) -> Result<(), String> {
    use std::sync::atomic::Ordering::Relaxed;
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
    let seconds: u64 = value("--seconds").map_or(Ok(60), |s| s.parse()).map_err(|_| "--seconds needs a number")?;
    let begun = std::time::Instant::now();
    let cpu = win::cpu_seconds();
    let trace = etw::start(etw::TRIAL)?;
    let (mut out, mut accepted, mut closed, mut udp, mut names, mut unknown) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut samples, mut unnamed) = (Vec::new(), std::collections::BTreeMap::<u32, u64>::new());
    while let Some(left) = std::time::Duration::from_secs(seconds).checked_sub(begun.elapsed()) {
        let Ok(event) = trace.events.recv_timeout(left) else { break };
        match &event {
            etw::Event::Opened { pid, outbound, at, .. } => {
                *(if *outbound { &mut out } else { &mut accepted }) += 1;
                let known = trace.lives.lock().unwrap().at(*pid, *at).or_else(|| win::process(*pid).filter(|p| p.created <= *at + win::TICKS_PER_SEC / 50));
                if known.is_none() && *pid != 4 {
                    unknown += 1;
                    *unnamed.entry(*pid).or_default() += 1;
                }
            }
            etw::Event::Closed { .. } => closed += 1,
            etw::Event::Udp { .. } => udp += 1,
            etw::Event::Name { .. } => names += 1,
        }
        if samples.len() < 40 {
            samples.push(format!("  {event:?}"));
        }
    }
    let wall = begun.elapsed().as_secs_f64();
    let used = win::cpu_seconds() - cpu;
    let report = format!(
        "event tracing for {wall:.0} s\n  opened out {out}, accepted {accepted}, closed {closed}, UDP flow reports {udp}, names {names}\n  \
         events delivered by Windows {}, lost by Windows {}, dropped here {}\n  opened by a program that could not be named: {unknown} {unnamed:?}\n  \
         processor {used:.2} s = {:.2}% of one core, working set {:.1} MB, trace buffers {} KB\nfirst events:\n{}\n",
        trace.counters.events.load(Relaxed), trace.lost(), trace.counters.dropped.load(Relaxed), used / wall * 100.0, win::working_set_mb(), trace.buffer_kb(), samples.join("\n")
    );
    match value("--out") {
        Some(file) => std::fs::write(file, report).map_err(|e| format!("cannot write {file}: {e}")),
        None => Ok(print!("{report}")),
    }
}

fn unblock(cfg_path: PathBuf) -> Result<(), String> {
    let removed = block::remove_all()?;
    if let Ok((cfg, _)) = load(&cfg_path) {
        if let Ok(db) = store::Store::open(&cfg.settings.database) {
            let _ = db.clear_blocks();
        }
    }
    println!("removed {removed} firewall rule(s)");
    Ok(())
}

#[cfg(test)]
impl Shared {
    /// A monitor's surroundings with an empty in-memory database: nothing on this PC is read or changed.
    pub fn for_test() -> Arc<Shared> {
        Arc::new(Shared {
            db: Mutex::new(store::Store::open(":memory:").unwrap()),
            reader: Mutex::new(store::Store::open(":memory:").unwrap()),
            live: Mutex::new(Live::default()),
            elevated: false,
            started: 0,
            cfg: RwLock::new(config::Config::default()),
            cooldown: Mutex::new(HashMap::new()),
            trusted: RwLock::new(HashMap::new()),
            sigs: Mutex::new(HashMap::new()),
            sig_tx: Mutex::new(mpsc::channel().0),
            intel: RwLock::new(intel::Intel::default()),
            threats: RwLock::new(threats::Threats::default().snapshot()),
            repositories: RwLock::new(repositories::Scan::default()),
            repository_refresh: std::sync::atomic::AtomicBool::new(false),
            keys: RwLock::new(keys::Health::default()),
            keys_refresh: std::sync::atomic::AtomicBool::new(false),
            deps: RwLock::new(deps::State::default()),
            deps_refresh: std::sync::atomic::AtomicBool::new(false),
            names: RwLock::new(names::Names::default()),
            capture: capture::Capture::default(),
        })
    }
}
