use crate::store::Store;
use crate::{Shared, block, names, now, sigs};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

const DASHBOARD: &str = include_str!("dashboard.html");
/// The page is one self-contained file: nothing may be loaded from, or sent to, anywhere else.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const REVIEW_DAYS: i64 = 7;

/// Figures of the longer windows, kept for a moment: (window, start, until when, figures). They are the same for every
/// page that is open, and a week's worth is read from hundreds of thousands of rows.
static FIGURES: Mutex<Vec<(&str, i64, Instant, Value)>> = Mutex::new(Vec::new());

/// The dashboard over https under a local name.
pub struct Https {
    pub name: String,
    pub addr: SocketAddr,
    pub setup: crate::tls::Setup,
}

/// Starts the web servers. Returns the https address if that one is being served.
pub fn start(shared: Arc<Shared>, listen: &str, https: Option<Https>) -> Result<Option<String>, String> {
    let server = Arc::new(Server::http(listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?);
    let loopback = server.server_addr().to_ip().map(|a| a.ip().is_loopback()).unwrap_or(false);
    let port = server.server_addr().to_ip().map(|a| a.port()).unwrap_or(0);
    // On loopback, only answer requests addressed to us by name: stops other sites reading the API via DNS rebinding.
    let mut hosts: Option<Vec<String>> = loopback.then(|| vec![format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")]);
    let mut servers = vec![server];
    let mut https_url = None;

    if let Some(h) = https {
        let url = crate::tls::url(&h.name, h.addr.port());
        match Server::https(h.addr, tiny_http::SslConfig { certificate: h.setup.cert_pem, private_key: h.setup.key_pem }) {
            Ok(secure) => {
                servers.push(Arc::new(secure));
                if let Some(hosts) = hosts.as_mut() {
                    hosts.extend([h.name.clone(), format!("{}:{}", h.name, h.addr.port()), h.addr.to_string(), h.addr.ip().to_string()]);
                }
                // Typing just the name into a browser asks for plain http first: send it on to https.
                match Server::http((h.addr.ip(), 80)) {
                    Ok(plain) => {
                        let to = url.trim_end_matches('/').to_string();
                        std::thread::spawn(move || {
                            for rq in plain.incoming_requests() {
                                let mut response = Response::empty(308);
                                if let Ok(location) = Header::from_bytes(&b"Location"[..], format!("{to}{}", rq.url()).as_bytes()) {
                                    response.add_header(location);
                                }
                                let _ = rq.respond(response);
                            }
                        });
                    }
                    Err(e) => eprintln!("note: http://{}/ will not redirect to https ({e}); use {url}", h.name),
                }
                https_url = Some(url);
            }
            Err(e) => eprintln!("https is off: cannot listen on {}: {e}", h.addr),
        }
    }

    for server in servers {
        for _ in 0..3 {
            let (server, shared, hosts) = (server.clone(), shared.clone(), hosts.clone());
            std::thread::spawn(move || {
                while let Ok(rq) = server.recv() {
                    handle(&shared, hosts.as_deref(), rq);
                }
            });
        }
    }
    Ok(https_url)
}

fn reply(rq: Request, status: u16, content_type: &str, body: String) {
    reply_with(rq, status, content_type, body.into_bytes(), None);
}

fn reply_with(rq: Request, status: u16, content_type: &str, body: Vec<u8>, download_as: Option<&str>) {
    let mut response = Response::from_data(body).with_status_code(status);
    let disposition = download_as.map(|name| format!("attachment; filename=\"{name}\""));
    if let Some(d) = &disposition {
        response.add_header(Header::from_bytes(&b"Content-Disposition"[..], d.as_bytes()).unwrap());
    }
    for (name, value) in [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("Content-Security-Policy", CSP),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
    ] {
        response.add_header(Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap());
    }
    let _ = rq.respond(response);
}

fn header(rq: &Request, name: &'static str) -> Option<String> {
    rq.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str().to_string())
}

/// One query-string value, percent-decoded.
fn param(query: &str, name: &str) -> String {
    let raw = query.split('&').find_map(|kv| kv.strip_prefix(name).and_then(|v| v.strip_prefix('='))).unwrap_or("");
    let bytes = raw.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        let hex = (bytes[i] == b'%').then(|| raw.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        match (hex, bytes[i]) {
            (Some(b), _) => {
                out.push(b);
                i += 2;
            }
            (None, b'+') => out.push(b' '),
            (None, b) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).chars().take(200).collect()
}

fn handle(shared: &Arc<Shared>, hosts: Option<&[String]>, mut rq: Request) {
    if let Some(hosts) = hosts {
        if !header(&rq, "Host").is_some_and(|h| hosts.contains(&h.to_lowercase())) {
            return reply(rq, 403, "text/plain", "forbidden".into());
        }
    }
    let url = rq.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    match (rq.method().clone(), path) {
        (Method::Get, "/") => reply(rq, 200, "text/html; charset=utf-8", DASHBOARD.into()),
        (Method::Get, "/api/threats") => {
            let body = shared.threats.read().unwrap().to_string();
            reply(rq, 200, "application/json", body)
        }
        (Method::Get, "/api/repository-threats") => {
            let repositories = shared.repositories.read().unwrap().clone();
            let public = shared.threats.read().unwrap();
            let body = repositories.snapshot(&public).to_string();
            drop(public);
            reply(rq, 200, "application/json", body)
        }
        (Method::Get, "/api/deps") => {
            let mut body = serde_json::to_value(&*shared.deps.read().unwrap()).unwrap_or_default();
            body["now"] = json!(now());
            reply(rq, 200, "application/json", body.to_string())
        }
        (Method::Get, "/api/keys") => {
            let body = shared.keys.read().unwrap().snapshot().to_string();
            reply(rq, 200, "application/json", body)
        }
        (Method::Get, "/api/dashboard") => {
            let window = query.split('&').find_map(|kv| kv.strip_prefix("window=")).unwrap_or("1h");
            match dashboard(shared, window) {
                Ok(body) => reply(rq, 200, "application/json", body),
                Err(e) => reply(rq, 500, "application/json", json!({"error": e}).to_string()),
            }
        }
        (Method::Get, "/api/capture") => {
            let names = shared.names.read().unwrap();
            let body = shared.capture.list(&names, &param(query, "q"), 400);
            drop(names);
            reply(rq, 200, "application/json", body.to_string())
        }
        (Method::Get, "/api/packet") => {
            let names = shared.names.read().unwrap();
            let found = param(query, "n").parse().ok().and_then(|n| shared.capture.detail(&names, n));
            drop(names);
            match found {
                Some(body) => reply(rq, 200, "application/json", body.to_string()),
                None => reply(rq, 404, "application/json", json!({"error": "that packet is no longer held"}).to_string()),
            }
        }
        (Method::Get, "/api/capture.pcap") => {
            let names = shared.names.read().unwrap();
            let file = shared.capture.pcap(&names, &param(query, "q"));
            drop(names);
            reply_with(rq, 200, "application/vnd.tcpdump.pcap", file, Some("netguard-capture.pcap"))
        }
        (Method::Post, "/api/ack" | "/api/trust" | "/api/untrust" | "/api/capture" | "/api/block" | "/api/unblock" | "/api/repository-refresh" | "/api/keys-refresh" | "/api/deps-refresh") => {
            // Changes are only accepted from the dashboard itself: a custom header no other
            // website can attach, and an Origin (when the browser sends one) that is ours.
            let own_origin = header(&rq, "Origin").is_none_or(|o| hosts.is_none_or(|h| h.iter().any(|h| o == format!("http://{h}") || o == format!("https://{h}"))));
            if header(&rq, "X-Netguard").is_none() || !own_origin {
                return reply(rq, 403, "text/plain", "forbidden".into());
            }
            let mut body = String::new();
            if rq.as_reader().take(65_536).read_to_string(&mut body).is_err() {
                return reply(rq, 400, "text/plain", "bad request".into());
            }
            let Ok(body) = serde_json::from_str::<Value>(&body) else {
                return reply(rq, 400, "text/plain", "bad request".into());
            };
            match change(shared, path, &body) {
                Ok(()) => reply(rq, 200, "application/json", "{}".into()),
                Err(e) => reply(rq, 400, "application/json", json!({"error": e}).to_string()),
            }
        }
        (Method::Get | Method::Post, _) => reply(rq, 404, "text/plain", "not found".into()),
        _ => reply(rq, 405, "text/plain", "method not allowed".into()),
    }
}

fn change(shared: &Arc<Shared>, path: &str, body: &Value) -> Result<(), String> {
    match path {
        "/api/keys-refresh" => {
            if !shared.cfg.read().unwrap().keys.enabled { return Err("Key checks are off in netguard.toml".into()); }
            shared.keys_refresh.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        "/api/deps-refresh" => {
            if !shared.cfg.read().unwrap().deps.enabled { return Err("Dependency checks are off in netguard.toml".into()); }
            shared.deps_refresh.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        "/api/repository-refresh" => {
            if !shared.cfg.read().unwrap().repositories.enabled { return Err("Repository checking is disabled in netguard.toml".into()); }
            shared.repository_refresh.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        "/api/ack" => {
            let ids: Vec<i64> = body["ids"].as_array().ok_or("ids missing")?.iter().filter_map(Value::as_i64).collect();
            shared.db.lock().unwrap().ack(&ids).map_err(|e| e.to_string())
        }
        "/api/trust" => {
            let id = body["id"].as_i64().ok_or("id missing")?;
            // An exception for an unsigned program covers the file as it is now, not whatever replaces it.
            let pin = |rule: &str, program: &str| {
                let sigs = shared.sigs.lock().unwrap();
                let hash = &sigs.get(&program.to_lowercase())?.hash;
                (sigs::PINNED.contains(&rule) && hash.len() == 64).then(|| hash.clone())
            };
            let db = shared.db.lock().unwrap();
            match db.trust_alert(id, now(), pin).map_err(|e| e.to_string())? {
                Some((key, hash)) => {
                    shared.trusted.write().unwrap().insert(key, hash);
                    Ok(())
                }
                None => Err("this detection cannot be allowed permanently".into()),
            }
        }
        "/api/untrust" => {
            let key = body["key"].as_str().ok_or("key missing")?;
            shared.db.lock().unwrap().untrust(key).map_err(|e| e.to_string())?;
            shared.trusted.write().unwrap().remove(key);
            Ok(())
        }
        "/api/capture" => match body["action"].as_str() {
            Some("start") => shared.capture.start(shared),
            Some("stop") => Ok(shared.capture.stop()),
            Some("clear") => Ok(shared.capture.clear()),
            _ => Err("unknown action".into()),
        },
        "/api/block" => {
            if !shared.elevated {
                return Err("Blocking needs netguard to be running as Administrator".into());
            }
            let text = |key: &str| body[key].as_str().map(str::trim).filter(|s| !s.is_empty());
            let (program, ip) = (text("program"), text("ip"));
            if let Some(ip) = ip {
                let addr: IpAddr = ip.parse().map_err(|_| "that is not an IP address")?;
                if addr.is_loopback() || addr.is_unspecified() {
                    return Err("that address is this PC itself".into());
                }
            }
            let label = match program {
                Some(p) => {
                    let path = Path::new(p);
                    if !path.is_file() {
                        return Err("that program file no longer exists".into());
                    }
                    // Cutting a Windows component off from everything takes DNS, updates and sign-in down with it.
                    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
                    if ip.is_none() && p.to_lowercase().starts_with(&windows) {
                        return Err("That is a Windows system program: blocking it everywhere would break networking. Block the address instead".into());
                    }
                    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
                }
                None if ip.is_some() => "any-program".to_string(),
                None => return Err("nothing to block".into()),
            };
            let name = block::rule_name(&label, ip.unwrap_or("everywhere"));
            let reason: String = text("reason").unwrap_or("blocked from the dashboard").chars().take(80).collect();
            // The firewall call takes a second or two: do not hold the database while it runs.
            block::add(&name, &reason, program, ip)?;
            shared.db.lock().unwrap().add_block(&name, now(), &reason, program, ip).map_err(|e| e.to_string())
        }
        _ => {
            let name = body["name"].as_str().ok_or("name missing")?;
            block::remove(name)?;
            shared.db.lock().unwrap().del_block(name).map_err(|e| e.to_string())
        }
    }
}

/// Add what we know beyond the raw numbers: the service inside svchost, the DNS name of the
/// remote address, and the program's signature verdict.
fn annotate(v: &mut Value, names: &names::Names, sigs: &HashMap<String, sigs::Sig>) {
    let service = names.service(v["process"].as_str().unwrap_or(""), v["pid"].as_u64().unwrap_or(0) as u32).map(str::to_string);
    let host = v["remote_ip"].as_str().and_then(|ip| names.hosts.get(ip)).cloned();
    let sig = v["exe"].as_str().and_then(|e| sigs.get(&e.to_lowercase())).map(|s| json!(s));
    for (key, value) in [("service", service.map(Value::from)), ("host", host.map(Value::from)), ("sig", sig)] {
        if let Some(value) = value {
            v[key] = value;
        }
    }
}

fn figures(db: &Store, window: &'static str, since: i64, bucket: i64, keep: u64) -> Result<Value, String> {
    if keep > 0 {
        let held = FIGURES.lock().unwrap();
        if let Some(f) = held.iter().find(|f| f.0 == window && f.1 == since && Instant::now() < f.2) {
            return Ok(f.3.clone());
        }
    }
    let v = db.analytics(since, bucket).map_err(|e| e.to_string())?;
    if keep > 0 {
        let mut held = FIGURES.lock().unwrap();
        held.retain(|f| f.0 != window);
        held.push((window, since, Instant::now() + Duration::from_secs(keep), v.clone()));
    }
    Ok(v)
}

fn dashboard(shared: &Shared, window: &str) -> Result<String, String> {
    let (window, span, bucket, keep) = match window {
        "24h" => ("24h", 86_400, 900, 30),
        "7d" => ("7d", 604_800, 10_800, 120),
        _ => ("1h", 3_600, 60, 0),
    };
    let t = now();
    let since = (t - span) / bucket * bucket + bucket;
    let (mut v, mut review, trusted, blocks) = {
        let db = shared.reader.lock().unwrap();
        let mut review = db.review(t - REVIEW_DAYS * 86_400, since).map_err(|e| e.to_string())?;
        // The list belongs to the program: once per program is enough, on its newest entry.
        let mut listed = HashSet::new();
        for a in review.open.iter_mut().chain(review.window.iter_mut()).filter(|a| a["rule"] == "beaconing") {
            if let Some(owner) = a["owner"].as_str().filter(|o| listed.insert(o.to_string())) {
                a["checkins"] = db.beacons_of(owner, t - 86_400).map_err(|e| e.to_string())?;
            }
        }
        (
            figures(&db, window, since, bucket, keep)?,
            review,
            db.trusted().map_err(|e| e.to_string())?,
            db.blocks().map_err(|e| e.to_string())?,
        )
    };

    let names = shared.names.read().unwrap();
    {
        let sigs = shared.sigs.lock().unwrap();
        for a in review.open.iter_mut().chain(review.window.iter_mut()) {
            annotate(a, &names, &sigs);
        }
    }
    for d in v["top_dests"].as_array_mut().into_iter().flatten() {
        if let Some(host) = d["ip"].as_str().and_then(|ip| names.hosts.get(ip)) {
            d["host"] = json!(host);
        }
    }

    v["review"] = json!(review.open);
    v["routine_open"] = json!(review.routine);
    v["alerts"] = json!(review.window);
    v["trusted"] = json!(trusted);
    v["blocks"] = json!(blocks);
    v["capturing"] = json!(shared.capture.running());

    let live = shared.live.lock().unwrap();
    let mut conns = live.conns.clone();
    conns.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.started.cmp(&a.started)));
    let processes: HashSet<u32> = conns.iter().map(|c| c.pid).collect();
    v["live"] = json!({
        "active": conns.len(),
        "outbound": conns.iter().filter(|c| c.direction == "out").count(),
        "processes": processes.len(),
        "rx_rate": live.rx_rate,
        "tx_rate": live.tx_rate,
        "learning": live.learning,
        "tracing": shared.cfg.read().unwrap().settings.event_tracing.then_some(live.tracing),
        "config_error": live.config_error,
    });

    let sigs = shared.sigs.lock().unwrap();
    v["connections"] = conns
        .iter()
        .map(|c| {
            let mut j = json!(c);
            annotate(&mut j, &names, &sigs);
            j
        })
        .collect();
    let checked = sigs.values().filter(|s| s.status != "Checking").count();
    let unsigned = sigs.values().filter(|s| s.bad()).count();
    drop(sigs);

    let detect = {
        let c = shared.cfg.read().unwrap();
        json!({
            "new_process": c.detect.new_process, "new_listener": c.detect.new_listener, "unsigned": c.detect.unsigned,
            "beaconing": c.detect.beaconing, "autostart": c.detect.autostart, "defender": c.detect.defender, "system": c.detect.system,
        })
    };
    let intel = shared.intel.read().unwrap();
    v["protection"] = json!({
        "defender": live.defender,
        "watched": live.watched,
        "issues": live.issues,
        "intel": {"count": intel.count, "updated": intel.updated, "error": intel.error, "sources": intel.sources},
        "signatures": {"checked": checked, "unsigned": unsigned},
        "detect": detect,
    });
    drop(intel);
    v["rules"] = json!(live.rules);
    v["now"] = json!(t);
    v["started"] = json!(shared.started);
    v["elevated"] = json!(shared.elevated);
    v["window"] = json!(window);
    v["since"] = json!(since);
    v["bucket"] = json!(bucket);
    Ok(v.to_string())
}
