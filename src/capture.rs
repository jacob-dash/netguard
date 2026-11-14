//! Live packet capture, held in memory only. Uses raw sockets in receive-all mode, which
//! Windows provides without any driver but only to administrators. Captures IP packets on
//! every network adapter (not loopback), keeps the most recent ones, and attributes each
//! to the program that owns its local port.

use crate::decode::{self, Decoded};
use crate::names::Names;
use crate::{Shared, now};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

const MAX_PACKETS: usize = 20_000;
const MAX_BYTES: usize = 48 << 20;
/// Bytes kept per packet. Enough for every header and the start of the content.
const SNAPLEN: usize = 2048;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAIoctl(s: usize, code: u32, in_buf: *const c_void, in_len: u32, out_buf: *mut c_void, out_len: u32, returned: *mut u32, overlapped: *mut c_void, completion: *mut c_void) -> i32;
}
const SIO_RCVALL: u32 = 0x9800_0001;

struct Packet {
    n: u64,
    ts_ms: i64,
    wire_len: usize,
    data: Vec<u8>,
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    transport: &'static str,
    proto: &'static str,
    info: String,
    /// Some(true) when this PC sent it, Some(false) when it received it.
    outbound: Option<bool>,
    process: Option<String>,
}

impl Packet {
    fn remote(&self) -> (IpAddr, u16) {
        if self.outbound == Some(false) { (self.src, self.sport) } else { (self.dst, self.dport) }
    }
    fn local_port(&self) -> u16 {
        if self.outbound == Some(false) { self.dport } else { self.sport }
    }
    fn has_ports(&self) -> bool {
        matches!(self.transport, "TCP" | "UDP")
    }
}

#[derive(Default)]
struct Inner {
    running: bool,
    packets: VecDeque<Packet>,
    bytes: usize,
    next: u64,
    error: Option<String>,
    adapters: Vec<String>,
    locals: HashSet<IpAddr>,
    /// (is TCP, local port) -> owning program.
    owners: HashMap<(bool, u16), String>,
}

#[derive(Default)]
pub struct Capture {
    inner: Mutex<Inner>,
    /// Bumped on every start and stop; reader threads from an older run see the change and exit.
    run: AtomicU64,
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Addresses of this PC's network adapters that carry real traffic.
fn local_addrs() -> Result<Vec<(String, IpAddr)>, String> {
    let nets = Networks::new_with_refreshed_list().map_err(|e| format!("cannot read network adapters: {e}"))?;
    let mut out = Vec::new();
    for (name, data) in nets.iter() {
        for net in data.ip_networks() {
            let usable = match net.addr {
                IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local() && !a.is_unspecified(),
                IpAddr::V6(a) => !a.is_loopback() && !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfe80,
            };
            if usable {
                out.push((name.to_string_lossy().into_owned(), net.addr));
            }
        }
    }
    Ok(out)
}

fn open(ip: IpAddr) -> std::io::Result<Socket> {
    let (domain, protocol) = if ip.is_ipv4() { (Domain::IPV4, 0) } else { (Domain::IPV6, 41) };
    let sock = Socket::new(domain, Type::RAW, Some(Protocol::from(protocol)))?;
    sock.bind(&SocketAddr::new(ip, 0).into())?;
    let (on, mut returned) = (1u32, 0u32);
    // SAFETY: plain ioctl on a socket we own, with a 4-byte input and no output buffer.
    let rc = unsafe {
        WSAIoctl(sock.as_raw_socket() as usize, SIO_RCVALL, &on as *const u32 as *const c_void, 4, std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut(), std::ptr::null_mut())
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    sock.set_read_timeout(Some(Duration::from_millis(400)))?;
    let _ = sock.set_recv_buffer_size(4 << 20);
    Ok(sock)
}

impl Capture {
    pub fn running(&self) -> bool {
        self.inner.lock().unwrap().running
    }

    pub fn start(&self, shared: &Arc<Shared>) -> Result<(), String> {
        if self.running() {
            return Ok(());
        }
        #[cfg(debug_assertions)]
        if let Ok(file) = std::env::var("NETGUARD_REPLAY") {
            return self.replay(shared, &file);
        }
        if !shared.elevated {
            return Err("Packet capture needs netguard to be running as Administrator".into());
        }
        let addrs = local_addrs()?;
        let mut sockets = Vec::new();
        let mut first_error = None;
        for (adapter, ip) in &addrs {
            match open(*ip) {
                Ok(s) => sockets.push((adapter.clone(), s)),
                // IPv6 receive-all is not available everywhere; IPv4 failing is the real problem.
                Err(e) if ip.is_ipv4() => first_error = first_error.or(Some(format!("{adapter} ({ip}): {e}"))),
                Err(_) => {}
            }
        }
        if sockets.is_empty() {
            return Err(first_error.unwrap_or_else(|| "no network adapter with an address was found".into()));
        }

        let run = self.run.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.running = true;
            inner.error = first_error;
            inner.locals = addrs.iter().map(|(_, ip)| *ip).collect();
            let mut adapters: Vec<String> = sockets.iter().map(|(a, _)| a.clone()).collect();
            adapters.dedup();
            inner.adapters = adapters;
        }
        for (adapter, sock) in sockets {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let cap = &shared.capture;
                let mut buf = vec![0u8; 65_536];
                while cap.run.load(Ordering::SeqCst) == run {
                    match (&sock).read(&mut buf) {
                        Ok(n) if n > 0 => cap.ingest(&shared, &buf[..n], now_ms()),
                        Ok(_) => {}
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {}
                        Err(e) if e.raw_os_error() == Some(10040) => {} // datagram larger than our buffer
                        Err(e) => {
                            cap.inner.lock().unwrap().error = Some(format!("{adapter}: {e}"));
                            break;
                        }
                    }
                }
            });
        }
        let shared = shared.clone();
        std::thread::spawn(move || owners_loop(&shared, run));
        Ok(())
    }

    pub fn stop(&self) {
        self.run.fetch_add(1, Ordering::SeqCst);
        self.inner.lock().unwrap().running = false;
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.packets.clear();
        inner.bytes = 0;
    }

    fn ingest(&self, shared: &Shared, data: &[u8], ts_ms: i64) {
        let Some(d) = decode::decode(data, false) else { return };
        let Decoded { src, dst, sport, dport, transport, proto, info, names, .. } = d;
        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.running {
                return;
            }
            let outbound = if inner.locals.contains(&src) {
                Some(true)
            } else if inner.locals.contains(&dst) {
                Some(false)
            } else {
                None
            };
            let mut p = Packet {
                n: inner.next,
                ts_ms,
                wire_len: data.len(),
                data: data[..data.len().min(SNAPLEN)].to_vec(),
                src,
                dst,
                sport,
                dport,
                transport,
                proto,
                info,
                outbound,
                process: None,
            };
            if p.has_ports() {
                p.process = inner.owners.get(&(p.transport == "TCP", p.local_port())).cloned();
            }
            inner.next += 1;
            inner.bytes += p.data.len();
            inner.packets.push_back(p);
            while inner.packets.len() > MAX_PACKETS || inner.bytes > MAX_BYTES {
                match inner.packets.pop_front() {
                    Some(old) => inner.bytes -= old.data.len(),
                    None => break,
                }
            }
        }
        // Names seen on the wire (DNS answers, TLS server names) label addresses everywhere else too.
        if !names.is_empty() {
            let mut fresh = Vec::new();
            {
                let mut known = shared.names.write().unwrap();
                for (ip, name) in names {
                    let ip = ip.to_canonical().to_string();
                    if known.hosts.get(&ip) != Some(&name) {
                        known.hosts.insert(ip.clone(), name.clone());
                        fresh.push((ip, name));
                    }
                }
            }
            if !fresh.is_empty() {
                let db = shared.db.lock().unwrap();
                for (ip, name) in fresh {
                    let _ = db.save_host(&ip, &name, now());
                }
            }
        }
    }

    /// Test aid (debug builds): load packets from a pcap file instead of the network.
    #[cfg(debug_assertions)]
    fn replay(&self, shared: &Arc<Shared>, file: &str) -> Result<(), String> {
        let raw = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
        if raw.len() < 24 || raw[..4] != [0xd4, 0xc3, 0xb2, 0xa1] {
            return Err("not a little-endian pcap file".into());
        }
        let le = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]) as usize;
        let skip = if le(20) == 1 { 14 } else { 0 };
        {
            let mut inner = self.inner.lock().unwrap();
            inner.running = true;
            inner.locals = local_addrs()?.into_iter().map(|(_, ip)| ip).collect();
            inner.adapters = vec![format!("replay of {file}")];
        }
        let mut at = 24;
        while at + 16 <= raw.len() {
            let (secs, micros, len) = (le(at), le(at + 4), le(at + 8));
            at += 16;
            if at + len > raw.len() {
                break;
            }
            if len > skip {
                self.ingest(shared, &raw[at + skip..at + len], secs as i64 * 1000 + micros as i64 / 1000);
            }
            at += len;
        }
        Ok(())
    }

    /// Status plus the newest packets matching a filter, newest first.
    pub fn list(&self, names: &Names, query: &str, limit: usize) -> Value {
        let filter = Filter::parse(query);
        let inner = self.inner.lock().unwrap();
        let mut matched = 0usize;
        let mut rows = Vec::new();
        for p in inner.packets.iter().rev() {
            if !filter.matches(p, names) {
                continue;
            }
            matched += 1;
            if rows.len() < limit {
                let name = |ip: &IpAddr| if inner.locals.contains(ip) { Value::from("This PC") } else { names.hosts.get(&ip.to_string()).map(|h| json!(h)).unwrap_or(Value::Null) };
                rows.push(json!([p.n, p.ts_ms, p.process, p.src, p.sport, p.dst, p.dport, p.proto, p.wire_len, p.info, p.outbound, name(&p.src), name(&p.dst), p.transport]));
            }
        }
        json!({
            "running": inner.running, "error": inner.error, "adapters": inner.adapters,
            "held": inner.packets.len(), "seen": inner.next, "matched": matched, "bytes": inner.bytes,
            "capacity": MAX_PACKETS, "packets": rows,
        })
    }

    /// One packet taken apart layer by layer, with its bytes.
    pub fn detail(&self, names: &Names, n: u64) -> Option<Value> {
        let inner = self.inner.lock().unwrap();
        let first = inner.packets.front()?.n;
        let p = inner.packets.get(n.checked_sub(first)? as usize)?;
        let d = decode::decode_sized(&p.data, p.wire_len, true)?;
        let (remote_ip, remote_port) = p.remote();
        let mut layers = vec![json!({"title": format!("Packet {}", p.n), "fields": [
            ["Direction", match p.outbound { Some(true) => "Sent by this PC", Some(false) => "Received by this PC", None => "Passing by (not addressed to this PC)" }],
            ["Program", p.process.as_deref().unwrap_or(if p.has_ports() { "Unknown (the connection closed before it could be matched)" } else { "Not tied to a program" })],
            ["Size", if p.data.len() < p.wire_len { format!("{} bytes on the wire, first {} kept", p.wire_len, p.data.len()) } else { format!("{} bytes", p.wire_len) }],
        ]})];
        layers.extend(d.layers.into_iter().map(|l| json!({"title": l.title, "fields": l.fields})));
        Some(json!({
            "n": p.n, "ts_ms": p.ts_ms, "proto": p.proto, "info": p.info, "layers": layers,
            "hex": p.data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "remote_ip": remote_ip, "remote_port": remote_port, "has_ports": p.has_ports(), "local": p.outbound.is_some(),
            "host": names.hosts.get(&remote_ip.to_string()),
        }))
    }

    /// The held packets as a pcap file (raw IP link type) that Wireshark opens directly.
    pub fn pcap(&self, names: &Names, query: &str) -> Vec<u8> {
        let filter = Filter::parse(query);
        let inner = self.inner.lock().unwrap();
        let mut out = Vec::with_capacity(inner.bytes + inner.packets.len() * 16 + 24);
        out.extend([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        out.extend([0u8; 8]);
        out.extend(65_535u32.to_le_bytes());
        out.extend(101u32.to_le_bytes());
        for p in inner.packets.iter().filter(|p| filter.matches(p, names)) {
            out.extend(((p.ts_ms / 1000) as u32).to_le_bytes());
            out.extend(((p.ts_ms % 1000 * 1000) as u32).to_le_bytes());
            out.extend((p.data.len() as u32).to_le_bytes());
            out.extend((p.wire_len as u32).to_le_bytes());
            out.extend(&p.data);
        }
        out
    }
}

/// Keep the port -> program table fresh while a capture runs, and label packets that
/// arrived before their connection showed up in it.
fn owners_loop(shared: &Shared, run: u64) {
    let Ok(mut sys) = System::new() else { return };
    let mut programs: HashMap<u32, String> = HashMap::new();
    let mut round = 0u32;
    while shared.capture.run.load(Ordering::SeqCst) == run {
        if let Ok(sockets) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP | ProtocolFlags::UDP) {
            // Process ids get reused: forget what we knew every so often.
            round += 1;
            if round % 30 == 0 {
                programs.clear();
            }
            let mut owners = HashMap::new();
            for s in &sockets {
                let (tcp, port) = match &s.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(t) => (true, t.local_port),
                    ProtocolSocketInfo::Udp(u) => (false, u.local_port),
                };
                let pid = s.associated_pids.first().copied().unwrap_or(0);
                let program = programs.entry(pid).or_insert_with(|| {
                    if pid == 0 || pid == 4 {
                        return "System".into();
                    }
                    let spid = Pid::from_u32(pid);
                    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, ProcessRefreshKind::nothing());
                    sys.process(spid).map(|p| p.name().to_string_lossy().into_owned()).unwrap_or_else(|| "(exited)".into())
                });
                owners.insert((tcp, port), program.clone());
            }
            let mut inner = shared.capture.inner.lock().unwrap();
            for p in inner.packets.iter_mut().rev().take(4000) {
                if p.process.is_none() && p.has_ports() {
                    p.process = owners.get(&(p.transport == "TCP", p.local_port())).cloned();
                }
            }
            inner.owners = owners;
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
}

enum Term {
    Port(u16),
    Ip(String),
    Proto(String),
    App(String),
    Outbound(bool),
    Text(String),
}

/// Space-separated terms that must all match. `port:443`, `ip:1.2.3.4`, `proto:dns`,
/// `app:chrome`, `dir:out`, or any text; a leading `-` excludes instead.
struct Filter(Vec<(bool, Term)>);

impl Filter {
    fn parse(query: &str) -> Filter {
        Filter(
            query
                .split_whitespace()
                .take(12)
                .map(|word| {
                    let (negate, word) = match word.strip_prefix('-') {
                        Some(rest) if !rest.is_empty() => (true, rest),
                        _ => (false, word),
                    };
                    let lower = word.to_lowercase();
                    let term = match lower.split_once(':') {
                        Some(("port", v)) if v.parse::<u16>().is_ok() => Term::Port(v.parse().unwrap()),
                        Some(("ip", v)) => Term::Ip(v.to_string()),
                        Some(("proto", v)) => Term::Proto(v.to_string()),
                        Some(("app", v)) => Term::App(v.to_string()),
                        Some(("dir", "out")) => Term::Outbound(true),
                        Some(("dir", "in")) => Term::Outbound(false),
                        _ => Term::Text(lower),
                    };
                    (negate, term)
                })
                .collect(),
        )
    }

    fn matches(&self, p: &Packet, names: &Names) -> bool {
        self.0.iter().all(|(negate, term)| {
            let hit = match term {
                Term::Port(port) => p.has_ports() && (p.sport == *port || p.dport == *port),
                Term::Ip(ip) => p.src.to_string() == *ip || p.dst.to_string() == *ip,
                Term::Proto(name) => p.proto.eq_ignore_ascii_case(name) || p.transport.eq_ignore_ascii_case(name),
                Term::App(name) => p.process.as_ref().is_some_and(|x| x.to_lowercase().contains(name)),
                Term::Outbound(out) => p.outbound == Some(*out),
                Term::Text(text) => {
                    let host = |ip: &IpAddr| names.hosts.get(&ip.to_string()).map(String::as_str).unwrap_or("");
                    format!("{} {} {} {} {} {} {} {}", p.src, p.dst, p.proto, p.transport, p.process.as_deref().unwrap_or(""), p.info, host(&p.src), host(&p.dst))
                        .to_lowercase()
                        .contains(text)
                }
            };
            hit != *negate
        })
    }
}
