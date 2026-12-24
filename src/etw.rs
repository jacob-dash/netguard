//! Connections as they happen, from Windows' own event tracing. Unlike a once-a-second look at the connection
//! table this sees connections that last milliseconds, UDP (QUIC, DNS, calls, games), and the name of a program
//! that has already exited. Needs Administrator; without it, or if the trace stops, the monitor polls instead.
//!
//! Windows filters by event number before anything reaches us, so per-packet TCP events cost nothing. The one
//! per-packet event taken is "UDP datagram sent", cut down here to one report per flow every 20 seconds.

use crate::rules::{self, Scope};
use crate::win::{self, Process, TICKS_PER_SEC, Ticks};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::core::GUID;

pub const SESSION: &str = "netguard-net";
/// For `netguard trace`, so that measuring never ends the running copy's session.
pub const TRIAL: &str = "netguard-trial";
/// Waiting events the monitor may fall behind by. Past this they are dropped and counted; the regular look at
/// the connection table still finds what is open.
const QUEUE: usize = 20_000;
const UDP_REPORT: Ticks = 20 * TICKS_PER_SEC;
/// How long an exited program is remembered for connections that are reported late.
const REMEMBER: Ticks = 600 * TICKS_PER_SEC;

const NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const DNS: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Opened { pid: u32, local_port: u16, remote: IpAddr, remote_port: u16, outbound: bool, at: Ticks },
    Closed { pid: u32, local_port: u16, remote: IpAddr, remote_port: u16, at: Ticks },
    /// A UDP flow to the internet is in use.
    Udp { pid: u32, local_port: u16, remote: IpAddr, remote_port: u16, at: Ticks },
    /// A program looked up a name.
    Name { host: String, addresses: Vec<IpAddr> },
}

struct Life {
    created: Ticks,
    exited: Option<Ticks>,
    exe: String,
}

/// Which program had which process id, and when.
#[derive(Default)]
pub struct Lives {
    by_pid: HashMap<u32, Vec<Life>>,
    last_prune: Ticks,
}

impl Lives {
    fn started(&mut self, pid: u32, created: Ticks, exe: String) {
        let lives = self.by_pid.entry(pid).or_default();
        if !lives.iter().any(|l| l.created == created) {
            lives.push(Life { created, exited: None, exe });
        }
    }

    fn exited(&mut self, pid: u32, created: Ticks, at: Ticks) {
        if let Some(l) = self.by_pid.get_mut(&pid).and_then(|l| l.iter_mut().find(|l| l.created == created)) {
            l.exited = Some(at);
        }
        if at - self.last_prune > 60 * TICKS_PER_SEC {
            self.last_prune = at;
            self.by_pid.retain(|_, lives| {
                lives.retain(|l| l.exited.is_none_or(|e| at - e < REMEMBER));
                !lives.is_empty()
            });
        }
    }

    /// The program that had this id at that moment, if it started while we were watching.
    pub fn at(&self, pid: u32, at: Ticks) -> Option<Process> {
        let l = self.by_pid.get(&pid)?.iter().filter(|l| l.created <= at).max_by_key(|l| l.created)?;
        l.exited.is_none_or(|e| at <= e).then(|| Process { name: win::file_name(&l.exe).to_string(), exe: Some(l.exe.clone()), created: l.created })
    }
}

#[derive(Default)]
pub struct Counters {
    pub events: AtomicU64,
    pub udp_packets: AtomicU64,
    /// Events the monitor was too far behind to take.
    pub dropped: AtomicU64,
}

pub struct Trace {
    pub events: Receiver<Event>,
    pub lives: Arc<Mutex<Lives>>,
    pub counters: Arc<Counters>,
    session: CONTROLTRACE_HANDLE,
    name: &'static str,
}

/// The path as programs write it, if the drive or share is known.
fn readable(drives: &[(String, String)], image: &str) -> Option<String> {
    drives.iter().find_map(|(device, drive)| Some(format!("{drive}{}", image.strip_prefix(device.as_str())?)))
}

/// What the callback works with. It is only ever called on the one thread running ProcessTrace.
struct Sink {
    to: SyncSender<Event>,
    lives: Arc<Mutex<Lives>>,
    counters: Arc<Counters>,
    udp: HashMap<(u32, u16, IpAddr, u16), Ticks>,
    udp_pruned: Ticks,
    drives: Vec<(String, String)>,
}

/// Reads fields one after another out of an event's packed data; None once it runs out.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn ticks(&mut self) -> Option<Ticks> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn port(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn text(&mut self) -> Option<String> {
        let units: Vec<u16> = self.0.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
        self.take((units.len() * 2 + 2).min(self.0.len()))?;
        Some(String::from_utf16_lossy(&units))
    }
    fn sid(&mut self) -> Option<()> {
        let parts = *self.0.get(1)? as usize;
        self.take(8 + 4 * parts).map(|_| ())
    }
}

/// (process id, remote address, remote port, local port) of a Kernel-Network event.
fn endpoint(data: &[u8], v6: bool) -> Option<(u32, IpAddr, u16, u16)> {
    let mut f = Fields(data);
    let pid = f.u32()?;
    f.u32()?; // size
    let remote = if v6 {
        let a: [u8; 16] = f.take(16)?.try_into().ok()?;
        f.take(16)?;
        IpAddr::from(Ipv6Addr::from(a)).to_canonical()
    } else {
        let a: [u8; 4] = f.take(4)?.try_into().ok()?;
        f.take(4)?;
        IpAddr::from(Ipv4Addr::from(a))
    };
    Some((pid, remote, f.port()?, f.port()?))
}

/// (process id, start time, program path) of a Kernel-Process start event.
fn process_start(version: u8, data: &[u8]) -> Option<(u32, Ticks, String)> {
    let mut f = Fields(data);
    let pid = f.u32()?;
    if version >= 3 {
        f.take(8)?; // sequence number
    }
    let created = f.ticks()?;
    match version {
        0 => f.take(8)?,                // parent, session
        1 | 2 => f.take(12)?,           // and flags
        _ => f.take(4 + 8 + 4 + 4 + 8)?, // parent, its sequence number, session, flags, two about elevation
    };
    if version >= 3 {
        f.sid()?;
    }
    Some((pid, created, f.text()?))
}

/// (process id, start time, exit time) of a Kernel-Process stop event.
fn process_stop(version: u8, data: &[u8]) -> Option<(u32, Ticks, Ticks)> {
    let mut f = Fields(data);
    let pid = f.u32()?;
    if version >= 2 {
        f.take(8)?;
    }
    Some((pid, f.ticks()?, f.ticks()?))
}

/// A finished lookup: the name, and the addresses in its answer.
fn lookup(data: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let mut f = Fields(data);
    let host = f.text()?.trim_end_matches('.').to_lowercase();
    f.u32()?; // type
    f.take(8)?; // options
    if f.u32()? != 0 || host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let addresses: Vec<IpAddr> = f.text()?.split(';').filter_map(|a| a.trim().parse::<IpAddr>().ok()).map(|a| a.to_canonical()).collect();
    (!addresses.is_empty()).then_some((host, addresses))
}

impl Sink {
    fn send(&self, e: Event) {
        if self.to.try_send(e).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
        }
    }

    fn take(&mut self, provider: &GUID, id: u16, version: u8, at: Ticks, data: &[u8]) -> Option<()> {
        self.counters.events.fetch_add(1, Relaxed);
        match (provider.data1, id) {
            (0x7dd42a49, _) => {
                let (pid, remote, remote_port, local_port) = endpoint(data, matches!(id, 26..=34 | 58..=59))?;
                if remote.is_loopback() || remote.is_unspecified() || remote_port == 0 {
                    return None;
                }
                match id {
                    12 | 28 => self.send(Event::Opened { pid, local_port, remote, remote_port, outbound: true, at }),
                    15 | 31 => self.send(Event::Opened { pid, local_port, remote, remote_port, outbound: false, at }),
                    13 | 29 => self.send(Event::Closed { pid, local_port, remote, remote_port, at }),
                    42 | 58 => {
                        self.counters.udp_packets.fetch_add(1, Relaxed);
                        let key = (pid, local_port, remote, remote_port);
                        // Looked up before the address is classified: nearly every datagram belongs to a known flow.
                        if self.udp.get(&key).is_some_and(|last| at - last < UDP_REPORT) || rules::classify(remote) != Scope::Public {
                            return None;
                        }
                        self.udp.insert(key, at);
                        if at - self.udp_pruned > 60 * TICKS_PER_SEC {
                            self.udp_pruned = at;
                            self.udp.retain(|_, last| at - *last < 2 * UDP_REPORT);
                        }
                        self.send(Event::Udp { pid, local_port, remote, remote_port, at });
                    }
                    _ => {}
                }
            }
            (0x22fb2cd6, 1) => {
                let (pid, created, image) = process_start(version, data)?;
                let mut exe = readable(&self.drives, &image);
                if exe.is_none() {
                    self.drives = win::device_paths(); // a stick or image mounted since the last look
                    exe = readable(&self.drives, &image);
                }
                let exe = exe.unwrap_or(image);
                self.lives.lock().unwrap().started(pid, created, exe);
            }
            (0x22fb2cd6, 2) => {
                let (pid, created, exited) = process_stop(version, data)?;
                self.lives.lock().unwrap().exited(pid, created, exited);
            }
            (0x1c95126e, 3008) => {
                let (host, addresses) = lookup(data)?;
                self.send(Event::Name { host, addresses });
            }
            _ => {}
        }
        None
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    unsafe {
        let r = &*record;
        let sink = &mut *r.UserContext.cast::<Sink>();
        let data = if r.UserData.is_null() { &[][..] } else { std::slice::from_raw_parts(r.UserData.cast::<u8>(), r.UserDataLength as usize) };
        let d = &r.EventHeader.EventDescriptor;
        sink.take(&r.EventHeader.ProviderId, d.Id, d.Version, r.EventHeader.TimeStamp, data);
    }
}

/// EVENT_TRACE_PROPERTIES with room for the session name behind it.
#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

fn properties() -> Box<Properties> {
    const SHARED_BUFFERS: u32 = 0x1000_0000; // one set of buffers instead of one per processor: far less memory
    let mut p: Box<Properties> = Box::new(unsafe { std::mem::zeroed() });
    p.head.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.head.Wnode.ClientContext = 1;
    p.head.BufferSize = 64;
    p.head.MinimumBuffers = 4;
    p.head.MaximumBuffers = 64;
    p.head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | SHARED_BUFFERS;
    p.head.FlushTimer = 1;
    p.head.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
    p
}

fn stop_session(name: &str) {
    let mut p = properties();
    unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, win::wide(name).as_ptr(), &mut p.head, EVENT_TRACE_CONTROL_STOP) };
}

fn enable(session: CONTROLTRACE_HANDLE, provider: &GUID, keywords: u64, ids: &[u16]) -> Result<(), String> {
    // EVENT_FILTER_EVENT_ID: keep-these flag, reserved byte, count, then the event numbers.
    let mut filter: Vec<u16> = vec![1, ids.len() as u16];
    filter.extend(ids);
    let mut descriptor = EVENT_FILTER_DESCRIPTOR { Ptr: filter.as_ptr() as u64, Size: (filter.len() * 2) as u32, Type: EVENT_FILTER_TYPE_EVENT_ID };
    let mut params: ENABLE_TRACE_PARAMETERS = unsafe { std::mem::zeroed() };
    params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.EnableFilterDesc = &mut descriptor;
    params.FilterDescCount = 1;
    match unsafe { EnableTraceEx2(session, provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, keywords, 0, 0, &params) } {
        0 => Ok(()),
        e => Err(format!("cannot switch on an event source (error {e})")),
    }
}

/// Begin tracing. The events stop, and the channel closes, if anything ends the session.
pub fn start(name: &'static str) -> Result<Trace, String> {
    // Left behind by a copy that was killed: Windows keeps a session until it is stopped by name.
    stop_session(name);
    let mut session = CONTROLTRACE_HANDLE { Value: 0 };
    let mut p = properties();
    match unsafe { StartTraceW(&mut session, win::wide(name).as_ptr(), &mut p.head) } {
        0 => {}
        5 => return Err("event tracing needs Administrator".into()),
        e => return Err(format!("cannot start event tracing (error {e})")),
    }
    let (to, events) = sync_channel(QUEUE);
    let (lives, counters) = (Arc::new(Mutex::new(Lives::default())), Arc::new(Counters::default()));
    let trace = Trace { events, lives: lives.clone(), counters: counters.clone(), session, name }; // stops the session when dropped

    enable(session, &PROCESS, 0x10, &[1, 2])?;
    enable(session, &NETWORK, 0x30, &[12, 13, 15, 28, 29, 31, 42, 58])?;
    enable(session, &DNS, 0, &[3008])?;

    let sink = Box::new(Sink { to, lives, counters, udp: HashMap::new(), udp_pruned: 0, drives: win::device_paths() });
    let (ready, opened) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let context = Box::into_raw(sink);
        let mut name = win::wide(name);
        let mut log: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        log.LoggerName = name.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_event);
        log.Context = context.cast::<c_void>();
        let handle = unsafe { OpenTraceW(&mut log) };
        let ok = handle.Value != u64::MAX;
        let _ = ready.send(ok);
        if ok {
            unsafe {
                ProcessTrace(&handle, 1, null(), null()); // returns when the session ends
                CloseTrace(handle);
            }
        }
        // Dropping the sender tells the monitor the trace is over.
        drop(unsafe { Box::from_raw(context) });
    });
    if opened.recv() != Ok(true) {
        return Err("cannot read the event trace".into());
    }
    Ok(trace)
}

impl Trace {
    /// Events Windows itself had to throw away because its buffers were full.
    pub fn lost(&self) -> u32 {
        let mut p = properties();
        let status = unsafe { ControlTraceW(self.session, null(), &mut p.head, EVENT_TRACE_CONTROL_QUERY) };
        if status == 0 { p.head.EventsLost + p.head.RealTimeBuffersLost } else { 0 }
    }

    /// Kilobytes of memory Windows holds for this session.
    pub fn buffer_kb(&self) -> u32 {
        let mut p = properties();
        unsafe { ControlTraceW(self.session, null(), &mut p.head, EVENT_TRACE_CONTROL_QUERY) };
        p.head.NumberOfBuffers * p.head.BufferSize
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        stop_session(self.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn network_events() {
        let mut v4 = Vec::new();
        v4.extend(4321u32.to_le_bytes());
        v4.extend(0u32.to_le_bytes());
        v4.extend([93, 184, 216, 34, 192, 168, 1, 5]);
        v4.extend(443u16.to_be_bytes());
        v4.extend(50123u16.to_be_bytes());
        assert_eq!(endpoint(&v4, false), Some((4321, "93.184.216.34".parse().unwrap(), 443, 50123)));
        assert_eq!(endpoint(&v4[..10], false), None); // cut short

        let mut v6 = Vec::new();
        v6.extend(9u32.to_le_bytes());
        v6.extend(0u32.to_le_bytes());
        v6.extend("2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend([0; 16]);
        v6.extend(443u16.to_be_bytes());
        v6.extend(1u16.to_be_bytes());
        assert_eq!(endpoint(&v6, true), Some((9, "2606:4700::1111".parse().unwrap(), 443, 1)));
    }

    #[test]
    fn process_events() {
        let mut d = Vec::new();
        d.extend(77u32.to_le_bytes());
        d.extend(1u64.to_le_bytes());
        d.extend(1000i64.to_le_bytes());
        d.extend([0; 4 + 8 + 4 + 4 + 8]);
        d.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0]); // a mandatory label with one part
        d.extend(utf16(r"\Device\HarddiskVolume3\Windows\System32\curl.exe"));
        assert_eq!(process_start(4, &d), Some((77, 1000, r"\Device\HarddiskVolume3\Windows\System32\curl.exe".into())));

        let mut stop = Vec::new();
        stop.extend(77u32.to_le_bytes());
        stop.extend(1u64.to_le_bytes());
        stop.extend(1000i64.to_le_bytes());
        stop.extend(2000i64.to_le_bytes());
        assert_eq!(process_stop(2, &stop), Some((77, 1000, 2000)));
    }

    #[test]
    fn program_paths_are_readable() {
        let drives = vec![(r"\Device\Mup\".to_string(), r"\\".to_string()), (r"\Device\HarddiskVolume3\".to_string(), r"C:\".to_string())];
        assert_eq!(readable(&drives, r"\Device\HarddiskVolume3\x\a.exe").as_deref(), Some(r"C:\x\a.exe"));
        assert_eq!(readable(&drives, r"\Device\Mup\server\share\a.exe").as_deref(), Some(r"\\server\share\a.exe"));
        assert_eq!(readable(&drives, r"\Device\CdRom1\a.exe"), None);
    }

    #[test]
    fn dns_answers() {
        let answer = |status: u32, results: &str| {
            let mut d = utf16("WWW.Example.com.");
            d.extend(1u32.to_le_bytes());
            d.extend(0u64.to_le_bytes());
            d.extend(status.to_le_bytes());
            d.extend(utf16(results));
            d
        };
        let found = lookup(&answer(0, "type:  5 edge.example.net;::ffff:93.184.216.34;2606:4700::1111;")).unwrap();
        assert_eq!(found, ("www.example.com".into(), vec!["93.184.216.34".parse().unwrap(), "2606:4700::1111".parse().unwrap()]));
        assert_eq!(lookup(&answer(9003, "")), None);
    }

    #[test]
    fn a_reused_process_id_belongs_to_whoever_had_it_then() {
        let mut lives = Lives::default();
        lives.started(5, 100, r"C:\a\curl.exe".into());
        lives.exited(5, 100, 200);
        lives.started(5, 300, r"C:\Windows\System32\rundll32.exe".into());
        assert_eq!(lives.at(5, 150).unwrap().name, "curl.exe");
        assert_eq!(lives.at(5, 250), None);
        assert_eq!(lives.at(5, 350).unwrap().name, "rundll32.exe");
        assert_eq!(lives.at(5, 50), None);
    }

    #[test]
    fn udp_is_reported_once_per_flow_and_only_for_the_internet() {
        let (to, events) = sync_channel(10);
        let mut sink = Sink { to, lives: Default::default(), counters: Default::default(), udp: HashMap::new(), udp_pruned: 0, drives: Vec::new() };
        let packet = |ip: [u8; 4]| {
            let mut d = Vec::new();
            d.extend(1u32.to_le_bytes());
            d.extend(1200u32.to_le_bytes());
            d.extend(ip);
            d.extend([192, 168, 1, 5]);
            d.extend(443u16.to_be_bytes());
            d.extend(50000u16.to_be_bytes());
            d
        };
        for i in 0..100 {
            sink.take(&NETWORK, 42, 0, i * TICKS_PER_SEC / 10, &packet([142, 250, 1, 1]));
            sink.take(&NETWORK, 42, 0, i * TICKS_PER_SEC / 10, &packet([192, 168, 1, 1]));
        }
        sink.take(&NETWORK, 42, 0, UDP_REPORT, &packet([142, 250, 1, 1]));
        assert_eq!(events.try_iter().count(), 2);
    }
}
