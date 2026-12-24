//! What netguard asks Windows directly: the TCP table, who a process id belongs to, running services and
//! the DNS cache. Each answer costs microseconds to a few milliseconds, where the PowerShell or full process
//! snapshot it replaces cost hundreds.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE};
use windows_sys::Win32::NetworkManagement::Dns::*;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::*;

/// A moment as Windows counts it: 100 ns steps since 1601. 0 = not known.
pub type Ticks = i64;
pub const TICKS_PER_SEC: i64 = 10_000_000;

pub fn ticks_now() -> Ticks {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    since.as_nanos() as i64 / 100 + 11_644_473_600 * TICKS_PER_SEC
}

/// Processor time this process has used, in seconds.
pub fn cpu_seconds() -> f64 {
    let mut t = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut t;
    unsafe { GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user) };
    [t[2], t[3]].iter().map(|f| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) as f64 / TICKS_PER_SEC as f64).sum()
}

/// Memory of this process that is in RAM right now, in MB.
pub fn working_set_mb() -> f64 {
    let mut m = PROCESS_MEMORY_COUNTERS { cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb) };
    m.WorkingSetSize as f64 / 1e6
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Text at a NUL-terminated UTF-16 pointer.
unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

// ---------------------------------------------------------------------------------------------------------
// TCP table

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum TcpKind {
    Listening,
    /// Being opened, or open.
    Open,
    /// One side has hung up.
    Closing,
    /// Finished; Windows keeps the row for a while.
    Over,
}

#[derive(Clone, Debug)]
pub struct TcpRow {
    pub kind: TcpKind,
    pub pid: u32,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// When the socket was set up.
    pub created: Ticks,
}

fn kind(state: u32) -> TcpKind {
    match state {
        2 => TcpKind::Listening,
        3..=5 => TcpKind::Open,
        6..=10 => TcpKind::Closing,
        _ => TcpKind::Over, // closed, time-wait, delete
    }
}

/// A table of sockets as `get` writes it, in a buffer aligned for its rows.
fn raw_table(get: impl Fn(*mut c_void, &mut u32) -> u32) -> Result<Vec<u64>, String> {
    let mut size = 64 * 1024u32;
    for _ in 0..8 {
        let mut buf = vec![0u64; size as usize / 8 + 1];
        size = (buf.len() * 8) as u32;
        match get(buf.as_mut_ptr().cast(), &mut size) {
            0 => return Ok(buf),
            ERROR_INSUFFICIENT_BUFFER => size += 16 * 1024, // it can grow again before the next try
            e => return Err(format!("Windows answered with error {e}")),
        }
    }
    Err("the connection table kept growing while it was read".into())
}

/// The rows of a table: a count, then the rows at `offset`.
unsafe fn rows<T>(buf: &[u64], offset: usize) -> &[T] {
    let count = buf[0] as u32 as usize;
    let fits = (buf.len() * 8 - offset) / size_of::<T>();
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(offset).cast::<T>(), count.min(fits)) }
}

/// Ports are stored in network order in the low half of a number.
fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

/// Local port and process id of every UDP socket.
pub fn udp_ports() -> Vec<(u16, u32)> {
    let table = |family| raw_table(|to, size| unsafe { GetExtendedUdpTable(to, size, 0, family, UDP_TABLE_OWNER_PID, 0) });
    let mut out = Vec::new();
    if let Ok(buf) = table(2) {
        out.extend(unsafe { rows::<MIB_UDPROW_OWNER_PID>(&buf, std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table)) }.iter().map(|r| (port(r.dwLocalPort), r.dwOwningPid)));
    }
    if let Ok(buf) = table(23) {
        out.extend(unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&buf, std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table)) }.iter().map(|r| (port(r.dwLocalPort), r.dwOwningPid)));
    }
    out
}

pub fn tcp_table() -> Result<Vec<TcpRow>, String> {
    let table = |family| raw_table(|to, size| unsafe { GetExtendedTcpTable(to, size, 0, family, TCP_TABLE_OWNER_MODULE_ALL, 0) });
    let mut out = Vec::new();
    let buf = table(2)?;
    for r in unsafe { rows::<MIB_TCPROW_OWNER_MODULE>(&buf, std::mem::offset_of!(MIB_TCPTABLE_OWNER_MODULE, table)) } {
        out.push(TcpRow {
            kind: kind(r.dwState),
            pid: r.dwOwningPid,
            local: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
            local_port: port(r.dwLocalPort),
            remote: Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(),
            remote_port: port(r.dwRemotePort),
            created: r.liCreateTimestamp,
        });
    }
    // A PC with IPv6 switched off has no such table: that is not a failure.
    if let Ok(buf) = table(23) {
        for r in unsafe { rows::<MIB_TCP6ROW_OWNER_MODULE>(&buf, std::mem::offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table)) } {
            out.push(TcpRow {
                kind: kind(r.dwState),
                pid: r.dwOwningPid,
                local: Ipv6Addr::from(r.ucLocalAddr).into(),
                local_port: port(r.dwLocalPort),
                remote: IpAddr::from(r.ucRemoteAddr).to_canonical(),
                remote_port: port(r.dwRemotePort),
                created: r.liCreateTimestamp,
            });
        }
    }
    Ok(out)
}

/// Bytes in and out of this PC's own network adapters. Virtual switches, tunnels and filter layers are left out:
/// what they carry is counted again on the adapter it leaves through.
#[derive(Default)]
pub struct Adapters {
    /// Interface index -> bytes in and out so far, None before the first look.
    counted: HashMap<u32, Option<(u64, u64)>>,
    listed: Option<std::time::Instant>,
}

impl Adapters {
    /// Bytes received and sent since the last call.
    pub fn moved(&mut self) -> (u64, u64) {
        // Asking Windows for every interface with its counters takes far longer than the few that count one by one.
        if self.listed.is_none_or(|at| at.elapsed().as_secs() >= 30) {
            self.listed = Some(std::time::Instant::now());
            let hardware = hardware_interfaces();
            self.counted.retain(|index, _| hardware.contains(index));
            for index in hardware {
                self.counted.entry(index).or_default();
            }
        }
        let (mut rx, mut tx) = (0, 0);
        for (index, before) in &mut self.counted {
            let mut row = MIB_IF_ROW2 { InterfaceIndex: *index, ..Default::default() };
            if unsafe { GetIfEntry2(&mut row) } != 0 {
                continue;
            }
            if let Some((was_in, was_out)) = before.replace((row.InOctets, row.OutOctets)) {
                rx += row.InOctets.saturating_sub(was_in);
                tx += row.OutOctets.saturating_sub(was_out);
            }
        }
        (rx, tx)
    }
}

fn hardware_interfaces() -> Vec<u32> {
    const HARDWARE: u8 = 1;
    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    unsafe {
        if GetIfTable2Ex(MibIfTableNormalWithoutStatistics, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let out = rows.iter().filter(|r| r.InterfaceAndOperStatusFlags._bitfield & HARDWARE != 0).map(|r| r.InterfaceIndex).collect();
        FreeMibTable(table.cast());
        out
    }
}

// ---------------------------------------------------------------------------------------------------------
// Processes

#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub name: String,
    pub exe: Option<String>,
    /// Tells two processes that were given the same id apart.
    pub created: Ticks,
}

struct Handle(HANDLE);

impl Handle {
    fn open(access: PROCESS_ACCESS_RIGHTS, pid: u32) -> Option<Handle> {
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then(|| Handle(h)) // not then_some: that would close "nothing" and lose the error code
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The process that has this id right now. Windows hands ids out again within moments, so compare `created`
/// with the time of whatever the id was found on before believing the answer.
pub fn process(pid: u32) -> Option<Process> {
    let Some(h) = Handle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
        // No such process, or one we may not open: only then is the whole process list worth reading.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER { None } else { process_unopened(pid) };
    };
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    let (timed, named) = unsafe {
        (
            GetProcessTimes(h.0, &mut created, &mut exited, &mut kernel, &mut user) != 0,
            QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut len) != 0,
        )
    };
    if !timed || !named || len == 0 {
        return process_unopened(pid);
    }
    let exe = String::from_utf16_lossy(&path[..len as usize]);
    Some(Process {
        name: file_name(&exe).to_string(),
        exe: Some(exe),
        created: (created.dwHighDateTime as i64) << 32 | created.dwLowDateTime as i64,
    })
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, needed: *mut u32) -> i32;
    fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut c_void, len: u32, needed: *mut u32) -> i32;
}

/// Name and start time of a process Windows will not let us open, from the system's own process list.
fn process_unopened(pid: u32) -> Option<Process> {
    const PROCESS_LIST: u32 = 5;
    const TOO_SMALL: i32 = 0xC000_0004u32 as i32;
    let mut buf = vec![0u64; 128 * 1024];
    let used = loop {
        let mut needed = 0u32;
        match unsafe { NtQuerySystemInformation(PROCESS_LIST, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) } {
            0 => break needed as usize,
            TOO_SMALL if buf.len() < 8 * 1024 * 1024 => buf.resize(buf.len() * 2, 0),
            _ => return None,
        }
    };
    // SYSTEM_PROCESS_INFORMATION, 64-bit: next entry at 0, start time at 32, name (length, pointer) at 56 and 64, id at 80.
    let base = buf.as_ptr().cast::<u8>();
    let mut at = 0usize;
    while at + 88 <= used {
        unsafe {
            let entry = base.add(at);
            if entry.add(80).cast::<u64>().read_unaligned() as u32 == pid {
                let chars = entry.add(56).cast::<u16>().read_unaligned() as usize / 2;
                let text = entry.add(64).cast::<*const u16>().read_unaligned();
                if text.is_null() {
                    return None;
                }
                return Some(Process {
                    name: String::from_utf16_lossy(std::slice::from_raw_parts(text, chars)),
                    exe: None,
                    created: entry.add(32).cast::<i64>().read_unaligned(),
                });
            }
            match entry.cast::<u32>().read_unaligned() {
                0 => return None,
                next => at += next as usize,
            }
        }
    }
    None
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeString {
    length: u16,
    capacity: u16,
    text: *const u16,
}

/// The command line of a running process.
pub fn command_line(pid: u32) -> Option<String> {
    const COMMAND_LINE: u32 = 60;
    let h = Handle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    let mut buf = vec![0u64; 8 * 1024 + 8]; // the longest command line there is, plus the header
    let mut needed = 0u32;
    if unsafe { NtQueryInformationProcess(h.0, COMMAND_LINE, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) } != 0 {
        return None;
    }
    let s = unsafe { buf.as_ptr().cast::<UnicodeString>().read() };
    (!s.text.is_null()).then(|| String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s.text, s.length as usize / 2) }))
}

/// The folder a process runs in. Needs more access than the rest; None when Windows refuses it.
pub fn working_dir(pid: u32) -> Option<String> {
    let h = Handle::open(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, pid)?;
    let mut basic = [0usize; 6]; // PROCESS_BASIC_INFORMATION; the second field points at the process block
    let mut needed = 0u32;
    if unsafe { NtQueryInformationProcess(h.0, 0, basic.as_mut_ptr().cast(), size_of_val(&basic) as u32, &mut needed) } != 0 || basic[1] == 0 {
        return None;
    }
    let read = |at: usize, into: *mut c_void, len: usize| {
        let mut got = 0usize;
        unsafe { ReadProcessMemory(h.0, at as *const c_void, into, len, &mut got) != 0 && got == len }
    };
    let mut params = 0usize;
    let mut dir = UnicodeString { length: 0, capacity: 0, text: null() };
    // 64-bit offsets: process parameters at 0x20 of the process block, current directory at 0x38 of those.
    if !read(basic[1] + 0x20, (&raw mut params).cast(), 8) || params == 0 || !read(params + 0x38, (&raw mut dir).cast(), size_of::<UnicodeString>()) {
        return None;
    }
    let mut text = vec![0u16; dir.length as usize / 2];
    if text.is_empty() || !read(dir.text as usize, text.as_mut_ptr().cast(), text.len() * 2) {
        return None;
    }
    Some(String::from_utf16_lossy(&text).trim_end_matches('\\').to_string())
}

/// `\Device\HarddiskVolume3\` -> `C:\`, for every drive letter, and the network the same way: event tracing gives paths
/// in the first form.
pub fn device_paths() -> Vec<(String, String)> {
    let mut out = vec![(r"\Device\Mup\".to_string(), r"\\".to_string())];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let mut target = [0u16; 512];
        if unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), target.as_mut_ptr(), target.len() as u32) } != 0 {
            let device = unsafe { from_wide(target.as_ptr()) };
            out.push((format!("{device}\\"), format!("{drive}\\")));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// Services and DNS cache

/// Process id and display name of every running service.
pub fn services() -> Result<Vec<(u32, String)>, String> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager.is_null() {
        return Err("cannot open the service manager".into());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u64; 32 * 1024];
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        let done = unsafe {
            EnumServicesStatusExW(
                manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed, &mut count, &mut resume, null(),
            )
        } != 0;
        for s in unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize) } {
            if s.ServiceStatusProcess.dwProcessId != 0 {
                out.push((s.ServiceStatusProcess.dwProcessId, unsafe { from_wide(s.lpDisplayName) }));
            }
        }
        if done || count == 0 {
            break;
        }
    }
    unsafe { CloseServiceHandle(manager) };
    Ok(out)
}

/// One name in the resolver's cache. The layout is not in the SDK, but has been the same since Windows XP and is
/// what `ipconfig /displaydns` uses.
#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    kind: u16,
    data_length: u16,
    flags: u32,
}

#[link(name = "dnsapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn DnsGetCacheDataTable(table: *mut *mut DnsCacheEntry) -> i32;
}

/// Every address in this PC's DNS cache, with the name that was looked up. Nothing goes over the network.
pub fn dns_cache() -> Vec<(IpAddr, String)> {
    const A: u16 = 1;
    const AAAA: u16 = 28;
    let mut names: Vec<(String, u16)> = Vec::new();
    unsafe {
        let mut entry: *mut DnsCacheEntry = null_mut();
        if DnsGetCacheDataTable(&mut entry) == 0 {
            return Vec::new();
        }
        while !entry.is_null() {
            let e = entry.read();
            if matches!(e.kind, A | AAAA) {
                names.push((from_wide(e.name), e.kind));
            }
            DnsFree(e.name.cast(), DnsFreeFlat);
            DnsFree(entry.cast(), DnsFreeFlat);
            entry = e.next;
        }
    }
    names.sort_unstable();
    names.dedup();
    let mut out = Vec::new();
    for (name, kind) in names {
        let mut first: *mut DNS_RECORDA = null_mut();
        unsafe {
            if DnsQuery_W(wide(&name).as_ptr(), kind, DNS_QUERY_NO_WIRE_QUERY, null_mut(), &mut first, null_mut()) == 0 {
                let mut r = first;
                while !r.is_null() {
                    match (*r).wType {
                        A => out.push((Ipv4Addr::from((*r).Data.A.IpAddress.to_ne_bytes()).into(), name.clone())),
                        AAAA => out.push((Ipv6Addr::from((*r).Data.AAAA.Ip6Address.IP6Byte).into(), name.clone())),
                        _ => {}
                    }
                    r = (*r).pNext;
                }
            }
            if !first.is_null() {
                DnsFree(first.cast(), DnsFreeRecordList);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// What an interpreter is running

/// Programs whose own name says nothing about what they do: the script or library they were given does.
const HOSTS: [&str; 20] = [
    "node.exe", "deno.exe", "bun.exe", "python.exe", "pythonw.exe", "python3.exe", "py.exe", "ruby.exe", "perl.exe", "php.exe",
    "java.exe", "javaw.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "electron.exe",
];

pub fn is_host(process: &str) -> bool {
    HOSTS.iter().any(|h| h.eq_ignore_ascii_case(process))
}

/// Split a command line the way programs see it: spaces separate, double quotes group.
fn split_args(line: &str) -> Vec<String> {
    let (mut out, mut arg, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    for c in line.chars() {
        match c {
            '"' => (quoted, any) = (!quoted, true),
            ' ' | '\t' if !quoted => {
                if any {
                    out.push(std::mem::take(&mut arg));
                    any = false;
                }
            }
            c => {
                arg.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(arg);
    }
    out
}

/// The script, module or library in an interpreter's command line.
pub fn script_in(command_line: &str, working_dir: Option<&str>) -> Option<String> {
    const TAKES_VALUE: [&str; 20] = [
        "-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "--conditions", "-x", "-w", "-cp", "-classpath",
        "--module-path", "-executionpolicy", "-ep", "-ex", "-windowstyle", "-version", "-inputformat", "-outputformat", "-configurationname",
    ];
    const INLINE: [&str; 11] = ["-e", "--eval", "-p", "--print", "-c", "-command", "-enc", "-ec", "-encodedcommand", "-encoded", "/c"];
    let args = split_args(command_line);
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        let lower = arg.to_lowercase();
        if lower == "-m" {
            return rest.next().map(|m| format!("module {m}"));
        }
        if INLINE.contains(&lower.as_str()) {
            return Some("code given on the command line".into());
        }
        if TAKES_VALUE.contains(&lower.as_str()) {
            rest.next();
            continue;
        }
        if arg.starts_with('-') || (arg.starts_with('/') && !arg.trim_start_matches('/').contains('/')) {
            continue;
        }
        let path = arg.replace('/', "\\");
        let absolute = path.starts_with("\\\\") || path.as_bytes().get(1) == Some(&b':');
        return Some(match working_dir {
            Some(dir) if !absolute => format!("{dir}\\{}", path.trim_start_matches(".\\")),
            _ => path,
        });
    }
    None
}

/// What a running interpreter was started with, when it is one and Windows lets us see it.
pub fn script_of(pid: u32) -> Option<String> {
    script_in(&command_line(pid)?, working_dir(pid).as_deref())
}

/// Group (pid, service name) pairs into one readable label per process.
pub fn by_process(list: Vec<(u32, String)>) -> HashMap<u32, Vec<String>> {
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    for (pid, name) in list {
        out.entry(pid).or_default().push(name);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_named_and_timed() {
        let me = process(std::process::id()).unwrap();
        assert_eq!(me.exe.as_deref().map(str::to_lowercase), std::env::current_exe().ok().map(|p| p.display().to_string().to_lowercase()));
        let age = ticks_now() - me.created;
        assert!(age > 0 && age < 3600 * TICKS_PER_SEC, "{age}");
        assert!(command_line(std::process::id()).unwrap().contains("netguard"));
        let here = std::env::current_dir().unwrap().display().to_string();
        assert_eq!(working_dir(std::process::id()).as_deref(), Some(here.as_str()));
    }

    #[test]
    fn a_process_we_may_not_open_still_has_a_name_and_start_time() {
        let me = process_unopened(std::process::id()).unwrap();
        assert_eq!(me.created, process(std::process::id()).unwrap().created);
        assert!(me.name.starts_with("netguard"));
        assert!(process_unopened(u32::MAX - 1).is_none());
    }

    #[test]
    fn tcp_table_has_our_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let before = ticks_now();
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let rows = tcp_table().unwrap();
        assert!(rows.iter().any(|r| r.kind == TcpKind::Listening && r.local_port == port && r.pid == std::process::id()));
        let out = rows.iter().find(|r| r.kind == TcpKind::Open && r.remote_port == port).unwrap();
        assert_eq!(out.pid, std::process::id());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(udp_ports().contains(&(udp.local_addr().unwrap().port(), std::process::id())));
        assert!((out.created - before).abs() < 5 * TICKS_PER_SEC, "created {} now {before}", out.created);
    }

    #[test]
    fn services_are_listed() {
        assert!(services().unwrap().len() > 10);
    }

    #[test]
    fn scripts_behind_interpreters() {
        let s = |line| script_in(line, Some(r"C:\app"));
        assert_eq!(s(r#""C:\Program Files\nodejs\node.exe" --max-old-space-size=512 server/index.js --port 1"#).as_deref(), Some(r"C:\app\server\index.js"));
        assert_eq!(s(r#"node.exe -r dotenv/config "C:\my apps\x.js""#).as_deref(), Some(r"C:\my apps\x.js"));
        assert_eq!(s("python.exe -u -m waifu.main").as_deref(), Some("module waifu.main"));
        assert_eq!(s("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\x\\run.ps1").as_deref(), Some(r"C:\x\run.ps1"));
        assert_eq!(s("powershell -enc SQBFAFgA").as_deref(), Some("code given on the command line"));
        assert_eq!(s(r"wscript.exe //B //Nologo C:\x\a.vbs").as_deref(), Some(r"C:\x\a.vbs"));
        assert_eq!(s("node.exe"), None);
    }
}
