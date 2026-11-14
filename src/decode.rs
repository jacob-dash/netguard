//! Takes a captured IP packet apart: addresses, ports, a one-line summary, and (on request)
//! every header field. Everything here reads untrusted bytes, so every access is bounds-checked.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct Layer {
    pub title: String,
    pub fields: Vec<(String, String)>,
}

pub struct Decoded {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    /// TCP, UDP, ICMP, ICMPv6 or "IP".
    pub transport: &'static str,
    /// What the packet carries, as specific as we can tell: TLS, HTTP, DNS, QUIC, ... or the transport.
    pub proto: &'static str,
    pub info: String,
    pub layers: Vec<Layer>,
    /// Address -> site name pairs learned from this packet (DNS answers, TLS and HTTP server names).
    pub names: Vec<(IpAddr, String)>,
    full: bool,
}

impl Decoded {
    /// Field lists are only built when someone opens the packet.
    fn layer(&mut self, title: &str, fields: impl FnOnce() -> Vec<(&'static str, String)>) {
        if self.full {
            self.layers.push(Layer { title: title.into(), fields: fields().into_iter().map(|(k, v)| (k.to_string(), v)).collect() });
        }
    }
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}
fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*d.get(at)?, *d.get(at + 1)?, *d.get(at + 2)?, *d.get(at + 3)?]))
}
/// Text from the wire, made safe to show: printable ASCII only, bounded length.
fn clean(bytes: &[u8], max: usize) -> String {
    bytes.iter().take(max).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '?' }).collect()
}

/// `data` is what was captured; `wire_len` the packet's real size (it may have been cut short).
pub fn decode(data: &[u8], full: bool) -> Option<Decoded> {
    decode_sized(data, data.len(), full)
}

pub fn decode_sized(data: &[u8], wire_len: usize, full: bool) -> Option<Decoded> {
    let missing = wire_len.saturating_sub(data.len());
    let blank = |src, dst| Decoded { src, dst, sport: 0, dport: 0, transport: "IP", proto: "IP", info: String::new(), layers: Vec::new(), names: Vec::new(), full };
    match data.first()? >> 4 {
        4 => {
            let ihl = (data[0] & 15) as usize * 4;
            if ihl < 20 || data.len() < ihl {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
            let (total, id, frag, ttl, protocol) = (be16(data, 2)?, be16(data, 4)?, be16(data, 6)?, data[8], data[9]);
            let offset = (frag & 0x1fff) as usize * 8;
            let mut d = blank(src, dst);
            d.layer("Internet Protocol version 4", || {
                vec![
                    ("Source", src.to_string()),
                    ("Destination", dst.to_string()),
                    ("Total length", format!("{total} bytes")),
                    ("Identification", format!("0x{id:04x}")),
                    ("Flags", [(0x4000, "Don't fragment"), (0x2000, "More fragments")].iter().filter(|(bit, _)| frag & bit != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")),
                    ("Fragment offset", offset.to_string()),
                    ("Time to live", ttl.to_string()),
                    ("Protocol", format!("{} ({protocol})", ip_protocol(protocol))),
                    ("Header checksum", format!("0x{:04x}", be16(data, 10).unwrap_or(0))),
                ]
            });
            if offset != 0 {
                d.proto = ip_protocol(protocol);
                d.info = format!("Later piece of a fragmented {} packet (offset {offset})", ip_protocol(protocol));
            } else {
                upper(&mut d, protocol, &data[ihl..], missing);
            }
            Some(d)
        }
        6 => {
            if data.len() < 40 {
                return None;
            }
            let addr = |at: usize| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[at..at + 16]).unwrap()));
            let (src, dst) = (addr(8), addr(24));
            let mut d = blank(src, dst);
            let (mut next, mut body) = (data[6], &data[40..]);
            d.layer("Internet Protocol version 6", || {
                vec![
                    ("Source", src.to_string()),
                    ("Destination", dst.to_string()),
                    ("Payload length", format!("{} bytes", be16(data, 4).unwrap_or(0))),
                    ("Next header", format!("{} ({next})", ip_protocol(next))),
                    ("Hop limit", data[7].to_string()),
                    ("Flow label", format!("0x{:05x}", be32(data, 0).unwrap_or(0) & 0xfffff)),
                ]
            });
            // Step over extension headers to reach the real content.
            for _ in 0..8 {
                let len = match next {
                    0 | 43 | 60 => (*body.get(1)? as usize + 1) * 8,
                    44 => {
                        if be16(body, 2)? & 0xfff8 != 0 {
                            d.info = "Later piece of a fragmented packet".into();
                            return Some(d);
                        }
                        8
                    }
                    _ => break,
                };
                next = *body.first()?;
                body = body.get(len..)?;
            }
            upper(&mut d, next, body, missing);
            Some(d)
        }
        _ => None,
    }
}

fn ip_protocol(n: u8) -> &'static str {
    match n {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6-in-IPv4",
        47 => "GRE",
        50 => "ESP",
        58 => "ICMPv6",
        _ => "IP",
    }
}

fn upper(d: &mut Decoded, protocol: u8, b: &[u8], missing: usize) {
    let done = match protocol {
        6 => tcp(d, b, missing),
        17 => udp(d, b, missing),
        1 | 58 => icmp(d, b, protocol == 58),
        _ => {
            d.proto = ip_protocol(protocol);
            d.info = format!("{} packet, protocol number {protocol}", ip_protocol(protocol));
            Some(())
        }
    };
    if done.is_none() {
        d.info = format!("{} packet cut short", ip_protocol(protocol));
    }
}

fn tcp(d: &mut Decoded, b: &[u8], missing: usize) -> Option<()> {
    d.transport = "TCP";
    d.proto = "TCP";
    let (sport, dport, seq, ack, flags, window) = (be16(b, 0)?, be16(b, 2)?, be32(b, 4)?, be32(b, 8)?, *b.get(13)?, be16(b, 14)?);
    (d.sport, d.dport) = (sport, dport);
    let header = (*b.get(12)? >> 4) as usize * 4;
    let payload = b.get(header..).unwrap_or(&[]);
    let length = payload.len() + missing;
    let names: Vec<&str> = [(0x02, "SYN"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")].iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| *n).collect();
    let flag_text = names.join(", ");
    d.info = format!("{sport} → {dport} [{flag_text}] Seq={seq}{} Win={window} Len={length}", if flags & 0x10 != 0 { format!(" Ack={ack}") } else { String::new() });
    d.layer("Transmission Control Protocol", || {
        vec![
            ("Source port", sport.to_string()),
            ("Destination port", dport.to_string()),
            ("Sequence number", seq.to_string()),
            ("Acknowledgment", ack.to_string()),
            ("Flags", format!("{flag_text} (0x{flags:02x})")),
            ("Window", window.to_string()),
            ("Checksum", format!("0x{:04x}", be16(b, 16).unwrap_or(0))),
            ("Header length", format!("{header} bytes")),
            ("Content", format!("{length} bytes")),
        ]
    });
    if !payload.is_empty() && tls(d, payload).is_none() {
        http(d, payload);
    }
    Some(())
}

fn tls(d: &mut Decoded, p: &[u8]) -> Option<()> {
    let (kind, major, minor, length) = (*p.first()?, *p.get(1)?, *p.get(2)?, be16(p, 3)?);
    if !(20..=23).contains(&kind) || major != 3 || minor > 4 {
        return None;
    }
    let mut server_name = None;
    let what = match kind {
        20 => "Change Cipher Spec".to_string(),
        21 => "Alert (usually: connection closing)".to_string(),
        23 => format!("Application Data, {length} bytes encrypted"),
        _ => match p.get(5).copied() {
            Some(1) => {
                server_name = sni(p.get(9..).unwrap_or(&[]));
                match &server_name {
                    Some(name) => format!("Client Hello → {name}"),
                    None => "Client Hello".to_string(),
                }
            }
            Some(2) => "Server Hello".to_string(),
            Some(11) => "Certificate".to_string(),
            Some(12) => "Server Key Exchange".to_string(),
            Some(14) => "Server Hello Done".to_string(),
            Some(16) => "Client Key Exchange".to_string(),
            _ => "Handshake, encrypted".to_string(),
        },
    };
    d.proto = "TLS";
    d.info = what.clone();
    if let Some(name) = &server_name {
        d.names.push((d.dst, name.clone()));
    }
    d.layer("Transport Layer Security", || {
        let mut fields = vec![
            ("Record", what),
            ("Record version", format!("{major}.{minor}")),
            ("Record length", format!("{length} bytes")),
        ];
        if let Some(name) = server_name {
            fields.push(("Server name", name));
        }
        fields.push(("Content", "Encrypted. Only the two ends of the connection can read it".to_string()));
        fields
    });
    Some(())
}

/// The site name a TLS Client Hello asks for. `b` starts at the hello body (after the handshake header).
fn sni(b: &[u8]) -> Option<String> {
    let mut at = 2 + 32; // version, random
    at += 1 + *b.get(at)? as usize; // session id
    at += 2 + be16(b, at)? as usize; // cipher suites
    at += 1 + *b.get(at)? as usize; // compression methods
    let end = (at + 2 + be16(b, at)? as usize).min(b.len());
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (be16(b, at)?, be16(b, at + 2)? as usize);
        if kind == 0 {
            // list length (2), name type (1), name length (2), name
            let name_len = be16(b, at + 7)? as usize;
            let name = b.get(at + 9..at + 9 + name_len)?;
            let ok = !name.is_empty() && name.len() <= 253 && name.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
            return ok.then(|| String::from_utf8_lossy(name).to_lowercase());
        }
        at += 4 + len;
    }
    None
}

fn http(d: &mut Decoded, p: &[u8]) {
    const STARTS: [&[u8]; 9] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"HTTP/1."];
    if !STARTS.iter().any(|s| p.starts_with(s)) {
        return;
    }
    let text = &p[..p.len().min(4096)];
    let line_end = text.windows(2).position(|w| w == b"\r\n").unwrap_or(text.len());
    let first = clean(&text[..line_end], 200);
    let header = |name: &str| {
        text.split(|&c| c == b'\n').skip(1).take(60).find_map(|line| {
            let (key, value) = line.split_at(line.iter().position(|&c| c == b':')?);
            key.eq_ignore_ascii_case(name.as_bytes()).then(|| clean(value[1..].trim_ascii(), 200))
        })
    };
    let request = !p.starts_with(b"HTTP/1.");
    let host = header("host").filter(|_| request);
    d.proto = "HTTP";
    d.info = match &host {
        Some(h) => format!("{first}  (Host: {h})"),
        None => first.clone(),
    };
    if let Some(h) = &host {
        let name = h.split(':').next().unwrap_or("").to_lowercase();
        if !name.is_empty() && name.parse::<IpAddr>().is_err() {
            d.names.push((d.dst, name));
        }
    }
    d.layer("Hypertext Transfer Protocol (not encrypted)", || {
        let mut fields = vec![(if request { "Request" } else { "Response" }, first)];
        for (label, name) in [("Host", "host"), ("User agent", "user-agent"), ("Content type", "content-type"), ("Content length", "content-length"), ("Server", "server")] {
            if let Some(value) = header(name) {
                fields.push((label, value));
            }
        }
        fields
    });
}

fn udp(d: &mut Decoded, b: &[u8], missing: usize) -> Option<()> {
    d.transport = "UDP";
    d.proto = "UDP";
    let (sport, dport, length) = (be16(b, 0)?, be16(b, 2)?, be16(b, 4)?);
    (d.sport, d.dport) = (sport, dport);
    let payload = b.get(8..)?;
    let size = payload.len() + missing;
    d.info = format!("{sport} → {dport} Len={size}");
    d.layer("User Datagram Protocol", || {
        vec![
            ("Source port", sport.to_string()),
            ("Destination port", dport.to_string()),
            ("Length", format!("{length} bytes")),
            ("Checksum", format!("0x{:04x}", be16(b, 6).unwrap_or(0))),
        ]
    });
    let either = |port: u16| sport == port || dport == port;
    if either(53) || either(5353) || either(5355) {
        if dns(d, payload, either(53)).is_some() {
            d.proto = if either(5353) { "mDNS" } else if either(5355) { "LLMNR" } else { "DNS" };
        }
        return Some(());
    }
    let (proto, what) = if either(443) {
        ("QUIC", "QUIC (HTTP/3), encrypted")
    } else if either(67) || either(68) {
        ("DHCP", "DHCP: address assignment on the local network")
    } else if either(123) {
        ("NTP", "NTP: clock synchronisation")
    } else if either(1900) {
        ("SSDP", "SSDP: device discovery on the local network")
    } else if either(137) || either(138) {
        ("NetBIOS", "NetBIOS name service on the local network")
    } else if either(3702) {
        ("WSD", "Web Services Discovery on the local network")
    } else if either(51820) {
        ("WireGuard", "WireGuard VPN tunnel, encrypted")
    } else if either(500) || either(4500) {
        ("IPsec", "IPsec VPN key exchange or tunnel")
    } else if either(3478) {
        ("STUN", "STUN: finding a path for a call or game session")
    } else {
        return Some(());
    };
    d.proto = proto;
    d.info = format!("{what}, {size} bytes");
    Some(())
}

/// A DNS name at `at`, following compression pointers. Returns the name and where reading continues.
fn dns_name(m: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut resume, mut hops) = (String::new(), None, 0);
    loop {
        let len = *m.get(at)? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            resume = resume.or(Some(at + 2));
            at = (len & 0x3f) << 8 | *m.get(at + 1)? as usize;
            hops += 1;
            if hops > 16 {
                return None;
            }
            continue;
        }
        if len > 63 || name.len() > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&clean(m.get(at + 1..at + 1 + len)?, 63));
        at += 1 + len;
    }
    Some((name.to_lowercase(), resume.unwrap_or(at)))
}

fn dns(d: &mut Decoded, m: &[u8], learn: bool) -> Option<()> {
    let (id, flags, questions, answers) = (be16(m, 0)?, be16(m, 2)?, be16(m, 4)?, be16(m, 6)?);
    let response = flags & 0x8000 != 0;
    let kind = |t: u16| match t {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        65 => "HTTPS".to_string(),
        255 => "ANY".to_string(),
        other => format!("type {other}"),
    };
    let mut at = 12;
    let (mut asked, mut asked_kind) = (String::new(), String::new());
    for i in 0..questions.min(4) {
        let (name, next) = dns_name(m, at)?;
        if i == 0 {
            asked = name;
            asked_kind = kind(be16(m, next)?);
        }
        at = next + 4;
    }
    let mut found: Vec<String> = Vec::new();
    if response {
        for _ in 0..answers.min(24) {
            let Some((_, next)) = dns_name(m, at) else { break };
            let (Some(rtype), Some(len)) = (be16(m, next), be16(m, next + 8)) else { break };
            let Some(rdata) = m.get(next + 10..next + 10 + len as usize) else { break };
            let ip = match (rtype, rdata.len()) {
                (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
                (28, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).unwrap()))),
                _ => None,
            };
            match ip {
                Some(ip) => {
                    found.push(ip.to_string());
                    if learn && !asked.is_empty() {
                        d.names.push((ip, asked.clone()));
                    }
                }
                None if rtype == 5 => found.extend(dns_name(m, next + 10).map(|(n, _)| format!("alias {n}"))),
                None => {}
            }
            at = next + 10 + len as usize;
        }
    }
    let outcome = match flags & 15 {
        0 => "",
        2 => "server failure",
        3 => "no such name",
        5 => "refused",
        _ => "error",
    };
    d.info = if !response {
        format!("Query {asked_kind} {asked}")
    } else if !outcome.is_empty() {
        format!("Answer {asked_kind} {asked}: {outcome}")
    } else if found.is_empty() {
        format!("Answer {asked_kind} {asked}: no addresses")
    } else {
        format!("Answer {asked_kind} {asked} → {}", found.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
    };
    d.layer("Domain Name System", || {
        vec![
            ("Message", if response { "Answer" } else { "Question" }.to_string()),
            ("Transaction", format!("0x{id:04x}")),
            ("Name asked", asked),
            ("Record type", asked_kind),
            ("Result", if !response { "—".into() } else if outcome.is_empty() { "OK".into() } else { outcome.to_string() }),
            ("Answers", if found.is_empty() { "—".into() } else { found.join(", ") }),
        ]
    });
    Some(())
}

fn icmp(d: &mut Decoded, b: &[u8], v6: bool) -> Option<()> {
    d.transport = if v6 { "ICMPv6" } else { "ICMP" };
    d.proto = d.transport;
    let (kind, code) = (*b.first()?, *b.get(1)?);
    let what = match (v6, kind) {
        (false, 0) | (true, 129) => "Ping reply",
        (false, 8) | (true, 128) => "Ping request",
        (false, 3) | (true, 1) => "Destination unreachable",
        (false, 11) | (true, 3) => "Time exceeded (traceroute hop)",
        (false, 5) => "Redirect",
        (true, 2) => "Packet too big",
        (true, 133) => "Router solicitation",
        (true, 134) => "Router advertisement",
        (true, 135) => "Neighbour solicitation (who has this address?)",
        (true, 136) => "Neighbour advertisement",
        _ => "Control message",
    };
    let ping = matches!((v6, kind), (false, 0 | 8) | (true, 128 | 129));
    d.info = if ping { format!("{what} id={} seq={}", be16(b, 4).unwrap_or(0), be16(b, 6).unwrap_or(0)) } else { format!("{what} (type {kind}, code {code})") };
    d.layer(if v6 { "Internet Control Message Protocol v6" } else { "Internet Control Message Protocol" }, || {
        vec![("Message", what.to_string()), ("Type", kind.to_string()), ("Code", code.to_string()), ("Checksum", format!("0x{:04x}", be16(b, 2).unwrap_or(0)))]
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, protocol, 0, 0];
        p.extend(src);
        p.extend(dst);
        p.extend(body);
        let total = (p.len() as u16).to_be_bytes();
        (p[2], p[3]) = (total[0], total[1]);
        p
    }
    fn tcp_segment(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend(sport.to_be_bytes());
        t.extend(dport.to_be_bytes());
        t.extend(1000u32.to_be_bytes());
        t.extend(2000u32.to_be_bytes());
        t.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend(payload);
        t
    }
    fn udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend(sport.to_be_bytes());
        u.extend(dport.to_be_bytes());
        u.extend((8 + payload.len() as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(payload);
        u
    }
    pub fn client_hello(name: &str) -> Vec<u8> {
        let mut ext = vec![0, 10, 0, 2, 0, 0]; // some other extension first
        ext.extend([0, 0]);
        ext.extend((name.len() as u16 + 5).to_be_bytes());
        ext.extend((name.len() as u16 + 3).to_be_bytes());
        ext.push(0);
        ext.extend((name.len() as u16).to_be_bytes());
        ext.extend(name.as_bytes());
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0); // no session id
        body.extend([0, 2, 0x13, 0x01]); // one cipher suite
        body.extend([1, 0]); // one compression method
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1, 0];
        hs.extend((body.len() as u16).to_be_bytes());
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn tcp_syn() {
        let d = decode(&ipv4(6, [192, 168, 1, 5], [1, 2, 3, 4], &tcp_segment(50000, 443, 0x02, &[])), true).unwrap();
        assert_eq!((d.transport, d.proto, d.sport, d.dport), ("TCP", "TCP", 50000, 443));
        assert_eq!(d.info, "50000 → 443 [SYN] Seq=1000 Win=65535 Len=0");
        assert_eq!(d.layers.len(), 2);
    }

    #[test]
    fn tls_server_name() {
        let d = decode(&ipv4(6, [192, 168, 1, 5], [1, 2, 3, 4], &tcp_segment(50000, 443, 0x18, &client_hello("Example.com"))), false).unwrap();
        assert_eq!(d.proto, "TLS");
        assert_eq!(d.info, "Client Hello → example.com");
        assert_eq!(d.names, vec![("1.2.3.4".parse().unwrap(), "example.com".to_string())]);
        assert!(d.layers.is_empty());
    }

    #[test]
    fn http_request() {
        let d = decode(&ipv4(6, [192, 168, 1, 5], [1, 2, 3, 4], &tcp_segment(50000, 80, 0x18, b"GET /a HTTP/1.1\r\nHost: Example.org\r\nUser-Agent: x\r\n\r\n")), true).unwrap();
        assert_eq!(d.proto, "HTTP");
        assert_eq!(d.info, "GET /a HTTP/1.1  (Host: Example.org)");
        assert_eq!(d.names[0].1, "example.org");
    }

    #[test]
    fn dns_answer_with_compression() {
        let mut m = vec![0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(b"\x07example\x03com\x00");
        m.extend([0, 1, 0, 1]);
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'w', b'w', b'w', 0xc0, 12]); // CNAME www.example.com
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let d = decode(&ipv4(17, [8, 8, 8, 8], [192, 168, 1, 5], &udp_datagram(53, 51000, &m)), true).unwrap();
        assert_eq!(d.proto, "DNS");
        assert_eq!(d.info, "Answer A example.com → alias www.example.com, 93.184.216.34");
        assert_eq!(d.names, vec![("93.184.216.34".parse().unwrap(), "example.com".to_string())]);
    }

    #[test]
    fn hostile_bytes_do_not_panic() {
        // A pointer loop in a DNS name, and every truncation of real packets.
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 12];
        m.extend([0u8; 8]);
        let _ = decode(&ipv4(17, [8, 8, 8, 8], [10, 0, 0, 1], &udp_datagram(53, 5, &m)), true);
        let samples = [
            ipv4(6, [10, 0, 0, 1], [1, 2, 3, 4], &tcp_segment(1, 443, 0x18, &client_hello("a.example"))),
            ipv4(17, [10, 0, 0, 1], [1, 2, 3, 4], &udp_datagram(53, 53, b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x00\x00\x01\x00\x01")),
            ipv4(1, [10, 0, 0, 1], [1, 2, 3, 4], &[8, 0, 0, 0, 0, 1, 0, 2]),
        ];
        for s in samples {
            for cut in 0..=s.len() {
                let _ = decode_sized(&s[..cut], s.len(), true);
            }
            let mut flipped = s.clone();
            for i in 0..flipped.len() {
                flipped[i] ^= 0xff;
                let _ = decode(&flipped, true);
                flipped[i] ^= 0xff;
            }
        }
    }
}
