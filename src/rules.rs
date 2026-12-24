use crate::config::RuleDef;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn parse(s: &str) -> Severity {
        match s {
            "low" => Severity::Low,
            "high" => Severity::High,
            _ => Severity::Medium,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Flag,
    Block,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Public,
    Private,
    Any,
}

#[derive(Clone, Debug)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip.trim().parse().map_err(|_| format!("invalid IP address '{s}'"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().ok().filter(|p| *p <= max).ok_or(format!("invalid prefix in '{s}'"))?,
            None => max,
        };
        Ok(Cidr { addr, prefix })
    }

    /// The address, when this entry names exactly one host.
    pub fn single(&self) -> Option<IpAddr> {
        (self.prefix == if self.addr.is_ipv4() { 32 } else { 128 }).then_some(self.addr)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// What a rule is evaluated against.
pub struct ConnInfo<'a> {
    pub process: &'a str,
    pub exe: Option<&'a str>,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub scope: Scope,
    pub udp: bool,
}

#[derive(Clone, Serialize)]
pub struct Rule {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub severity: Severity,
    pub action: Action,
    pub process: Vec<String>,
    pub path: Vec<String>,
    pub ports: Vec<u16>,
    pub remote_text: Vec<String>,
    #[serde(skip)]
    pub remote: Vec<Cidr>,
    pub scope: Scope,
    /// "tcp", "udp" or "any".
    pub proto: &'static str,
}

impl Rule {
    pub fn matches(&self, c: &ConnInfo) -> bool {
        if !self.enabled {
            return false;
        }
        if self.proto != "any" && (self.proto == "udp") != c.udp {
            return false;
        }
        if self.scope != Scope::Any && self.scope != c.scope {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.contains(&c.remote_port) {
            return false;
        }
        if !self.remote.is_empty() && !self.remote.iter().any(|n| n.contains(c.remote_ip)) {
            return false;
        }
        if !self.process.is_empty() && !self.process.iter().any(|p| glob(p, c.process)) {
            return false;
        }
        if !self.path.is_empty() {
            match c.exe {
                Some(exe) if self.path.iter().any(|p| glob(p, exe)) => {}
                _ => return false,
            }
        }
        true
    }
}

pub fn compile(defs: &[RuleDef]) -> Result<Vec<Rule>, String> {
    let mut out: Vec<Rule> = Vec::new();
    for d in defs {
        let err = |m: String| format!("rule '{}': {m}", d.name);
        if d.name.trim().is_empty() {
            return Err("a rule has an empty name".into());
        }
        if out.iter().any(|r| r.name == d.name) {
            return Err(err("duplicate rule name".into()));
        }
        let severity = match d.severity.as_str() {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            s => return Err(err(format!("unknown severity '{s}' (low | medium | high)"))),
        };
        let action = match d.action.as_str() {
            "flag" => Action::Flag,
            "block" => Action::Block,
            s => return Err(err(format!("unknown action '{s}' (flag | block)"))),
        };
        let scope = match d.scope.as_str() {
            "public" => Scope::Public,
            "private" => Scope::Private,
            "any" => Scope::Any,
            s => return Err(err(format!("unknown scope '{s}' (public | private | any)"))),
        };
        // Port numbers in rules mean TCP services: the same number is any game or call over UDP.
        let proto = match d.proto.as_str() {
            "" if d.ports.is_empty() => "any",
            "" | "tcp" => "tcp",
            "udp" => "udp",
            "any" => "any",
            s => return Err(err(format!("unknown proto '{s}' (tcp | udp | any)"))),
        };
        let process = d.process.clone().map(|p| p.into_vec()).unwrap_or_default();
        let path = d.path.clone().map(|p| p.into_vec()).unwrap_or_default();
        let remote = d.remote.iter().map(|s| Cidr::parse(s)).collect::<Result<Vec<_>, _>>().map_err(&err)?;
        if process.is_empty() && path.is_empty() && d.ports.is_empty() && remote.is_empty() {
            return Err(err("needs at least one of process, path, ports, remote (it would match everything)".into()));
        }
        out.push(Rule {
            name: d.name.clone(),
            description: d.description.clone(),
            enabled: d.enabled,
            severity,
            action,
            process,
            path,
            ports: d.ports.clone(),
            remote_text: d.remote.clone(),
            remote,
            scope,
            proto,
        });
    }
    Ok(out)
}

/// Loopback is never tracked; everything else is either LAN-ish or internet.
pub fn classify(ip: IpAddr) -> Scope {
    let private = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80 || v6.is_multicast() || v6.is_unspecified()
        }
    };
    if private { Scope::Private } else { Scope::Public }
}

/// Case-insensitive wildcard match: `*` = any run, `?` = any one character.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("chrome.exe", "Chrome.EXE"));
        assert!(glob("ws*.exe", "wscript.exe"));
        assert!(glob(r"*\AppData\Local\Temp\*", r"C:\Users\a\AppData\Local\Temp\x\evil.exe"));
        assert!(!glob(r"*\Temp\*", r"C:\Program Files\app.exe"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "ac"));
        assert!(glob("*", ""));
    }

    #[test]
    fn cidrs() {
        let n = Cidr::parse("203.0.113.0/24").unwrap();
        assert!(n.contains("203.0.113.77".parse().unwrap()));
        assert!(!n.contains("203.0.114.1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains("2001:db8::1".parse().unwrap()));
        assert!(!n.contains("2001:db8::1".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4/33").is_err());
    }

    #[test]
    fn scopes() {
        assert_eq!(classify("192.168.1.5".parse().unwrap()), Scope::Private);
        assert_eq!(classify("100.64.0.1".parse().unwrap()), Scope::Private);
        assert_eq!(classify("8.8.8.8".parse().unwrap()), Scope::Public);
        assert_eq!(classify("fe80::1".parse().unwrap()), Scope::Private);
        assert_eq!(classify("2606:4700::1111".parse().unwrap()), Scope::Public);
    }

    #[test]
    fn default_config_compiles() {
        let cfg: crate::config::Config = toml::from_str(crate::config::DEFAULT_CONFIG).unwrap();
        let rules = compile(&cfg.rules).unwrap();
        let c = ConnInfo { process: "mshta.exe", exe: None, remote_ip: "8.8.8.8".parse().unwrap(), remote_port: 443, scope: Scope::Public, udp: false };
        let hits: Vec<_> = rules.iter().filter(|r| r.matches(&c)).map(|r| r.name.as_str()).collect();
        assert_eq!(hits, ["lolbin-network"]);
        // Rules about a program cover UDP; rules about a port do not unless they say so.
        let c = |port| ConnInfo { process: "mshta.exe", exe: None, remote_ip: "8.8.8.8".parse().unwrap(), remote_port: port, scope: Scope::Public, udp: true };
        let hits = |port| rules.iter().filter(|r| r.matches(&c(port))).map(|r| r.name.as_str()).collect::<Vec<_>>();
        assert_eq!((hits(443), hits(4444)), (vec!["lolbin-network"], vec!["lolbin-network"]));
    }
}
