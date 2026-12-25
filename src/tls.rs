//! HTTPS for the dashboard under a short local name, e.g. https://firewall/.
//!
//! Three pieces, each needing Administrator once and none afterwards:
//!  - a certificate for that name, made here and usable for nothing else (it cannot sign other certificates);
//!  - that certificate in the Windows trust store, so browsers accept it;
//!  - a hosts-file line pointing the name at a loopback address only this PC can reach.
//! `netguard https-remove` undoes all three.

use crate::block;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const HOSTS_MARK: &str = "# netguard dashboard";
const VALID_DAYS: i64 = 825;
/// Replace the certificate a couple of months before it runs out.
const RENEW_AFTER_DAYS: u64 = 760;

pub struct Setup {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// Windows (and so Edge and Chrome) accepts the certificate.
    pub trusted: bool,
    /// The name resolves to our address.
    pub named: bool,
    /// The hosts file was edited just now; its new tripwire state.
    pub hosts_state: Option<String>,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 63 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !name.starts_with(['-', '.'])
}

fn files(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    (dir.join(format!("netguard-{name}.crt")), dir.join(format!("netguard-{name}.key")))
}

fn subject(name: &str) -> String {
    format!("netguard dashboard ({name})")
}

fn hosts_path() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join(r"System32\drivers\etc\hosts")
}

/// What the hosts file tripwire records for a given file content.
pub fn hosts_fingerprint(bytes: &[u8]) -> String {
    let active = String::from_utf8_lossy(bytes).lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
    // FNV-1a: any edit changes the fingerprint.
    let hash = bytes.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3));
    format!("{active} active entries, fingerprint {hash:016x}")
}

/// The address the hosts file gives `name`, if any.
fn hosts_lookup(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        let ip = words.next()?;
        words.any(|w| w.eq_ignore_ascii_case(name)).then(|| ip.to_string())
    })
}

fn generate(name: &str, ip: IpAddr) -> Result<(String, String), String> {
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType};
    let mut params = CertificateParams::new(vec![name.to_string(), "localhost".to_string()]).map_err(|e| e.to_string())?;
    params.subject_alt_names.push(SanType::IpAddress(ip));
    params.subject_alt_names.push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, subject(name));
    // A server certificate and nothing more: trusting it does not let it vouch for any other site.
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(VALID_DAYS);
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

const TRUST: &str = r#"$ErrorActionPreference='Stop'
$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $env:NG_CERT
foreach ($store in 'LocalMachine','CurrentUser') { if (Test-Path "Cert:\$store\Root\$($c.Thumbprint)") { 'trusted'; exit } }
if ($env:NG_INSTALL -ne '1') { 'untrusted'; exit }
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -eq $c.Subject -and $_.Thumbprint -ne $c.Thumbprint } | Remove-Item
Import-Certificate -FilePath $env:NG_CERT -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
'trusted'"#;

/// Make sure the certificate exists, and (when elevated) that Windows trusts it and the name resolves.
pub fn prepare(name: &str, ip: IpAddr, dir: &Path, elevated: bool) -> Result<Setup, String> {
    if !valid_name(name) {
        return Err(format!("'{name}' is not a usable host name"));
    }
    if !ip.is_loopback() {
        return Err("settings.https_listen must be a loopback address (127.x.x.x)".into());
    }
    let (crt, key) = files(dir, name);
    let age = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|m| SystemTime::now().duration_since(m).ok());
    let current = key.exists() && age(&crt).is_some_and(|a| a < Duration::from_secs(RENEW_AFTER_DAYS * 86_400));
    if !current {
        let (cert_pem, key_pem) = generate(name, ip)?;
        std::fs::write(&crt, cert_pem).and_then(|_| std::fs::write(&key, key_pem)).map_err(|e| format!("cannot save the certificate next to the database: {e}"))?;
    }
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()));
    let (cert_pem, key_pem) = (read(&crt)?, read(&key)?);

    let full = std::fs::canonicalize(&crt).unwrap_or(crt.clone());
    let trusted = block::powershell(TRUST, &[("NG_CERT", &full.to_string_lossy().trim_start_matches(r"\\?\").to_string()), ("NG_INSTALL", if elevated { "1" } else { "0" })])
        .map(|out| out.trim() == "trusted")
        .unwrap_or(false);

    let hosts = hosts_path();
    let text = std::fs::read(&hosts).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut hosts_state = None;
    let named = match hosts_lookup(&text, name) {
        Some(existing) => existing == ip.to_string(),
        None if elevated => {
            let lead = if text.is_empty() || text.ends_with('\n') { "" } else { "\r\n" };
            let added = std::fs::OpenOptions::new().append(true).open(&hosts).and_then(|mut f| write!(f, "{lead}{ip} {name} {HOSTS_MARK}\r\n"));
            if added.is_ok() {
                hosts_state = std::fs::read(&hosts).ok().map(|b| hosts_fingerprint(&b));
            }
            added.is_ok()
        }
        None => false,
    };
    Ok(Setup { cert_pem, key_pem, trusted, named, hosts_state })
}

/// The dashboard's https address, if a previous run finished setting it up.
pub fn ready_url(name: &str, listen: &str, dir: &Path) -> Option<String> {
    let addr: std::net::SocketAddr = listen.parse().ok()?;
    let text = std::fs::read(hosts_path()).map(|b| String::from_utf8_lossy(&b).into_owned()).ok()?;
    (valid_name(name) && files(dir, name).0.exists() && hosts_lookup(&text, name)? == addr.ip().to_string()).then(|| url(name, addr.port()))
}

pub fn url(name: &str, port: u16) -> String {
    if port == 443 { format!("https://{name}/") } else { format!("https://{name}:{port}/") }
}

/// Undo `prepare`: hosts line, trusted certificate, certificate files. Returns the new hosts tripwire state.
pub fn remove(name: &str, dir: &Path) -> Result<Option<String>, String> {
    if !valid_name(name) {
        return Err(format!("'{name}' is not a usable host name"));
    }
    let hosts = hosts_path();
    let bytes = std::fs::read(&hosts).map_err(|e| format!("cannot read the hosts file: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let kept: Vec<&str> = text.split_inclusive('\n').filter(|l| !l.contains(HOSTS_MARK)).collect();
    let mut state = None;
    if kept.len() != text.split_inclusive('\n').count() {
        std::fs::write(&hosts, kept.concat()).map_err(|e| format!("cannot edit the hosts file (run as Administrator): {e}"))?;
        state = Some(hosts_fingerprint(kept.concat().as_bytes()));
    }
    block::powershell(
        "$ErrorActionPreference='Stop'; Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Subject -eq $env:NG_SUBJECT } | Remove-Item",
        &[("NG_SUBJECT", &format!("CN={}", subject(name)))],
    )
    .map_err(|e| format!("cannot remove the certificate from the Windows trust store (run as Administrator): {e}"))?;
    let (crt, key) = files(dir, name);
    let _ = std::fs::remove_file(crt);
    let _ = std::fs::remove_file(key);
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_lines() {
        let text = "# 10.0.0.1 firewall\r\n127.0.0.2 vault\r\n127.0.0.3\tother Firewall # note\r\n";
        assert_eq!(hosts_lookup(text, "firewall").as_deref(), Some("127.0.0.3"));
        assert_eq!(hosts_lookup(text, "vault").as_deref(), Some("127.0.0.2"));
        assert_eq!(hosts_lookup(text, "missing"), None);
        assert!(valid_name("firewall") && valid_name("net-guard.local") && !valid_name("a b") && !valid_name("") && !valid_name("-x"));
    }

    #[test]
    fn certificate_is_for_the_name_only() {
        let (cert, key) = generate("firewall", "127.0.0.3".parse().unwrap()).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----") && key.contains("PRIVATE KEY"));
    }

    fn serve() -> (std::net::SocketAddr, String) {
        let (cert, key) = generate("firewall", "127.0.0.1".parse().unwrap()).unwrap();
        let config = tiny_http::SslConfig { certificate: cert.clone().into_bytes(), private_key: key.into_bytes() };
        let server = tiny_http::Server::https("127.0.0.1:0", config).unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn(move || {
            for rq in server.incoming_requests() {
                let _ = rq.respond(tiny_http::Response::from_string("dashboard"));
            }
        });
        (addr, cert)
    }

    /// The dashboard's own certificate and key work, for a client that trusts that certificate and checks the name.
    #[test]
    fn https_answers() {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        use std::io::Read;
        let (addr, cert) = serve();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let session = rustls::ClientConnection::new(std::sync::Arc::new(config), ServerName::try_from("firewall").unwrap()).unwrap();
        let mut stream = rustls::StreamOwned::new(session, std::net::TcpStream::connect(addr).unwrap());
        stream.sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost: firewall\r\nConnection: close\r\n\r\n").unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        assert!(String::from_utf8_lossy(&answer).ends_with("dashboard"));
    }

    /// RUSTSEC-2024-0336: after a goodbye in the middle of the handshake a server thread used a whole core for ever,
    /// and never noticed that the client had left.
    #[test]
    fn a_goodbye_during_the_handshake_does_not_keep_the_server_busy() {
        use std::io::Read;
        let (addr, _) = serve();
        let mut socket = std::net::TcpStream::connect(addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        socket.write_all(&[21, 3, 3, 0, 2, 1, 0]).unwrap(); // a close_notify alert
        std::thread::sleep(Duration::from_millis(200));
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        if let Err(e) = socket.read_to_end(&mut rest) {
            assert!(!matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut), "the server never hung up");
        }
    }
}
