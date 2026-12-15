//! API key health. The user's apps keep provider keys in files (NAME.key folders, .env files, JSON config).
//! Each distinct key is tried against its own provider's account-information endpoint, which costs no
//! credit (a few spend one call of a daily allowance: noted in PROBES), and reported as working, refused
//! or out of credit. The provider list, its URLs and its headers are fixed here: settings only say where
//! keys live, so no setting can send a key anywhere but the provider it belongs to.
//!
//! A key is never written anywhere, logged, shown or put on a command line: curl reads the request from its
//! standard input. The API reports provider, where the key is used, and the verdict.
//!
//! When: each key on start, every `refresh_hours` after, within a minute of its value changing (a replaced
//! key clears quickly), every hour while the answer is unclear (network trouble, rate limit), and on demand.

use crate::{Shared, now};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One provider: the names its keys go by, and how to ask about a key. `{KEY}` in the url, headers or body is
/// the key. `dead_text`: words in a refusal that does not come with 401/403 (some answer 400). `ok_text`: words
/// in a 401/403 that still mean the key itself is good (it lacks one permission the probe used).
struct Probe {
    name: &'static str,
    /// Lowercase letters/digits a key's name must contain (any one), e.g. "virustotal" for VIRUSTOTAL_API_KEY.
    words: &'static [&'static str],
    url: &'static str,
    headers: &'static [&'static str],
    body: Option<&'static str>,
    dead_text: &'static [&'static str],
    ok_text: &'static [&'static str],
}

const fn p(name: &'static str, words: &'static [&'static str], url: &'static str, headers: &'static [&'static str]) -> Probe {
    Probe { name, words, url, headers, body: None, dead_text: &[], ok_text: &[] }
}

/// More specific names first: the first provider whose word appears in a key's name takes it.
const PROBES: &[Probe] = &[
    p("Discord bot", &["discordbottoken", "botdiscordtoken"], "https://discord.com/api/v10/users/@me", &["Authorization: Bot {KEY}"]),
    p("Telegram bot", &["telegram"], "https://api.telegram.org/bot{KEY}/getMe", &[]),
    p("VirusTotal", &["virustotal"], "https://www.virustotal.com/api/v3/users/{KEY}", &["x-apikey: {KEY}"]),
    p("Shodan", &["shodan"], "https://api.shodan.io/api-info?key={KEY}", &[]),
    // One of the 1000 free checks a day.
    p("AbuseIPDB", &["abuseipdb"], "https://api.abuseipdb.com/api/v2/check?ipAddress=127.0.0.1&maxAgeInDays=1", &["Key: {KEY}", "Accept: application/json"]),
    p("Intelligence X", &["intelx"], "https://free.intelx.io/authenticate/info", &["x-key: {KEY}"]),
    p("URLhaus (abuse.ch)", &["urlhaus", "abusech"], "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1/", &["Auth-Key: {KEY}"]),
    p("CourtListener", &["courtlistener"], "https://www.courtlistener.com/api/rest/v4/courts/?id=scotus", &["Authorization: Token {KEY}"]),
    // One of the 100 free searches a day.
    Probe { dead_text: &["invalid api key", "api key is not valid"], ..p("SauceNAO", &["saucenao"], "https://saucenao.com/search.php?output_type=2&numres=1&db=999&api_key={KEY}&url=https%3A%2F%2Fsaucenao.com%2Fimages%2Fstatic%2Fbanner.gif", &[]) },
    Probe {
        body: Some(r#"{"client":{"clientId":"netguard","clientVersion":"1"},"threatInfo":{"threatTypes":["MALWARE"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":"http://example.com/"}]}}"#),
        dead_text: &["api key not valid", "api_key_invalid"],
        ..p("Google Safe Browsing", &["safebrowsing"], "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={KEY}", &["Content-Type: application/json"])
    },
    Probe { dead_text: &["api key not valid", "api_key_invalid"], ..p("Google Gemini", &["gemini", "googleai", "googleapikey"], "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key={KEY}", &[]) },
    p("Cloudflare", &["cloudflare", "cfapitoken", "cftoken"], "https://api.cloudflare.com/client/v4/user/tokens/verify", &["Authorization: Bearer {KEY}"]),
    p("GitHub", &["github", "ghtoken", "ghpat"], "https://api.github.com/rate_limit", &["Authorization: Bearer {KEY}", "Accept: application/vnd.github+json", "User-Agent: netguard"]),
    p("Anthropic", &["anthropic", "claudeapikey"], "https://api.anthropic.com/v1/models?limit=1", &["x-api-key: {KEY}", "anthropic-version: 2023-06-01"]),
    p("OpenRouter", &["openrouter"], "https://openrouter.ai/api/v1/key", &["Authorization: Bearer {KEY}"]),
    p("Groq", &["groq"], "https://api.groq.com/openai/v1/models", &["Authorization: Bearer {KEY}"]),
    p("Mistral", &["mistral"], "https://api.mistral.ai/v1/models", &["Authorization: Bearer {KEY}"]),
    p("OpenAI", &["openai"], "https://api.openai.com/v1/models", &["Authorization: Bearer {KEY}"]),
    Probe { ok_text: &["missing_permissions"], ..p("ElevenLabs", &["elevenlabs", "xiapikey"], "https://api.elevenlabs.io/v1/user/subscription", &["xi-api-key: {KEY}"]) },
    p("Fish Audio", &["fish"], "https://api.fish.audio/wallet/self/api-credit", &["Authorization: Bearer {KEY}"]),
    p("NewsAPI", &["newsapi"], "https://newsapi.org/v2/top-headlines/sources?language=xx", &["X-Api-Key: {KEY}"]),
    p("Finnhub", &["finnhub"], "https://finnhub.io/api/v1/stock/symbol?exchange=XX", &["X-Finnhub-Token: {KEY}"]),
    p("Steam", &["steam"], "https://api.steampowered.com/ISteamWebAPIUtil/GetSupportedAPIList/v1/?key={KEY}", &[]),
    p("Ticketmaster", &["ticketmaster"], "https://app.ticketmaster.com/discovery/v2/classifications.json?size=1&apikey={KEY}", &[]),
    p("Travelpayouts", &["travelpayouts"], "https://api.travelpayouts.com/aviasales/v3/prices_for_dates?origin=NYC&destination=LON&currency=usd&limit=1&one_way=true", &["x-access-token: {KEY}"]),
];

/// Names that hold something other than a key, even when they mention a provider.
fn not_a_key(norm: &str) -> bool {
    ["file", "url", "endpoint", "model", "voice", "id", "enabled", "provider", "path", "dir", "host", "port", "base", "region", "user", "email", "name", "limit"]
        .iter().any(|s| norm.ends_with(s))
}

fn normalize(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

/// The plain-HTTP provider a key's name belongs to. `file_key`: a NAME.key file, which is a key by being there.
/// OAuth client secrets, AWS secrets, webhooks and the Discord account token have checks of their own (plan).
fn provider_of(name: &str, file_key: bool) -> Option<&'static Probe> {
    let norm = normalize(name);
    if norm.is_empty() || ["oauth", "clientsecret", "webhook", "secretaccesskey"].iter().any(|w| norm.contains(w)) || norm == "discordtoken" {
        return None;
    }
    // In env and JSON files a name must say it is a key, or be just the provider's name ("travelpayouts").
    let exact = PROBES.iter().any(|p| p.words.contains(&norm.as_str()));
    if !file_key && !exact && (not_a_key(&norm) || !["key", "token", "secret", "pat"].iter().any(|w| norm.contains(w))) {
        return None;
    }
    PROBES.iter().find(|p| p.words.iter().any(|w| norm.contains(w)))
}

/// A value worth trying: no placeholders, nothing curl's config syntax could not carry.
fn plausible(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    v.len() >= 8 && v.len() <= 4096 && v.chars().all(|c| c.is_ascii_graphic())
        && !["changeme", "your", "xxxx", "<", "example", "placeholder", "todo"].iter().any(|w| low.contains(w))
}

fn is_webhook(v: &str) -> bool {
    ["https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/", "https://ptb.discord.com/api/webhooks/", "https://canary.discord.com/api/webhooks/"]
        .iter().any(|p| v.starts_with(p)) && v.len() < 300 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"/:._-".contains(&b))
}

pub(crate) fn expand(path: &str) -> PathBuf {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        let Some(len) = rest[start + 1..].find('%') else { break };
        out.push_str(&rest[..start]);
        let var = &rest[start + 1..start + 1 + len];
        out.push_str(&std::env::var(var).unwrap_or_else(|_| format!("%{var}%")));
        rest = &rest[start + 2 + len..];
    }
    out.push_str(rest);
    PathBuf::from(out)
}

/// Which app a file belongs to, for "used by": the folder a person would recognise.
fn app_of(path: &Path) -> String {
    let low = path.to_string_lossy().to_ascii_lowercase();
    if low.contains(r"\waifu\") || low.ends_with(r"\waifu") { return "Nova".into() }
    if low.contains(r"\.aws\") { return "AWS CLI".into() }
    let mut dir = path.parent();
    // An app's data or config folder is not its name.
    while let Some(d) = dir.filter(|d| d.file_name().is_some_and(|n| ["data", "config", "panel", ".config"].contains(&n.to_string_lossy().to_ascii_lowercase().as_str()))) { dir = d.parent(); }
    dir.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// One named value from a key file, env file or JSON file.
#[derive(Clone)]
struct Entry {
    /// The setting's own name (the dotted path in JSON, the file stem for a NAME.key file).
    name: String,
    value: String,
    place: String,
    /// Values in one group belong together (one file, or one [section] of an INI-style file): a client id is
    /// looked for next to its secret.
    group: String,
    file_key: bool,
    /// File name and setting name, normalized: where "github" or "anilist" is looked for.
    context: String,
    /// The folder the file is in.
    dir: PathBuf,
}

/// KEY=value lines; `[section]` lines (INI files such as ~/.aws/credentials) start a new section.
fn sectioned_lines(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        if line.starts_with('#') || line.starts_with(';') { continue }
        if line.starts_with('[') && line.ends_with(']') { section = line[1..line.len() - 1].trim().to_string(); continue }
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        let v = v.split(" #").next().unwrap_or(v).trim().trim_matches('"').trim_matches('\'');
        out.push((section.clone(), k.trim().to_string(), v.to_string()));
    }
    out
}

fn json_fields(v: &Value, prefix: &str, out: &mut Vec<(String, String)>, depth: usize) {
    let Some(map) = v.as_object() else { return };
    for (k, v) in map {
        let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
        match v {
            Value::String(s) => out.push((name, s.clone())),
            Value::Object(_) if depth < 3 => json_fields(v, &name, out, depth + 1),
            _ => {}
        }
    }
}

/// A setting like OAUTH_GITHUB_CLIENT_SECRET_FILE names a file holding the secret: its content, under the name
/// without _FILE. Only for names that say they hold a secret, and only small files given by full path.
fn indirect(name: &str, value: &str) -> Option<(String, String)> {
    let norm = normalize(name);
    if !norm.ends_with("file") || !["secret", "key", "token"].iter().any(|w| norm.contains(w)) { return None }
    let path = expand(value);
    if !path.is_absolute() || std::fs::metadata(&path).ok().is_none_or(|m| !m.is_file() || m.len() > 65_536) { return None }
    let text = std::fs::read_to_string(&path).ok()?;
    let base = name.strip_suffix("_FILE").or_else(|| name.strip_suffix("_file")).or_else(|| name.strip_suffix("File")).unwrap_or(name);
    Some((base.to_string(), text.trim().to_string()))
}

/// Every named value in the configured places, and the places that could not be read.
fn entries(cfg: &crate::config::Keys) -> (Vec<Entry>, Vec<String>) {
    let (mut out, mut missing) = (Vec::new(), Vec::new());
    let lines_of = |file: &Path, text: &str, label: &str, out: &mut Vec<Entry>| {
        let app = app_of(file);
        let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
        for (section, k, v) in sectioned_lines(text) {
            let group = format!("{}|{section}", file.display());
            let context = normalize(&format!("{label} {k}"));
            let shown = if section.is_empty() || section == "default" { format!("{app} {label} {k}") } else { format!("{app} {label} [{section}] {k}") };
            if let Some((base, secret)) = indirect(&k, &v) {
                out.push(Entry { name: base, value: secret, place: shown.clone(), group: group.clone(), file_key: false, context: context.clone(), dir: dir.clone() });
            }
            out.push(Entry { name: k, value: v, place: shown, group, file_key: false, context, dir: dir.clone() });
        }
    };
    for dir in &cfg.key_dirs {
        let dir = expand(dir);
        let Ok(list) = std::fs::read_dir(&dir) else { missing.push(dir.display().to_string()); continue };
        let mut files: Vec<_> = list.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("key")) && p.is_file()).collect();
        files.sort();
        for file in files {
            let Some(stem) = file.file_stem().map(|s| s.to_string_lossy().into_owned()) else { continue };
            let Ok(text) = std::fs::read_to_string(&file) else { continue };
            let text = text.trim();
            if text.contains('\n') && text.contains('=') {
                // An INI-style key file, like aws.key: its settings, each on its own.
                lines_of(&file, text, &format!("{stem}.key"), &mut out);
            } else {
                out.push(Entry { name: stem.clone(), value: text.to_string(), place: format!("{} {stem}.key", app_of(&file)), group: file.display().to_string(),
                    file_key: true, context: normalize(&stem), dir: dir.clone() });
            }
        }
    }
    for file in &cfg.env_files {
        let file = expand(file);
        let Ok(text) = std::fs::read_to_string(&file) else { missing.push(file.display().to_string()); continue };
        let label = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        lines_of(&file, &text, &label, &mut out);
    }
    for file in &cfg.json_files {
        let file = expand(file);
        let Some(v) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { missing.push(file.display().to_string()); continue };
        let label = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut fields = Vec::new();
        json_fields(&v, "", &mut fields, 0);
        let (app, dir) = (app_of(&file), file.parent().map(Path::to_path_buf).unwrap_or_default());
        for (k, val) in fields {
            let (place, context, group) = (format!("{app} {label} {k}"), normalize(&format!("{label} {k}")), file.display().to_string());
            if let Some((base, secret)) = indirect(&k, &val) {
                out.push(Entry { name: base, value: secret, place: place.clone(), group: group.clone(), file_key: false, context: context.clone(), dir: dir.clone() });
            }
            out.push(Entry { name: k, value: val, place, group, file_key: false, context, dir: dir.clone() });
        }
    }
    (out, missing)
}

/// How one key is checked.
#[derive(Clone)]
enum Check {
    /// A provider from PROBES.
    Http(&'static Probe),
    /// GitHub OAuth app: the secret with its client id, through a sign-in exchange with a made-up code.
    GithubApp { client_id: String },
    /// AniList OAuth app: the same, with the redirect address the app registered.
    AnilistApp { client_id: String, redirect: String },
    /// AWS access key pair: STS GetCallerIdentity, which any key may call and which costs nothing.
    Aws { key_id: String },
    /// A Discord webhook URL: reading it (GET) says whether it still exists; nothing is posted.
    Webhook,
    /// Nova's T3 Code MCP sign-in: its expiry, then the local T3 Code server.
    T3,
    /// The local OmniRoute gateway's key.
    OmniRoute { base: String },
    /// aisstream.io: a WebSocket subscription that is accepted or closed.
    AisStream,
    /// The Discord account token Nova's calls sign in with: read from the bridge's own log, nothing is sent.
    DiscordLogin { log: PathBuf },
}

impl Check {
    fn provider(&self) -> &'static str {
        match self {
            Check::Http(p) => p.name,
            Check::GithubApp { .. } => "GitHub OAuth app",
            Check::AnilistApp { .. } => "AniList OAuth app",
            Check::Aws { .. } => "AWS access key",
            Check::Webhook => "Discord webhook",
            Check::T3 => "T3 Code sign-in",
            Check::OmniRoute { .. } => "OmniRoute (local)",
            Check::AisStream => "AISstream",
            Check::DiscordLogin { .. } => "Discord account (Nova's calls)",
        }
    }
    /// What else the verdict depends on, for noticing a change.
    fn extra(&self) -> String {
        match self {
            Check::GithubApp { client_id } => client_id.clone(),
            Check::AnilistApp { client_id, redirect } => format!("{client_id} {redirect}"),
            Check::Aws { key_id } => key_id.clone(),
            Check::OmniRoute { base } => base.clone(),
            _ => String::new(),
        }
    }
    /// Checks that send nothing anywhere can run every minute.
    fn passive(&self) -> bool { matches!(self, Check::DiscordLogin { .. }) }
}

struct Found { check: Check, value: String, place: String }

fn loopback(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url.strip_prefix("http://127.0.0.1:").or_else(|| url.strip_prefix("http://localhost:"))?;
    let port: u16 = rest.split('/').next()?.parse().ok()?;
    Some(format!("http://127.0.0.1:{port}"))
}

/// Which check each value gets. Key files nothing is known for are listed as unchecked.
fn plan(entries: &[Entry]) -> (Vec<Found>, Vec<String>) {
    let (mut found, mut unchecked) = (Vec::new(), Vec::new());
    let find = |group: &str, norm: &str| entries.iter().find(|e| e.group == group && normalize(&e.name) == norm && !e.value.is_empty()).map(|e| e.value.clone());
    // In another file of the same app (Nova's github-oauth.key and github_client_id in its config.json).
    let app = |place: &str| place.split(' ').next().unwrap_or("").to_string();
    let anywhere = |norm: &str, near: &Entry| entries.iter().find(|e| normalize(&e.name) == norm && !e.value.is_empty() && app(&e.place) == app(&near.place)).map(|e| e.value.clone());
    for e in entries {
        if !plausible(&e.value) { continue }
        let norm = normalize(&e.name);
        // A setting that names a file (OAUTH_GITHUB_CLIENT_SECRET_FILE) is not the secret: its content is (indirect).
        let names_a_file = !e.file_key && norm.ends_with("file");
        let check = if is_webhook(&e.value) {
            Check::Webhook
        } else if names_a_file {
            continue;
        } else if norm.contains("clientsecret") || (e.file_key && norm.contains("oauth")) {
            let provider = if e.context.contains("github") { "github" } else if e.context.contains("anilist") { "anilist" } else { continue };
            let id_name = if norm.contains("clientsecret") { norm.replace("clientsecret", "clientid") } else { format!("{provider}clientid") };
            // A lone secret file (Nova's github-oauth.key) has its client id in the app's config instead.
            let Some(client_id) = find(&e.group, &id_name).or_else(|| if e.file_key { anywhere(&format!("{provider}clientid"), e) } else { None }) else {
                unchecked.push(format!("{} (no client id found next to it)", e.place));
                continue;
            };
            if !client_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) || client_id.len() > 100 { continue }
            if provider == "github" {
                Check::GithubApp { client_id }
            } else {
                // NewsMap's rule (server/config.js): ANILIST_REDIRECT_URI, else PUBLIC_URL (or localhost:PORT) + /auth/callback.
                let redirect = find(&e.group, "anilistredirecturi").unwrap_or_else(|| {
                    let base = find(&e.group, "publicurl").unwrap_or_else(|| format!("http://localhost:{}", find(&e.group, "port").unwrap_or_else(|| "3000".into())));
                    format!("{}/auth/callback", base.trim_end_matches('/'))
                });
                Check::AnilistApp { client_id, redirect }
            }
        } else if norm.contains("secretaccesskey") {
            let Some(key_id) = find(&e.group, &norm.replace("secretaccesskey", "accesskeyid")) else {
                unchecked.push(format!("{} (no access key id found next to it)", e.place));
                continue;
            };
            if !key_id.bytes().all(|b| b.is_ascii_alphanumeric()) || key_id.len() > 128 { continue }
            Check::Aws { key_id }
        } else if e.file_key && norm == "t3mcp" {
            Check::T3
        } else if norm.contains("omniroute") && ["key", "token"].iter().any(|w| norm.contains(w)) && !not_a_key(&norm) {
            let Some(base) = loopback(&find(&e.group, "omniroutebaseurl").unwrap_or_else(|| "http://127.0.0.1:20128".into())) else {
                unchecked.push(format!("{} (OmniRoute is not on this PC)", e.place));
                continue;
            };
            Check::OmniRoute { base }
        } else if norm.contains("aisstream") && norm.contains("key") {
            Check::AisStream
        } else if norm == "discordtoken" {
            Check::DiscordLogin { log: e.dir.join("discord-bridge").join("bridge.log") }
        } else if let Some(probe) = provider_of(e.name.rsplit('.').next().unwrap_or(&e.name), e.file_key) {
            Check::Http(probe)
        } else {
            // Only real key files are reported as unchecked: env and JSON hold too many other strings.
            if e.file_key { unchecked.push(e.place.clone()); }
            continue;
        };
        found.push(Found { check, value: e.value.clone(), place: e.place.clone() });
    }
    (found, unchecked)
}

/// Cloudflare account ids (not secret): an account-owned token is only verified under /accounts/<id>/, and the
/// user endpoint refuses it.
fn cloudflare_accounts(entries: &[Entry]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in entries {
        let norm = normalize(&e.name);
        if (norm.contains("cloudflareaccountid") || norm.contains("cfaccountid")) && e.value.len() == 32 && e.value.bytes().all(|b| b.is_ascii_hexdigit()) && !out.contains(&e.value.to_ascii_lowercase()) {
            out.push(e.value.to_ascii_lowercase());
        }
    }
    out
}

/// Form and query encoding.
fn encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// An STS GetCallerIdentity request signed with AWS Signature Version 4.
fn aws_request(key_id: &str, secret: &str) -> Req {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let mac = |key: &[u8], msg: &str| { let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length"); m.update(msg.as_bytes()); m.finalize().into_bytes().to_vec() };
    let t = time::OffsetDateTime::now_utc();
    let amz = format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", t.year(), t.month() as u8, t.day(), t.hour(), t.minute(), t.second());
    let day = &amz[..8];
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let kind = "application/x-www-form-urlencoded; charset=utf-8";
    let canonical = format!("POST\n/\n\ncontent-type:{kind}\nhost:sts.amazonaws.com\nx-amz-date:{amz}\n\ncontent-type;host;x-amz-date\n{}", hex(&Sha256::digest(body)));
    let scope = format!("{day}/us-east-1/sts/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{amz}\n{scope}\n{}", hex(&Sha256::digest(canonical)));
    let mut k = format!("AWS4{secret}").into_bytes();
    for part in [day, "us-east-1", "sts", "aws4_request"] { k = mac(&k, part); }
    let signature = hex(&mac(&k, &to_sign));
    Req {
        url: "https://sts.amazonaws.com/".into(),
        headers: vec![format!("Content-Type: {kind}"), format!("X-Amz-Date: {amz}"),
            format!("Authorization: AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders=content-type;host;x-amz-date, Signature={signature}")],
        body: Some(body.into()),
    }
}

/// base64url without padding (the T3 token's claims).
fn base64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'-' | b'+' => 62, b'_' | b'/' => 63, b'=' => break, _ => return None };
        acc = (acc << 6) | v as u32; bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Some(out)
}

/// Seconds since 1970 when a T3 token runs out, from its first segment's "exp" (seconds or milliseconds).
fn t3_expiry(token: &str) -> Option<i64> {
    let claims: Value = serde_json::from_slice(&base64url(token.split('.').next()?)?).ok()?;
    let exp = claims["exp"].as_f64()?;
    Some(if exp > 1e11 { (exp / 1000.0) as i64 } else { exp as i64 })
}

/// The Discord account's last word in the bridge's log (and the rotated log before it): signed in, refused, or
/// neither yet. Nothing is sent anywhere.
fn discord_login(log: &Path) -> (&'static str, String) {
    let mut verdict = None;
    for file in [log.with_extension("log.old"), log.to_path_buf()] {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        for line in text.lines() {
            if line.contains("Discord did not accept DISCORD_TOKEN") { verdict = Some(false); }
            else if line.contains("signed in to Discord as ") && !line.contains("as the bot") { verdict = Some(true); }
        }
    }
    match verdict {
        Some(true) => ("ok", "the Discord bridge is signed in with it (read from its log; nothing is sent)".into()),
        Some(false) => ("dead", "Discord refused it when the bridge signed in".into()),
        None => ("unknown", "the bridge has not signed in since its log began".into()),
    }
}

/// The AISstream check, run by Windows PowerShell (System32) with the key on its standard input.
const AIS_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$key = [Console]::In.ReadLine()
$ws = New-Object System.Net.WebSockets.ClientWebSocket
$ws.Options.Proxy = $null
$cts = New-Object System.Threading.CancellationTokenSource 20000
try { [void]$ws.ConnectAsync([Uri]'wss://stream.aisstream.io/v0/stream', $cts.Token).GetAwaiter().GetResult() } catch { 'NOCONNECT'; exit }
$msg = '{"APIKey":' + (ConvertTo-Json $key) + ',"BoundingBoxes":[[[0,0],[0.001,0.001]]],"FilterMessageTypes":["PositionReport"]}'
$bytes = [Text.Encoding]::UTF8.GetBytes($msg)
try {
  [void]$ws.SendAsync([ArraySegment[byte]]::new($bytes), [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
  $buf = New-Object byte[] 2048
  $r = $ws.ReceiveAsync([ArraySegment[byte]]::new($buf), $cts.Token).GetAwaiter().GetResult()
  $text = [Text.Encoding]::UTF8.GetString($buf, 0, $r.Count)
  if ($text -match 'SubscriptionConfirmation') { 'OK' } elseif ($r.MessageType -eq 'Close' -or $text -match 'error') { 'CLOSED' } else { 'OTHER' }
} catch { 'CLOSED' }
try { $ws.Abort() } catch {}
"#;

fn ais(key: &str) -> (&'static str, String) {
    let ps = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let encoded = {
        // -EncodedCommand takes UTF-16LE base64.
        let bytes: Vec<u8> = AIS_SCRIPT.encode_utf16().flat_map(u16::to_le_bytes).collect();
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for chunk in bytes.chunks(3) {
            let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..4 { s.push(if i <= chunk.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }); }
        }
        s
    };
    // The service refuses quick reconnects now and then: a refused connection is tried again, a closed one is the answer.
    for attempt in 0..3 {
        if attempt > 0 { std::thread::sleep(Duration::from_secs(10)); }
        let mut cmd = Command::new(&ps);
        cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]);
        let out = String::from_utf8_lossy(&run(cmd, format!("{key}\n").into_bytes())).trim().to_string();
        match out.as_str() {
            "OK" => return ("ok", String::new()),
            "CLOSED" => return ("closed", "AISstream closed the connection instead of accepting the key".into()),
            _ => {}
        }
    }
    ("unknown", "could not reach AISstream; tried again later".into())
}

/// The code kept with a first "closed" answer, so the next check knows it is the second.
const CLOSED_CODE: u16 = 1006;

/// A closed connection is unclear the first time and dead the second time in a row.
fn settle(previous_code: Option<u16>, status: &'static str, detail: String) -> (&'static str, String) {
    match status {
        "closed" if previous_code == Some(CLOSED_CODE) => ("dead", format!("{detail}, twice in a row")),
        "closed" => ("unknown", format!("{detail}; checked again within the hour before calling it dead")),
        _ => (status, detail),
    }
}

/// Ask and judge.
fn verdict(check: &Check, key: &str, accounts: &[String]) -> (u16, &'static str, String) {
    match check {
        Check::Http(probe) => {
            let (code, body) = ask(probe, key);
            let (status, detail) = classify(probe, code, &body);
            if probe.name == "Cloudflare" && status == "dead" {
                for account in accounts {
                    let url = format!("https://api.cloudflare.com/client/v4/accounts/{account}/tokens/verify");
                    let (code, body) = ask_at(probe, &url, key);
                    let (status, detail) = classify(probe, code, &body);
                    if status != "dead" { return (code, status, detail) }
                }
            }
            (code, status, detail)
        }
        Check::GithubApp { client_id } => {
            let (code, body) = send(&Req {
                url: "https://github.com/login/oauth/access_token".into(),
                headers: vec!["Accept: application/json".into(), "User-Agent: netguard".into()],
                body: Some(format!("client_id={}&client_secret={}&code=netguard-check", encode(client_id), encode(key))),
            });
            let (status, detail) = if body.contains("bad_verification_code") { ("ok", String::new()) }
                else if body.contains("incorrect_client_credentials") { ("dead", "GitHub says the client secret does not match the client id".into()) }
                else if code == 404 { ("dead", "GitHub does not know this client id".into()) }
                else { ("unknown", if code == 0 { "no answer (network?)".into() } else { format!("HTTP {code}") }) };
            (code, status, detail)
        }
        Check::AnilistApp { client_id, redirect } => {
            let (code, body) = send(&Req {
                url: "https://anilist.co/api/v2/oauth/token".into(),
                headers: vec!["Content-Type: application/json".into(), "Accept: application/json".into()],
                body: Some(json!({"grant_type": "authorization_code", "client_id": client_id, "client_secret": key, "redirect_uri": redirect, "code": "netguard-check"}).to_string()),
            });
            let (status, detail) = match code {
                400 if body.contains("invalid_request") || body.contains("invalid_grant") => ("ok", String::new()),
                401 if body.contains("invalid_client") => ("dead", "AniList refused the client id and secret (or the app's redirect address changed)".into()),
                0 => ("unknown", "no answer (network?)".into()),
                _ => ("unknown", format!("HTTP {code}")),
            };
            (code, status, detail)
        }
        Check::Aws { key_id } => {
            let (code, body) = send(&aws_request(key_id, key));
            let (status, detail) = if code == 200 && body.contains("<Arn>") { ("ok", String::new()) }
                else if body.contains("InvalidClientTokenId") { ("dead", "AWS does not know this access key".into()) }
                else if body.contains("SignatureDoesNotMatch") { ("dead", "the secret does not belong to this access key".into()) }
                else { ("unknown", if code == 0 { "no answer (network?)".into() } else { format!("HTTP {code}") }) };
            (code, status, detail)
        }
        Check::Webhook => {
            let (code, _) = send(&Req { url: key.into(), headers: vec!["User-Agent: netguard".into()], body: None });
            let (status, detail) = match code {
                200 => ("ok", String::new()),
                401 | 404 => ("dead", "Discord says this webhook no longer exists".into()),
                0 => ("unknown", "no answer (network?)".into()),
                _ => ("unknown", format!("HTTP {code}")),
            };
            (code, status, detail)
        }
        Check::T3 => {
            if t3_expiry(key).is_some_and(|exp| exp <= now()) {
                return (0, "dead", "the sign-in has expired; Nova asks you to approve her again next time she needs T3 Code".into());
            }
            let state = expand(r"%USERPROFILE%\.t3\userdata\server-runtime.json");
            let Some(origin) = std::fs::read(state).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["origin"].as_str().and_then(loopback)) else {
                return (0, "unknown", "T3 Code is not running".into());
            };
            let (code, _) = send(&Req {
                url: format!("{origin}/mcp"),
                headers: vec![format!("Authorization: Bearer {key}"), "Content-Type: application/json".into(), "Accept: application/json, text/event-stream".into()],
                body: Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"netguard","version":"1"}}}"#.into()),
            });
            let (status, detail) = match code {
                200..=299 => ("ok", String::new()),
                401 | 403 => ("dead", "T3 Code no longer accepts it; Nova asks you to approve her again next time she needs T3 Code".into()),
                0 => ("unknown", "T3 Code is not running".into()),
                _ => ("unknown", format!("HTTP {code}")),
            };
            (code, status, detail)
        }
        Check::OmniRoute { base } => {
            let (code, _) = send(&Req { url: format!("{base}/v1/models"), headers: vec![format!("Authorization: Bearer {key}")], body: None });
            let (status, detail) = match code {
                200..=299 => ("ok", String::new()),
                401 | 403 => ("dead", format!("HTTP {code}")),
                0 => ("unknown", "OmniRoute is not running".into()),
                _ => ("unknown", format!("HTTP {code}")),
            };
            (code, status, detail)
        }
        // "closed": what a wrong key gets, but also what the service does now and then when it is struggling.
        // The loop (settle) counts it as dead only when it happens on two checks in a row, an hour apart.
        Check::AisStream => { let (status, detail) = ais(key); (if status == "closed" { CLOSED_CODE } else { 0 }, status, detail) }
        Check::DiscordLogin { log } => { let (status, detail) = discord_login(log); (0, status, detail) }
    }
}

#[derive(Clone, Serialize)]
pub struct KeyState {
    id: String,
    provider: String,
    used_by: Vec<String>,
    /// ok, dead, no_credit, unknown, or waiting (not tried yet)
    status: String,
    detail: String,
    code: u16,
    checked: i64,
    since: i64,
    #[serde(skip)]
    fingerprint: u64,
    #[serde(skip)]
    retry_at: i64,
}

#[derive(Clone, Default, Serialize)]
pub struct Health {
    pub enabled: bool,
    pub refresh_hours: u32,
    pub keys: Vec<KeyState>,
    /// Key files no check is known for, and secrets whose other half is missing.
    pub unchecked: Vec<String>,
    /// Configured places that could not be read.
    pub missing: Vec<String>,
    pub checked: i64,
}

impl Health {
    pub fn snapshot(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        v["now"] = json!(now());
        v
    }
}

/// Stable while the key's first place stays the same, so a replaced key keeps its id; never derived from the value.
fn id_of(provider: &str, place: &str) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in place.bytes() { h = (h ^ b as u32).wrapping_mul(0x01000193); }
    format!("{}-{h:08x}", normalize(provider))
}

/// Escapes a value for a double-quoted curl config string.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The verdict from the status code and the start of the body.
fn classify(probe: &Probe, code: u16, body: &str) -> (&'static str, String) {
    let low = body.to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|w| low.contains(w));
    match code {
        200..=299 if probe.name == "Telegram bot" && low.contains("\"ok\":false") => ("dead", "Telegram says the token is not valid".into()),
        404 if probe.name == "Telegram bot" => ("dead", "Telegram does not know this token".into()),
        200..=299 if says(probe.dead_text) => ("dead", format!("HTTP {code}, says the key is not valid")),
        200..=299 => ("ok", String::new()),
        401 | 403 if says(probe.ok_text) => ("ok", "works, but without every permission".into()),
        403 if low.contains("rate limit") => ("unknown", "rate limited; tried again later".into()),
        401 | 403 => ("dead", format!("HTTP {code}")),
        402 => ("no_credit", "HTTP 402".into()),
        400 if says(probe.dead_text) => ("dead", "HTTP 400, says the key is not valid".into()),
        429 => ("unknown", "rate limited; tried again later".into()),
        0 => ("unknown", "no answer (network?)".into()),
        _ => ("unknown", format!("HTTP {code}")),
    }
}

/// One request, key included in it somewhere.
struct Req { url: String, headers: Vec<String>, body: Option<String> }

/// Runs a program with input on its standard input, at most 40 seconds, and returns what it printed.
fn run(mut cmd: Command, input: Vec<u8>) -> Vec<u8> {
    cmd.creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else { return Vec::new() };
    if child.stdin.take().is_none_or(|mut i| i.write_all(&input).is_err()) { let _ = child.kill(); let _ = child.wait(); return Vec::new() }
    let mut out = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || { let mut b = Vec::new(); let _ = (&mut out).take(2_100_000).read_to_end(&mut b); b });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(40) => std::thread::sleep(Duration::from_millis(50)),
            _ => { let _ = child.kill(); let _ = child.wait(); break }
        }
    }
    reader.join().unwrap_or_default()
}

/// The whole request, key included, goes to curl on its standard input: never on a command line. Only https,
/// except to a program on this PC (127.0.0.1).
fn send(req: &Req) -> (u16, String) {
    let local = req.url.starts_with("http://127.0.0.1:");
    let mut conf = format!("url = {}\n", quoted(&req.url));
    for h in &req.headers { conf.push_str(&format!("header = {}\n", quoted(h))); }
    if let Some(body) = &req.body { conf.push_str(&format!("data-raw = {}\n", quoted(body))); }
    let mut cmd = Command::new("curl.exe");
    cmd.args(["-q", "-sS", "--proto", if local { "=http" } else { "=https" }, "--connect-timeout", "10", "--max-time", "25", "--max-filesize", "2000000",
        "-o", "-", "-w", "\n%{http_code}", "-K", "-"]);
    if local { cmd.args(["--noproxy", "*"]); }
    let bytes = run(cmd, conf.into_bytes());
    let text = String::from_utf8_lossy(&bytes);
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    (code.trim().parse().unwrap_or(0), body.chars().take(4000).collect())
}

fn ask(probe: &Probe, key: &str) -> (u16, String) {
    ask_at(probe, probe.url, key)
}

fn ask_at(probe: &Probe, url: &str, key: &str) -> (u16, String) {
    let fill = |s: &str| s.replace("{KEY}", key);
    send(&Req { url: fill(url), headers: probe.headers.iter().map(|h| fill(h)).collect(), body: probe.body.map(str::to_string) })
}

/// Everything to check, one per distinct key (with whatever its verdict depends on), however many apps share it.
fn groups(cfg: &crate::config::Keys, seed: &std::collections::hash_map::RandomState) -> (Vec<(u64, Check, String, Vec<String>)>, Vec<String>, Vec<String>, Vec<String>) {
    let (all, missing) = entries(cfg);
    let (found, unchecked) = plan(&all);
    let accounts = cloudflare_accounts(&all);
    let mut out: Vec<(u64, Check, String, Vec<String>)> = Vec::new();
    for f in found {
        let mut h = seed.build_hasher();
        h.write(f.check.provider().as_bytes()); h.write_u8(0); h.write(f.value.as_bytes()); h.write_u8(0); h.write(f.check.extra().as_bytes());
        let fp = h.finish();
        match out.iter_mut().find(|g| g.0 == fp) {
            Some(g) => if !g.3.contains(&f.place) { g.3.push(f.place) },
            None => out.push((fp, f.check, f.value, vec![f.place])),
        }
    }
    (out, unchecked, missing, accounts)
}

/// `netguard keys`: one check of every key, printed. Uses the same checks as the running service.
pub fn check_once(cfg: &crate::config::Keys) {
    let seed = std::collections::hash_map::RandomState::new();
    let (groups, unchecked, missing, accounts) = groups(cfg, &seed);
    for (_, check, value, places) in &groups {
        let (_, status, detail) = verdict(check, value, &accounts);
        let (status, detail) = settle(None, status, detail);
        println!("{status:<9} {} [{}]{}", check.provider(), places.join(", "), if detail.is_empty() { String::new() } else { format!(" - {detail}") });
    }
    for u in unchecked { println!("unchecked {u}"); }
    for m in missing { println!("missing   {m}"); }
}

pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let seed = std::collections::hash_map::RandomState::new(); // fingerprints never leave this process
        let mut states: BTreeMap<String, KeyState> = BTreeMap::new();
        loop {
            let cfg = shared.cfg.read().unwrap().keys.clone();
            if !cfg.enabled {
                *shared.keys.write().unwrap() = Health { enabled: false, ..Health::default() };
                states.clear();
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            let refresh = shared.keys_refresh.swap(false, std::sync::atomic::Ordering::Relaxed);
            let (found, unchecked, missing, accounts) = groups(&cfg, &seed);
            let mut next: BTreeMap<String, KeyState> = BTreeMap::new();
            let mut due = Vec::new();
            let mut values: HashMap<String, (Check, String)> = HashMap::new();
            for (fp, check, value, places) in found {
                let id = id_of(check.provider(), &places[0]);
                if next.contains_key(&id) { continue } // two keys in one place: keep the first
                let mut st = states.remove(&id).unwrap_or_else(|| KeyState {
                    id: id.clone(), provider: check.provider().into(), used_by: Vec::new(), status: "waiting".into(), detail: String::new(),
                    code: 0, checked: 0, since: 0, fingerprint: fp, retry_at: 0 });
                st.used_by = places;
                let t = now();
                if st.fingerprint != fp || refresh || st.checked == 0 || t >= st.retry_at {
                    st.fingerprint = fp;
                    due.push(id.clone());
                }
                values.insert(id.clone(), (check, value));
                next.insert(id, st);
            }
            states = next;
            let publish = |states: &BTreeMap<String, KeyState>, checked: i64| {
                let mut h = shared.keys.write().unwrap();
                *h = Health { enabled: true, refresh_hours: cfg.refresh_hours.max(1), keys: states.values().cloned().collect(),
                    unchecked: unchecked.clone(), missing: missing.clone(), checked: if checked > 0 { checked } else { h.checked } };
            };
            publish(&states, 0);
            let mut last = 0;
            for id in due {
                let (check, value) = &values[&id];
                let (code, status, detail) = verdict(check, value, &accounts);
                let (status, detail) = settle(states.get(&id).map(|s| s.code), status, detail);
                let t = now();
                if let Some(st) = states.get_mut(&id) {
                    if st.status != status {
                        st.since = t;
                        if status != "ok" || st.checked > 0 { println!("[keys] {} ({}): {status}", st.provider, st.used_by.join(", ")); }
                    }
                    st.status = status.into(); st.detail = detail; st.code = code; st.checked = t;
                    st.retry_at = t + if check.passive() { 60 } else if status == "unknown" { 3600 } else { cfg.refresh_hours.max(1) as i64 * 3600 };
                }
                if !check.passive() { last = t; }
                publish(&states, last);
                if !check.passive() { std::thread::sleep(Duration::from_millis(500)); }
            }
            if last > 0 { publish(&states, last); }
            for _ in 0..60 {
                if shared.keys_refresh.load(std::sync::atomic::Ordering::Relaxed) { break }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_find_their_provider_and_other_settings_are_left_alone() {
        assert_eq!(provider_of("virustotal", true).unwrap().name, "VirusTotal");
        assert_eq!(provider_of("VIRUSTOTAL_API_KEY", false).unwrap().name, "VirusTotal");
        assert_eq!(provider_of("DISCORD_BOT_TOKEN", false).unwrap().name, "Discord bot");
        assert_eq!(provider_of("openai-image", true).unwrap().name, "OpenAI");
        assert!(provider_of("OPENAI_MODEL", false).is_none());
        assert!(provider_of("shodan_key_file", false).is_none());
        assert!(provider_of("DISCORD_OWNER_ID", false).is_none());
        assert!(provider_of("mystery", true).is_none());
        assert!(provider_of("github-oauth", true).is_none());
        assert!(provider_of("DISCORD_TOKEN", false).is_none());
        assert!(provider_of("OAUTH_GITHUB_CLIENT_SECRET", false).is_none());
        assert_eq!(provider_of("travelpayouts", false).unwrap().name, "Travelpayouts");
        assert_eq!(provider_of("TICKETMASTER_API_KEY", false).unwrap().name, "Ticketmaster");
        assert!(provider_of("github", false).is_some() && provider_of("clientSecret", false).is_none());
    }

    #[test]
    fn placeholders_are_not_tried() {
        assert!(!plausible("") && !plausible("your-key-here") && !plausible("has space in it") && !plausible("short"));
        assert!(plausible("sk-abcdefghijklmnop"));
    }

    #[test]
    fn verdicts() {
        let vt = PROBES.iter().find(|p| p.name == "VirusTotal").unwrap();
        assert_eq!(classify(vt, 200, "{}").0, "ok");
        assert_eq!(classify(vt, 401, "").0, "dead");
        assert_eq!(classify(vt, 402, "").0, "no_credit");
        assert_eq!(classify(vt, 429, "").0, "unknown");
        assert_eq!(classify(vt, 0, "").0, "unknown");
        let sb = PROBES.iter().find(|p| p.name == "Google Safe Browsing").unwrap();
        assert_eq!(classify(sb, 400, r#"{"error":{"message":"API key not valid. Please pass a valid API key."}}"#).0, "dead");
        assert_eq!(classify(sb, 400, "bad request").0, "unknown");
        let el = PROBES.iter().find(|p| p.name == "ElevenLabs").unwrap();
        assert_eq!(classify(el, 401, r#"{"detail":{"status":"missing_permissions"}}"#).0, "ok");
        let gh = PROBES.iter().find(|p| p.name == "GitHub").unwrap();
        assert_eq!(classify(gh, 403, "API rate limit exceeded").0, "unknown");
        let tg = PROBES.iter().find(|p| p.name == "Telegram bot").unwrap();
        assert_eq!(classify(tg, 200, r#"{"ok":false}"#).0, "dead");
    }

    #[test]
    fn files_are_read_and_shared_keys_are_one_check() {
        let dir = std::env::temp_dir().join(format!("netguard-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("waifu")).unwrap();
        std::fs::write(dir.join("waifu").join("shodan.key"), "abcdefghijklmnop\n").unwrap();
        std::fs::write(dir.join("waifu").join("mystery.key"), "abcdefghijklmnop\n").unwrap();
        std::fs::write(dir.join(".env"), "# comment\nSHODAN_API_KEY=\"abcdefghijklmnop\"\nSHODAN_URL=https://x\nNEWS_KEY=\nexport GITHUB_TOKEN=ghp_0123456789abcdef # mine\n").unwrap();
        std::fs::write(dir.join("config.json"), r#"{"fish_api_key":"0123456789abcdef","tts":{"elevenlabs_api_key":"sk_0123456789"},"model":"x"}"#).unwrap();
        let cfg = crate::config::Keys {
            enabled: true, refresh_hours: 12,
            key_dirs: vec![dir.join("waifu").display().to_string(), dir.join("nope").display().to_string()],
            env_files: vec![dir.join(".env").display().to_string()],
            json_files: vec![dir.join("config.json").display().to_string()],
        };
        let (all, missing) = entries(&cfg);
        let (found, unknown) = plan(&all);
        let names: Vec<_> = found.iter().map(|f| (f.check.provider(), f.place.as_str())).collect();
        assert!(names.contains(&("Shodan", "Nova shodan.key")), "{names:?}");
        assert!(names.iter().any(|(n, p)| *n == "Shodan" && p.ends_with(".env SHODAN_API_KEY")), "{names:?}");
        assert!(names.iter().any(|(n, _)| *n == "GitHub"), "{names:?}");
        assert!(names.iter().any(|(n, p)| *n == "ElevenLabs" && p.ends_with("tts.elevenlabs_api_key")), "{names:?}");
        assert!(names.iter().any(|(n, _)| *n == "Fish Audio"), "{names:?}");
        assert_eq!(found.iter().find(|f| f.check.provider() == "GitHub").unwrap().value, "ghp_0123456789abcdef");
        assert_eq!(unknown, vec!["Nova mystery.key".to_string()]);
        assert_eq!(missing.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairs_webhooks_local_services_and_the_discord_account_get_their_own_checks() {
        let dir = std::env::temp_dir().join(format!("netguard-keys-pairs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("waifu")).unwrap();
        std::fs::create_dir_all(dir.join("secret")).unwrap();
        let w = dir.join("waifu");
        std::fs::write(w.join("github-oauth.key"), "0123456789abcdef0123456789abcdef01234567").unwrap();
        std::fs::write(w.join("t3-mcp.key"), "eyJleHAiOjF9.c2ln").unwrap();
        std::fs::write(w.join("aws.key"), "[default]\naws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = abcdefghijklmnopqrstuvwxyz0123456789ABCD\nregion = us-east-2\n").unwrap(); // fake test key, privacy-guard: allow
        std::fs::write(w.join("discord.env"), "DISCORD_TOKEN=abcdefghijklmnopqrstuvwxyz.0123\nDISCORD_OWNER_ID=123456789012345678\n").unwrap();
        std::fs::write(w.join("config.json"), r#"{"github_client_id":"Ov23liAbCdEfGhIjKlMn"}"#).unwrap();
        let secret_file = dir.join("secret").join("gh.txt");
        std::fs::write(&secret_file, "fedcba9876543210fedcba9876543210fedcba98\n").unwrap();
        std::fs::write(dir.join(".env"), format!(
            "PORT=3001\nGITHUB_CLIENT_ID=Iv1.anotherapp00000\nANILIST_CLIENT_ID=12345\nANILIST_CLIENT_SECRET=abcdefghijklmnopqrstuvwxyz\nOAUTH_GITHUB_CLIENT_ID=Iv1.0123456789abcdef\nOAUTH_GITHUB_CLIENT_SECRET_FILE={}\n\
             AISSTREAM_API_KEY=0123456789abcdef0123\nOMNIROUTE_API_KEY=sk-0123456789abcdef\nOMNIROUTE_BASE_URL=http://127.0.0.1:20128\n\
             CHAT_WEBHOOK=https://discord.com/api/webhooks/123456789012345678/abcdefABCDEF_-0123\nAWS_SECRET_ACCESS_KEY=lonely0123456789abcdefghij\n",
            secret_file.display())).unwrap();
        let cfg = crate::config::Keys {
            enabled: true, refresh_hours: 12,
            key_dirs: vec![w.display().to_string()],
            env_files: vec![w.join("discord.env").display().to_string(), dir.join(".env").display().to_string()],
            json_files: vec![w.join("config.json").display().to_string()],
        };
        let (all, _) = entries(&cfg);
        let (found, unchecked) = plan(&all);
        let get = |provider: &str| found.iter().filter(|f| f.check.provider() == provider).collect::<Vec<_>>();
        let gh = get("GitHub OAuth app");
        assert_eq!(gh.len(), 2, "{:?}", found.iter().map(|f| f.check.provider()).collect::<Vec<_>>());
        assert!(gh.iter().any(|f| matches!(&f.check, Check::GithubApp { client_id } if client_id == "Ov23liAbCdEfGhIjKlMn") && f.place == "Nova github-oauth.key"));
        assert!(gh.iter().any(|f| matches!(&f.check, Check::GithubApp { client_id } if client_id == "Iv1.0123456789abcdef") && f.value.starts_with("fedcba")));
        assert!(matches!(&get("AniList OAuth app")[0].check, Check::AnilistApp { client_id, redirect } if client_id == "12345" && redirect == "http://localhost:3001/auth/callback"));
        let aws = get("AWS access key");
        assert_eq!(aws.len(), 1);
        assert!(matches!(&aws[0].check, Check::Aws { key_id } if key_id == "AKIAABCDEFGHIJKLMNOP") && aws[0].place == "Nova aws.key aws_secret_access_key"); // privacy-guard: allow (fake test key)
        assert!(unchecked.iter().any(|u| u.contains("AWS_SECRET_ACCESS_KEY (no access key id")), "{unchecked:?}");
        assert_eq!(get("T3 Code sign-in").len(), 1);
        assert!(matches!(&get("OmniRoute (local)")[0].check, Check::OmniRoute { base } if base == "http://127.0.0.1:20128"));
        assert_eq!(get("AISstream").len(), 1);
        assert_eq!(get("Discord webhook").len(), 1);
        assert!(matches!(&get("Discord account (Nova's calls)")[0].check, Check::DiscordLogin { log } if log.ends_with(r"discord-bridge\bridge.log")));
        // The client ids, the owner id and the plain settings are not keys of their own.
        assert!(!found.iter().any(|f| f.value == "12345" || f.value.starts_with("Iv1.") || f.value.starts_with("AKIA") || f.value == "123456789012345678"));
        assert!(!unchecked.iter().any(|u| u.contains("t3-mcp") || u.contains("github-oauth")), "{unchecked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_closed_connection_is_not_a_dead_key() {
        assert_eq!(settle(None, "closed", "x".into()).0, "unknown");
        assert_eq!(settle(Some(0), "closed", "x".into()).0, "unknown");
        assert_eq!(settle(Some(CLOSED_CODE), "closed", "x".into()).0, "dead");
        assert_eq!(settle(Some(CLOSED_CODE), "ok", String::new()).0, "ok");
    }

    #[test]
    fn local_helpers() {
        assert_eq!(t3_expiry("eyJleHAiOjE3MDAwMDAwMDB9.x"), Some(1_700_000_000)); // {"exp":1700000000}
        assert_eq!(t3_expiry("eyJleHAiOjE3MDAwMDAwMDAwMDB9.x"), Some(1_700_000_000)); // milliseconds
        assert_eq!(loopback("http://localhost:20128/"), Some("http://127.0.0.1:20128".into()));
        assert_eq!(loopback("https://evil.example:20128"), None);
        assert!(is_webhook("https://discord.com/api/webhooks/1/abc") && !is_webhook("https://discord.com/api/users/@me"));
        assert_eq!(encode("a b/c"), "a%20b%2Fc");
        let dir = std::env::temp_dir().join(format!("netguard-keys-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("bridge.log");
        assert_eq!(discord_login(&log).0, "unknown");
        std::fs::write(&log, "10:00 signed in to Discord as nova; waiting\n").unwrap();
        assert_eq!(discord_login(&log).0, "ok");
        std::fs::write(&log, "10:00 signed in to Discord as nova; waiting\n11:00 Discord did not accept DISCORD_TOKEN (401). Check it\n").unwrap();
        assert_eq!(discord_login(&log).0, "dead");
        std::fs::write(&log, "11:00 Discord did not accept DISCORD_TOKEN (401)\n12:00 signed in to Discord as the bot nova; waiting\n").unwrap();
        assert_eq!(discord_login(&log).0, "dead", "the bot signing in says nothing about the account token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aws_signature_matches_the_documented_shape() {
        let req = aws_request("AKIAEXAMPLE", "secret");
        let auth = req.headers.iter().find(|h| h.starts_with("Authorization:")).unwrap();
        assert!(auth.contains("Credential=AKIAEXAMPLE/") && auth.contains("/us-east-1/sts/aws4_request") && auth.contains("SignedHeaders=content-type;host;x-amz-date"));
        assert_eq!(auth.rsplit("Signature=").next().unwrap().len(), 64);
    }

    #[test]
    fn ids_follow_the_place_not_the_value_and_config_strings_are_escaped() {
        assert_eq!(id_of("VirusTotal", "Nova virustotal.key"), id_of("VirusTotal", "Nova virustotal.key"));
        assert_ne!(id_of("VirusTotal", "Nova virustotal.key"), id_of("VirusTotal", "NewsMap .env VT_KEY"));
        assert_eq!(quoted(r#"a"b\c"#), r#""a\"b\\c""#);
        assert!(expand(r"%NETGUARD_SURELY_UNSET%\x").to_string_lossy().starts_with("%NETGUARD_SURELY_UNSET%"));
    }
}
