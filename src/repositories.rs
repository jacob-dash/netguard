//! Read-only GitHub dependency checks. Private results never enter the public feed snapshot.
use crate::{Shared, now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, HashMap, HashSet}, io::{Read, Write}, path::PathBuf,
    process::{Command, Stdio}, sync::Arc, time::{Duration, Instant}};
use std::os::windows::process::CommandExt;

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Finding {
    pub(crate) id: String,
    pub(crate) aliases: Vec<String>,
    pub(crate) title: String,
    pub(crate) severity: String,
    pub(crate) package: String,
    pub(crate) version: String,
    pub(crate) manifest: String,
    pub(crate) fixed: Vec<String>,
    source: String,
    alert_number: Option<u64>,
    /// Not a vulnerability: an "unmaintained" or "unsound" notice (RustSec informational advisories).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) informational: bool,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Repository {
    name: String,
    private: bool,
    branch: String,
    tree: String,
    checked: i64,
    status: String,
    packages: usize,
    files: usize,
    notes: Vec<String>,
    findings: Vec<Finding>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Scan {
    pub enabled: bool,
    #[serde(default)]
    refresh_seconds: i64,
    account: String,
    started: i64,
    completed: i64,
    running: bool,
    total: usize,
    scanned: usize,
    error: Option<String>,
    repositories: Vec<Repository>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Package { pub(crate) ecosystem: String, pub(crate) name: String, pub(crate) version: String }

#[derive(Default)]
pub(crate) struct Inventory { pub(crate) packages: Vec<Package>, pub(crate) skipped: usize }

fn deduplicate(findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: BTreeMap<(String, String, String, String), Finding> = BTreeMap::new();
    for finding in findings {
        let alias = finding.aliases.iter().find(|a| a.starts_with("CVE-"))
            .or_else(|| finding.aliases.iter().find(|a| a.starts_with("GHSA-"))).unwrap_or(&finding.id).clone();
        let key = (finding.manifest.clone(), finding.package.clone(), finding.version.clone(), alias);
        if let Some(previous) = merged.get_mut(&key) {
            if previous.severity == "unknown" && finding.severity != "unknown" { previous.severity = finding.severity.clone(); }
            if previous.title.is_empty() { previous.title = finding.title.clone(); }
            previous.aliases.extend(finding.aliases); previous.aliases.sort(); previous.aliases.dedup();
            previous.fixed.extend(finding.fixed); previous.fixed.sort(); previous.fixed.dedup();
        } else { merged.insert(key, finding); }
    }
    merged.into_values().collect()
}

pub(crate) fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().chars().take(2000).collect()
}

// Pipes are drained concurrently and commands have a deadline. Never invoke a shell or print stderr.
fn command(mut cmd: Command, input: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
    cmd.creation_flags(0x08000000).stdout(Stdio::piped()).stderr(Stdio::piped())
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().map_err(|_| "Required command unavailable; install GitHub CLI and curl.exe".to_string())?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let output = std::thread::spawn(move || { let mut b = Vec::new(); stdout.take(20_000_001).read_to_end(&mut b).map(|_| b) });
    let errors = std::thread::spawn(move || { let mut b = Vec::new(); stderr.take(1_000_001).read_to_end(&mut b).map(|_| b) });
    if let Some(bytes) = input {
        if child.stdin.take().unwrap().write_all(&bytes).is_err() {
            let _ = child.kill(); let _ = child.wait();
            let _ = output.join(); let _ = errors.join();
            return Err("Unable to send advisory query".into());
        }
    }
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < Duration::from_secs(60) => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill(); let _ = child.wait();
                let _ = output.join(); let _ = errors.join();
                return Err("Request timed out; previous results retained".into());
            }
        }
    };
    let bytes = output.join().ok().and_then(Result::ok).ok_or("Unable to read response")?;
    let _ = errors.join();
    if bytes.len() > 20_000_000 { return Err("Response exceeded the safety limit; coverage is incomplete".into()); }
    if !status.success() {
        let message = serde_json::from_slice::<Value>(&bytes).ok().map(|v| text(&v, "message")).unwrap_or_default();
        return Err(if message.to_lowercase().contains("disabled") { "Dependabot disabled" }
            else if message.contains("rate limit") { "GitHub rate limit reached; retry on the next scan" }
            else { "GitHub access unavailable or service request failed; check gh auth and repository permissions" }.into());
    }
    Ok(bytes)
}

fn github(path: &str, paginate: bool) -> Result<Value, String> {
    let mut cmd = Command::new("gh.exe");
    cmd.env("GH_PROMPT_DISABLED", "1").env("GH_HOST", "github.com")
        .args(["api", "--hostname", "github.com", "--method", "GET", "-H", "Accept: application/vnd.github+json"]);
    if paginate { cmd.args(["--paginate", "--slurp"]); }
    cmd.arg(path);
    serde_json::from_slice(&command(cmd, None)?).map_err(|_| "GitHub returned invalid JSON".into())
}

pub(crate) fn osv(path: &str, input: Option<Value>) -> Result<Value, String> {
    let mut cmd = Command::new("curl.exe");
    cmd.args(["-q", "-fsS", "--proto", "=https", "--connect-timeout", "10", "--max-time", "40", "--max-filesize", "20000000"]);
    let input = input.map(|v| v.to_string().into_bytes());
    if input.is_some() { cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]); }
    cmd.args(["--", &format!("https://api.osv.dev/{path}")]);
    let bytes = command(cmd, input).map_err(|_| "OSV lookup unavailable; previous repository findings retained".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "OSV returned invalid JSON".into())
}

pub(crate) fn identifier(s: &str) -> bool { !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) }
fn repo_name(s: &str) -> bool { let parts: Vec<_> = s.split('/').collect(); parts.len() == 2 && parts.iter().all(|s| identifier(s) && *s != "." && *s != "..") }
pub(crate) fn encode(s: &str) -> String { s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect() }
fn file_kind(path: &str) -> Option<&'static str> {
    match path.rsplit('/').next().unwrap_or(path) {
        "Cargo.lock" => Some("cargo"), "package-lock.json" | "npm-shrinkwrap.json" => Some("npm"),
        "uv.lock" => Some("uv"), "poetry.lock" => Some("poetry"), "Pipfile.lock" => Some("pipfile"),
        f if f.starts_with("requirements") && f.ends_with(".txt") => Some("requirements"),
        _ => None,
    }
}

pub(crate) fn inventory(kind: &str, bytes: &[u8]) -> Result<Inventory, String> {
    let raw = std::str::from_utf8(bytes).map_err(|_| "Dependency file is not UTF-8")?;
    let mut inv = Inventory::default();
    let mut add = |ecosystem: &str, name: &str, version: &str, public: bool| {
        if public && !name.is_empty() && name.len() <= 214 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"@/._-+~".contains(&b))
            && !version.is_empty() && version.len() < 200
            && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && version.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-!_".contains(&b)) {
            inv.packages.push(Package { ecosystem: ecosystem.into(), name: name.into(), version: version.into() });
        } else { inv.skipped += 1; }
    };
    match kind {
        "cargo" | "uv" | "poetry" => {
            let v: toml::Value = toml::from_str(raw).map_err(|_| "Invalid TOML dependency file")?;
            let packages = v.get("package").and_then(toml::Value::as_array).ok_or("Dependency file has no package list")?;
            for p in packages {
                let s = |key| p.get(key).and_then(toml::Value::as_str).unwrap_or_default();
                let public = match kind {
                    "cargo" => ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"].contains(&s("source")),
                    "uv" => p.get("source").and_then(|v| v.get("registry")).and_then(toml::Value::as_str).is_some_and(|v| v == "https://pypi.org/simple" || v == "https://pypi.org/simple/"),
                    _ => p.get("source").is_none(),
                };
                add(if kind == "cargo" { "crates.io" } else { "PyPI" }, s("name"), s("version"), public);
            }
        }
        "npm" => {
            let v: Value = serde_json::from_str(raw).map_err(|_| "Invalid npm lockfile")?;
            if let Some(packages) = v["packages"].as_object() {
                for (path, p) in packages {
                    if path.is_empty() { continue; }
                    let name = p["name"].as_str().unwrap_or_else(|| path.rsplit("node_modules/").next().unwrap_or(path));
                    let resolved = text(p, "resolved");
                    add("npm", name, &text(p, "version"), resolved.starts_with("https://registry.npmjs.org/") || resolved.starts_with("https://registry.npmjs.com/"));
                }
            } else if let Some(deps) = v["dependencies"].as_object() {
                fn visit(deps: &serde_json::Map<String, Value>, add: &mut impl FnMut(&str, &str, &str, bool), depth: usize) {
                    if depth > 50 { return; }
                    for (name, p) in deps {
                        add("npm", name, &text(p, "version"), text(p, "resolved").starts_with("https://registry.npmjs.org/"));
                        if let Some(children) = p["dependencies"].as_object() { visit(children, add, depth + 1); }
                    }
                }
                visit(deps, &mut add, 0);
            } else { return Err("Unsupported npm lockfile format".into()); }
        }
        "pipfile" => {
            let v: Value = serde_json::from_str(raw).map_err(|_| "Invalid Pipfile lock")?;
            let public = v["_meta"]["sources"].as_array().is_some_and(|sources| !sources.is_empty() && sources.iter().all(|s| text(s, "url").starts_with("https://pypi.org/")));
            for group in ["default", "develop"] {
                for (name, p) in v[group].as_object().into_iter().flatten() {
                    let version = text(p, "version");
                    add("PyPI", name, version.strip_prefix("==").unwrap_or(""), public && p["git"].is_null() && p["path"].is_null());
                }
            }
        }
        "requirements" => {
            let public = !raw.lines().any(|l| l.contains("index-url") || l.contains("find-links"));
            for line in raw.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                if line.is_empty() || line.starts_with("--hash=") { continue; }
                let Some((name, rest)) = line.split_once("==") else { add("PyPI", "", "", false); continue };
                let version = rest.split([';', ' ', '\\']).next().unwrap_or("");
                add("PyPI", name.trim().split('[').next().unwrap_or(""), version, public && !rest.starts_with('='));
            }
        }
        // go.mod: every required module, direct and indirect, at the exact version the build uses.
        // OSV lists Go versions without the leading "v". Modules replaced by a local folder are skipped.
        "gomod" => {
            let mut replaced = HashSet::new();
            let (mut block, mut entries) = ("", Vec::new());
            for line in raw.lines() {
                let line = line.split("//").next().unwrap_or("").trim();
                if line.is_empty() { continue; }
                if line == ")" { block = ""; continue; }
                let (head, rest) = line.split_once(char::is_whitespace).map_or((line, ""), |(h, r)| (h, r.trim()));
                let (kind, item) = match head {
                    "require" | "replace" if rest == "(" => { block = if head == "require" { "require" } else { "replace" }; continue }
                    "require" | "replace" => (head, rest),
                    _ if !block.is_empty() => (block, line),
                    _ => continue,
                };
                if kind == "replace" {
                    if let Some((from, to)) = item.split_once("=>") {
                        let target = to.trim();
                        if target.starts_with('.') || target.starts_with('/') || target.contains(":\\") {
                            replaced.insert(from.split_whitespace().next().unwrap_or("").to_string());
                        }
                    }
                } else { entries.push(item.to_string()); }
            }
            for item in entries {
                let mut parts = item.split_whitespace();
                let (name, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                add("Go", name, version.strip_prefix('v').unwrap_or(""), !replaced.contains(name));
            }
        }
        // go.sum without a go.mod beside it: the modules whose code was downloaded (not the go.mod-only lines).
        "gosum" => {
            for line in raw.lines() {
                let mut parts = line.split_whitespace();
                let (name, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                if name.is_empty() || version.ends_with("/go.mod") { continue; }
                add("Go", name, version.strip_prefix('v').unwrap_or(""), true);
            }
        }
        // package.json with no lockfile beside it: only exactly pinned versions say what is installed.
        "packagejson" => {
            let v: Value = serde_json::from_str(raw).map_err(|_| "Invalid package.json")?;
            for group in ["dependencies", "devDependencies", "optionalDependencies"] {
                for (name, spec) in v[group].as_object().into_iter().flatten() {
                    let spec = spec.as_str().unwrap_or("").trim();
                    let exact = spec.strip_prefix('=').unwrap_or(spec);
                    add("npm", name, exact, exact.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)));
                }
            }
        }
        // pyproject.toml with no lockfile beside it: exact `name==version` pins in [project] dependencies.
        "pyproject" => {
            let v: toml::Value = toml::from_str(raw).map_err(|_| "Invalid pyproject.toml")?;
            let project = v.get("project");
            let lists = project.and_then(|p| p.get("dependencies")).and_then(toml::Value::as_array).into_iter().flatten()
                .chain(project.and_then(|p| p.get("optional-dependencies")).and_then(toml::Value::as_table).into_iter()
                    .flat_map(|t| t.values()).filter_map(toml::Value::as_array).flatten());
            for spec in lists.filter_map(toml::Value::as_str) {
                let spec = spec.split(';').next().unwrap_or("").trim();
                match spec.split_once("==") {
                    Some((name, version)) if !version.starts_with('=') =>
                        add("PyPI", name.trim().split('[').next().unwrap_or("").trim(), version.trim(), true),
                    _ => add("PyPI", "", "", false),
                }
            }
        }
        _ => return Err("Unsupported dependency file".into()),
    }
    inv.packages.sort(); inv.packages.dedup();
    Ok(inv)
}

pub(crate) type Transport = fn(&str, Option<Value>) -> Result<Value, String>;

pub(crate) struct Lookup {
    matches: BTreeMap<Package, Vec<String>>,
    /// Advisory records by id. May be filled from a cache before querying: a record is fetched again
    /// only when OSV says it was modified since.
    pub(crate) details: HashMap<String, Value>,
    /// Ids whose record was downloaded during this lookup (to write back to a cache).
    pub(crate) fetched: Vec<String>,
    /// How OSV is reached; tests swap in canned answers.
    pub(crate) transport: Transport,
}

impl Default for Lookup {
    fn default() -> Self { Lookup { matches: BTreeMap::new(), details: HashMap::new(), fetched: Vec::new(), transport: osv } }
}

impl Lookup {
    pub(crate) fn query(&mut self, packages: &[Package]) -> Result<(), String> {
        let osv = self.transport;
        let missing: Vec<_> = packages.iter().filter(|p| !self.matches.contains_key(*p)).cloned().collect();
        for batch in missing.chunks(100) {
            let queries: Vec<_> = batch.iter().map(|p| json!({"package":{"ecosystem":p.ecosystem,"name":p.name},"version":p.version})).collect();
            let response = osv("v1/querybatch", Some(json!({"queries":queries})))?;
            let results = response["results"].as_array().filter(|r| r.len() == batch.len()).ok_or("Incomplete OSV batch response")?;
            for (package, result) in batch.iter().zip(results) {
                if result["next_page_token"].as_str().is_some_and(|s| !s.is_empty()) { return Err("OSV result limit reached; coverage incomplete".into()); }
                let mut ids = Vec::new();
                for v in result["vulns"].as_array().into_iter().flatten() {
                    let (id, modified) = (text(v, "id"), text(v, "modified"));
                    if !identifier(&id) { continue; }
                    let current = self.details.get(&id).is_some_and(|d| modified.is_empty() || text(d, "modified") == modified);
                    if !current {
                        let detail = osv(&format!("v1/vulns/{}", encode(&id)), None)?;
                        if text(&detail, "id") != id { return Err("OSV advisory identity mismatch".into()); }
                        self.details.insert(id.clone(), detail);
                        self.fetched.push(id.clone());
                    }
                    ids.push(id);
                }
                self.matches.insert(package.clone(), ids);
            }
        }
        Ok(())
    }
    pub(crate) fn findings(&self, package: &Package, manifest: &str) -> Vec<Finding> {
        self.matches.get(package).into_iter().flatten().filter_map(|id| {
            let v = self.details.get(id)?;
            if !v["withdrawn"].is_null() { return None; }
            let mut aliases: Vec<_> = v["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
            aliases.push(id.clone()); aliases.sort(); aliases.dedup();
            let mut fixed = Vec::new();
            let mut severity = text(&v["database_specific"], "severity").to_lowercase();
            let mut informational = !v["database_specific"]["informational"].is_null();
            for affected in v["affected"].as_array().into_iter().flatten() {
                if text(&affected["package"], "name") != package.name || text(&affected["package"], "ecosystem") != package.ecosystem { continue; }
                if severity.is_empty() { severity = text(&affected["database_specific"], "severity").to_lowercase(); }
                informational |= !affected["database_specific"]["informational"].is_null();
                for range in affected["ranges"].as_array().into_iter().flatten() {
                    for event in range["events"].as_array().into_iter().flatten() {
                        if let Some(version) = event["fixed"].as_str() { fixed.push(version.to_string()); }
                    }
                }
            }
            fixed.sort(); fixed.dedup();
            if severity.is_empty() {
                // No rating from the database: work one out from a CVSS v3 vector, when there is one.
                severity = v["severity"].as_array().into_iter().flatten().filter(|s| text(s, "type") == "CVSS_V3")
                    .find_map(|s| cvss3_rating(&text(s, "score"))).unwrap_or_default().into();
            }
            if severity == "moderate" { severity = "medium".into(); }
            Some(Finding { id: id.clone(), aliases, title: text(v, "summary"), severity: if severity.is_empty() { "unknown".into() } else { severity },
                package: package.name.clone(), version: package.version.clone(), manifest: manifest.into(), fixed, source: "OSV version match".into(), alert_number: None, informational })
        }).collect()
    }
}

/// Qualitative rating of a CVSS v3.x base vector, by the specification's base-score formula.
pub(crate) fn cvss3_rating(vector: &str) -> Option<&'static str> {
    let metric: HashMap<&str, &str> = vector.split('/').filter_map(|m| m.split_once(':')).collect();
    if !metric.get("CVSS").is_some_and(|v| v.starts_with('3')) { return None; }
    let get = |k: &str, table: &[(&str, f64)]| table.iter().find(|(n, _)| Some(n) == metric.get(k)).map(|(_, v)| *v);
    let changed = *metric.get("S")? == "C";
    let av = get("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let ac = get("AC", &[("L", 0.77), ("H", 0.44)])?;
    let pr = get("PR", &[("N", 0.85), ("L", if changed { 0.68 } else { 0.62 }), ("H", if changed { 0.5 } else { 0.27 })])?;
    let ui = get("UI", &[("N", 0.85), ("R", 0.62)])?;
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let iss = 1.0 - (1.0 - get("C", &cia)?) * (1.0 - get("I", &cia)?) * (1.0 - get("A", &cia)?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let exploitability = 8.22 * av * ac * pr * ui;
    let roundup = |x: f64| (x * 10.0 - 1e-9).ceil() / 10.0;
    let score = if impact <= 0.0 { 0.0 } else if changed { roundup((1.08 * (impact + exploitability)).min(10.0)) } else { roundup((impact + exploitability).min(10.0)) };
    Some(match score { s if s >= 9.0 => "critical", s if s >= 7.0 => "high", s if s >= 4.0 => "medium", s if s > 0.0 => "low", _ => "none" })
}

fn base64(s: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new(); let mut buffer = 0u32; let mut bits = 0;
    for c in s.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if c == b'=' { break; }
        let n = match c { b'A'..=b'Z' => c-b'A', b'a'..=b'z' => c-b'a'+26, b'0'..=b'9' => c-b'0'+52, b'+' => 62, b'/' => 63, _ => return Err("Invalid GitHub blob encoding".into()) };
        buffer = (buffer << 6) | n as u32; bits += 6;
        if bits >= 8 { bits -= 8; bytes.push((buffer >> bits) as u8); }
    }
    Ok(bytes)
}

fn scan_repo(meta: &Value, lookup: &mut Lookup) -> Result<Repository, String> {
    let name = text(meta, "full_name");
    if !repo_name(&name) { return Err("Invalid repository name returned by GitHub".into()); }
    let branch = text(meta, "default_branch");
    let mut repo = Repository { name: name.clone(), private: meta["private"] == true, branch: branch.clone(), ..Repository::default() };
    match github(&format!("repos/{name}/dependabot/alerts?state=open&per_page=100"), true) {
        Ok(pages) => {
            let pages = pages.as_array().ok_or("Unexpected Dependabot response")?;
            if pages.iter().any(|p| !p.is_array()) { return Err("Incomplete Dependabot response".into()); }
            for alert in pages.iter().filter_map(Value::as_array).flatten() {
                let a = &alert["security_advisory"]; let v = &alert["security_vulnerability"];
                let id = text(a, "ghsa_id");
                if !identifier(&id) || alert["state"] != "open" { continue; }
                let aliases = a["identifiers"].as_array().into_iter().flatten().map(|i| text(i,"value")).collect();
                let fixed = text(&v["first_patched_version"], "identifier");
                repo.findings.push(Finding { id, aliases, title: text(a,"summary"), severity: text(a,"severity"), package: text(&alert["dependency"]["package"],"name"),
                    version: format!("Affected range: {}", text(v,"vulnerable_version_range")), manifest: text(&alert["dependency"],"manifest_path"),
                    fixed: if fixed.is_empty() { vec![] } else { vec![fixed] }, source: "GitHub Dependabot".into(), alert_number: alert["number"].as_u64(), informational: false });
            }
            repo.status = "checked".into(); repo.checked = now();
            repo.notes.push("GitHub Dependabot alerts on the default branch; coverage follows GitHub's dependency graph.".into());
            return Ok(repo);
        }
        Err(reason) => repo.notes.push(format!("{reason}. Using supported dependency files instead.")),
    }
    let tree = github(&format!("repos/{name}/git/trees/{}?recursive=1", encode(&branch)), false)?;
    if tree["truncated"] == true { return Err("GitHub returned a truncated file tree; coverage incomplete".into()); }
    repo.tree = text(&tree, "sha");
    let files = tree["tree"].as_array().ok_or("GitHub returned no file tree")?;
    let mut supported = Vec::new();
    let mut manifests = 0;
    for file in files {
        let path = text(file, "path");
        if file["type"] != "blob" || path.split('/').any(|p| ["node_modules","vendor",".git",".venv","venv"].contains(&p)) { continue; }
        if let Some(kind) = file_kind(&path) { supported.push((file, path, kind)); }
        else if ["package.json","go.mod","go.sum","pom.xml","build.gradle","build.gradle.kts","Gemfile.lock","composer.lock","pnpm-lock.yaml","yarn.lock","pyproject.toml","packages.config","packages.lock.json"].contains(&path.rsplit('/').next().unwrap_or("")) || path.ends_with(".csproj") { manifests += 1; }
    }
    if supported.len() > 50 { return Err("More than 50 dependency files; coverage limit reached".into()); }
    let mut distinct = HashSet::new();
    for (file, path, kind) in supported {
        if file["size"].as_u64().unwrap_or(u64::MAX) > 5_000_000 { return Err("Dependency file exceeds 5 MB; coverage incomplete".into()); }
        let sha = text(file,"sha"); if !identifier(&sha) { return Err("Invalid GitHub blob identity".into()); }
        let blob = github(&format!("repos/{name}/git/blobs/{sha}"), false)?;
        if blob["encoding"] != "base64" { return Err("Unsupported GitHub blob encoding".into()); }
        let inv = inventory(kind, &base64(blob["content"].as_str().ok_or("GitHub returned no dependency file content")?)?)?;
        if inv.packages.len() > 5000 { return Err("More than 5000 dependencies in a file; coverage limit reached".into()); }
        lookup.query(&inv.packages)?;
        repo.files += 1;
        if inv.skipped > 0 { repo.notes.push(format!("{path}: {} unpinned, local, custom-registry, or unsupported entries skipped.",inv.skipped)); }
        for p in &inv.packages {
            distinct.insert((p.ecosystem.clone(),p.name.clone(),p.version.clone()));
            repo.findings.extend(lookup.findings(p,&path));
        }
    }
    repo.findings = deduplicate(repo.findings);
    repo.packages = distinct.len(); repo.checked = now();
    // The fallback cannot establish complete project coverage, even if all supported files passed.
    repo.status = if repo.files == 0 { "uncovered" } else { "partial" }.into();
    repo.notes.push(format!("{} supported files checked; {manifests} additional manifests need coverage review. Only exact versions in supported files were assessed; no source-code audit was performed.",repo.files));
    Ok(repo)
}

impl Scan {
    pub fn snapshot(&self, public: &Value) -> Value {
        let exploited: HashSet<_> = public["advisories"].as_array().into_iter().flatten().filter(|a| a["exploited"] == true)
            .flat_map(|a| a["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect();
        let mut v = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Some(repos) = v["repositories"].as_array_mut() {
            for repo in repos {
                for finding in repo["findings"].as_array_mut().into_iter().flatten() {
                    finding["exploited"] = json!(finding["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str).any(|id| exploited.contains(id)));
                }
            }
        }
        v["schema_version"] = json!(1); v["now"] = json!(now());
        v
    }
}

pub fn start(shared: Arc<Shared>, cache: PathBuf) {
    std::thread::spawn(move || {
        let mut state: Scan = std::fs::read(&cache).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        state.running = false;
        for repo in &mut state.repositories { repo.findings = deduplicate(std::mem::take(&mut repo.findings)); }
        let mut last_attempt = 0;
        loop {
            let cfg = shared.cfg.read().unwrap().repositories.clone();
            let was_enabled = state.enabled;
            state.enabled = cfg.enabled;
            state.refresh_seconds = cfg.refresh_hours.max(1) as i64 * 3600;
            if !cfg.enabled {
                *shared.repositories.write().unwrap() = Scan::default();
            } else if shared.repository_refresh.swap(false, std::sync::atomic::Ordering::Relaxed) || !was_enabled || last_attempt == 0 || now() - last_attempt >= cfg.refresh_hours.max(1) as i64 * 3600 {
                last_attempt = now(); state.started = now(); state.running = true; state.error = None; state.scanned = 0;
                *shared.repositories.write().unwrap() = state.clone();
                let result = (|| -> Result<(), String> {
                    let user = github("user",false)?;
                    let account = text(&user,"login");
                    if state.account != account { state.repositories.clear(); }
                    state.account = account;
                    let pages = github("user/repos?affiliation=owner&per_page=100&sort=pushed",true)?;
                    if pages.as_array().is_none_or(|pages| pages.iter().any(|p| !p.is_array())) { return Err("Incomplete GitHub repository list".into()); }
                    let repos: Vec<_> = pages.as_array().ok_or("Unexpected GitHub repository list")?.iter().filter_map(Value::as_array).flatten()
                        .filter(|r| r["archived"] == false && r["disabled"] != true).collect();
                    let names: HashSet<_> = repos.iter().map(|r| text(r,"full_name")).collect();
                    state.repositories.retain(|r| names.contains(&r.name)); state.total = repos.len();
                    let mut lookup = Lookup::default();
                    for meta in repos {
                        if !shared.cfg.read().unwrap().repositories.enabled { return Err("Repository checking was disabled".into()); }
                        let name = text(meta,"full_name");
                        let index = state.repositories.iter().position(|r| r.name == name);
                        let repo = match scan_repo(meta,&mut lookup) {
                            Ok(repo) => repo,
                            Err(error) => {
                                let mut previous = index.map(|i|state.repositories[i].clone()).unwrap_or_else(|| Repository {name,private:meta["private"]==true,..Repository::default()});
                                previous.status = "unavailable".into(); previous.notes = vec![error]; previous
                            }
                        };
                        if let Some(i) = index { state.repositories[i] = repo; } else { state.repositories.push(repo); }
                        state.scanned += 1;
                        *shared.repositories.write().unwrap() = state.clone();
                    }
                    state.completed = now(); Ok(())
                })();
                state.running = false; state.error = result.err();
                let saved = serde_json::to_vec(&state).map_err(|_| ()).and_then(|bytes| {
                    let temp = cache.with_extension("json.tmp");
                    std::fs::write(&temp,bytes).and_then(|_|std::fs::rename(&temp,&cache)).map_err(|_|())
                });
                if saved.is_err() { state.error = Some("Unable to save the private repository cache; results remain in memory".into()); }
                *shared.repositories.write().unwrap() = state.clone();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_locked_cargo_dependencies_are_queried() {
        let inv = inventory("cargo", b"[[package]]\nname='public-example'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n[[package]]\nname='local-example'\nversion='1.0.0'\n").unwrap();
        assert_eq!(inv.packages.len(),1); assert_eq!(inv.skipped,1);
    }
    #[test]
    fn npm_nested_and_scoped_packages_keep_exact_versions() {
        let inv = inventory("npm",br#"{"packages":{"":{"name":"local"},"node_modules/@example/library":{"version":"1.2.3","resolved":"https://registry.npmjs.org/example"},"node_modules/local":{"version":"1.0.0","resolved":"file:../local"}}}"#).unwrap();
        assert_eq!(inv.packages[0].name,"@example/library"); assert_eq!(inv.packages[0].version,"1.2.3"); assert_eq!(inv.skipped,1);
    }
    #[test]
    fn requirements_ranges_and_custom_indexes_are_not_guessed() {
        let inv=inventory("requirements",b"example==1.2.3\nother>=2\n").unwrap();
        assert_eq!(inv.packages.len(),1); assert_eq!(inv.skipped,1);
        assert!(inventory("requirements",b"--extra-index-url https://private.invalid/\nexample==1.2.3").unwrap().packages.is_empty());
    }
    #[test]
    fn go_modules_python_and_npm_manifests_only_count_exact_versions() {
        let inv = inventory("gomod", b"module x\n\ngo 1.22\n\nrequire golang.org/x/net v0.17.0\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\tgithub.com/local/c v0.0.1\n)\nreplace github.com/local/c => ../c\n").unwrap();
        let names: Vec<_> = inv.packages.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect();
        assert_eq!(names, [("github.com/a/b", "1.2.3"), ("golang.org/x/net", "0.17.0")]);
        assert_eq!(inv.skipped, 1);
        let inv = inventory("gosum", b"golang.org/x/text v0.3.7 h1:x=\ngolang.org/x/text v0.3.7/go.mod h1:y=\n").unwrap();
        assert_eq!(inv.packages.len(), 1);
        let inv = inventory("pyproject", b"[project]\ndependencies = ['requests==2.31.0', 'flask>=2', 'uvicorn[standard]==0.30.0 ; python_version>\"3.8\"']\n").unwrap();
        assert_eq!(inv.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["requests", "uvicorn"]);
        let inv = inventory("packagejson", br#"{"dependencies":{"lodash":"4.17.20","express":"^4.18.0","local":"file:../x"},"devDependencies":{"vite":"=5.0.0"}}"#).unwrap();
        assert_eq!(inv.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["lodash", "vite"]);
        assert_eq!(inv.skipped, 2);
    }
    #[test]
    fn cvss_vectors_are_rated_like_the_specification() {
        assert_eq!(cvss3_rating("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some("critical")); // 9.8
        assert_eq!(cvss3_rating("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"), Some("high")); // 7.2
        assert_eq!(cvss3_rating("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some("medium")); // 6.1
        assert_eq!(cvss3_rating("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), Some("low")); // 1.8
        assert_eq!(cvss3_rating("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None);
    }
    #[test]
    fn decodes_blob_content_and_rejects_endpoint_traversal() {
        assert_eq!(base64("aGVs\nbG8=").unwrap(),b"hello");
        assert!(repo_name("example/project")); assert!(!repo_name("../project"));
        assert_eq!(encode("branch/name"),"branch%2Fname");
    }
    #[test]
    fn advisory_aliases_merge_without_collapsing_manifest_evidence() {
        let a = Finding {id:"GHSA-example".into(),aliases:vec!["CVE-2026-1234".into()],package:"example".into(),version:"1.0.0".into(),manifest:"Cargo.lock".into(),severity:"unknown".into(),..Finding::default()};
        let b = Finding {id:"RUSTSEC-example".into(),severity:"high".into(),..a.clone()};
        let c = Finding {manifest:"other/Cargo.lock".into(),..a.clone()};
        let merged = deduplicate(vec![a,b,c]);
        assert_eq!(merged.len(),2); assert_eq!(merged[0].severity,"high");
    }
    #[test]
    fn private_findings_receive_exploitation_evidence_without_changing_public_data() {
        let scan=Scan {repositories:vec![Repository {findings:vec![Finding {aliases:vec!["CVE-2026-1234".into()],..Finding::default()}],..Repository::default()}],..Scan::default()};
        let public=json!({"advisories":[{"aliases":["CVE-2026-1234"],"exploited":true}]});
        assert_eq!(scan.snapshot(&public)["repositories"][0]["findings"][0]["exploited"],true);
        assert!(public.get("repositories").is_none());
    }
}
