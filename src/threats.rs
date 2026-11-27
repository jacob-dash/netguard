//! Public vulnerability intelligence. No local inventory is sent to feed providers.
use crate::{Shared, now};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf, process::Command, sync::Arc, time::Duration};

const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const GHSA: &str = "https://api.github.com/advisories?type=reviewed&sort=updated&direction=desc&per_page=100";
pub const REFRESH_SECS: i64 = 3600;

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub published: String,
    pub updated: String,
    pub url: String,
    pub packages: Vec<String>,
    pub exploited: bool,
    pub action: String,
    pub sources: Vec<String>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Feed {
    pub name: String,
    pub checked: i64,
    pub succeeded: i64,
    pub error: Option<String>,
    pub entries: Vec<Advisory>,
}

impl Feed {
    fn refresh(&mut self, result: Result<Vec<Advisory>, String>, checked: i64) {
        self.checked = checked;
        match result {
            Ok(entries) => { self.entries = entries; self.succeeded = checked; self.error = None; }
            Err(error) => { self.error = Some(error); } // Retain the last successful snapshot.
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
pub struct Threats {
    pub feeds: Vec<Feed>,
    #[serde(skip)]
    pub cache_error: Option<String>,
}

fn field(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().chars().take(4000).collect()
}

fn parse(name: &str, text: &str) -> Result<Vec<Advisory>, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "Feed returned invalid JSON")?;
    let records = if name == "CISA KEV" { v["vulnerabilities"].as_array() } else { v.as_array() }
        .ok_or("Feed returned an unexpected format")?;
    if records.is_empty() {
        return Err("Feed returned no records".into());
    }
    let mut entries = Vec::new();
    for v in records {
        if name == "CISA KEV" {
            let id = field(v, "cveID");
            if !valid_id(&id, "CVE-") { continue; }
            entries.push(Advisory {
                url: format!("https://www.cve.org/CVERecord?id={id}"),
                aliases: vec![id.clone()], id,
                title: field(v, "vulnerabilityName"), description: field(v, "shortDescription"),
                severity: "unknown".into(), published: String::new(), updated: field(v, "dateAdded"),
                packages: vec![format!("{} / {}", field(v, "vendorProject"), field(v, "product"))],
                exploited: true, action: field(v, "requiredAction"), sources: vec![name.into()],
            });
        } else {
            if !v["withdrawn_at"].is_null() { continue; }
            let id = field(v, "ghsa_id");
            if !valid_id(&id, "GHSA-") { continue; }
            let mut aliases = vec![id.clone()];
            let cve = field(v, "cve_id");
            if valid_id(&cve, "CVE-") { aliases.push(cve); }
            let packages = v["vulnerabilities"].as_array().into_iter().flatten().take(100).map(|p| {
                let fixed = field(&p["first_patched_version"], "identifier");
                format!("{}: {} {}{}", field(&p["package"], "ecosystem"), field(&p["package"], "name"),
                    field(p, "vulnerable_version_range"), if fixed.is_empty() { String::new() } else { format!(" → fixed {fixed}") })
            }).collect();
            entries.push(Advisory {
                url: format!("https://github.com/advisories/{id}"), id, aliases,
                title: field(v, "summary"), description: field(v, "description"), severity: field(v, "severity"),
                published: field(v, "published_at"), updated: field(v, "updated_at"), packages,
                exploited: false, action: "Check affected versions and the upstream patch before upgrading.".into(),
                sources: vec![name.into()],
            });
        }
    }
    if entries.is_empty() { return Err("Feed contained no usable advisories".into()); }
    Ok(entries)
}

fn valid_id(id: &str, prefix: &str) -> bool {
    id.starts_with(prefix) && id.len() > prefix.len() && id.len() < 80
        && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

impl Threats {
    pub fn snapshot(&self) -> Value {
        let mut merged: BTreeMap<String, Advisory> = BTreeMap::new();
        // KEV supplies exploitation evidence; GitHub enriches matching records with package versions.
        for feed in &self.feeds {
            for entry in &feed.entries {
                let key = entry.aliases.iter().find(|a| a.starts_with("CVE-")).unwrap_or(&entry.id).clone();
                if let Some(old) = merged.get_mut(&key) {
                    let exploited = old.exploited || entry.exploited;
                    let mut aliases = old.aliases.clone();
                    aliases.extend(entry.aliases.clone()); aliases.sort(); aliases.dedup();
                    let mut sources = old.sources.clone();
                    sources.extend(entry.sources.clone()); sources.sort(); sources.dedup();
                    let action = if old.exploited { old.action.clone() } else { entry.action.clone() };
                    let updated = old.updated.clone().max(entry.updated.clone());
                    if entry.sources.iter().any(|s| s == "GitHub Advisories") { *old = entry.clone(); }
                    old.exploited = exploited; old.aliases = aliases; old.sources = sources; old.action = action; old.updated = updated;
                } else { merged.insert(key, entry.clone()); }
            }
        }
        let mut entries: Vec<_> = merged.into_values().collect();
        entries.sort_by(|a, b| b.updated.cmp(&a.updated).then(a.id.cmp(&b.id)));
        serde_json::json!({
            "schema_version": 1, "now": now(), "refresh_seconds": REFRESH_SECS,
            "scope": "Public advisories only; repository exposure has not been assessed.",
            "feeds": self.feeds.iter().map(|f| serde_json::json!({"name": f.name, "checked": f.checked,
                "succeeded": f.succeeded, "error": f.error, "count": f.entries.len()})).collect::<Vec<_>>(),
            "cache_error": self.cache_error, "advisories": entries,
        })
    }
}

fn fetch(url: &str) -> Result<String, String> {
    let output = Command::new("curl.exe").args([
        "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
        "--connect-timeout", "10", "--max-time", "30", "--max-filesize", "20000000",
        "-H", "Accept: application/json", "-A", "netguard-vulnerability-reader", "--", url,
    ]).output().map_err(|_| "Unable to start curl.exe".to_string())?;
    if !output.status.success() { return Err("Download failed; retrying on the next hourly refresh".into()); }
    String::from_utf8(output.stdout).map_err(|_| "Feed was not UTF-8".into())
}

pub fn start(shared: Arc<Shared>, cache: PathBuf) {
    std::thread::spawn(move || {
        let mut state: Threats = std::fs::read(&cache).ok().filter(|b| b.len() <= 20_000_000)
            .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        // Only the fixed public sources below are ever requested.
        state.feeds.retain(|f| ["CISA KEV", "GitHub Advisories"].contains(&f.name.as_str()));
        *shared.threats.write().unwrap() = state.snapshot();
        for (name, url) in [("CISA KEV", KEV), ("GitHub Advisories", GHSA)].into_iter().cycle() {
            let index = match state.feeds.iter().position(|f| f.name == name) {
                Some(i) => i,
                None => { state.feeds.push(Feed { name: name.into(), ..Feed::default() }); state.feeds.len() - 1 }
            };
            let feed = &mut state.feeds[index];
            if now() - feed.checked >= REFRESH_SECS {
                feed.refresh(fetch(url).and_then(|text| parse(name, &text)), now());
                let saved = serde_json::to_vec(&state).map_err(|e| e.to_string()).and_then(|b| {
                    let temp = cache.with_extension("json.tmp");
                    std::fs::write(&temp, b).and_then(|_| std::fs::rename(&temp, &cache)).map_err(|e| e.to_string())
                });
                state.cache_error = saved.err().map(|_| "Unable to save the public feed cache; data remains available in memory".into());
            }
            *shared.threats.write().unwrap() = state.snapshot();
            if name == "GitHub Advisories" { std::thread::sleep(Duration::from_secs(30)); }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn merges_exploitation_and_package_evidence() {
        let kev = parse("CISA KEV", r#"{"vulnerabilities":[{"cveID":"CVE-2026-1234","dateAdded":"2026-11-20","requiredAction":"Apply patch"}]}"#).unwrap();
        let gh = parse("GitHub Advisories", r#"[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2026-1234","severity":"high","updated_at":"2026-11-21T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"npm","name":"example"},"vulnerable_version_range":"< 2","first_patched_version":{"identifier":"2"}}]}]"#).unwrap();
        let state = Threats { feeds: vec![Feed { entries: kev, ..Feed::default() }, Feed { entries: gh, ..Feed::default() }], ..Threats::default() };
        let snapshot = state.snapshot();
        let entries = snapshot["advisories"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["exploited"], true);
        assert_eq!(entries[0]["severity"], "high");
        assert_eq!(entries[0]["action"], "Apply patch");
        assert_eq!(entries[0]["aliases"].as_array().unwrap().len(), 2);
        assert!(entries[0]["packages"][0].as_str().unwrap().contains("fixed 2"));
    }
    #[test]
    fn rejects_bad_feeds_and_skips_withdrawals() {
        for input in ["not json", "{}", "[]", r#"[{"ghsa_id":"GHSA-a-b-c","withdrawn_at":"2026-01-01"}]"#] {
            assert!(parse("GitHub Advisories", input).is_err());
        }
        assert!(!valid_id("CVE-1234/<script>", "CVE-"));
    }

    #[test]
    fn failed_refresh_retains_data_and_success_time_until_recovery() {
        let mut feed = Feed::default();
        feed.refresh(Ok(vec![Advisory { id: "CVE-2026-1234".into(), ..Advisory::default() }]), 100);
        feed.refresh(Err("unavailable".into()), 200);
        assert_eq!(feed.checked, 200);
        assert_eq!(feed.succeeded, 100);
        assert_eq!(feed.entries[0].id, "CVE-2026-1234");
        assert!(feed.error.is_some());
        feed.refresh(Ok(vec![Advisory { id: "CVE-2026-5678".into(), ..Advisory::default() }]), 300);
        assert_eq!(feed.succeeded, 300);
        assert_eq!(feed.entries[0].id, "CVE-2026-5678");
        assert!(feed.error.is_none());
    }

    #[test]
    #[ignore = "requires access to the public CISA and GitHub feeds"]
    fn live_public_feeds() {
        for (name, url) in [("CISA KEV", KEV), ("GitHub Advisories", GHSA)] {
            let entries = parse(name, &fetch(url).unwrap()).unwrap();
            assert!(!entries.is_empty());
            println!("{name}: {} valid public advisories", entries.len());
        }
    }
}
