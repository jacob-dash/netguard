use serde::Deserialize;
use std::path::Path;

pub const DEFAULT_CONFIG: &str = include_str!("default.toml");

#[derive(Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub settings: Settings,
    pub detect: Detect,
    pub intel: Intel,
    pub repositories: Repositories,
    pub keys: Keys,
    pub deps: Deps,
    #[serde(rename = "rule")]
    pub rules: Vec<RuleDef>,
}

#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub listen: String,
    pub database: String,
    pub poll_ms: u64,
    pub retention_days: u32,
    /// How long connections are kept one by one; older ones are kept as daily summaries.
    pub detail_hours: u32,
    /// Follow connections through Windows event tracing (needs Administrator) instead of polling.
    pub event_tracing: bool,
    pub alert_cooldown_secs: i64,
    pub open_window: bool,
    /// Short name the dashboard answers to over https, e.g. "firewall" for https://firewall/. Empty turns https off.
    pub hostname: String,
    pub https_listen: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            listen: "127.0.0.1:7878".into(),
            database: "netguard.db".into(),
            poll_ms: 1000,
            retention_days: 14,
            detail_hours: 48,
            event_tracing: false,
            alert_cooldown_secs: 600,
            open_window: true,
            hostname: "firewall".into(),
            https_listen: "127.0.0.3:443".into(),
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Detect {
    pub new_process: bool,
    pub new_listener: bool,
    pub unsigned: bool,
    pub beaconing: bool,
    pub autostart: bool,
    pub defender: bool,
    pub system: bool,
    /// Folders the user develops in. A Defender exclusion inside one is still told, but as medium, not high.
    /// `%NAME%` is replaced by that environment variable.
    pub own_folders: Vec<String>,
}

impl Default for Detect {
    fn default() -> Self {
        Detect {
            new_process: true,
            new_listener: true,
            unsigned: true,
            beaconing: true,
            autostart: true,
            defender: true,
            system: true,
            own_folders: Vec::new(),
        }
    }
}

/// Lists of known-malicious addresses: one IP or CIDR per line, `#` comments.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Intel {
    pub urls: Vec<String>,
    pub files: Vec<String>,
    pub refresh_hours: u32,
}

impl Default for Intel {
    fn default() -> Self {
        Intel { urls: Vec::new(), files: Vec::new(), refresh_hours: 24 }
    }
}

/// Private, read-only GitHub dependency checking; credentials stay in GitHub CLI.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Repositories {
    pub enabled: bool,
    pub refresh_hours: u32,
}

impl Default for Repositories {
    fn default() -> Self { Self { enabled: false, refresh_hours: 6 } }
}

/// API key health: keys the user's apps keep in files are tried against their own provider's
/// account-information endpoint (built into keys.rs, never configurable) and reported as working or dead.
/// `%NAME%` in a path is replaced by that environment variable.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Keys {
    pub enabled: bool,
    pub refresh_hours: u32,
    /// Folders of NAME.key files, one key per file.
    pub key_dirs: Vec<String>,
    /// KEY=value files (.env style).
    pub env_files: Vec<String>,
    /// JSON files whose string fields named like keys are read (one level deep, plus nested objects).
    pub json_files: Vec<String>,
}

impl Default for Keys {
    fn default() -> Self {
        Keys {
            enabled: true,
            refresh_hours: 12,
            // Where keys live is set in the local netguard.toml; nothing is looked at by default.
            key_dirs: Vec::new(),
            env_files: Vec::new(),
            json_files: Vec::new(),
        }
    }
}

/// Dependency vulnerability watch over local project folders (deps.rs). Report only: nothing is updated.
/// `%NAME%` in a path is replaced by that environment variable.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Deps {
    pub enabled: bool,
    /// Folders whose subfolders are projects (each subfolder, or link to one, is a project).
    pub paths: Vec<String>,
    pub interval_hours: u32,
    /// Lowest severity that is notified: "low" | "medium" | "high" | "critical". Unrated counts as medium.
    pub min_severity: String,
    /// Nova's Discord outbox folder. Empty: findings show in the dashboard only.
    pub outbox: String,
    /// Folder names never walked into ("*" at either end matches any text there; case is ignored).
    pub skip: Vec<String>,
}

impl Default for Deps {
    fn default() -> Self {
        Deps {
            enabled: false,
            paths: Vec::new(),
            interval_hours: 6,
            min_severity: "medium".into(),
            outbox: String::new(),
            skip: ["node_modules*", "target", ".git", "*archive*", "*backup*", "data", ".venv", "venv", "__pycache__", "site-packages", "_worktrees"]
                .map(String::from).to_vec(),
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "medium")]
    pub severity: String,
    #[serde(default = "flag")]
    pub action: String,
    pub process: Option<OneOrMany>,
    pub path: Option<OneOrMany>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub remote: Vec<String>,
    #[serde(default = "any")]
    pub scope: String,
    /// Empty: TCP for rules with ports, both otherwise.
    #[serde(default)]
    pub proto: String,
}

fn yes() -> bool {
    true
}
fn medium() -> String {
    "medium".into()
}
fn flag() -> String {
    "flag".into()
}
fn any() -> String {
    "any".into()
}

pub fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let cfg: Config = toml::from_str(&text).map_err(|e| e.to_string())?;
    if cfg.settings.poll_ms < 100 {
        return Err("settings.poll_ms must be at least 100".into());
    }
    if cfg.settings.detail_hours < 26 {
        return Err("settings.detail_hours must be at least 26: the 24-hour view needs them".into());
    }
    if !cfg.settings.hostname.is_empty() {
        if !crate::tls::valid_name(&cfg.settings.hostname) {
            return Err(format!("settings.hostname '{}' may only contain letters, digits, '-' and '.'", cfg.settings.hostname));
        }
        if cfg.settings.https_listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("settings.https_listen '{}' must look like 127.0.0.3:443", cfg.settings.https_listen));
        }
    }
    if let Some(u) = cfg.intel.urls.iter().find(|u| !u.starts_with("https://") && !u.starts_with("http://")) {
        return Err(format!("intel.urls entry '{u}' must start with https:// or http://"));
    }
    if !["low", "medium", "high", "critical"].contains(&cfg.deps.min_severity.as_str()) {
        return Err(format!("deps.min_severity '{}' must be low, medium, high or critical", cfg.deps.min_severity));
    }
    if cfg.deps.interval_hours == 0 {
        return Err("deps.interval_hours must be at least 1".into());
    }
    Ok(cfg)
}
