//! One place every detector reports to: honours "always allow" exceptions, de-duplicates, stores and prints.
//! The dashboard picks new alerts up from the database and notifies in-app.

use crate::rules::Severity;
use crate::store::{NewAlert, trust_key};
use crate::{Shared, now};

pub struct Alert {
    pub rule: String,
    pub severity: Severity,
    pub action: String,
    /// Program name, or the thing the alert is about for host-level detections.
    pub subject: String,
    pub exe: Option<String>,
    pub pid: u32,
    /// Empty for alerts that are not about a connection.
    pub remote_ip: String,
    pub remote_port: u16,
    pub message: String,
    /// Repeats with the same rule + dedupe inside the cooldown are counted on the existing alert.
    pub dedupe: String,
}

impl Shared {
    pub fn raise(&self, a: Alert) {
        // The user said this detection is fine for this program.
        let exception = trust_key(&a.rule, a.exe.as_deref().unwrap_or(&a.subject));
        if self.trusted.read().unwrap().contains_key(&exception) {
            return;
        }

        let t = now();
        let cooldown = self.cfg.read().unwrap().settings.alert_cooldown_secs;
        let key = format!("{}|{}", a.rule, a.dedupe);
        {
            let mut seen = self.cooldown.lock().unwrap();
            let db = self.db.lock().unwrap();
            if let Some((id, last)) = seen.get_mut(&key) {
                if t - *last <= cooldown {
                    *last = t;
                    let _ = db.bump_alert(*id, t);
                    return;
                }
            }
            let stored = db.insert_alert(&NewAlert {
                ts: t,
                rule: &a.rule,
                severity: a.severity.as_str(),
                action: &a.action,
                process: &a.subject,
                exe: a.exe.as_deref(),
                pid: a.pid,
                remote_ip: &a.remote_ip,
                remote_port: a.remote_port,
                message: &a.message,
            });
            if let Ok(id) = stored {
                seen.insert(key, (id, t));
            }
        }

        let target = if a.remote_ip.is_empty() { String::new() } else { format!(" -> {}:{}", a.remote_ip, a.remote_port) };
        println!("[{}] {}: {}{}  {}  [{}]", a.severity.as_str().to_uppercase(), a.rule, a.subject, target, a.message, a.action);
    }
}
