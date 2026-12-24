//! One place every detector reports to: honours "always allow" exceptions, de-duplicates, stores and prints.
//! The dashboard picks new alerts up from the database and notifies in-app.

use crate::rules::Severity;
use crate::store::{NewAlert, Store, trust_key};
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
    /// What an "always allow" covers when that is narrower than the program: one script of an interpreter, say.
    pub owner: Option<String>,
    /// Count repeats on the same alert for this long instead of the usual cooldown.
    pub quiet_for: Option<i64>,
}

/// An alert that was raised lately, and the repeats of it not yet written to the database.
pub struct Repeat {
    pub id: i64,
    pub last: i64,
    keep: i64,
    hits: i64,
    written: i64,
}

/// Longest a repeat is counted on an alert that is already there.
pub const LONGEST_QUIET: i64 = 86_400;

impl Repeat {
    fn write(&mut self, db: &Store) {
        if self.hits > 0 {
            let _ = db.bump_alert(self.id, self.last, self.hits);
            (self.hits, self.written) = (0, self.last);
        }
    }
}

impl Shared {
    /// Pick up where the previous run left off, so a restart does not raise everything again.
    pub fn load_repeats(&self) {
        let rows = self.db.lock().unwrap().recent_alerts(now() - LONGEST_QUIET).unwrap_or_default();
        let mut seen = self.cooldown.lock().unwrap();
        for (key, id, last) in rows {
            seen.insert(key, Repeat { id, last, keep: LONGEST_QUIET, hits: 0, written: last });
        }
    }

    /// Write counted repeats and forget the ones past their time.
    pub fn tidy_repeats(&self, t: i64) {
        let mut seen = self.cooldown.lock().unwrap();
        let db = self.db.lock().unwrap();
        seen.retain(|_, r| {
            r.write(&db);
            t - r.last <= r.keep
        });
    }

    pub fn raise(&self, a: Alert) {
        // The user said this detection is fine for this program.
        let program = a.exe.as_deref().unwrap_or(&a.subject);
        {
            let trusted = self.trusted.read().unwrap();
            if trusted.contains_key(&trust_key(&a.rule, program)) || a.owner.as_deref().is_some_and(|o| trusted.contains_key(&trust_key(&a.rule, o))) {
                return;
            }
        }

        let t = now();
        let cooldown = a.quiet_for.unwrap_or_else(|| self.cfg.read().unwrap().settings.alert_cooldown_secs);
        let key = format!("{}|{}", a.rule, a.dedupe);
        {
            let mut seen = self.cooldown.lock().unwrap();
            let db = self.db.lock().unwrap();
            if let Some(r) = seen.get_mut(&key) {
                if t - r.last <= cooldown {
                    (r.last, r.keep, r.hits) = (t, cooldown, r.hits + 1);
                    // A busy routine alert would otherwise be a database write per connection.
                    if a.severity > Severity::Low || t - r.written >= 60 {
                        r.write(&db);
                    }
                    return;
                }
                r.write(&db);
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
                owner: a.owner.as_deref(),
                dedupe: &key,
            });
            if let Ok(id) = stored {
                seen.insert(key, Repeat { id, last: t, keep: cooldown, hits: 0, written: t });
            }
        }

        let target = if a.remote_ip.is_empty() { String::new() } else { format!(" -> {}:{}", a.remote_ip, a.remote_port) };
        println!("[{}] {}: {}{}  {}  [{}]", a.severity.as_str().to_uppercase(), a.rule, a.subject, target, a.message, a.action);
    }
}
