//! Looking back: the alert review, the dashboard's figures for a time window, and folding old connections into
//! daily summaries so the database stays small.
//!
//! Every connection is kept one by one for `detail_hours`. After that an hour at a time is folded into
//! `conn_days` (who talked to what, per day) and `conn_hours` (how many, per hour) in the same transaction that
//! deletes the single rows, so a connection is always counted exactly once.

use crate::store::{R, Store};
use crate::{Shared, now};
use rusqlite::{OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
/// Fold what is due every ten minutes, an hour of connections at a time with a rest in between: the monitor writes
/// through the same connection.
pub fn start(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let _ = shared.db.lock().unwrap().fold_old_beacons();
        loop {
            let keep = shared.cfg.read().unwrap().settings.detail_hours as i64 * HOUR;
            loop {
                let more = shared.db.lock().unwrap().fold_hour(now() - keep);
                match more {
                    Ok(true) => std::thread::sleep(Duration::from_millis(300)),
                    Ok(false) => break,
                    Err(e) => {
                        eprintln!("cannot fold old connections: {e}");
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(600));
        }
    });
}

/// One alert as stored.
struct Alert {
    id: i64,
    ts: i64,
    last_ts: i64,
    count: i64,
    rule: String,
    severity: String,
    action: String,
    process: String,
    exe: Option<String>,
    pid: i64,
    remote_ip: String,
    remote_port: i64,
    message: String,
    acked: bool,
    owner: Option<String>,
}

const COLUMNS: &str = "id, ts, last_ts, count, rule, severity, action, process, exe, pid, remote_ip, remote_port, message, acked, owner";

fn alert(r: &Row) -> R<Alert> {
    Ok(Alert {
        id: r.get(0)?, ts: r.get(1)?, last_ts: r.get(2)?, count: r.get(3)?, rule: r.get(4)?, severity: r.get(5)?, action: r.get(6)?,
        process: r.get(7)?, exe: r.get(8)?, pid: r.get(9)?, remote_ip: r.get(10)?, remote_port: r.get(11)?, message: r.get(12)?,
        acked: r.get::<_, i64>(13)? != 0, owner: r.get(14)?,
    })
}

/// Which detectors fired for each program, with the highest severity of each: 0 low, 1 medium, 2 high.
type Detectors = HashMap<String, BTreeMap<String, u8>>;

impl Alert {
    fn program(&self) -> String {
        self.exe.as_deref().unwrap_or(&self.process).to_lowercase()
    }

    /// Priority "now", "look" or "routine", and why in plain words.
    fn verdict(&self, detectors: &Detectors) -> (&'static str, String) {
        if self.severity == "high" {
            return ("now", "High-severity detection".into());
        }
        // Several different detectors firing on one program is the strongest signal we have. Low ones do not count
        // for that, every new program has one or two, except that an unsigned program with any other is worth a look.
        let low = self.severity == "low";
        let others: Vec<(&String, &u8)> = match detectors.get(&self.program()) {
            Some(d) if self.pid != 0 => d.iter().filter(|(rule, level)| **rule != self.rule && (low || **level > 0)).collect(),
            _ => Vec::new(),
        };
        if low && (self.rule != "unsigned-program" || others.is_empty()) {
            return ("routine", "Low severity: kept for the record".into());
        }
        let mut score = 30 + if self.rule == "beaconing" { 10 } else { 0 };
        score += 10 * others.len().min(2) as i64;
        score += if others.iter().any(|(_, level)| **level > 1) { 30 } else { 0 };
        let reason = if others.is_empty() {
            "Medium severity, nothing else points at it".to_string()
        } else {
            format!("Same program also tripped: {}", others.iter().map(|(rule, _)| rule.as_str()).collect::<Vec<_>>().join(", "))
        };
        (if score >= 60 { "now" } else { "look" }, reason)
    }

    fn json(&self, detectors: &Detectors) -> Value {
        let (priority, reason) = self.verdict(detectors);
        json!({
            "id": self.id, "ts": self.ts, "last_ts": self.last_ts, "count": self.count, "rule": self.rule, "severity": self.severity,
            "action": self.action, "process": self.process, "exe": self.exe, "pid": self.pid, "remote_ip": self.remote_ip,
            "remote_port": self.remote_port, "message": self.message, "acked": self.acked, "owner": self.owner,
            "priority": priority, "reason": reason,
            "trustable": !matches!(self.rule.as_str(), "known-c2" | "tampered-program"),
        })
    }
}

/// What the dashboard shows about alerts.
pub struct Review {
    /// Not yet reviewed and not routine, most urgent first. Repeats of one alert are one entry.
    pub open: Vec<Value>,
    /// Kinds of routine note not yet reviewed.
    pub routine: i64,
    /// Newest first, for the chosen window.
    pub window: Vec<Value>,
}

impl Store {
    fn alerts(&self, filter: &str, since: i64, limit: i64) -> R<Vec<Alert>> {
        let mut q = self.db.prepare(&format!("SELECT {COLUMNS} FROM alerts WHERE last_ts >= ?1 AND {filter} ORDER BY last_ts DESC, id DESC LIMIT ?2"))?;
        q.query_map([since, limit], alert)?.collect()
    }

    /// `since` is how far back open alerts are looked for, `window` the start of the time window on screen.
    pub fn review(&self, since: i64, window: i64) -> R<Review> {
        let mut detectors = Detectors::new();
        let mut q = self.db.prepare(
            "SELECT DISTINCT COALESCE(exe, process), rule, CASE severity WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END FROM alerts
             WHERE last_ts >= ?1 AND pid != 0",
        )?;
        for row in q.query_map([since], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, u8>(2)?)))? {
            let (program, rule, level) = row?;
            let highest = detectors.entry(program.to_lowercase()).or_default().entry(rule).or_default();
            *highest = level.max(*highest);
        }

        // Grouped before anything is counted, so nothing can be pushed out by however many others came after it. High
        // ones stay apart per address, and changes to the system (no process) stay apart altogether: each may be a
        // different change.
        let mut q = self.db.prepare(&format!(
            "WITH open AS (
               SELECT *, ROW_NUMBER() OVER same AS nth, SUM(count) OVER every AS hits, MIN(ts) OVER every AS since FROM alerts
               WHERE severity IN ('high','medium','low') AND (severity!='low' OR rule='unsigned-program') AND acked=0 AND last_ts >= ?1
               WINDOW every AS (PARTITION BY severity, rule, CASE pid WHEN 0 THEN id ELSE 0 END, LOWER(COALESCE(owner, exe, process)), CASE severity WHEN 'high' THEN remote_ip ELSE '' END),
                      same AS (every ORDER BY last_ts DESC, id DESC))
             SELECT {COLUMNS}, hits, since FROM open WHERE nth=1"
        ))?;
        let merged: Vec<Alert> = q
            .query_map([since], |r| Ok(Alert { count: r.get("hits")?, ts: r.get("since")?, ..alert(r)? }))?
            .collect::<R<_>>()?;
        let mut open: Vec<Value> = merged.iter().map(|a| a.json(&detectors)).filter(|a| a["priority"] != "routine").collect();
        open.sort_by_key(|a| (a["priority"] != "now", -a["last_ts"].as_i64().unwrap_or(0)));

        let shown_low = open.iter().filter(|a| a["severity"] == "low").count() as i64;
        let routine: i64 = self.db.query_row(
            "SELECT COUNT(*) FROM (SELECT DISTINCT rule, COALESCE(owner, exe, process) FROM alerts WHERE severity='low' AND acked=0 AND last_ts >= ?1)",
            [since],
            |r| r.get(0),
        )?;

        let mut shown = self.alerts("severity='high'", window, 200)?;
        shown.extend(self.alerts("severity='medium'", window, 200)?);
        shown.extend(self.alerts("severity='low'", window, 200)?);
        shown.sort_by_key(|a| (-a.last_ts, -a.id));
        Ok(Review { open, routine: routine - shown_low, window: shown.iter().map(|a| a.json(&detectors)).collect() })
    }

    /// Mark alerts reviewed, together with the older repeats that were shown as one entry with them.
    pub fn ack(&self, ids: &[i64]) -> R<()> {
        let tx = self.db.unchecked_transaction()?;
        for id in ids {
            let found = self.db.query_row(&format!("SELECT {COLUMNS} FROM alerts WHERE id=?1"), [id], alert).optional()?;
            let Some(a) = found else { continue };
            tx.execute("UPDATE alerts SET acked=1 WHERE id=?1", [id])?;
            if a.pid != 0 {
                tx.execute(
                    "UPDATE alerts SET acked=1 WHERE rule=?1 AND severity=?2 AND last_ts<=?3 AND acked=0 AND pid!=0
                     AND LOWER(COALESCE(owner, exe, process))=LOWER(?4) AND (severity!='high' OR remote_ip=?5)",
                    params![a.rule, a.severity, a.last_ts, a.owner.as_deref().or(a.exe.as_deref()).unwrap_or(&a.process), a.remote_ip],
                )?;
            }
        }
        tx.commit()
    }

    // -----------------------------------------------------------------------------------------------------
    // Check-ins on a timer

    /// Remember that `owner` contacts `dest` on a timer. True the first time.
    pub fn note_beacon(&self, owner: &str, dest: &str, port: u16, every: f64, hits: i64, t: i64) -> R<bool> {
        let known = self.db.execute(
            "UPDATE beacons SET every=?4, last_seen=?5, hits=hits+?6 WHERE owner=?1 AND dest=?2 AND port=?3",
            params![owner, dest, port, every, t, hits],
        )? > 0;
        if !known {
            self.db.execute(
                "INSERT INTO beacons(owner,dest,port,every,first_seen,last_seen,hits) VALUES(?1,?2,?3,?4,?5,?5,?6)",
                params![owner, dest, port, every, t, hits],
            )?;
        }
        Ok(!known)
    }

    /// Bring a program's grouped check-in alert back to the unreviewed ones.
    pub fn reopen_beacons(&self, owner: &str) -> R<usize> {
        self.db.execute("UPDATE alerts SET acked=0 WHERE rule='beaconing' AND severity='low' AND owner=?1 AND acked=1", [owner])
    }

    /// Everything one program contacts on a timer: how many places, how many new since `fresh`, and the newest ones.
    pub fn beacons_of(&self, owner: &str, fresh: i64) -> R<Value> {
        let (total, new) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(first_seen >= ?2),0) FROM beacons WHERE owner=?1",
            params![owner, fresh],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )?;
        let mut q = self.db.prepare("SELECT dest, port, every, first_seen, last_seen, hits FROM beacons WHERE owner=?1 ORDER BY first_seen DESC, dest LIMIT 40")?;
        let newest: Vec<Value> = q
            .query_map([owner], |r| {
                Ok(json!({"dest": r.get::<_, String>(0)?, "port": r.get::<_, i64>(1)?, "every": r.get::<_, f64>(2)?,
                    "first": r.get::<_, i64>(3)?, "last": r.get::<_, i64>(4)?, "hits": r.get::<_, i64>(5)?}))
            })?
            .collect::<R<_>>()?;
        Ok(json!({"total": total, "new": new, "newest": newest}))
    }

    /// Earlier versions raised one alert per program, address and port. Fold the routine ones into one alert per
    /// program, keeping every destination in the check-in list. Returns how many alerts went away.
    pub fn fold_old_beacons(&self) -> R<usize> {
        let tx = self.db.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE old_beacons AS SELECT id, COALESCE(exe, process) AS owner, remote_ip, remote_port, ts, last_ts, count, acked
               FROM alerts WHERE rule='beaconing' AND severity='low' AND owner IS NULL;
             INSERT INTO beacons(owner,dest,port,every,first_seen,last_seen,hits)
               SELECT o.owner, COALESCE(h.name, o.remote_ip) AS dest, o.remote_port, 0, MIN(o.ts), MAX(o.last_ts), SUM(o.count)
               FROM old_beacons o LEFT JOIN hostnames h ON h.ip=o.remote_ip WHERE true GROUP BY 1, 2, 3
               ON CONFLICT(owner,dest,port) DO UPDATE SET first_seen=MIN(first_seen,excluded.first_seen), hits=hits+excluded.hits;
             CREATE TEMP TABLE kept AS SELECT owner, MAX(id) AS id, MIN(ts) AS ts, SUM(count) AS count, MIN(acked) AS acked FROM old_beacons GROUP BY owner;
             UPDATE alerts SET owner=k.owner, ts=k.ts, count=k.count, acked=k.acked FROM kept k WHERE alerts.id=k.id;",
        )?;
        let gone = tx.execute("DELETE FROM alerts WHERE id IN (SELECT id FROM old_beacons) AND id NOT IN (SELECT id FROM kept)", [])?;
        tx.execute_batch("DROP TABLE old_beacons; DROP TABLE kept;")?;
        tx.commit()?;
        Ok(gone)
    }

    // -----------------------------------------------------------------------------------------------------
    // Folding old connections

    /// Fold the oldest hour that lies wholly before `before`. False when there is nothing left to fold.
    /// Connections still open stay as they are until they close.
    pub fn fold_hour(&self, before: i64) -> R<bool> {
        let before = before / HOUR * HOUR;
        let oldest: Option<i64> = self
            .db
            .query_row("SELECT started FROM connections WHERE started < ?1 AND ended IS NOT NULL ORDER BY started LIMIT 1", [before], |r| r.get(0))
            .optional()?;
        let Some(oldest) = oldest else { return Ok(false) };
        let hour = oldest / HOUR * HOUR;
        let range = "started >= ?1 AND started < ?1 + 3600 AND ended IS NOT NULL";
        let tx = self.db.unchecked_transaction()?;
        tx.execute(&format!("INSERT OR IGNORE INTO programs(process, exe) SELECT DISTINCT process, COALESCE(exe,'') FROM connections WHERE {range}"), [hour])?;
        tx.execute(
            &format!(
                "INSERT INTO conn_days(day,program,remote_ip,remote_port,direction,scope,proto,flag,n,secs)
                 SELECT ?1/86400*86400, p.id, c.remote_ip, c.remote_port, c.direction, c.scope, c.proto, COALESCE(c.flag,''), COUNT(*), SUM(c.ended-c.started)
                 FROM connections c JOIN programs p ON p.process=c.process AND p.exe=COALESCE(c.exe,'') WHERE {range} GROUP BY 2,3,4,5,7,8
                 ON CONFLICT(day,program,remote_ip,remote_port,direction,proto,flag) DO UPDATE SET n=n+excluded.n, secs=secs+excluded.secs"
            ),
            [hour],
        )?;
        tx.execute(
            &format!(
                "INSERT INTO conn_hours(hour,n,flagged) SELECT ?1, COUNT(*), COALESCE(SUM(flag IS NOT NULL),0) FROM connections WHERE {range} AND direction='out'
                 ON CONFLICT(hour) DO UPDATE SET n=n+excluded.n, flagged=flagged+excluded.flagged"
            ),
            [hour],
        )?;
        tx.execute(&format!("DELETE FROM connections WHERE {range}"), [hour])?;
        tx.commit()?;
        Ok(true)
    }

    // -----------------------------------------------------------------------------------------------------
    // Figures for a time window

    /// The dashboard's figures since a moment, in buckets of `bucket` seconds. Summaries of whole days fill in what
    /// is no longer kept one by one, so the lists of a week can include a few hours before it.
    pub fn analytics(&self, since: i64, bucket: i64) -> R<Value> {
        #[derive(Default)]
        struct Program {
            conns: i64,
            flagged: i64,
            dests: HashSet<u32>,
        }
        #[derive(Default)]
        struct Dest {
            conns: i64,
            private: bool,
            programs: HashSet<u32>,
        }
        /// Text -> small number, so sets of names cost four bytes an entry.
        #[derive(Default)]
        struct Ids {
            by_name: HashMap<String, u32>,
            names: Vec<String>,
        }
        impl Ids {
            fn of(&mut self, name: &str) -> u32 {
                if let Some(id) = self.by_name.get(name) {
                    return *id;
                }
                let id = self.names.len() as u32;
                self.by_name.insert(name.to_string(), id);
                self.names.push(name.to_string());
                id
            }
        }

        let (mut program_ids, mut dest_ids) = (Ids::default(), Ids::default());
        let (mut programs, mut dests) = (Vec::<Program>::new(), Vec::<Dest>::new());
        let mut ports: HashMap<i64, i64> = HashMap::new();
        let mut buckets: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
        let (mut total, mut total_flagged) = (0i64, 0i64);

        // One pass over the rows for everything: the same question asked six times in SQL reads them six times.
        let mut add = |process: &str, ip: &str, port: i64, private: bool, flagged: i64, n: i64| {
            let (p, d) = (program_ids.of(process), dest_ids.of(ip));
            if programs.len() <= p as usize {
                programs.push(Program::default());
            }
            if dests.len() <= d as usize {
                dests.push(Dest::default());
            }
            let program = &mut programs[p as usize];
            program.conns += n;
            program.flagged += flagged;
            program.dests.insert(d);
            let dest = &mut dests[d as usize];
            dest.conns += n;
            dest.private = private;
            dest.programs.insert(p);
            *ports.entry(port).or_default() += n;
        };

        let mut q = self.db.prepare("SELECT started, process, remote_ip, remote_port, scope, flag IS NOT NULL FROM connections WHERE started >= ?1 AND direction='out'")?;
        let mut rows = q.query([since])?;
        while let Some(r) = rows.next()? {
            let flagged = r.get::<_, i64>(5)?;
            add(r.get_ref(1)?.as_str()?, r.get_ref(2)?.as_str()?, r.get(3)?, r.get_ref(4)?.as_str()? == "private", flagged, 1);
            let b = buckets.entry(r.get::<_, i64>(0)? / bucket * bucket).or_default();
            b.0 += 1;
            b.1 += flagged;
            total += 1;
            total_flagged += flagged;
        }
        let mut q = self.db.prepare(
            "SELECT p.process, d.remote_ip, d.remote_port, d.scope, d.flag!='', d.n FROM conn_days d JOIN programs p ON p.id=d.program
             WHERE d.day >= ?1 AND d.direction='out'",
        )?;
        let mut rows = q.query([since / DAY * DAY])?;
        while let Some(r) = rows.next()? {
            let n = r.get::<_, i64>(5)?;
            add(r.get_ref(0)?.as_str()?, r.get_ref(1)?.as_str()?, r.get(2)?, r.get_ref(3)?.as_str()? == "private", r.get::<_, i64>(4)? * n, n);
        }
        let mut q = self.db.prepare("SELECT hour, n, flagged FROM conn_hours WHERE hour >= ?1")?;
        let mut rows = q.query([since])?;
        while let Some(r) = rows.next()? {
            let (n, flagged) = (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?);
            let b = buckets.entry(r.get::<_, i64>(0)? / bucket * bucket).or_default();
            b.0 += n;
            b.1 += flagged;
            total += n;
            total_flagged += flagged;
        }

        // Samples are 10 s wide; divide by the seconds actually sampled so partial buckets are not understated.
        let mut q = self.db.prepare(
            "SELECT (ts/?1)*?1 AS b, SUM(rx)*1.0/(COUNT(*)*10), SUM(tx)*1.0/(COUNT(*)*10)
             FROM throughput WHERE ts >= ?2 GROUP BY b ORDER BY b",
        )?;
        let throughput: Vec<Value> = q
            .query_map(params![bucket, since], |r| Ok(json!({"t": r.get::<_, i64>(0)?, "rx": r.get::<_, f64>(1)?, "tx": r.get::<_, f64>(2)?})))?
            .collect::<R<_>>()?;

        const TOP: usize = 12;
        let mut by_program: Vec<usize> = (0..programs.len()).collect();
        by_program.sort_by(|a, b| programs[*b].conns.cmp(&programs[*a].conns).then_with(|| program_ids.names[*a].cmp(&program_ids.names[*b])));
        let mut by_dest: Vec<usize> = (0..dests.len()).collect();
        by_dest.sort_by(|a, b| dests[*b].conns.cmp(&dests[*a].conns).then_with(|| dest_ids.names[*a].cmp(&dest_ids.names[*b])));
        let mut by_port: Vec<(i64, i64)> = ports.into_iter().collect();
        by_port.sort_by_key(|(port, n)| (-n, *port));

        let names_of = |set: &HashSet<u32>| {
            let mut names: Vec<&str> = set.iter().map(|p| program_ids.names[*p as usize].as_str()).collect();
            names.sort_by_key(|n| (std::cmp::Reverse(programs[program_ids.by_name[*n] as usize].conns), *n));
            names.join(",")
        };
        Ok(json!({
            "stats": {"connections": total, "flagged": total_flagged, "destinations": dests.len(), "processes": programs.len()},
            "timeline": buckets.iter().map(|(t, (n, flagged))| json!({"t": t, "n": n, "flagged": flagged})).collect::<Vec<_>>(),
            "throughput": throughput,
            "top_processes": by_program.iter().take(TOP).map(|i| {
                let p = &programs[*i];
                json!({"name": program_ids.names[*i], "conns": p.conns, "dests": p.dests.len(), "flagged": p.flagged})
            }).collect::<Vec<_>>(),
            "top_dests": by_dest.iter().take(TOP).map(|i| {
                let d = &dests[*i];
                json!({"ip": dest_ids.names[*i], "conns": d.conns, "processes": names_of(&d.programs), "scope": if d.private { "private" } else { "public" }})
            }).collect::<Vec<_>>(),
            "top_ports": by_port.iter().take(TOP).map(|(port, n)| json!({"port": port, "conns": n})).collect::<Vec<_>>(),
        }))
    }

    /// Who contacted what since a moment, one line per program, address and port: for checking an updated threat list
    /// against connections made before it arrived.
    pub fn contacts_since(&self, since: i64) -> R<Vec<Contact>> {
        let mut q = self.db.prepare(
            "SELECT process, exe, remote_ip, remote_port, direction, MAX(started), pid FROM connections
             WHERE started >= ?1 AND scope='public' GROUP BY process, exe, remote_ip, remote_port, direction",
        )?;
        q.query_map([since], |r| {
            Ok(Contact { process: r.get(0)?, exe: r.get(1)?, remote_ip: r.get(2)?, remote_port: r.get(3)?, outbound: r.get::<_, String>(4)? == "out", last: r.get(5)?, pid: r.get(6)? })
        })?
        .collect()
    }

    /// Whether this contact with a listed address has already been told.
    pub fn told_c2(&self, c: &Contact) -> R<bool> {
        self.db
            .prepare("SELECT 1 FROM alerts WHERE rule='known-c2' AND remote_ip=?1 AND COALESCE(exe, process)=?2 AND last_ts >= ?3")?
            .exists(params![c.remote_ip, c.exe.as_ref().unwrap_or(&c.process), c.last])
    }
}

pub struct Contact {
    pub process: String,
    pub exe: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub outbound: bool,
    pub last: i64,
    pub pid: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{NewAlert, NewConn};

    fn alert(db: &Store, ts: i64, rule: &str, severity: &str, exe: &str, ip: &str) -> i64 {
        db.insert_alert(&NewAlert {
            ts, rule, severity, action: "flagged", process: crate::win::file_name(exe), exe: Some(exe), pid: 7,
            remote_ip: ip, remote_port: 443, message: "m", owner: None, dedupe: "",
        })
        .unwrap()
    }

    #[test]
    fn a_high_alert_is_not_pushed_out_by_newer_noise() {
        let db = Store::open(":memory:").unwrap();
        let high = alert(&db, 1_000, "known-c2", "high", r"C:\x\evil.exe", "203.0.113.9");
        for i in 0..6_000 {
            alert(&db, 2_000 + i, "beaconing", if i % 2 == 0 { "low" } else { "medium" }, &format!(r"C:\x\app{i}.exe"), "203.0.113.10");
        }
        let r = db.review(0, 0).unwrap();
        assert_eq!(r.open[0]["id"], high);
        assert_eq!(r.open[0]["priority"], "now");
        assert!(r.window.iter().any(|a| a["id"] == high));
        assert_eq!(r.routine, 3_000);
    }

    #[test]
    fn repeats_are_one_entry_and_are_reviewed_together() {
        let db = Store::open(":memory:").unwrap();
        for i in 0..5 {
            alert(&db, 1_000 + i, "unsigned-program", "medium", r"C:\x\tool.exe", "203.0.113.9");
        }
        db.bump_alert(1, 1_100, 1).unwrap(); // the oldest row can have the latest hit
        let a = alert(&db, 2_000, "lolbin-network", "high", r"C:\x\rundll32.exe", "203.0.113.9");
        let b = alert(&db, 2_001, "lolbin-network", "high", r"C:\x\rundll32.exe", "203.0.113.10");
        let open = db.review(0, 0).unwrap().open;
        assert_eq!(open.len(), 3); // the two high ones went to different addresses
        let tool = open.iter().find(|x| x["rule"] == "unsigned-program").unwrap();
        assert_eq!((tool["count"].as_i64(), tool["ts"].as_i64()), (Some(6), Some(1_000)));
        db.ack(&[tool["id"].as_i64().unwrap(), b]).unwrap();
        let open = db.review(0, 0).unwrap().open;
        assert_eq!(open.iter().map(|x| x["id"].as_i64().unwrap()).collect::<Vec<_>>(), [a]);
    }

    #[test]
    fn several_detectors_on_one_program_are_urgent_but_routine_notes_do_not_count() {
        let db = Store::open(":memory:").unwrap();
        for rule in ["unsigned-program", "run-from-temp"] {
            alert(&db, 1_000, rule, "medium", r"C:\t\x.exe", "203.0.113.9");
        }
        alert(&db, 1_000, "new-process", "low", r"C:\t\x.exe", "203.0.113.9");
        assert!(db.review(0, 0).unwrap().open.iter().all(|a| a["priority"] == "look"));
        alert(&db, 1_000, "beaconing", "medium", r"C:\t\x.exe", "203.0.113.9");
        assert!(db.review(0, 0).unwrap().open.iter().any(|a| a["priority"] == "now"));
    }

    #[test]
    fn an_unsigned_program_with_any_other_note_is_worth_a_look() {
        let db = Store::open(":memory:").unwrap();
        alert(&db, 1_000, "unsigned-program", "low", r"C:\Tools\Ä.exe", "203.0.113.9");
        alert(&db, 1_000, "unsigned-program", "low", r"C:\Tools\known.exe", "203.0.113.9");
        alert(&db, 1_000, "new-process", "low", r"C:\Tools\Ä.exe", "203.0.113.9");
        let r = db.review(0, 0).unwrap();
        assert_eq!(r.open.iter().map(|a| (a["exe"].as_str().unwrap(), a["priority"].as_str().unwrap())).collect::<Vec<_>>(), [(r"C:\Tools\Ä.exe", "look")]);
        assert_eq!(r.routine, 2);
    }

    #[test]
    fn a_new_destination_reopens_the_grouped_alert() {
        let db = Store::open(":memory:").unwrap();
        db.insert_alert(&NewAlert {
            ts: 1, rule: "beaconing", severity: "low", action: "flagged", process: "node.exe", exe: None, pid: 7,
            remote_ip: "", remote_port: 0, message: "m", owner: Some("node.exe"), dedupe: "",
        })
        .unwrap();
        db.ack(&[1]).unwrap();
        assert_eq!(db.review(0, 0).unwrap().routine, 0);
        assert!(db.note_beacon("node.exe", "new.example", 443, 60.0, 1, 5).unwrap());
        assert!(!db.note_beacon("node.exe", "new.example", 443, 60.0, 1, 6).unwrap());
        db.reopen_beacons("node.exe").unwrap();
        assert_eq!(db.review(0, 0).unwrap().routine, 1);
    }

    fn conn(db: &Store, started: i64, process: &str, ip: &str, port: u16, flag: Option<&str>) {
        let id = db
            .insert_conn(&NewConn {
                started, pid: 1, process, exe: None, direction: "out", scope: "public", local_port: 1, remote_ip: ip, remote_port: port, flag, proto: "tcp",
            })
            .unwrap();
        db.close_conn(id, started + 5).unwrap();
    }

    #[test]
    fn folding_changes_no_figure() {
        let db = Store::open(":memory:").unwrap();
        let day = 20_000 * DAY;
        for i in 0..2_000i64 {
            conn(&db, day + i * 97, ["a.exe", "b.exe", "c.exe"][i as usize % 3], &format!("203.0.113.{}", i % 50), [443, 80][i as usize % 2], (i % 10 == 0).then_some("beaconing"));
        }
        let before = db.analytics(day, 10_800).unwrap();
        let cut = day + 40 * HOUR;
        let mut hours = 0;
        while db.fold_hour(cut + 7).unwrap() {
            hours += 1;
        }
        assert_eq!(hours, 40);
        assert_eq!(db.analytics(day, 10_800).unwrap(), before);
        let left: i64 = db.db.query_row("SELECT MIN(started) FROM connections", [], |r| r.get(0)).unwrap();
        assert!(left >= cut);
    }

    #[test]
    fn an_open_connection_is_not_folded_and_does_not_block_the_rest() {
        let db = Store::open(":memory:").unwrap();
        let day = 20_000 * DAY;
        let open = db
            .insert_conn(&NewConn { started: day, pid: 1, process: "a.exe", exe: None, direction: "out", scope: "public", local_port: 1, remote_ip: "203.0.113.1", remote_port: 443, flag: None, proto: "tcp" })
            .unwrap();
        conn(&db, day + 10, "a.exe", "203.0.113.1", 443, None);
        assert!(db.fold_hour(day + DAY).unwrap());
        assert!(!db.fold_hour(day + DAY).unwrap());
        db.close_conn(open, day + 9 * HOUR).unwrap();
        assert!(db.fold_hour(day + DAY).unwrap());
        assert_eq!(db.analytics(day, HOUR).unwrap()["stats"]["connections"], 2);
    }

    #[test]
    fn old_beacon_alerts_fold_without_losing_a_destination() {
        let db = Store::open(":memory:").unwrap();
        for i in 0..100 {
            alert(&db, 1_000 + i, "beaconing", "low", r"C:\x\node.exe", &format!("203.0.113.{}", i % 20));
        }
        alert(&db, 1_500, "beaconing", "medium", r"C:\x\odd.exe", "198.51.100.1");
        db.save_host("203.0.113.3", "api.example.com", 1).unwrap();
        assert_eq!(db.fold_old_beacons().unwrap(), 99);
        let b = db.beacons_of(r"C:\x\node.exe", 1_010).unwrap();
        assert_eq!((b["total"].as_i64(), b["new"].as_i64()), (Some(20), Some(10)));
        assert!(b["newest"].as_array().unwrap().iter().any(|d| d["dest"] == "api.example.com"));
        let r = db.review(0, 0).unwrap();
        assert_eq!((r.open.len(), r.routine), (1, 1)); // the medium one is untouched
        assert_eq!(db.fold_old_beacons().unwrap(), 0);
    }
}
