//! Looking back: the alert review and the dashboard's figures for a time window.

use crate::store::{R, Store};
use rusqlite::{OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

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

    // -----------------------------------------------------------------------------------------------------
    // Figures for a time window

    /// The dashboard's figures since a moment, in buckets of `bucket` seconds.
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
    use crate::store::{NewAlert};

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
}
