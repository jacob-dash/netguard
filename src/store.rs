use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::HashMap;

pub struct Store {
    pub(crate) db: Connection,
}

pub struct NewConn<'a> {
    pub started: i64,
    pub pid: u32,
    pub process: &'a str,
    pub exe: Option<&'a str>,
    pub direction: &'a str,
    pub scope: &'a str,
    pub local_port: u16,
    pub remote_ip: &'a str,
    pub remote_port: u16,
    pub flag: Option<&'a str>,
    /// "tcp" or "udp".
    pub proto: &'a str,
}

pub struct NewAlert<'a> {
    pub ts: i64,
    pub rule: &'a str,
    pub severity: &'a str,
    pub action: &'a str,
    pub process: &'a str,
    pub exe: Option<&'a str>,
    pub pid: u32,
    pub remote_ip: &'a str,
    pub remote_port: u16,
    pub message: &'a str,
    /// What an "always allow" of this alert covers, when that is narrower than the program.
    pub owner: Option<&'a str>,
    /// Repeats with the same key are counted on this alert.
    pub dedupe: &'a str,
}

/// A dependency finding in one project (deps.rs). Kept for good once seen, so it is told only once.
#[derive(Clone, Default, Debug, serde::Serialize)]
pub struct DepRow {
    pub project: String,
    pub package: String,
    pub ecosystem: String,
    /// CVE id when there is one, else the GHSA or OSV id.
    pub advisory: String,
    /// The installed version(s), comma separated.
    pub version: String,
    pub severity: String,
    /// First release that fixes every installed version; empty when none is listed.
    pub fixed: String,
    pub title: String,
    pub aliases: Vec<String>,
    /// Dependency files inside the project that show it.
    pub manifests: Vec<String>,
    pub first_seen: i64,
    pub notified: bool,
}

pub type R<T> = rusqlite::Result<T>;

impl Store {
    pub fn open(path: &str) -> R<Store> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS connections(
               id INTEGER PRIMARY KEY, started INTEGER NOT NULL, ended INTEGER,
               pid INTEGER NOT NULL, process TEXT NOT NULL, exe TEXT,
               direction TEXT NOT NULL, scope TEXT NOT NULL, local_port INTEGER NOT NULL,
               remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL, flag TEXT);
             CREATE INDEX IF NOT EXISTS connections_started ON connections(started);
             CREATE TABLE IF NOT EXISTS alerts(
               id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, last_ts INTEGER NOT NULL,
               count INTEGER NOT NULL DEFAULT 1, rule TEXT NOT NULL, severity TEXT NOT NULL,
               action TEXT NOT NULL, process TEXT NOT NULL, exe TEXT, pid INTEGER NOT NULL,
               remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL, message TEXT NOT NULL,
               acked INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX IF NOT EXISTS alerts_last_ts ON alerts(last_ts);
             CREATE TABLE IF NOT EXISTS throughput(ts INTEGER PRIMARY KEY, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS seen_processes(key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS signatures(exe TEXT PRIMARY KEY, stamp TEXT NOT NULL, status TEXT NOT NULL, signer TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS autostart(key TEXT PRIMARY KEY, value TEXT NOT NULL, first_seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS trusted(key TEXT PRIMARY KEY, rule TEXT NOT NULL, program TEXT NOT NULL, ts INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS hostnames(ip TEXT PRIMARY KEY, name TEXT NOT NULL, ts INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS blocks(name TEXT PRIMARY KEY, ts INTEGER NOT NULL, rule TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS dep_findings(
               project TEXT NOT NULL, package TEXT NOT NULL, advisory TEXT NOT NULL, ecosystem TEXT NOT NULL,
               version TEXT NOT NULL, severity TEXT NOT NULL, fixed TEXT NOT NULL, title TEXT NOT NULL,
               aliases TEXT NOT NULL, manifests TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
               notified INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(project, package, advisory));
             CREATE TABLE IF NOT EXISTS osv_cache(id TEXT PRIMARY KEY, modified TEXT NOT NULL, body TEXT NOT NULL, fetched INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS programs(id INTEGER PRIMARY KEY, process TEXT NOT NULL, exe TEXT NOT NULL, UNIQUE(process, exe));
             CREATE TABLE IF NOT EXISTS conn_days(
               day INTEGER NOT NULL, program INTEGER NOT NULL, remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL,
               direction TEXT NOT NULL, scope TEXT NOT NULL, proto TEXT NOT NULL, flag TEXT NOT NULL, n INTEGER NOT NULL, secs INTEGER NOT NULL,
               PRIMARY KEY(day, program, remote_ip, remote_port, direction, proto, flag)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS conn_hours(hour INTEGER PRIMARY KEY, n INTEGER NOT NULL, flagged INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS beacons(
               owner TEXT NOT NULL, dest TEXT NOT NULL, port INTEGER NOT NULL, every REAL NOT NULL,
               first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, hits INTEGER NOT NULL, PRIMARY KEY(owner, dest, port)) WITHOUT ROWID;",
        )?;
        // Columns added since the first version: bring older databases up to date.
        for (table, column, decl) in [("alerts", "acked", "INTEGER NOT NULL DEFAULT 0"), ("signatures", "hash", "TEXT NOT NULL DEFAULT ''"), ("trusted", "hash", "TEXT"), ("blocks", "exe", "TEXT"), ("blocks", "ip", "TEXT"),
            ("connections", "proto", "TEXT NOT NULL DEFAULT 'tcp'"), ("alerts", "owner", "TEXT"), ("alerts", "dedupe", "TEXT")] {
            if !db.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name='{column}'"))?.exists([])? {
                db.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"), [])?;
            }
        }
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS alerts_severity ON alerts(severity, last_ts);
             CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule, last_ts);",
        )?;
        // Connections left open by a previous run: close them at the last moment we know we were alive.
        db.execute(
            "UPDATE connections SET ended = MAX(started, COALESCE((SELECT MAX(ts) FROM throughput), started)) WHERE ended IS NULL",
            [],
        )?;
        Ok(Store { db })
    }

    /// A second, read-only connection to a database `open` has prepared: slow questions asked on it never make the
    /// monitor wait to write.
    pub fn open_reader(path: &str) -> R<Store> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.pragma_update(None, "query_only", true)?;
        Ok(Store { db })
    }

    pub fn insert_conn(&self, c: &NewConn) -> R<i64> {
        self.db.execute(
            "INSERT INTO connections(started,pid,process,exe,direction,scope,local_port,remote_ip,remote_port,flag,proto)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![c.started, c.pid, c.process, c.exe, c.direction, c.scope, c.local_port, c.remote_ip, c.remote_port, c.flag, c.proto],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn close_conn(&self, id: i64, ended: i64) -> R<()> {
        self.db.execute("UPDATE connections SET ended=?2 WHERE id=?1", params![id, ended])?;
        Ok(())
    }

    pub fn flag_conn(&self, id: i64, flag: &str) -> R<()> {
        self.db.execute("UPDATE connections SET flag=?2 WHERE id=?1", params![id, flag])?;
        Ok(())
    }

    pub fn insert_alert(&self, a: &NewAlert) -> R<i64> {
        self.db.execute(
            "INSERT INTO alerts(ts,last_ts,rule,severity,action,process,exe,pid,remote_ip,remote_port,message,owner,dedupe)
             VALUES(?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![a.ts, a.rule, a.severity, a.action, a.process, a.exe, a.pid, a.remote_ip, a.remote_port, a.message, a.owner, a.dedupe],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// Count `hits` more of an alert already stored.
    pub fn bump_alert(&self, id: i64, ts: i64, hits: i64) -> R<()> {
        self.db.execute("UPDATE alerts SET count=count+?3, last_ts=?2 WHERE id=?1", params![id, ts, hits])?;
        Ok(())
    }

    /// (repeat key, alert, last hit) of alerts hit since a moment, so a restart does not raise them all again.
    pub fn recent_alerts(&self, since: i64) -> R<Vec<(String, i64, i64)>> {
        let mut q = self.db.prepare("SELECT dedupe, id, last_ts FROM alerts WHERE last_ts >= ?1 AND dedupe IS NOT NULL ORDER BY id")?;
        q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
    }

    pub fn add_throughput(&self, ts: i64, rx: u64, tx: u64) -> R<()> {
        self.db.execute(
            "INSERT INTO throughput(ts,rx,tx) VALUES(?1,?2,?3) ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
            params![ts, rx as i64, tx as i64],
        )?;
        Ok(())
    }

    pub fn seen_count(&self) -> R<i64> {
        self.db.query_row("SELECT COUNT(*) FROM seen_processes", [], |r| r.get(0))
    }

    /// Records the program; true if this is the first time it has ever been seen.
    pub fn mark_seen(&self, key: &str, ts: i64) -> R<bool> {
        Ok(self.db.execute("INSERT OR IGNORE INTO seen_processes(key,first_seen) VALUES(?1,?2)", params![key, ts])? == 1)
    }

    pub fn has_block(&self, name: &str) -> R<bool> {
        self.db.query_row("SELECT COUNT(*) FROM blocks WHERE name=?1", [name], |r| r.get::<_, i64>(0)).map(|n| n > 0)
    }

    pub fn add_block(&self, name: &str, ts: i64, reason: &str, exe: Option<&str>, ip: Option<&str>) -> R<()> {
        self.db.execute("INSERT OR REPLACE INTO blocks(name,ts,rule,exe,ip) VALUES(?1,?2,?3,?4,?5)", params![name, ts, reason, exe, ip])?;
        Ok(())
    }

    pub fn del_block(&self, name: &str) -> R<()> {
        self.db.execute("DELETE FROM blocks WHERE name=?1", [name])?;
        Ok(())
    }

    pub fn blocks(&self) -> R<Vec<Value>> {
        let mut q = self.db.prepare("SELECT name, ts, rule, exe, ip FROM blocks ORDER BY ts DESC")?;
        q.query_map([], |r| {
            Ok(json!({
                "name": r.get::<_, String>(0)?, "ts": r.get::<_, i64>(1)?, "reason": r.get::<_, String>(2)?,
                "exe": r.get::<_, Option<String>>(3)?, "ip": r.get::<_, Option<String>>(4)?,
            }))
        })?
        .collect()
    }

    pub fn clear_blocks(&self) -> R<()> {
        self.db.execute("DELETE FROM blocks", [])?;
        Ok(())
    }

    pub fn load_sigs(&self) -> R<Vec<(String, String, String, String, String)>> {
        let mut q = self.db.prepare("SELECT exe, stamp, status, signer, hash FROM signatures")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect()
    }

    pub fn save_sig(&self, exe: &str, stamp: &str, status: &str, signer: &str, hash: &str) -> R<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO signatures(exe,stamp,status,signer,hash) VALUES(?1,?2,?3,?4,?5)",
            params![exe, stamp, status, signer, hash],
        )?;
        Ok(())
    }

    pub fn load_hosts(&self) -> R<Vec<(String, String)>> {
        let mut q = self.db.prepare("SELECT ip, name FROM hostnames")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    pub fn save_host(&self, ip: &str, name: &str, ts: i64) -> R<()> {
        self.db.execute("INSERT OR REPLACE INTO hostnames(ip,name,ts) VALUES(?1,?2,?3)", params![ip, name, ts])?;
        Ok(())
    }

    pub fn save_hosts(&self, rows: &[(String, String)], ts: i64) -> R<()> {
        let tx = self.db.unchecked_transaction()?;
        for (ip, name) in rows {
            self.save_host(ip, name, ts)?;
        }
        tx.commit()
    }

    pub fn load_autostart(&self) -> R<HashMap<String, String>> {
        let mut q = self.db.prepare("SELECT key, value FROM autostart")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    pub fn set_autostart(&self, key: &str, value: &str, ts: i64) -> R<()> {
        self.db.execute(
            "INSERT INTO autostart(key,value,first_seen) VALUES(?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value, ts],
        )?;
        Ok(())
    }

    pub fn del_autostart(&self, key: &str) -> R<()> {
        self.db.execute("DELETE FROM autostart WHERE key=?1", [key])?;
        Ok(())
    }

    pub fn meta(&self, key: &str) -> Option<String> {
        self.db.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).ok()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> R<()> {
        self.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?1,?2)", params![key, value])?;
        Ok(())
    }

    /// Save a scan's findings: new ones are added unnotified, known ones refreshed and marked seen at `ts`.
    pub fn dep_record(&self, rows: &[DepRow], ts: i64) -> R<()> {
        let tx = self.db.unchecked_transaction()?;
        for r in rows {
            tx.execute(
                "INSERT INTO dep_findings(project,package,advisory,ecosystem,version,severity,fixed,title,aliases,manifests,first_seen,last_seen,notified)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,0)
                 ON CONFLICT(project,package,advisory) DO UPDATE SET ecosystem=excluded.ecosystem, version=excluded.version,
                   severity=excluded.severity, fixed=excluded.fixed, title=excluded.title, aliases=excluded.aliases,
                   manifests=excluded.manifests, last_seen=excluded.last_seen",
                params![r.project, r.package, r.advisory, r.ecosystem, r.version, r.severity, r.fixed, r.title,
                    json!(r.aliases).to_string(), json!(r.manifests).to_string(), ts],
            )?;
        }
        tx.commit()
    }

    /// The findings present in the scan made at `scan`.
    pub fn dep_current(&self, scan: i64) -> R<Vec<DepRow>> {
        let mut q = self.db.prepare(
            "SELECT project,package,ecosystem,advisory,version,severity,fixed,title,aliases,manifests,first_seen,notified
             FROM dep_findings WHERE last_seen=?1 ORDER BY project, package, advisory",
        )?;
        let list = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap_or_default();
        q.query_map([scan], |r| {
            Ok(DepRow {
                project: r.get(0)?, package: r.get(1)?, ecosystem: r.get(2)?, advisory: r.get(3)?, version: r.get(4)?,
                severity: r.get(5)?, fixed: r.get(6)?, title: r.get(7)?, aliases: list(r.get(8)?), manifests: list(r.get(9)?),
                first_seen: r.get(10)?, notified: r.get::<_, i64>(11)? != 0,
            })
        })?
        .collect()
    }

    pub fn dep_mark_notified(&self, rows: &[DepRow]) -> R<()> {
        let tx = self.db.unchecked_transaction()?;
        for r in rows {
            tx.execute("UPDATE dep_findings SET notified=1 WHERE project=?1 AND package=?2 AND advisory=?3", params![r.project, r.package, r.advisory])?;
        }
        tx.commit()
    }

    /// OSV advisory records by id, as last downloaded.
    pub fn osv_cache(&self) -> R<HashMap<String, Value>> {
        let mut q = self.db.prepare("SELECT id, body FROM osv_cache")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<R<Vec<_>>>()?;
        Ok(rows.into_iter().filter_map(|(id, body)| Some((id, serde_json::from_str(&body).ok()?))).collect())
    }

    /// Keep downloaded advisory records; ones not downloaded again for 120 days are dropped.
    pub fn osv_cache_put(&self, items: &[(String, Value)], ts: i64) -> R<()> {
        let tx = self.db.unchecked_transaction()?;
        for (id, body) in items {
            let modified = body["modified"].as_str().unwrap_or_default();
            tx.execute("INSERT OR REPLACE INTO osv_cache(id,modified,body,fetched) VALUES(?1,?2,?3,?4)", params![id, modified, body.to_string(), ts])?;
        }
        tx.execute("DELETE FROM osv_cache WHERE fetched < ?1", [ts - 120 * 86400])?;
        tx.commit()
    }

    /// Stop raising this alert's detection for the program behind it. `pin` supplies the file hash
    /// the exception is tied to, where that applies. Returns the exception key and its pin.
    pub fn trust_alert(&self, id: i64, ts: i64, pin: impl Fn(&str, &str) -> Option<String>) -> R<Option<(String, Option<String>)>> {
        let found = self.db.query_row("SELECT rule, COALESCE(owner, exe, process) FROM alerts WHERE id=?1", [id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        });
        let Ok((rule, program)) = found else { return Ok(None) };
        if matches!(rule.as_str(), "known-c2" | "tampered-program") {
            return Ok(None);
        }
        let key = trust_key(&rule, &program);
        let hash = pin(&rule, &program);
        self.db.execute("INSERT OR REPLACE INTO trusted(key,rule,program,ts,hash) VALUES(?1,?2,?3,?4,?5)", params![key, rule, program, ts, hash])?;
        self.db.execute("UPDATE alerts SET acked=1 WHERE rule=?1 AND LOWER(COALESCE(owner, exe, process))=LOWER(?2)", params![rule, program])?;
        Ok(Some((key, hash)))
    }

    pub fn untrust(&self, key: &str) -> R<()> {
        self.db.execute("DELETE FROM trusted WHERE key=?1", [key])?;
        Ok(())
    }

    pub fn trusted(&self) -> R<Vec<Value>> {
        let mut q = self.db.prepare("SELECT key, rule, program, ts, hash IS NOT NULL FROM trusted ORDER BY ts DESC")?;
        q.query_map([], |r| {
            Ok(json!({
                "key": r.get::<_, String>(0)?, "rule": r.get::<_, String>(1)?, "program": r.get::<_, String>(2)?,
                "ts": r.get::<_, i64>(3)?, "pinned": r.get::<_, bool>(4)?,
            }))
        })?
        .collect()
    }

    /// Exception key -> the file hash it is pinned to, if any.
    pub fn trusted_keys(&self) -> R<Vec<(String, Option<String>)>> {
        let mut q = self.db.prepare("SELECT key, hash FROM trusted")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    /// Rewrite the file without the space deleted rows left behind. Needs room for a second copy while it runs.
    pub fn shrink(&self) -> R<()> {
        self.db.execute_batch("VACUUM; ANALYZE; PRAGMA wal_checkpoint(TRUNCATE);")
    }

    pub fn prune(&self, before: i64) -> R<()> {
        self.db.execute("DELETE FROM connections WHERE started < ?1 AND ended IS NOT NULL", [before])?;
        self.db.execute("DELETE FROM alerts WHERE last_ts < ?1", [before])?;
        self.db.execute("DELETE FROM throughput WHERE ts < ?1", [before])?;
        self.db.execute("DELETE FROM conn_days WHERE day + 86400 <= ?1", [before])?;
        self.db.execute("DELETE FROM conn_hours WHERE hour < ?1", [before])?;
        self.db.execute("DELETE FROM beacons WHERE last_seen < ?1", [before])?;
        self.db.execute("DELETE FROM programs WHERE id NOT IN (SELECT DISTINCT program FROM conn_days)", [])?;
        self.db.execute("DELETE FROM hostnames WHERE ip NOT IN (SELECT ip FROM hostnames ORDER BY ts DESC LIMIT 20000)", [])?;
        Ok(())
    }

}

/// Identity of a "never raise this detection for this program" exception.
pub fn trust_key(rule: &str, program: &str) -> String {
    format!("{rule}|{}", program.to_lowercase())
}
