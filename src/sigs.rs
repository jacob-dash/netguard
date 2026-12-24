//! Code-signature checks for programs that talk to the internet. Windows does the
//! verification (Authenticode, including catalog-signed system files); results are cached
//! per file version so each program is checked once.

use crate::alerts::Alert;
use crate::rules::Severity;
use crate::store::trust_key;
use crate::{Shared, block};
use serde::Serialize;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

/// Detections whose "always allow" exception is tied to the exact file that was allowed:
/// an unsigned file has no signature to break, so its hash is the only way to notice a swap.
pub const PINNED: [&str; 2] = ["unsigned-program", "untrusted-signature"];

#[derive(Clone, Serialize)]
pub struct Sig {
    /// File size + modified time when checked: a replaced file is checked again.
    #[serde(skip)]
    pub stamp: String,
    /// Authenticode status: Valid, NotSigned, HashMismatch, NotTrusted, Unknown, or Checking.
    pub status: String,
    pub signer: String,
    /// SHA-256 of the file, lowercase hex. "-" if it could not be read, empty if not yet computed.
    pub hash: String,
}

impl Sig {
    pub fn trusted(&self) -> bool {
        self.status == "Valid"
    }
    pub fn bad(&self) -> bool {
        matches!(self.status.as_str(), "NotSigned" | "HashMismatch" | "NotTrusted")
    }
}

pub struct SigReq {
    pub exe: String,
    pub process: String,
    pub pid: u32,
    pub remote_ip: String,
    pub remote_port: u16,
    /// Re-check of a file whose verdict is already known: record the result, raise nothing new.
    pub quiet: bool,
}

fn stamp(exe: &str) -> Option<String> {
    let m = std::fs::metadata(exe).ok()?;
    let modified = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(format!("{}-{modified}", m.len()))
}

/// Queue a check unless this exact file version already has (or is getting) a verdict.
pub fn request(shared: &Shared, mut req: SigReq) {
    let Some(stamp) = stamp(&req.exe) else { return };
    let key = req.exe.to_lowercase();
    let mut sigs = shared.sigs.lock().unwrap();
    let mut pending = Sig { stamp, status: "Checking".into(), signer: String::new(), hash: String::new() };
    if let Some(known) = sigs.get(&key).filter(|s| s.stamp == pending.stamp) {
        if known.status == "Checking" || !known.hash.is_empty() {
            return;
        }
        // Verdict from before hashes were recorded: fill the hash in without alerting again.
        req.quiet = true;
        pending.status = known.status.clone();
        pending.signer = known.signer.clone();
        pending.hash = "-".into();
    }
    sigs.insert(key, pending);
    drop(sigs);
    let _ = shared.sig_tx.lock().unwrap().send(req);
}

const SCRIPT: &str = r#"$i = 0
foreach ($p in ($env:NG_PATHS -split '\|')) {
  $status = 'Unknown'; $signer = ''; $hash = '-'
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $status = [string]$s.Status
    if ($s.SignerCertificate) { $signer = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
  } catch {}
  try { $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch {}
  "$i`t$status`t$hash`t$signer"
  $i++
}"#;

pub fn start(shared: Arc<Shared>, rx: Receiver<SigReq>) {
    if let Ok(rows) = shared.db.lock().unwrap().load_sigs() {
        let mut sigs = shared.sigs.lock().unwrap();
        for (exe, stamp, status, signer, hash) in rows {
            sigs.insert(exe, Sig { stamp, status, signer, hash });
        }
    }
    std::thread::spawn(move || {
        while let Ok(first) = rx.recv() {
            let mut batch = vec![first];
            while batch.len() < 30 {
                match rx.try_recv() {
                    Ok(r) => batch.push(r),
                    Err(_) => break,
                }
            }
            check(&shared, batch);
        }
    });
}

fn check(shared: &Shared, batch: Vec<SigReq>) {
    let paths: Vec<&str> = batch.iter().map(|r| r.exe.as_str()).collect();
    let out = block::powershell(SCRIPT, &[("NG_PATHS", &paths.join("|"))]).unwrap_or_default();
    let mut verdicts: Vec<(String, String, String)> = vec![("Unknown".into(), "-".into(), String::new()); batch.len()];
    for line in out.lines() {
        let mut parts = line.splitn(4, '\t');
        if let (Some(i), Some(status), Some(hash)) = (parts.next().and_then(|i| i.trim().parse::<usize>().ok()), parts.next(), parts.next()) {
            if i < verdicts.len() {
                let known = ["Valid", "NotSigned", "HashMismatch", "NotTrusted"].contains(&status);
                let hash = if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) { hash } else { "-" };
                verdicts[i] = (if known { status.to_string() } else { "Unknown".into() }, hash.to_string(), parts.next().unwrap_or("").trim().to_string());
            }
        }
    }

    for (req, (status, hash, signer)) in batch.into_iter().zip(verdicts) {
        let key = req.exe.to_lowercase();
        let stamp = stamp(&req.exe).unwrap_or_default();
        let sig = Sig { stamp: stamp.clone(), status, signer, hash };
        shared.sigs.lock().unwrap().insert(key.clone(), sig.clone());
        let _ = shared.db.lock().unwrap().save_sig(&key, &stamp, &sig.status, &sig.signer, &sig.hash);

        if !sig.bad() || !shared.cfg.read().unwrap().detect.unsigned {
            continue;
        }
        let lower = key.replace('/', "\\");
        let user_writable = ["\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\$recycle.bin\\"].iter().any(|d| lower.contains(d));
        let (rule, severity, mut message) = match sig.status.as_str() {
            "HashMismatch" => ("tampered-program", Severity::High, "This program's file no longer matches its code signature: it was modified after it was signed".to_string()),
            "NotTrusted" => ("untrusted-signature", Severity::Medium, format!("Signed by '{}', but Windows does not trust that certificate", sig.signer)),
            _ if user_writable => ("unsigned-program", Severity::Medium, "Unsigned program in a user-writable folder is talking to the internet. Normal for some open-source and self-built tools; also how most remote-access trojans look".to_string()),
            _ => ("unsigned-program", Severity::Low, "Program with no code signature is talking to the internet".to_string()),
        };

        // "Always allow" covered the file as it was. A different file under the same name has to earn it again.
        let exception = trust_key(rule, &req.exe);
        let pinned = shared.trusted.read().unwrap().get(&exception).cloned().flatten();
        let replaced = pinned.is_some_and(|p| sig.hash.len() == 64 && p != sig.hash);
        if replaced {
            shared.trusted.write().unwrap().remove(&exception);
            let _ = shared.db.lock().unwrap().untrust(&exception);
            message.push_str(". You had always-allowed this program, but its file has changed since (an update, or a replacement), so the exception was removed. Allow it again once you are sure the change was yours");
        } else if req.quiet {
            continue;
        }
        shared.raise(Alert {
            rule: rule.into(),
            severity,
            action: "flagged".into(),
            subject: req.process,
            exe: Some(req.exe),
            pid: req.pid,
            remote_ip: req.remote_ip,
            remote_port: req.remote_port,
            message,
            dedupe: if replaced { format!("{key}|{}", sig.hash) } else { key },
            owner: None,
            quiet_for: None,
        });
    }
}
