//! Enforcement via Windows Firewall. Rules are created under display names starting
//! with `netguard-block-` so `netguard unblock` can find and remove every one of them.

use std::process::Command;

const PREFIX: &str = "netguard-block-";

pub fn is_elevated() -> bool {
    // fltmc only succeeds in an elevated session.
    Command::new("fltmc").output().map(|o| o.status.success()).unwrap_or(false)
}

pub fn powershell(script: &str, env: &[(&str, &str)]) -> Result<String, String> {
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    // Values travel as environment variables, never spliced into the script text.
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().map_err(|e| format!("cannot start powershell: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(err.lines().find(|l| !l.trim().is_empty()).unwrap_or("unknown error").trim().to_string())
    }
}

/// Display name of the firewall rule for one program -> one remote address.
pub fn rule_name(process: &str, ip: &str) -> String {
    let safe: String = process.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_').take(40).collect();
    format!("{PREFIX}{ip}-{safe}")
}

/// Block `exe` (or every program) from talking to `ip` (or anywhere), in both directions.
pub fn add(name: &str, reason: &str, exe: Option<&str>, ip: Option<&str>) -> Result<(), String> {
    const SCRIPT: &str = "$ErrorActionPreference='Stop'; $p=@{DisplayName=$env:NG_NAME; Description=$env:NG_DESC; Action='Block'}; \
        if ($env:NG_EXE) { $p.Program=$env:NG_EXE }; if ($env:NG_IP) { $p.RemoteAddress=$env:NG_IP }; \
        foreach ($d in 'Outbound','Inbound') { New-NetFirewallRule @p -Direction $d | Out-Null }";
    let desc = format!("Created by netguard: {reason}");
    powershell(SCRIPT, &[("NG_NAME", name), ("NG_DESC", &desc), ("NG_EXE", exe.unwrap_or("")), ("NG_IP", ip.unwrap_or(""))])?;
    Ok(())
}

/// Remove one block netguard created.
pub fn remove(name: &str) -> Result<(), String> {
    // The name is matched as a pattern by PowerShell: accept only what rule_name can produce.
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
    if !name.starts_with(PREFIX) || !plain {
        return Err("not a netguard block".into());
    }
    powershell("$ErrorActionPreference='Stop'; Get-NetFirewallRule -DisplayName $env:NG_NAME -ErrorAction SilentlyContinue | Remove-NetFirewallRule", &[("NG_NAME", name)])?;
    Ok(())
}

/// Remove every firewall rule netguard created. Returns how many were removed.
pub fn remove_all() -> Result<usize, String> {
    let script = format!(
        "$ErrorActionPreference='Stop'; $r=@(Get-NetFirewallRule -DisplayName '{PREFIX}*' -ErrorAction SilentlyContinue); if ($r.Count) {{ $r | Remove-NetFirewallRule }}; $r.Count"
    );
    powershell(&script, &[]).map(|s| s.parse().unwrap_or(0))
}
