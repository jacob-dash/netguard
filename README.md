# Netguard

Netguard watches a Windows PC's outbound network traffic and system settings and
**shows issues**: programs making suspicious connections, security settings being
switched off, new autostart entries, and vulnerable dependencies in your GitHub
repositories. It flags what it finds for you to review. It is not an antivirus and
does not remove anything; blocking happens only when you ask for it.

> **Built for NewsMap.** Netguard is intended to run as a component of the
> [NewsMap](https://github.com/jacob-dash/NewsMap) app, which keeps it running in the
> background and shows its open issues in a Firewall panel. It can be run on its own,
> but it is developed and tested as part of NewsMap rather than as a standalone product.

## What it shows

- **Connection alerts:** outbound TCP connections matched against rules in
  `netguard.toml` (Telnet/SMB to the internet, built-in Windows tools calling out,
  programs running from Temp, common RAT/backdoor/Tor ports, and so on).
- **Behaviour detectors:** first-time internet use by a program, new listening ports,
  unsigned programs, beaconing (regular check-ins to the same address), and known
  command-and-control addresses from public blocklists.
- **System changes:** new autostart entries (Run keys, Startup folder, Winlogon,
  scheduled tasks, services), Microsoft Defender real-time protection turned off or
  exclusions added, Firewall/UAC off, Remote Desktop on, proxy or hosts-file changes.
- **Threat Analysis:** CISA Known Exploited Vulnerabilities and recent GitHub
  security advisories, plus optional dependency findings for your own GitHub
  repositories.
- **Live view:** traffic rates, active connections, busiest programs, and packet capture.

Alerts are sorted into *act now* and *take a look*. Repeats within a cooldown window
are counted instead of re-raised. You can acknowledge an alert, mark a program as
trusted, or add a Windows Firewall block from the dashboard.

## Using it with NewsMap

1. Build Netguard: `cargo build --release`.
2. In NewsMap's `.env`, set `NETGUARD_DIR` to this folder (the one containing
   `netguard.toml` and `target/release/netguard.exe`).
3. From NewsMap, run `scripts/install-netguard-task.ps1` once. It asks for
   Administrator and registers a hidden scheduled task that runs Netguard elevated.

After that, NewsMap starts the task whenever Netguard isn't running. NewsMap itself
never needs Administrator. It reads Netguard's loopback API (`/api/dashboard` and
`/api/repository-threats`) and shows signed-in users a trimmed, read-only summary:
open issues, protection status, live traffic, and repositories with findings.
Executable paths and process IDs stay inside Netguard. Blocking, trusting, and packet
capture remain on Netguard's own dashboard, which the panel links to.

## Running standalone

```text
netguard [run] [--config <file>]          monitor traffic and serve the dashboard (default)
netguard open [--config <file>]           open the running dashboard as an app window
netguard check [--config <file>]          validate the config and list its rules
netguard unblock [--config <file>]        remove every firewall block Netguard created (Administrator)
netguard https-remove [--config <file>]   undo the local HTTPS setup (Administrator)
```

Run `target/release/netguard.exe` from the folder containing `netguard.toml`. A
default config is created on first run. Most config edits apply immediately; changes
to `listen` and `database` need a restart. The dashboard is at
`http://127.0.0.1:7878/`, with optional local HTTPS at `https://firewall/`. Firewall
blocks and the HTTPS setup require Administrator.

## Threat Analysis

### Public advisories

The public feeds refresh hourly through `curl.exe`. Only fixed HTTPS URLs are fetched:

- **CISA KEV:** the full Known Exploited Vulnerabilities catalog.
- **GitHub Advisories:** the 100 most recently updated GitHub-reviewed advisories.

Records with matching CVE/GHSA aliases are merged. A failed download keeps the
previous snapshot, and feed health shows in the dashboard. The cache
(`netguard-threats.json`) is Git-ignored. These downloads send nothing about your
machine beyond ordinary request metadata, such as your IP address. A public advisory
on its own doesn't mean your software is affected.

### Repository dependency findings (opt-in)

Install the GitHub CLI, run `gh auth login`, and add this to your local `netguard.toml`:

```toml
[repositories]
enabled = true
refresh_hours = 6
```

Netguard checks the default branches of the signed-in account's own non-archived
repositories, private ones included. It makes read-only API calls through the
existing `gh` sign-in and never stores a token. When Dependabot alerts are
available, Netguard uses them. Otherwise it reads lockfiles (`Cargo.lock`,
`package-lock.json`, `npm-shrinkwrap.json`, `uv.lock`, `poetry.lock`,
`Pipfile.lock`, and exactly pinned `requirements*.txt`) and queries
[OSV](https://osv.dev/) for exact-version matches. It never clones, builds, or uploads
source. OSV receives only package names, ecosystems, and versions.

Every repository gets a coverage row. Fallback checks are labelled partial, and
missing lockfiles, unsupported ecosystems, or errors never count as a clean result.
Limits are 50 files per repository, 5 MB per file, and 5,000 packages per file.
Results are kept in the Git-ignored `netguard-repositories.json`. Don't publish that
file.

## API keys

The **API keys** tab shows whether the provider keys your apps keep in files still
work. Each distinct key is tried against its own provider's account-information
endpoint, which costs no credit. AbuseIPDB and SauceNAO have no such endpoint, so
each check uses one call of their free daily allowance. Keys are checked on start,
every `refresh_hours` after that, within a minute of a key's value changing, and
every hour while the answer is unclear. No AI is involved. Nova's Discord bridge
reads `/api/keys` every 10 minutes. It messages you when a key stops working,
reminds you once a day while it stays broken, and tells you when it works again.
`!keys` in her DM lists every key.

Verdicts: `ok`, `dead` (the provider refused it: 401, 403, or its own "invalid key"
text), `no_credit` (402), and `unknown` (no answer, rate limited, or some other code).
`unknown` raises no alarm.

The provider list, its URLs, and its headers are fixed in `src/keys.rs`. Settings
only say where keys live, so no setting can send a key anywhere except the provider
it belongs to. curl reads each request on its standard input, so a key never
appears on a command line, in a log, or in the API.

Keys that need more than a single probe have checks of their own:

| Kind | How it is checked |
|---|---|
| GitHub OAuth app (client id + secret) | A sign-in exchange with a made-up code. GitHub answers "bad code" if the pair is right and "incorrect client credentials" if it isn't. |
| AniList OAuth app | The same, using the redirect address NewsMap registered (`ANILIST_REDIRECT_URI`, or `PUBLIC_URL` / `localhost:PORT` + `/auth/callback`). |
| AWS access key pair | STS `GetCallerIdentity`, signed with SigV4. Any key may call it, and it costs nothing. |
| Discord webhook URL | A `GET` of the URL, which tells whether the webhook still exists. Nothing is posted. |
| Nova's T3 Code sign-in (`t3-mcp.key`) | Its expiry, then an MCP `initialize` call to the local T3 Code server. |
| OmniRoute (local gateway) | `GET /v1/models` on `127.0.0.1`. |
| AISstream | A WebSocket subscription through Windows PowerShell. A real key gets a confirmation; a wrong one has the socket closed. |
| Discord account token (Nova's calls) | Passive: read from the Discord bridge's own log, every minute. No call is made with the token, because unusual calls could put the account at risk. |

A client id or access key id is looked for next to its secret (same file or
`[section]`). A `..._SECRET_FILE` setting is followed to the file it names. Nothing
is looked at until you list the places in your local `netguard.toml` (`%NAME%` is
replaced by that environment variable):

```toml
[keys]
enabled = true
refresh_hours = 12
key_dirs = ['%LOCALAPPDATA%\myapp\keys']                    # NAME.key files (INI-style ones like aws.key too)
env_files = ['%USERPROFILE%\projects\myapp\.env', '%USERPROFILE%\.aws\credentials']
json_files = ['%USERPROFILE%\projects\otherapp\config.json']
```

Not checked: secrets the apps issue themselves (session secrets, partychat and
play tokens, NewsMap's notes key, the Flights admin token), since no provider can
revoke them, and Canarytokens.

`netguard keys` runs one check from a terminal and prints the verdicts, never the
keys. To add a provider, add a line to `PROBES` in `src/keys.rs`.

## Local API

All endpoints are served on loopback only, with host checks and no CORS. State-changing
`POST` requests require the dashboard's custom header and a matching Origin.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/dashboard` | Alerts, protection status, live traffic, top programs (read by NewsMap) |
| `GET /api/repository-threats` | Private repository dependency findings (read by NewsMap) |
| `GET /api/threats` | Versioned public advisory snapshot (`schema_version`, `feeds`, `advisories`) |
| `POST /api/repository-refresh` | Start a repository check now |
| `GET /api/keys` | API key verdicts: provider, where each key is used, state; never the key (read by Nova's Discord bridge) |
| `POST /api/keys-refresh` | Try every API key again now |
| `POST /api/ack`, `/api/trust`, `/api/untrust` | Manage alerts and trusted programs |
| `POST /api/block`, `/api/unblock` | Add or remove Windows Firewall blocks |
| `POST /api/capture`, `GET /api/packet` | Packet capture |

## Development

```sh
cargo test
# live check of the public feed formats:
cargo test threats::tests::live_public_feeds -- --ignored --nocapture
```

Don't commit databases, packet captures, certificates or private keys, threat caches,
or personal configuration. These are covered by `.gitignore`, but check staged files
before you push.
