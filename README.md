# Netguard

A Windows outbound traffic monitor with a local dashboard, connection alerts,
packet capture, and optional Windows Firewall blocks.

## Run

Build with `cargo build --release`, then run `target/release/netguard.exe` from
the directory containing `netguard.toml`. Use `netguard check` to validate the
configuration. The default dashboard is `http://127.0.0.1:7878/`; optional local
HTTPS setup uses the name `https://firewall/`. Firewall blocks and HTTPS setup
require Administrator privileges. `netguard help` lists management commands.

## Threat Analysis

The **Threat Analysis** dashboard tab indexes public vulnerability information:

- **CISA KEV:** the full Known Exploited Vulnerabilities catalog, including
  exploitation evidence and required actions.
- **GitHub Advisories:** up to 100 most recently updated GitHub-reviewed advisories,
  including affected package ranges and first patched versions when provided.

Feeds refresh hourly while Netguard runs, using the existing `curl.exe` dependency.
Only fixed HTTPS feed URLs are fetched. Feed health shows the last successful
refresh and errors; failed downloads retain each source's previous snapshot.
The public cache, `netguard-threats.json`, lives beside the database and is ignored
by Git. Failure to write it is reported in the dashboard without discarding data
held in memory. The browser checks for changed snapshots once a minute while the
tab is open. Advisory search, source filters, and an exploitation filter run locally.
The list displays up to 100 matches at a time; narrow the search to find others.

CVE/GHSA aliases merge matching records across feeds. Severity and known
exploitation are separate signals. CISA dates represent catalog additions, not
original disclosure dates. GitHub's feed is a rolling window, not a complete
historical mirror. Withdrawn GitHub entries are omitted when encountered.

This reader does **not** scan repositories or establish whether an advisory affects
local software. No repository names, paths, package inventory, traffic history, or
credentials are sent to feed providers. Public feed requests still reveal the
usual network metadata, such as the requesting IP address, to those providers.
External advisory links open only when selected. Feed text is displayed as plain
text; the dashboard retains its self-contained content security policy.

### Future Newsmap / daily brief integration

`GET /api/threats` returns a versioned JSON snapshot under the dashboard's existing
host restrictions and response security headers. Its fields are:

- `schema_version`, `now`, `refresh_seconds`, and a public-coverage `scope`.
- `feeds`: source name, last attempted check, last successful check, error, count.
- `cache_error`: cache persistence failure, if any.
- `advisories`: ID, aliases, title, description, severity, publication/update dates,
  public source URL, affected package text, exploitation flag, action, and sources.

Check timestamps are Unix seconds. Advisory dates are source-provided ISO strings;
unavailable dates are empty. The initial snapshot can contain empty feed/advisory
arrays while the first download runs. Consumers should compare IDs and update
dates, and consider feed health before treating an absent record as resolved.
There is no CORS access or automatic Newsmap connection. A future integration can
read this endpoint locally and produce a daily brief without exporting traffic.

For dependency matching, [OSV](https://google.github.io/osv.dev/data/) offers
structured package/version data and incremental change lists. It already includes
GitHub advisories, so combining sources requires alias deduplication.
[The Hacker News](https://thehackernews.com/) offers optional editorial context;
its stories are not ingested by this reader. Repository inventory, OSV matching,
news ingestion, and brief scheduling remain future work.

## Verification

Run `cargo test`. To verify the live public feed schemas explicitly, run
`cargo test threats::tests::live_public_feeds -- --ignored --nocapture`.

Do not commit databases, packet captures, private keys, local inventory, or personal
configuration. Review staged files before publishing changes.
