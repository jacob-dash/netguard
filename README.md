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

The **Threat Analysis** dashboard tab shows private repository dependency findings
first, followed by a collapsible public advisory feed:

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

The public feed alone does not establish whether an advisory affects local software.
Its downloads contain no repository names, paths, package inventory, traffic history,
or credentials. Public feed requests still reveal the
usual network metadata, such as the requesting IP address, to those providers.
External advisory links open only when selected. Feed text is displayed as plain
text; the dashboard retains its self-contained content security policy.

### Repository dependency findings

Repository checking is opt-in. Install GitHub CLI, sign in with `gh auth login`,
and add this section to the local `netguard.toml`:

```toml
[repositories]
enabled = true
refresh_hours = 6
```

Netguard lists the authenticated account's **owned, non-archived, non-disabled**
repositories, including private repositories, and checks default branches. It uses
read-only GitHub API calls through the existing CLI sign-in, without storing a token
or changing repository settings. Repositories accessible only as a collaborator or
organization member are outside this scope.

When available, open Dependabot alerts provide GitHub's dependency findings. When
alerts are disabled or unavailable, Netguard reads supported dependency files from
GitHub and queries [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) for
exact-version matches. It does not clone repositories, run builds, execute scripts,
or upload source files. Supported fallback files are `Cargo.lock`, npm
`package-lock.json` / `npm-shrinkwrap.json` (including nested packages), `uv.lock`,
`poetry.lock`, `Pipfile.lock`, and exactly pinned `requirements*.txt` entries.
Local dependencies and recognized custom registries are skipped. Requirements with
custom indexes or find-links are skipped; ranges are never guessed into versions.

OSV receives package names, ecosystems, and versions, without repository names,
file paths, source code, GitHub credentials, or traffic history. Public registries
may also host private packages, so package names should still be treated as metadata
shared with OSV when this feature is enabled. GitHub receives authenticated requests
for repository metadata, alerts, and dependency-file blobs. Providers see ordinary
request network metadata.

Findings show affected package/version, manifest, severity when provided, advisory
links, and patched releases when available. Aliases deduplicate matching advisories
within the same manifest/package/version. CISA evidence adds a known-exploitation
badge. Repository and severity filters run locally; the first 100 matching findings
are displayed. Use **Check now** for an immediate refresh.

Every repository has a coverage row. Fallback checks are always labeled partial;
unsupported ecosystems, missing lockfiles, unpinned entries, truncated responses,
large files, access failures, and timeouts never count as a clean scan. Checks are
limited to 50 supported files per repository, 5 MB per file, and 5,000 package versions
per file. OSV pagination beyond a query batch's first page is reported as incomplete.
Unavailable repositories retain previous findings with their successful-check time.
Dependency findings do not prove exploitability or replace source-code review.

Private results live in the Git-ignored `netguard-repositories.json` beside the database.
`GET /api/repository-threats` serves them only under the existing local dashboard's
host restrictions, without CORS. It is separate from the public `/api/threats`
snapshot. `POST /api/repository-refresh` uses the dashboard's existing custom-header
and Origin checks. Disabling repository checks removes results from the API view;
the local cache remains on disk. Do not publish or export that cache.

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

[The Hacker News](https://thehackernews.com/) offers optional editorial context;
its stories are not ingested by this reader. Newsmap wiring, news ingestion,
and brief scheduling remain future work. Private repository results are not
automatically sent to Newsmap or included in the public advisory endpoint.

## Verification

Run `cargo test`. To verify the live public feed schemas explicitly, run
`cargo test threats::tests::live_public_feeds -- --ignored --nocapture`.

Do not commit databases, packet captures, private keys, local inventory, or personal
configuration. Review staged files before publishing changes.
