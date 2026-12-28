# DepWatcher user guide

This guide describes the source on `master`. For a packaged installation, run `depwatcher --version` and consult the matching [release notes](https://github.com/luisgsilva950/depwatcher/releases). Homebrew installs the wheel pinned in the [tap formula](../Formula/depwatcher.rb), not the tip of `master`.

[Install and upgrade](#install-and-upgrade) · [Scan inputs](#what-gets-checked) · [macOS menu and scheduling](#macos-menu-bar-and-scheduled-scans) · [Daily security news](#daily-security-news)

## Install and upgrade

For a `depwatcher` command on your `PATH`, run `uv tool install .` (or `pipx install .`) from the [checkout](../README.md#quick-start). If needed, run `uv tool update-shell` and open a new terminal. PyPI publication is tracked in [#6](https://github.com/luisgsilva950/depwatcher/issues/6).

### Platforms

| Platform | Command-line checks | Desktop and scheduling |
|---|---|---|
| Linux | Ubuntu tests the scanner and installs both the wheel and source distribution. | Not available. |
| macOS | Native tests exercise the scanner. The Homebrew tap targets Apple silicon and Python 3.14. | Menu bar, overview, news and per-user LaunchAgent. |
| Windows | The `Verify installed wheel (Windows)` job exercises the wheel on `windows-latest`, Python 3.14 and PowerShell 7. Check the job for the version you use; a Linux or WSL run is not evidence of Windows support. | No menu bar or Task Scheduler integration. `menubar` and `schedule` report that macOS is required. |

### Windows PowerShell

To try the checkout without WSL, install [uv](https://docs.astral.sh/uv/) for your user, then run in PowerShell 7:

```powershell
git clone https://github.com/luisgsilva950/depwatcher.git
Set-Location depwatcher
uv tool install --python 3.14 .
depwatcher --version
depwatcher ecosystems
depwatcher scan --tree '.\tests\fixtures\monorepo\frontend\package-lock.json'
$LASTEXITCODE
```

If the command is not on `PATH`, run `uv tool update-shell` and reopen PowerShell. Quote paths with spaces, for example `depwatcher scan 'C:\Projects\Café app' --format json > report.json 2> scan.log`. Use PowerShell 7.4 or newer to preserve native redirected bytes. JSON and progress are UTF-8; read `$LASTEXITCODE` immediately after the scan.

`depwatcher alerts` uses `%USERPROFILE%\.local\state\depwatch\alerts\pending.sqlite3` by default. Setting `XDG_STATE_HOME` replaces `%USERPROFILE%\.local\state` for that process. The default has not moved; old alerts need no migration. Use the same state directory to list and acknowledge them.

### Homebrew on Apple silicon

This repository also serves as the Homebrew tap. Use an up-to-date Homebrew. Review the [formula](../Formula/depwatcher.rb) before granting it permission to run. There is no need to trust the whole tap:

```sh
brew tap luisgsilva950/depwatcher https://github.com/luisgsilva950/depwatcher.git
brew trust --formula luisgsilva950/depwatcher/depwatcher
brew install luisgsilva950/depwatcher/depwatcher
depwatcher --version
```

The formula installs a release wheel and pinned dependencies in a private Python environment. Recurring scans start disabled. `brew info luisgsilva950/depwatcher/depwatcher` shows the version currently in the tap. A GitHub Release can be newer until its formula passes review.

To upgrade, run `brew update`, then `brew upgrade luisgsilva950/depwatcher/depwatcher`. Confirm `depwatcher --version` and `depwatcher schedule status`. If Homebrew has not yet trusted this formula, review it and run the `brew trust --formula` command above first.

**Schedules enabled with the 0.5.1 formula:** after `brew update`, preferably before the upgrade, review the [migration command](../cmd/brew-depwatcher-migrate-schedule), then run as the user who owns the schedule:

```sh
brew trust --command luisgsilva950/depwatcher/depwatcher-migrate-schedule
brew depwatcher-migrate-schedule
```

This updates the saved executable path and reloads the agent only if it was loaded. It can also repair a stale 0.5.1 path after cleanup. If a scan is running, retry when it finishes.

Schedules enabled with the 0.5.2 formula or later use Homebrew’s stable `opt` path. They can stay enabled across upgrades and cleanup. To uninstall, run `depwatcher schedule disable` before `brew uninstall depwatcher`, then `brew untap luisgsilva950/depwatcher`. Disabling the schedule preserves settings, alerts and history.

### Upgrading from Depwatch 0.4.x

Version 0.5.0 renames the distribution and command to `depwatcher`. Install from the [checkout](../README.md#quick-start) and update scripts and shell hooks to call `depwatcher`. Existing alerts, settings and scan history use the same storage locations. Some screenshots show the previous name.

If recurring scans were enabled on macOS, run `depwatcher schedule disable` followed by `depwatcher schedule enable` from the new installation. This rewrites the saved LaunchAgent with the new executable and keeps the configured target and interval.

## First scan

From a checkout, run the included [npm lockfile](../tests/fixtures/monorepo/frontend/package-lock.json) with Python 3.10+ and [uv](https://docs.astral.sh/uv/). No global install or `npm install` is needed:

```sh
git clone https://github.com/luisgsilva950/depwatcher.git
cd depwatcher
uv run --locked depwatcher scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

The **Next:** line in today's text report suggests what to check first. The terminal captures below are from **v0.4.0**, before the command was renamed to `depwatcher`.

<img src="images/v0.4.0/scan-complete.png" width="800" alt="Terminal scan: demo-leaf appears under demo-left and demo-right. All three OSV lookups completed and the command returned 0.">

The screenshot uses the same lockfile, with progress redirected to `scan.log`. There are **four occurrences but only three lookups**: both parents use `demo-leaf@2.0.0`. OSV returned no advisories in this run; future results can change.

## Scan your project

```sh
depwatcher scan                                  # Search the current directory recursively
depwatcher scan ~/projects/my-app --tree         # Show where each dependency came from
depwatcher scan requirements-prod.txt            # Scan one manifest, not its siblings
depwatcher scan --type malware
depwatcher scan --type vulnerability --severity high --severity critical
depwatcher scan --format json > report.json 2> scan.log
```

`malware` selects OSV IDs starting with `MAL-`; `vulnerability` selects other advisories, even those without a CVE. Severity is an **exact** level: `none`, `low`, `medium`, `high`, `critical` or `unknown`. Repeated levels match any listed level; combining a type and a severity requires both. A severity filter fetches advisory details and uses `unknown` when no usable rating exists.

When OSV lists affected versions explicitly, a rating for `1.0.0` does not override the rating for `2.0.0`. DepWatcher does not try to interpret version ranges for severity. If applicable ratings disagree, it uses an advisory-wide rating or `unknown`.

**Hiding a finding does not clear it.** Two installations affected by the same advisory count as two occurrences. `filters.total` and `filters.malware` show counts before filtering. A severity lookup failure makes coverage incomplete (exit `2`); any known malware still creates an alert.

### Exit codes and CI

| Exit | Meaning | What to do |
|---:|---|---|
| `0` | Coverage complete; no known malware found. Other advisories may still be present. | Inspect `findings` if your policy also gates on vulnerabilities. |
| `1` | Coverage complete; at least one known malware occurrence. | Review the affected project, dependency path and OSV record. |
| `2` | Coverage incomplete, **even if malware was found**. Includes no supported manifests. | Review findings first, then inspect `coverage.skipped` and `errors`. |

With `--format json`, stdout is a single JSON document (`schema_version: 1`); progress stays on stderr. `projects` describes the inputs, analysis environment and occurrence counts. `--tree` adds nodes and edges. `findings` contains the advisory ID, link, package version, project, occurrence and dependency path when known. `coverage` records successful lookups and gaps. A failed lookup is not an empty result.

**What an incomplete scan looks like.** This demo lockfile points to an alternative registry. DepWatcher kept the dependency in the tree but did not send its name to OSV. Zero findings **and exit `2`** means the package was not checked.

<img src="images/v0.4.0/scan-incomplete.png" width="800" alt="Terminal scan of demo-internal: the alternative registry is skipped, zero OSV lookups are made, coverage is incomplete, and the shell reports exit 2.">

<details>
<summary>See a complete scan with vulnerabilities but no known malware</summary>

![Terminal report showing four OSV advisories and their dependency paths for lodash 4.17.20](images/v0.4.0/terminal-report.png)

This run returned `0` because coverage was complete and none of the four advisories was classified as malware. If your CI also rejects vulnerabilities, inspect the JSON findings rather than relying on the exit code alone.

</details>

### What gets checked?

| Input | What the tree represents | Important limit |
|---|---|---|
| Python `requirements.txt` and variants | A wheel-only resolution against public PyPI for DepWatcher's Python and platform, including local `-r` includes and `-c` constraints. | Not an inventory of the installed environment. No source builds. If resolution fails, known active public pins can still be checked. |
| Pipenv `Pipfile.lock` spec 6 | Exact public PyPI pins in default, develop and custom groups, including transitive pins. Markers are evaluated for the scanner environment. | The lockfile records neither roots nor dependency edges. Each group entry is a separate occurrence. Private, local and ambiguous active pins make the scan incomplete. |
| pnpm `pnpm-lock.yaml` format 9.0 | Workspace importers and transitive snapshots, including peer-qualified versions. | Only a matching public npm tarball URL verifies origin. Integrity-only entries, private tarballs, patches and unresolved links make coverage incomplete. |
| Yarn `yarn.lock` Classic v1 and modern metadata 4–8 | Dependencies reachable from the project and workspaces, including aliases and transitive npm packages. | A matching public tarball URL is required. A version, checksum or `npm:` locator alone does not identify the registry. |
| uv `uv.lock` v1 (revisions 0–5) | Workspace roots, locked groups and extras, and transitive public PyPI pins for the scanner environment. | Requires a locked workspace root. Private, direct and ambiguous dependencies make coverage incomplete. |
| Poetry `poetry.lock` formats 2.0 and 2.1 | Public PyPI pins and transitive dependencies for the scanner environment, across locked groups and extras. Format 2.1 preserves per-group occurrences and markers. | Format 2.0 lacks per-group resolution data. Without a sibling `pyproject.toml`, project roots are unknown. Private, direct and ambiguous active dependencies make coverage incomplete. |
| Bundler `Gemfile.lock` (Bundler 1, 2 and 4 text format) | Public RubyGems specs and locked dependency edges across listed platforms. | Git, path, private or ambiguous sources and unsupported entries make coverage incomplete. No Ruby code is evaluated. |
| npm `package-lock.json` v2/v3 | Package occurrences and edges recorded in the lockfile, including nested dependencies and workspaces. | Does not run npm or lifecycle scripts. A bundled package with no independently verifiable public source stays in the tree but is not sent to OSV. |
| NuGet `*.spdx.json` (SPDX 2.3) | Package occurrences by SPDXID. Only document `DESCRIBES` and package `DEPENDS_ON` relationships supply paths. | Requires exported restore metadata and a matching raw archive checksum. Does not scan `.csproj`, restore packages or infer a source from a lockfile or purl. |
| Maven `coursier-report.json` | One occurrence per unique `group:artifact:version`. Paths use `directDependencies`, not the transitive list. | Only unclassified release JARs with matching Maven Central URLs and numeric versions (e.g. `1`, `2.0.0`). |

**Coursier inventory:** Pass `coursier-report.json` directly or scan a directory containing it. Use [Coursier's JSON report format 0.1.0](https://github.com/coursier/coursier/blob/v2.1.27/doc/docs/json-report.md) with `--json-report-add-urls` so each artifact records its effective fetch URL after mirroring. DepWatcher requires the literal HTTPS artifact path under `repo1.maven.org/maven2` or `repo.maven.apache.org/maven2`. A private mirror, absent URL, unsupported version or unresolved direct dependency makes coverage incomplete. The scanner does not read the reported cache files, fetch artifacts, or run Maven or Coursier.

A directory scan skips locations such as `.git`, virtual environments and `node_modules`. A missing compatible public wheel is reported under `coverage.not_found`; that alone does not make coverage incomplete. Unknown active sources, resolver failures and failed OSV requests can.

**Yarn example:** run `depwatcher scan --tree tests/fixtures/yarn/public/yarn.lock` or pass its directory. The two paths to `helper@2.0.0` share one OSV lookup. DepWatcher never runs Yarn, installs dependencies or executes package scripts.

- Classic reads a sibling `package.json` and supports literal workspace paths and whole-segment `*` patterns such as `packages/*`. Local links use an exact workspace version, `*` or `workspace:*`. Without the manifest, verified entries can still be checked, but paths are unknown and coverage is incomplete. A `resolved` HTTPS tarball must match the exact name and version on `registry.npmjs.org` or `registry.yarnpkg.com`.
- Modern reads workspace roots from the lockfile. It needs a matching public npm HTTPS tarball in the locator's `::__archiveUrl=` parameter or a matching direct HTTPS locator. Many ordinary `npm:` entries omit this evidence. Private registries, ambiguous links, patches, portals, file and Git sources are not queried. Unsupported active entries mean exit `2`, not a clean result.

Use `depwatcher scan --tree path/to/pnpm-lock.yaml` or scan its directory. DepWatcher reads the lockfile without invoking pnpm.

Use `depwatcher scan --tree path/to/uv.lock` or pass the workspace directory to inspect locked uv dependencies without installing them.

Use `depwatcher scan --tree path/to/poetry.lock` or pass the project directory. DepWatcher reads a sibling `pyproject.toml` for declared roots, extras and repository settings. It does not run Poetry or a build backend.

Use `depwatcher scan --tree path/to/Gemfile.lock` to inspect Bundler dependency paths.

Scan a Pipenv project with `depwatcher scan path/to/Pipfile.lock` or pass its directory for discovery. DepWatcher reads named indexes from `_meta.sources`. An entry without an index can be checked only when all declared sources identify public PyPI.

**NuGet inventory example:** `depwatcher scan tests/fixtures/nuget/nested/demo.spdx.json --format json`, or pass `tests/fixtures/nuget` for recursive discovery. Each package needs one matching NuGet purl, a canonical [public flat-container artifact URL](https://learn.microsoft.com/en-us/nuget/api/package-base-address-resource#download-package-content-nupkg), and a SHA512 checksum. Use lowercase ASCII IDs (letters and digits separated by single `.`, `_` or `-`) and exact three-component release versions such as `2.0.0`. Ranges, prereleases and versions needing normalization are not supported.

Beside the inventory, export `<inventory-filename>.nuget/<lower-id>/<normalized-version>/` with these two files from the same restore:

- `.nupkg.metadata`: [NuGet 5.9+ metadata](https://learn.microsoft.com/en-us/nuget/concepts/troubleshooting-installed-packages) with `version: 2`, a valid `contentHash`, and `source` exactly `https://api.nuget.org/v3/index.json`.
- `<lower-id>.<normalized-version>.nupkg.sha512`: the base64 SHA512 of the **raw archive**, matching the inventory's hexadecimal SHA512. NuGet's [PackageExtractor](https://github.com/NuGet/NuGet.Client/blob/dev/src/NuGet.Core/NuGet.Packaging/PackageExtractor.cs) records the **unsigned-content** hash in `contentHash`; it can differ for signed packages.

These are corroborating assertions from the export, not independent verification of package bytes. DepWatcher does not consult global caches, fetch packages or follow links in the export. Missing, malformed, private or ambiguous evidence leaves that occurrence unchecked (exit `2`); other validated packages can still produce findings.

**Network and privacy:** The lockfile adapters read local files. Python resolution may download wheels or metadata from PyPI. DepWatcher sends public package ecosystems, names and versions to OSV, not local paths, manifests or the graph. Reports and progress logs **do** contain local paths and package names; review them before sharing.

## macOS menu bar and scheduled scans

Run `depwatcher menubar --background` in a logged-in macOS session to open the **shield with an eye** near the clock and get your terminal prompt back. You can close the terminal. Repeating the command reuses the background menu; select **Quit DepWatcher** from the menu to stop it. This command does not enable scans or install a login item.

For a foreground session (for example, to see diagnostics), use `depwatcher menubar` without the flag.

<img src="images/menubar-summary.png" width="360" alt="DepWatcher menu showing two detections, Review alerts, Scan now and a chart distinguishing clean, incomplete and failed runs.">

This menu uses **demo history**. The `2` in **Review alerts…** counts pending detections across all targets, not runs. A `+` means at least that many. In the chart, `⌃` marks an incomplete run; `×` means the run failed without a result.

On first use, select **Choose project…**, pick a folder or manifest, and save. **Scan now** starts one scan. Recurring scans stay off until enabled in **Settings…** (⌘,). Expand **Advanced** only for filters or dependency trees. Use ⌘Q in the menu to quit.

<details>
<summary>Earlier interface (v0.4.0): settings, history and launch recording</summary>

<img src="images/v0.4.0/menubar-settings.png" width="448" alt="DepWatcher Settings with a project picker, scan interval, recurring scans control and collapsed Advanced options">

<img src="images/v0.4.0/menubar-history.png" width="360" alt="Earlier menu and run history under the Depwatch name">

![Terminal recording: a scan finishes and the v0.4.0 menu bar starts](images/v0.4.0/terminal-menubar.gif)

</details>

The CLI and menu share one schedule per user:

```sh
depwatcher schedule set --every 6h -- scan "$HOME/projects/my-app" --type malware
depwatcher schedule run                  # Run once with the saved settings
depwatcher schedule status                # Show the last result and report location
depwatcher schedule enable                # Start recurring scans
depwatcher schedule disable               # Stop recurring scans; keep settings
```

You can explicitly schedule your home directory, or omit the scan path to use the
current directory. Scheduling a directory that contains your home directory is
not allowed. If an older saved schedule targets such a directory, disable it and
choose your home directory, a project directory or a manifest instead. A refused
run is **incomplete** (exit 2); the last valid report and scan history remain
available. This restriction does not change foreground `depwatcher scan` discovery.

### Expand the scan overview

Choose **Overview…** in the shield menu. The header separates the most recent result and timestamp from outstanding alerts. **Latest across targets** means the result is not specific to the current project. The chart appears after the first recorded run for this target and shows up to 50 runs, oldest first. Scroll for schedule status, affected targets and the newest runs first.

<img src="images/overview/overview-history.png" width="680" alt="Expanded DepWatcher window showing sample-project, a five-run malware chart, an hourly schedule and pending alerts.">

**Refresh** (⌘R) rereads local status without starting a scan. Closing this window does not clear alerts or stop the schedule.

<details>
<summary>Overview before choosing a project</summary>

<img src="images/overview/overview-empty.png" width="680" alt="First-use overview with no project configured and no scheduled runs recorded.">

</details>

### Read the run history

Open **History → Run details · oldest first** for timestamps and counts. In the v0.4.0 capture below, the 11:00 UTC scan found *at least two* malware occurrences; the 12:00 scan failed without producing a result. Neither means zero.

<img src="images/v0.4.0/menubar-run-details.png" width="408" alt="Run details for eight demo scans: 11:00 UTC is incomplete with at least two malware occurrences, 12:00 failed, and 15:00 completed with two.">

The [History submenu](images/v0.4.0/menubar-history-options.png) also opens the latest report and changes the chart range.

The menu chart shows the last 10, 25 or 50 scheduled runs for the selected target, including **Scan now**. Bars count malware occurrences *before* filtering. An incomplete run shows only what was found; a failed run without a report is not a zero. One-off `depwatcher scan` commands can raise alerts but do not enter the chart.

Scheduling uses a per-user LaunchAgent, not cron. Intervals range from `1m` to `365d`. Closing the menu does not stop the schedule. It does not wake a sleeping Mac, overlap scans or queue missed intervals. `latest.json` (last valid report) and `latest.log` (latest attempt) live in `~/Library/Application Support/depwatch/schedule/`. Disable the schedule before uninstalling.

### Malware alerts

Any scan that finds known malware records a local alert, including incomplete scans. Click **Review alerts…** to see affected targets. **Close** keeps the alerts; **Mark reviewed** acknowledges only the alerts you saw. Neither a clean scan nor opening the menu clears them. From the terminal:

```sh
depwatcher alerts          # Review pending detections by target
depwatcher alerts --ack    # Acknowledge the displayed alerts; keep reports and history
```

`--ack` flushes the displayed notices before clearing them. If writing or flushing those notices fails, the command reports an error and leaves them pending. A newer alert for the same target is never cleared by an earlier review.

To see pending alerts when opening a terminal tab, add this to your interactive Bash or Zsh startup file. It reads local alerts without scanning or contacting OSV:

```sh
if [[ $- == *i* ]] && command -v depwatcher >/dev/null; then depwatcher alerts --quiet >&2; fi
```

Alternatively, with Zsh completion initialized, `source <(depwatcher --zsh-plugin)` loads both completion and the alert hook.

## Daily security news

Run `depwatcher news` or choose **Security news…** in the macOS shield menu to read advisories published today in your local time zone. Both use the [GitHub global security advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories) across the ecosystems in its reviewed and malware feeds. The digest groups shared advisory identifiers and reports partial coverage if either feed fails. Use **Refresh** in the window or rerun the command to update. Reading news does not require a project.

An advisory is highlighted if **any one affected package** has **more than 1,000,000 downloads in the last 30 days**, counting all of that package's versions. Exactly 1,000,000 is not enough. Counts are not added across packages, and a shared advisory appears only once. The digest shows the package and its count so you can see why it qualified.

DepWatcher looks up public advisory package names using [npm download counts](https://github.com/npm/registry/blob/main/docs/download-counts.md) and [PyPI Stats](https://pypistats.org/api/). If a registry has no supported 30-day metric or its lookup fails, the count is **downloads unavailable**, not zero. The advisory stays in **Other advisories** unless another affected package qualifies. Lifetime counts are never substituted.

Run `depwatcher news --all` for the other advisories, or use the **Show … other advisories** checkbox in the window. Expanding and collapsing use the digest already loaded; only **Refresh** fetches an update. No highlights does not mean no advisories. These sections affect news only: project scans and malware alerts are never filtered by package popularity.

The CLI and macOS menu show dates and times in the machine’s time zone, including the offset or abbreviation in effect when the event occurred. Saved timestamps and JSON output retain their ISO 8601 format.

The screenshot uses fictional package names, advisories and download counts to demonstrate the cutoff.

<img src="images/daily-news.png" width="680" alt="Example digest with a 1,000,001-download highlight and one other advisory available on demand">
