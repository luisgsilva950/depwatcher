<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/depwatch-dark.svg">
    <img src="src/depwatcher/depwatch.svg" width="128" height="128" alt="DepWatcher shield with an eye">
  </picture>
</p>

# DepWatcher

[![CI](https://github.com/luisgsilva950/depwatcher/actions/workflows/native-coverage.yml/badge.svg?branch=master&event=push)](https://github.com/luisgsilva950/depwatcher/actions/workflows/native-coverage.yml?query=branch%3Amaster+event%3Apush)
[![Codecov coverage on master](https://codecov.io/gh/luisgsilva950/depwatcher/branch/master/graph/badge.svg)](https://app.codecov.io/gh/luisgsilva950/depwatcher)

DepWatcher checks Python, JavaScript and Ruby dependency manifests against [OSV](https://osv.dev/) for known malware and vulnerabilities. Scan a project from the terminal to see which dependency introduced a finding. On macOS, the menu bar also supports scheduled scans and local malware alerts.

[Installation](docs/user-guide.md#install-and-upgrade) · [Supported inputs](docs/user-guide.md#what-gets-checked) · [Exit codes](#exit-codes-and-ci) · [Security policy](SECURITY.md)

## Quick start

**Apple silicon macOS — install the Homebrew release.** Review the [formula](Formula/depwatcher.rb) before trusting it. This authorizes that formula, not every command in the tap.

```sh
brew tap luisgsilva950/depwatcher https://github.com/luisgsilva950/depwatcher.git
brew trust --formula luisgsilva950/depwatcher/depwatcher
brew install luisgsilva950/depwatcher/depwatcher
depwatcher --version
depwatcher scan --tree .
```

**Linux or macOS — try `master` without installing a global command.** With Python 3.10+ and [uv](https://docs.astral.sh/uv/), scan the included npm lockfile; no `npm install` is needed:

```sh
git clone https://github.com/luisgsilva950/depwatcher.git
cd depwatcher
uv run --locked depwatcher scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

Replace the fixture path with a project directory or one file. For example, `uv run --locked depwatcher scan --tree tests/fixtures/yarn/public/yarn.lock` shows two paths to the same transitive npm package without running Yarn. To install from this checkout, use `uv tool install .` or `pipx install .`.

See the [Windows PowerShell quick start](docs/user-guide.md#windows-powershell) or [Homebrew upgrades and schedule migration](docs/user-guide.md#homebrew-on-apple-silicon).

## Support and limits

The source scanner reads Python requirements, Pipenv, Poetry and uv; npm, pnpm and Yarn; Ruby Bundler; NuGet SPDX 2.3 inventories with restore metadata; and Coursier reports for Maven Central. Yarn Classic v1 and modern lockfiles (metadata 4–8) require evidence of a public tarball. An `npm:` locator alone is not enough. See [inputs and limitations](docs/user-guide.md#what-gets-checked).

Homebrew installs a **released wheel**, not the tip of `master`. Check `depwatcher --version` and `depwatcher ecosystems` against the [release notes](https://github.com/luisgsilva950/depwatcher/releases). The [platform table](docs/user-guide.md#platforms) distinguishes native checks from release support. [PyPI distribution](https://github.com/luisgsilva950/depwatcher/issues/6) is not yet verified.

**No known malware is not a safety verdict.** DepWatcher checks advisories, not package contents. It sends public package coordinates to OSV, not manifests or local paths. Check coverage before interpreting a zero count.

## Exit codes and CI

| Exit | Scan result |
|---:|---|
| `0` | Complete; no known malware. Other vulnerabilities may still be present. |
| `1` | Complete; known malware found. |
| `2` | Incomplete, even if malware was found. Review findings, skipped inputs and errors. |

In the terminal, follow **Next:** in the final report. In CI, use `depwatcher scan --format json > report.json`: the report goes to stdout, progress to stderr. Hiding findings does not suppress malware alerts or lower the exit code. See [report fields and examples](docs/user-guide.md#exit-codes-and-ci).

Found a security problem in DepWatcher itself? Read [SECURITY.md](SECURITY.md) before sharing anything. For a dependency finding, follow the OSV link in the report instead.

## macOS menu and security news

Start the menu with `depwatcher menubar --background`. Click the shield-and-eye icon, select **Choose project…**, save, then choose **Scan now**. Recurring scans stay off until enabled in **Settings…**.

**Scan summary.** This demo project has two malware findings. Use **Review alerts…** to see affected targets, or **History → Open latest report** to inspect individual findings. Opening the menu never clears an alert.

<img src="docs/images/menubar-summary.png" width="360" alt="DepWatcher menu: two malware occurrences, pending alerts and a five-run chart with clean, incomplete and failed runs">

**Scan overview.** Choose **Overview…** to see the latest result, pending alerts and run history. In this separate example, a clean run did not clear three earlier detections. The failed scan has *no result*; the incomplete scan found *at least one* occurrence. See the [menu guide](docs/user-guide.md#expand-the-scan-overview).

<img src="docs/images/overview/overview-history.png" width="680" alt="Scan overview for sample-project: a complete last run, three detections pending review and five scheduled runs">

**Daily security news.** Choose **Security news…** or run `depwatcher news` for today's advisories affecting a package with **more than 1 million downloads in the last 30 days**. Advisories below the cutoff or without download data are still available in the window or with `depwatcher news --all`. This [news filter](docs/user-guide.md#daily-security-news) never suppresses project malware alerts.

<img src="docs/images/daily-news.png" width="680" alt="Example digest: a package with 1,000,001 downloads in 30 days is highlighted; one other advisory can be expanded">

## For maintainers

See [development and releases](docs/releasing.md) for local checks, desktop verification, versioning and Homebrew promotion.

<details>
<summary>Historical test coverage visualizations</summary>

| Sunburst · package to module | Grid · module footprint | Icicle · hierarchy by depth |
|:---:|:---:|:---:|
| [![Sunburst of core and adapter module coverage](docs/images/coverage/sunburst.svg)](docs/images/coverage/sunburst.svg) | [![Treemap of Python modules sized by measured code](docs/images/coverage/grid.svg)](docs/images/coverage/grid.svg) | [![Icicle of the package, code groups and modules](docs/images/coverage/icicle.svg)](docs/images/coverage/icicle.svg) |

These charts show a macOS test run at [`78abef8`](https://github.com/luisgsilva950/depwatcher/commit/78abef839285887ae24baeaefc9cae49ac4a3696), not live results. See [Codecov](https://app.codecov.io/gh/luisgsilva950/depwatcher) for CI coverage of DepWatcher's own code. Neither measures how many malicious packages the scanner can detect.

</details>

For a new implementation, delegate to `depwatcher-ship` in OMP. To explicitly request delivery from a trusted checkout: `omp --agent-name depwatcher-ship --append-system-prompt .agents/roles/depwatcher-ship.md 'Ship: <requested change>'`. This is separate from the OSV discovery mission.

### OSV malware mission loop

Use the [mission guide](docs/mission.md) to investigate a supported package version against an OSV malware advisory. This is a maintainer workflow, not part of a scan or CI.

| Command | Purpose |
|---|---|
| `scripts/mission-loop --audit-only` | Read-only explorer; no live OSV lookups or GitHub writes. |
| `scripts/mission-loop --check` | Run fixture checks without a model or live OSV queries. |
| `scripts/mission-loop --deliver` | Explicitly enable GitHub delivery. Use only when authorized to write to the repository. |

## License

The [MIT License](LICENSE) covers the DepWatcher code, icons, screenshots and demo GIF.
