# Development and releases

## Development

```sh
uv sync --locked
make lint                                        # Ruff checks and formatting, read-only
uv run --locked python -m unittest discover -s tests
uv build --wheel
```

The [acceptance tests](../tests/test_acceptance.py) exercise a mixed Python/npm [fixture](../tests/fixtures/monorepo) with controlled pip and OSV responses. They can test malware findings and network failures without downloading or executing a malicious package.

Allow **Actions created by GitHub** and keep the full-commit-SHA policy enabled. CI pins GitHub's `actions/checkout`, `actions/upload-artifact` and `actions/download-artifact` to verified commits. The [repository-owned actions](../.github/actions) install uv and run the Codecov CLI at pinned versions. Verify the release checksums for each platform when updating these tools.

Branch pushes and pull requests, including forks, run read-only builds and tests. The `build` job stamps one version and produces one wheel, one sdist and `SHA256SUMS`. `Verify (ubuntu-latest)` runs lint, tests and metadata checks, then installs each artifact in a separate environment. `Verify installed wheel (Windows)` verifies the same wheel in a clean environment outside the checkout. The PowerShell check covers drive letters, spaces, accents, CRLF, platform markers, redirected streams, exit codes and persistent alerts with controlled responses. For a local Windows check, use PowerShell 7 in the matching stamped checkout:

```powershell
./scripts/check-windows.ps1 -Dist (Resolve-Path release/dist).Path -Version (uv version --short)
```

### Native coverage gate

**Baseline:** at [`1c403a4`](https://github.com/luisgsilva950/depwatcher/commit/1c403a446bb427ffe2a3279760babf0b9afe81af), a clean Linux run with Python 3.14.10 and coverage.py 7.13.5 ran 245 tests (32 skipped). It covered 2,527/3,259 statements and 1,041/1,164 branch outcomes. The [upstream push](https://github.com/luisgsilva950/depwatcher/actions/runs/47949205788) failed on Windows, so **no three-platform baseline** is available for that SHA. Do not average platform percentages or use the Linux numbers as the combined result.

**Native coverage gate** runs on branches and PRs. **Native coverage audit** calls that same gate for upstream `master`, including manual measurements. Each run combines Linux (Python 3.10), Windows and macOS (3.14) data for its checkout SHA. On a PR this is the test merge commit, not the branch tip. All tracked Python modules under `src/depwatcher` must be present, including unimported modules. Missing datasets, missing arcs, missing statements and mismatched inventories fail the gate. One uncovered exit branch fails even if a badge rounds up to 100%.

The macOS job requires a GUI session and runs AppKit, isolated launchd and Zsh tests without skips. The shell tests check actual plugin behavior, not Python line coverage. Run `make gui-smoke` in a logged-in Mac desktop session for the menu, settings and overview. Run the launchd integration only in a disposable login session with `DEPWATCH_TEST_LAUNCHD=1`.

To inspect local gaps from a clean checkout:

```sh
covdir=$(mktemp -d)
export COVERAGE_FILE="$covdir/.coverage"
uv run --locked coverage run -m unittest discover -s tests
uv run --locked coverage json -o "$covdir/coverage.json"
uv run --locked python scripts/coverage-gaps HEAD "$covdir/coverage.json"
```

For the merge decision, check the event, exact tested SHA and three `measure` jobs. Download `combined-coverage-<full SHA>` from that run and check its `coverage.json` with the final command below.

To reproduce the combination instead, use a clean checkout of that SHA with **no existing `.coverage`**. Download `native-<full SHA>-ubuntu-latest`, `native-<full SHA>-macos-latest` and `native-<full SHA>-windows-latest` from the **same run**. Extract `coverage-data.ubuntu-latest`, `coverage-data.macos-latest` and `coverage-data.windows-latest` directly into `raw/`. Do not substitute a local measurement or mix runs.

```sh
unset COVERAGE_FILE
uv sync --locked
uv run --locked python scripts/combine-native-coverage raw
uv run --locked coverage json -o coverage.json
uv run --locked python scripts/coverage-gaps --require-complete HEAD coverage.json
```

The gate lists every missing line and branch destination (negative destinations mean exits) and returns nonzero on any gap. `uv run --locked python -m unittest discover -s tests -p test_coverage_gaps.py` exercises one missed line, one missed branch and the zero-gap control.

Require the native `report` check in the `master` ruleset along with the CI jobs and **Conventional commit subjects**. Both repository merge preflights require successful PR runs for the current base and head. GitHub ruleset configuration is separate from workflow code. A changed base or head requires fresh evidence. The upstream release job requires the distribution checks, the native gate and a successful upload of its combined XML to [Codecov](https://app.codecov.io/gh/luisgsilva950/depwatcher). A manual audit cannot release.

On pull requests, `report` sends the combined XML to Codecov for the PR head SHA, number and branch. The job summary identifies the tested merge SHA and lists the exact statement and branch counts. A real coverage gap still reaches Codecov and fails the gate. If a native dataset is missing, no partial report is submitted. Public forks upload without a token.

The `python-coverage` artifact is an Ubuntu-only diagnostic, not the PR result. `reviewed-pr-coverage.yml` separately measures a signed, owner-reviewed PR head on a Mac. Neither substitutes for the three-platform report or measures how many malicious packages DepWatcher can detect.

## Versioning and compatibility

Run `depwatcher --version` to print `depwatcher X.Y.Z` for the installed distribution. DepWatcher uses Semantic Versioning for its CLI, scan exit codes, JSON reports and saved settings.

| Change | Before 1.0 | From 1.0 onward | Examples |
| --- | --- | --- | --- |
| Compatible fix | Patch | Patch | Correct help text or restore a documented exit code. |
| Compatible feature | Minor | Minor | Add an optional CLI flag or an optional JSON field. Readers should ignore unknown fields. |
| Breaking change | Minor | Major | Remove a flag, change the meaning of a scan exit code, rename a required JSON field or require users to reconfigure a saved schedule. |

The report's `schema_version` tracks the JSON format independently of the package version. Keep it for compatible additions and increment it when an existing reader must change. For saved settings, an upgrade that automatically migrates the target, interval and filters while preserving their meaning is compatible. Document migration steps for breaking changes in the release notes.

### Releases after merge

Every merge into protected `master`, including documentation changes, starts verification. Only a successful run publishes the tested distributions and `SHA256SUMS` to [GitHub Releases](https://github.com/luisgsilva950/depwatcher/releases). For a security fix, include affected and fixed versions and upgrade steps in the release notes, following the [security policy](../SECURITY.md). Publishing to GitHub does not update Homebrew or PyPI.

The first release was `v0.5.0`. Actions reads Conventional Commits to choose each subsequent version:

| Merged change | Release bump |
| --- | --- |
| `feat:` or `feat(scope):` | Minor |
| `!` before the colon, or a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer | Minor before 1.0, major from 1.0 onward. Takes precedence over the type. |
| `fix:` and other compatible changes, including `docs:` and `ci:` | Patch |

For squash merges, use the conventional PR title as the squash commit title. GitHub can default to the commit title on a single-commit PR, so check the title in the merge dialog. For a merge commit, Actions uses the strongest change in the merged commits and the GitHub merge message. For rebase merges it applies the rebased commits in order and publishes the resulting version for the push.

Normal releases need no version edit. To graduate to 1.0 deliberately, set `[project].version` to `1.0.0` and update `uv.lock` in the PR. An explicit series is a floor for the calculated version. Each tag points to the tested sources with the final version in both files. When stamping is necessary, the tagged commit is a child of the merge and changes only the two version files.

To recover from an interrupted release, use **Re-run failed jobs** on the original `master` push run of **Native coverage audit**. Publication resumes the draft, uploads missing assets and compares previously uploaded files byte for byte. A conflicting tag or differing file fails publication. Fix a published release with a new merge and version.

### Pin a published release for promotion

Use **Run workflow** on protected upstream `master` only. Before approving a promotion, compare the published release with its successful `master` push, including the source link, bot author, tag and asset digests. Both promotion workflows require:

| Input | Value |
|---|---|
| `tag` | The published stable tag, `vX.Y.Z`. |
| `tag_sha` | Full commit ID from `git rev-parse "refs/tags/$tag^{commit}"` after fetching tags. Use the stamped commit, not its parent. |
| `sums_sha256` | SHA-256 **of the `SHA256SUMS` file itself**, without `sha256:`. Compare a local `shasum -a 256 SHA256SUMS` with the release asset digest. |

`scripts/verified-release` checks these pins, the first-parent source, successful native push, version-only stamp, published assets, both package metadata records and tagged lockfile. A conflicting pin or changed distribution stops promotion. Never rebuild, retag or substitute local archives.

### Updating the Homebrew formula

1. Restrict the `homebrew-promotion` environment to protected `master` and require review. Dispatch [Prepare Homebrew promotion](../.github/workflows/homebrew-promotion.yml) with the three pins. The workflow needs read access only.
2. Check every job. The formula uses the published wheel and compatible pinned Python 3.14 wheels from the tagged `uv.lock`. Dependency graph or marker changes require review. Apple silicon runners exercise installation, `brew test`, `brew audit`, and upgrades from 0.5.1 and 0.5.3 with schedules enabled and disabled. They verify history, alerts and a new scheduled scan after keg cleanup, including legacy migration both before and after cleanup. **Do not run `scripts/check-homebrew-upgrade` on a personal Mac.**
3. Download `homebrew-promotion-vX.Y.Z` and review `homebrew.patch` and `INSTRUCTIONS.txt`. On a clean branch from the unchanged `master` used for preparation, run `git apply --check homebrew.patch`, then `git apply homebrew.patch`. If empty, already promoted, or the base changed, stop and reconcile. Open a normal reviewed PR for [`Formula/depwatcher.rb`](../Formula/depwatcher.rb); require the Homebrew install and upgrade jobs. The workflow does not push to the tap.
4. After merge, verify the public tap with the [user upgrade steps](user-guide.md#homebrew-on-apple-silicon). Check the exact installed version, not just the GitHub tag. A formula-only merge also produces a GitHub Release; it does not need another formula promotion.

### Publishing to TestPyPI and PyPI

The distribution and command are both `depwatcher`. `depwatch` belongs to a different project. Before dispatching, confirm ownership on **each** index or coordinate authorized first registration with the owner. A missing project page or a [pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) does not reserve the name.

1. Restrict GitHub environments `testpypi` and `pypi` to protected `master` with required reviewers. On each index configure a GitHub Trusted Publisher for owner `luisgsilva950`, repository `depwatcher`, workflow `pypi.yml` and the matching environment. Do not create a long-lived API token.
2. Run [Promote verified release to PyPI](../.github/workflows/pypi.yml) with the three pins. Only the two upload jobs can request OIDC identity tokens. Each downloads just the public wheel and sdist, checks both against the SHA-256 digests from preparation and requires a 404 for that version on the target index before running `uv publish --trusted-publishing always`. Neither job checks out or builds project code.
3. Approve TestPyPI first. Verify the index digests, rendered description, links and screenshot, then inspect the clean installation check. Only the project wheel comes from TestPyPI; dependencies come from PyPI. Reject the production deployment on any discrepancy.
4. After separate `pypi` approval, require the production digest comparison and clean version-pinned installation, including `pip check`, distribution metadata, `depwatcher --version` and `depwatcher ecosystems`. Confirm the owner account controls the published project. Only then document index-based pip, pipx or uv installs. If an upload succeeded but verification failed, investigate the existing files; do not overwrite or silently skip them.
