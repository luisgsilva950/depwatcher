# DepWatcher security policy

## Reporting a vulnerability in DepWatcher

**No private reporting channel has been verified yet.** Keep your report private. Do not post details in a public issue, pull request or discussion.

You can [request a contact](https://github.com/luisgsilva950/depwatcher/issues/new) with just this question: “How can I contact the maintainers privately?” Do not include the affected component, reproduction steps, files or links. Wait for the maintainers to confirm a private channel before sharing details.

This policy covers vulnerabilities in DepWatcher itself, such as DepWatcher exposing private data. If a scan flags a dependency, follow the linked OSV advisory and the affected project's security guidance instead.

To prepare a report, record:

- The output of `depwatcher --version` and your operating system and version.
- What happened, who could be affected and the potential impact.
- The fewest steps needed to reproduce the problem using synthetic data.

Remove credentials, private paths and private package names. Do not include raw logs, scan reports or project manifests.

## Security updates

Look for fixes in new releases from `master`. There is no guaranteed support window or maintained backport series. Security fixes are announced in the GitHub release notes with the affected versions, fixed version and upgrade instructions.

Compare `depwatcher --version` with the affected and fixed versions listed in the [release notes](https://github.com/luisgsilva950/depwatcher/releases). If your version is affected, [upgrade](docs/user-guide.md#install-and-upgrade) to the latest published release that includes the fix. Run `depwatcher --version` again to confirm the installed version. If the notes do not identify a fixed version, do not assume the latest release resolves the issue.
