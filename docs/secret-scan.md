# HOWTO: reproducible secret scanning

## 1. Obtain the wrapper and prerequisites

Use a Linux x86_64 machine with Python 3.11+, Git 2.29+ (SHA-256 support required for SHA-256 repositories), and curl for the initial
official public release download. Obtain the tool from its reviewed repository:

```bash
git clone https://github.com/jbrewer106/mdptrade-validation-tools.git
cd mdptrade-validation-tools
python3 secret-scan.py --help
```

For an automation job, pin the wrapper itself to a reviewed full commit SHA.
The wrapper pins the official Gitleaks 8.30.1 release and verifies the release
checksum manifest, archive and extracted executable against fixed SHA-256
digests. It downloads only public scanner artifacts over HTTPS and performs no
private content upload. The scanner is extracted into a private temporary
directory for each run; no administrator privileges or system installation.

Optional offline reuse: supply `--archive /path/to/verified/archive.tar.gz` or
`--binary /path/to/verified/gitleaks` (not both). Each input is copied into the
private run directory and verified before execution. To obtain a reusable
archive explicitly:

```bash
umask 077
mkdir -p "$HOME/.secret-scan-cache"
chmod 700 "$HOME/.secret-scan-cache"
archive="$HOME/.secret-scan-cache/gitleaks_8.30.1_linux_x64.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  -o "$archive"
printf '%s  %s\n' 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb "$archive" | sha256sum -c -
```

Do not reuse the archive if verification fails. The wrapper checks it again.

## 2. Choose a scan

Run from the wrapper checkout. Replace placeholders with paths to authorized
targets. Never scan unrelated directories or live credential stores.

### Directory (including untracked files)

```bash
python3 secret-scan.py --mode directory --directory ./examples
```

Directory mode does not enable symlink traversal. Only explicitly selected local
directory contents are scanned; keep the scratch directory outside the target.

### Standard input

```bash
printf 'Synthetic example data\n' | python3 secret-scan.py --mode stdin
```

For authorized local input use redirection rather than passing content as CLI
arguments. Never paste a real token into a shell command or a public issue.

### Full Git history

Use a complete, authorized local clone. No network fetch is performed by the
scanner; obtain all intended refs through your normal authorized Git process.

```bash
python3 secret-scan.py --mode history --repo /path/to/complete/clone --timeout-seconds 1800
```

The private mirror checks refs, HEAD and object connectivity, scans locally
reachable refs/HEAD and merge diffs, and refuses shallow and partial clones.
Remote-only refs, dangling objects and data absent from the clone cannot be
scanned. It is not a guarantee that every credential format or binary content
will be recognized.

### Commit range and isolated staged diff replay

```bash
repo=/path/to/complete/clone
base="$(git -C "$repo" rev-parse HEAD^)"
head="$(git -C "$repo" rev-parse HEAD)"
python3 secret-scan.py --mode history --repo "$repo" --base "$base" --head "$head"
python3 secret-scan.py --mode replay --repo "$repo" --base "$base" --head "$head"
```

Both IDs must be full lowercase commit IDs matching the repository object format (40 characters for SHA-1, 64 for SHA-256), with base an ancestor of head. History
mode reviews individual commits; replay builds a private index containing the
head tree against the named base, without checkout or execution of target
files. Replay detects combined staged changes; it is not a replacement for
history scanning of secrets added then deleted. Neither mode modifies the
source repository.

## 3. Configuration and CLI reference

Default policy is upstream bundled rules. To use an approved custom TOML file,
review the configuration and obtain its expected SHA-256 through a trusted
channel; then supply both:

```bash
python3 secret-scan.py --mode directory --directory ./examples \
  --config /path/to/reviewed.toml --config-sha256 EXPECTED_64_HEX_SHA256
```

The wrapper rejects external config includes, disables inline allow comments
and uses an empty external ignore file. The reviewed TOML can itself contain
allowlists: limit them to confirmed false positives and review changes.
Do not hide real credentials or silently skip baselines. Baseline management
is not implemented.

| Option | Meaning |
|---|---|
| `--mode` | Required: replay, history, directory or stdin |
| `--repo` | Local complete clone for replay/history |
| `--base`, `--head` | Full commit range (required for replay, optional for history) |
| `--directory` | Explicit local target for directory mode |
| `--config`, `--config-sha256` | Reviewed custom TOML and pinned SHA-256; supply together |
| `--binary`, `--archive` | Optional mutually exclusive verified upstream scanner cache |
| `--scratch-root` | Owner-only directory outside the target; default ~/.secret-scan-tmp |
| `--timeout-seconds` | Per scan/mirror timeout, 1–3600 seconds; default 120 |

## 4. Interpret results and remediate safely

- Exit **0**, `RESULT=PASS`: no reported finding for the selected scan.
- Exit **1**, `RESULT=FINDINGS`: confirmed scanner findings. Block promotion,
  inspect privately with authorized tooling and revoke/rotate any confirmed
  exposed secret at its issuer before considering history cleanup.
- Exit **2**, `RESULT=ERROR` (or argument error): scan or prerequisite failed;
  resolve the cause and retry. Never convert an error to a pass.

The wrapper outputs status, counts, provenance hashes and operation exits.
It discards temporary redacted JSON and does not print raw findings. For
remediation details use an authorized private incident-response scan; do not
attach raw reports or credentials to public GitHub issues. Actual credential
rotation, history rewrite and force-push require separate authorized procedures.

## 5. Regression tests and upgrade procedure

Tests use only synthetic inputs. To exercise all scanner-dependent cases,
extract the official, verified archive from step 1 in a private directory
and run:

```bash
bin_dir="$(mktemp -d)"
tar -xzf "$archive" -C "$bin_dir" gitleaks
chmod 700 "$bin_dir/gitleaks"
GITLEAKS_TEST_BIN="$bin_dir/gitleaks" GITLEAKS_TEST_ARCHIVE="$archive" \
  python3 -m unittest discover -s tests -v
rm -f -- "$bin_dir/gitleaks"
rmdir -- "$bin_dir"
```

Without the optional verified binary/archive, relevant tests skip. A skipped
security check is not evidence of a passing gate. To upgrade, obtain the official
release/manifest, independently verify the new digest, update the pinned
version and all three digests together, test clean and synthetic-finding paths,
and review before publishing. Do not auto-upgrade blindly.

## 6. GitHub Actions and optional pre-commit integration

The repository workflow [Gitleaks CI](../.github/workflows/gitleaks-ci.yml)
runs on pull requests targeting main and pushes to main. It checks out the
advertised event branch with full history and no persisted credentials,
initializes Git using SHA-256 object format, and verifies its exact expected
head SHA, verifies the
pinned SHA-256 release manifest, archive and extracted scanner, runs all
synthetic tests (skips fail the gate), and scans the exact committed tree
difference from the PR merge base (or the prior main SHA for pushes). Missing
objects, stale branch heads and non-ancestral pushes fail closed. The PR job
checks the exact branch head, not a synthetic merge commit; this is not a
full-history audit or a substitute for merge-conflict verification.
It does not upload raw findings, use deployment secrets or merge branches.

For a rerun, use the Actions tab, select the workflow run and rerun failed
jobs after correcting the cause. Inspect the run's commit, three digest
checks, regression count and final scan result. A successful run for an old
commit is not acceptance of a new commit. Require the reviewed
`verified-gitleaks` check in main branch protection if desired; this PR does
not change branch protection. Downstream repositories should use a trusted,
reviewed pinned copy of the workflow/scanner, not PR-editable security policy.
Never use pull_request_target to execute untrusted PR code or grant it
production credentials. Historical scans are separate explicit audits; do
not automatically baseline or ignore findings.

For local pre-commit use the pinned upstream scanner directly against actual
staged files (the wrapper's replay mode compares named committed trees). After
manual binary verification, a hook can run:

```bash
#!/usr/bin/env bash
set -euo pipefail
umask 077
log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT
gitleaks git --staged --redact=100 --no-banner >"$log" 2>&1 || {
  echo "Secret scan did not pass; check using authorized private tooling."
  exit 1
}
```

Replace `gitleaks` with a verified absolute pinned executable. Validate the
hook in an isolated checkout first. It does not replace a mandatory central CI
gate, and a local hook may be bypassed. This example is not installed by the tool.

## 7. Contributing and reporting security issues

Keep changes focused; use synthetic fixtures, review dependencies, and avoid
publishing private target data. Run tests, document failures and submit a
reviewable PR. Use the [security policy](../SECURITY.md) to report exposures
privately. See [LICENSE](../LICENSE), [third-party notices](../THIRD_PARTY_NOTICES.md)
and [upstream Gitleaks documentation](https://github.com/gitleaks/gitleaks).
