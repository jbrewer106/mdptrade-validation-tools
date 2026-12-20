# MDPtrade Validation Tools

Public, reusable tooling and documentation for integrity checks and approval-gated submission verification.

This repository is separate from private MDPtrade code, credentials, server configurations, and submission artifacts. No live publication or trading operations are authorized by this repository.

## Verify a submission offline

Use Bash 4+, GNU coreutils, awk and Git on Linux. Run [verify-submission.sh](verify-submission.sh) from the project root.

```bash
bash verify-submission.sh /path/to/submission
# For an incremental bundle, supply a trusted local repository containing its base commits.
bash verify-submission.sh /path/to/submission /path/to/base-repository
```

The directory must contain nonempty regular files named `change.patch`, `submission.bundle` and `SHA256SUMS`. Obtain the manifest from a trusted source. It must contain exactly one SHA-256 digest per artifact, two spaces and the bare filename. Keep the original expected hashes.

The script checks copies in a temporary directory, verifies prerequisites, unpacks the bundle into an isolated bare repository and checks object reachability. Allow space for a full clone when using a base. Keep logs private because Git may print reference names and commit IDs.

Exit 0 with `VERIFICATION=PASS MODE=DRY_RUN PUSH=DISABLED` means the local checks passed. Any nonzero exit stops the workflow. The patch is checked by digest only. This does not establish authorship, patch equivalence or publication permission. No publisher runs and no remote is contacted.

## Scan for hardcoded secrets

Use [secret-scan.py](secret-scan.py) for reproducible, fail-closed secret scanning with Gitleaks 8.30.1. Python 3.11+, Git 2.29+, curl (only for first-time public download), and Linux x86_64 are required. The wrapper checks the pinned release manifest, archive and executable hashes before running; it does not vendor the binary or transmit scanned content.

```bash
# Explicit local directory scan
python3 secret-scan.py --mode directory --directory ./examples

# Complete local Git history (use a complete, authorized clone)
python3 secret-scan.py --mode history --repo .

# Synthetic standard input, without a real credential
printf 'Example input\n' | python3 secret-scan.py --mode stdin
```

An exit of **0** means no reported findings; **1** means findings; **2** means a prerequisite, argument or execution error. Neither a clean scan nor this repository authorizes a merge or deployment. Reports are private and temporary, and raw finding details are not printed.

See the [step-by-step HOWTO and command reference](docs/secret-scan.md) for commit-range replay, caching, custom configurations, tests, CI and pre-commit examples, and incident handling. See [third-party notices](THIRD_PARTY_NOTICES.md) and [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

## Support development

If these tools are useful, optional Bitcoin (BTC mainnet) donations are welcome:

`3LX6etiCmePrHz3aS69gG1eouLhn7mQPUv`

**Important:** This is a historical receiving address supplied by the repository owner. Its current wallet ownership and deposit availability have **not** been independently reverified. Confirm the address in the receiving wallet before relying on it for donations. Bitcoin transfers are generally irreversible. Donations are voluntary and not required to use the software.

## Security

See [SECURITY.md](SECURITY.md). Do not post secrets, private server information, or proprietary submission artifacts in public issues.
