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

## License

MIT — see [LICENSE](LICENSE).

## Support development

If these tools are useful, optional Bitcoin (BTC mainnet) donations are welcome:

`3LX6etiCmePrHz3aS69gG1eouLhn7mQPUv`

**Important:** This is a historical receiving address supplied by the repository owner. Its current wallet ownership and deposit availability have **not** been independently reverified. Confirm the address in the receiving wallet before relying on it for donations. Bitcoin transfers are generally irreversible. Donations are voluntary and not required to use the software.

## Security

See [SECURITY.md](SECURITY.md). Do not post secrets, private server information, or proprietary submission artifacts in public issues.
