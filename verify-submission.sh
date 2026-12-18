#!/usr/bin/env bash
# MIT License. Offline submission dry-run.
set -euo pipefail
umask 077
if (( $# < 1 || $# > 2 )) || [[ $1 == -* || ${2-} == -* ]]; then
  echo 'Usage: bash verify-submission.sh SUBMISSION_DIR [LOCAL_BASE_REPO]' >&2
  exit 2
fi
trap 'rc=$?; if ((rc)); then echo "VERIFICATION=FAIL EXIT=$rc" >&2; fi' EXIT
for key in ${!GIT_@}; do unset "$key"; done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
export GIT_NO_LAZY_FETCH=1 GIT_TERMINAL_PROMPT=0
dir=$(realpath -e -- "$1")
tmp=$(mktemp -d /tmp/verify-submission.XXXXXXXX)
trap 'rc=$?; rm -rf -- "$tmp"; if ((rc)); then echo "VERIFICATION=FAIL EXIT=$rc" >&2; fi' EXIT
for file in SHA256SUMS change.patch submission.bundle; do
  src="$dir/$file"
  if [[ ! -f $src || -L $src || ! -s $src ]]; then
    echo "Missing, empty or unsafe input: $file" >&2
    exit 1
  fi
  cp -- "$src" "$tmp/$file"
done
(
  cd "$tmp"
  LC_ALL=C awk '
    !/^[0-9a-fA-F]+  (change[.]patch|submission[.]bundle)$/ || length($1)!=64 || seen[$2]++ {bad=1}
    END {exit (bad || NR!=2)}
  ' SHA256SUMS || { echo 'Invalid two-file manifest' >&2; exit 1; }
  sha256sum --strict -c SHA256SUMS
)
repo="$tmp/check.git"
if (( $# == 2 )); then
  base=$(realpath -e -- "$2")
  git clone -q --bare --no-local --template= "$base" "$repo"
else
  git init -q --bare --template= "$repo"
fi
bundle="$tmp/submission.bundle"
git -C "$repo" bundle verify "$bundle"
git -C "$repo" bundle list-heads "$bundle" > "$tmp/heads"
if [[ ! -s $tmp/heads ]]; then echo 'No bundle heads' >&2; exit 1; fi
git -C "$repo" -c fetch.fsckObjects=true bundle unbundle "$bundle" >/dev/null
cut -d ' ' -f1 "$tmp/heads" > "$tmp/ids"
git -C "$repo" rev-list --objects --stdin --missing=error < "$tmp/ids" >/dev/null
echo 'VERIFICATION=PASS MODE=DRY_RUN PUSH=DISABLED'
