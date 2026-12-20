#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible, read-only secret scans with a verified upstream Gitleaks binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib

VERSION = "8.30.1"
ASSET = "gitleaks_8.30.1_linux_x64.tar.gz"
ARCHIVE_SHA = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
MANIFEST_SHA = "061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae"
BINARY_SHA = "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"
RELEASE = "https://github.com/gitleaks/gitleaks/releases/download/v" + VERSION
MAX_ASSET = 100 * 1024 * 1024
MAX_CONFIG = 1024 * 1024


class ScanError(Exception):
    pass


def sha256(path):
    with path.open("rb") as inp:
        return hashlib.file_digest(inp, "sha256").hexdigest()


def verify(path, expected, label):
    if sha256(path) != expected:
        raise ScanError(label + " SHA-256 mismatch")
    print("VERIFIED", label, expected, flush=True)


def run(argv, env, label, *, cwd=None, timeout=60, allowed=(0,), read_stdin=False):
    try:
        result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True,
                                stdin=None if read_stdin else subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError(label + " unavailable or timed out") from exc
    print(f"{label}_EXIT={result.returncode}", flush=True)
    if result.returncode not in allowed:
        raise ScanError(label + " failed; raw output withheld")
    return result


def git(repo, env, *argv, label="GIT", timeout=60, allowed=(0,)):
    return run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *argv],
               env, label, timeout=timeout, allowed=allowed)


def verified_copy(source, dest, expected, limit, label):
    # Open non-symlink regular files, then verify the private copy before use.
    fd = os.open(source.expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as inp, dest.open("xb") as out:
        info = os.fstat(inp.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ScanError(label + " is not a permitted regular file")
        data = inp.read(limit + 1)
        if len(data) != info.st_size or len(data) > limit:
            raise ScanError(label + " size changed")
        out.write(data)
    verify(dest, expected, label)


def install(work, args, env):
    binary = work / "gitleaks"
    if args.binary:
        verified_copy(args.binary, binary, BINARY_SHA, MAX_ASSET, "BINARY")
    else:
        archive = work / ASSET
        if args.archive:
            verified_copy(args.archive, archive, ARCHIVE_SHA, MAX_ASSET, "ARCHIVE")
        else:
            manifest = work / "checksums.txt"
            def download(file, output):
                run(["curl", "-q", "--fail", "--silent", "--show-error", "--location",
                     "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
                     "--max-filesize", str(MAX_ASSET), "--output", str(output),
                     RELEASE + "/" + file], env, "DOWNLOAD", timeout=65)
            download("gitleaks_8.30.1_checksums.txt", manifest)
            verify(manifest, MANIFEST_SHA, "MANIFEST")
            matches = [parts[0] for line in manifest.read_text().splitlines()
                       if len(parts := line.split()) == 2 and parts[1] == ASSET]
            if matches != [ARCHIVE_SHA]:
                raise ScanError("manifest asset digest mismatch")
            download(ASSET, archive)
            verify(archive, ARCHIVE_SHA, "ARCHIVE")
        with tarfile.open(archive, "r:gz") as tar:
            member = tar.getmember("gitleaks")
            if not member.isfile() or not 0 < member.size <= MAX_ASSET:
                raise ScanError("unexpected archive member")
            with tar.extractfile(member) as inp, binary.open("xb") as out:
                data = inp.read(MAX_ASSET + 1)
                if len(data) != member.size:
                    raise ScanError("extracted size mismatch")
                out.write(data)
        verify(binary, BINARY_SHA, "BINARY")
    binary.chmod(0o700)
    if run([str(binary), "version"], env, "VERSION").stdout.decode().strip() != VERSION:
        raise ScanError("scanner version mismatch")
    print("SCANNER_VERSION=" + VERSION, flush=True)
    return binary


def config_file(work, args):
    config = work / "scan.toml"
    if args.config:
        verified_copy(args.config, config, args.config_sha256, MAX_CONFIG, "CONFIG")
        # Disallow indirect config files: only the explicitly hashed file plus
        # bundled rules may define the policy.
        cfg = tomllib.loads(config.read_text())
        if cfg.get("extend", {}).get("path"):
            raise ScanError("external config extension is not allowed")
    else:
        config.write_text("[extend]\nuseDefault = true\n")
        print("CONFIG=bundled-defaults", flush=True)
    return config


def object_format(repo, env):
    fmt = git(repo, env, "rev-parse", "--show-object-format",
              label="OBJECT_FORMAT").stdout.decode().strip()
    if fmt not in ("sha1", "sha256"):
        raise ScanError("unsupported Git object format")
    return fmt


def commit_id(repo, env, ref):
    width = 40 if object_format(repo, env) == "sha1" else 64
    if not ref or not re.fullmatch(r"[0-9a-f]{%d}" % width, ref):
        raise ScanError("use a full lowercase commit ID matching repository object format")
    got = git(repo, env, "rev-parse", "--verify", ref + "^{commit}",
              label="VERIFY_COMMIT").stdout.decode().strip()
    if got != ref:
        raise ScanError("commit identity mismatch")
    return got


def check_range(repo, env, base, head):
    commit_id(repo, env, base)
    commit_id(repo, env, head)
    if base == head:
        raise ScanError("empty commit range")
    git(repo, env, "merge-base", "--is-ancestor", base, head, label="ANCESTRY")


def private_mirror(repo, work, env, timeout):
    if git(repo, env, "rev-parse", "--is-shallow-repository", label="SHALLOW").stdout.strip() != b"false":
        raise ScanError("shallow repository; complete local clone required")
    partial = git(repo, env, "config", "--local", "--get-regexp",
                  r"^(extensions\.partialclone|remote\..*\.promisor)$",
                  label="PARTIAL", allowed=(0, 1))
    if partial.returncode == 0:
        raise ScanError("partial/promisor repository; complete local clone required")
    refs = ("for-each-ref", "--format=%(objectname) %(refname)")
    before = git(repo, env, *refs, label="REFS_BEFORE").stdout
    head = git(repo, env, "rev-parse", "--verify", "HEAD^{commit}",
               label="HEAD_BEFORE").stdout.decode().strip()
    if not before.strip():
        raise ScanError("repository has no named refs")
    mirror = work / "mirror.git"
    git(work, env, "clone", "--quiet", "--mirror", "--no-local", "--no-hardlinks",
        "--", str(repo), str(mirror), label="LOCAL_MIRROR", timeout=timeout)
    if (before != git(repo, env, *refs, label="REFS_AFTER").stdout
        or before != git(mirror, env, *refs, label="MIRROR_REFS").stdout
        or head != git(repo, env, "rev-parse", "--verify", "HEAD^{commit}",
                       label="HEAD_AFTER").stdout.decode().strip()):
        raise ScanError("source refs changed or mirrored refs differ")
    commit_id(mirror, env, head)
    git(mirror, env, "update-ref", "refs/secret-scan/head-" + head,
        head, "0" * len(head), label="INCLUDE_HEAD")
    git(mirror, env, "fsck", "--connectivity-only", "--no-dangling",
        label="CONNECTIVITY", timeout=timeout)
    print("REF_SET_SHA256=" + hashlib.sha256(before).hexdigest())
    return mirror


def build_replay(mirror, work, env, args):
    check_range(mirror, env, args.base, args.head)
    index = work / "replay"
    index.mkdir(mode=0o700)
    git(index, env, "init", "-q", "--object-format=" + object_format(mirror, env),
        label="INDEX_INIT")
    # Copy commit objects only from our private local mirror. Nothing is checked
    # out, so project hooks, symlinks and files are not executed or materialized.
    git(index, env, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
        str(mirror), args.base, args.head, label="LOCAL_OBJECT_COPY",
        timeout=args.timeout_seconds)
    git(index, env, "symbolic-ref", "HEAD", "refs/heads/replay-base", label="SET_BRANCH")
    git(index, env, "update-ref", "refs/heads/replay-base", args.base, label="SET_BASE")
    git(index, env, "read-tree", args.head, label="SET_INDEX")
    changed = git(index, env, "diff", "--cached", "--name-only", "-z", label="STAGED_SCOPE").stdout
    if not changed:
        raise ScanError("no staged tree changes")
    print("STAGED_PATH_COUNT=" + str(len(changed.rstrip(b"\0").split(b"\0"))))
    return index


def scan(binary, work, config, flags, env, args, cwd):
    report = work / "redacted-report.json"
    ignore = work / "empty.gitleaksignore"
    ignore.write_text("")
    result = run([str(binary), *flags, "--config", str(config), "--redact=100",
                  "--no-banner", "--no-color", "--gitleaks-ignore-path", str(ignore),
                  "--ignore-gitleaks-allow", "--report-path", str(report),
                  "--report-format", "json", "--exit-code", "1"], env, "GITLEAKS",
                 timeout=args.timeout_seconds, allowed=(0, 1), cwd=cwd,
                 read_stdin=args.mode == "stdin")
    count = None
    if report.is_file():
        data = json.loads(report.read_text())
        if not isinstance(data, list):
            raise ScanError("unexpected report schema")
        count = len(data)
    print("FINDING_COUNT=" + (str(count) if count is not None else "unavailable"))
    # Distinguish known findings from scanner error; never print raw output.
    if result.returncode == 1 and count is not None and count > 0:
        print("RESULT=FINDINGS")
        return 1
    if result.returncode != 0 or count not in (None, 0):
        raise ScanError("scanner failed or returned inconsistent results")
    if count != 0 and b"no leaks found" not in (result.stdout + result.stderr).lower():
        raise ScanError("no explicit clean scan evidence")
    print("RESULT=PASS")
    return 0


def execute(args):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ScanError("pinned scanner supports Linux x86_64")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITLEAKS_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0",
               GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="file")
    target = (args.repo or args.directory).expanduser() if (args.repo or args.directory) else None
    if target is not None:
        if target.is_symlink() or not target.is_dir():
            raise ScanError("target must be a real directory")
        target = target.resolve(strict=True)
    root = args.scratch_root.expanduser()
    resolved_root = root.resolve(strict=False)
    if target and (resolved_root == target or target in resolved_root.parents):
        raise ScanError("scratch root must be outside target")
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ScanError("scratch root must be a real owner-only directory")
    with tempfile.TemporaryDirectory(prefix="secret-scan-", dir=root.resolve()) as name:
        work = Path(name)
        env["TMPDIR"] = name
        config = config_file(work, args)
        binary = install(work, args, env)
        if args.mode in ("history", "replay"):
            mirror = private_mirror(target, work, env, args.timeout_seconds)
            if args.base:
                check_range(mirror, env, args.base, args.head)
            if args.mode == "replay":
                index = build_replay(mirror, work, env, args)
                return scan(binary, work, config, ["git", "--staged", "."], env, args, index)
            opts = "--full-history --diff-merges=separate "
            opts += args.base + ".." + args.head if args.base else "--all"
            return scan(binary, work, config, ["git", "--log-opts=" + opts, "."],
                        env, args, mirror)
        if args.mode == "directory":
            return scan(binary, work, config, ["dir", str(target)], env, args, work)
        return scan(binary, work, config, ["stdin"], env, args, work)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("replay", "history", "directory", "stdin"), required=True)
    p.add_argument("--repo", type=Path)
    p.add_argument("--directory", type=Path)
    p.add_argument("--base")
    p.add_argument("--head")
    p.add_argument("--config", type=Path)
    p.add_argument("--config-sha256")
    p.add_argument("--timeout-seconds", type=int, default=120)
    p.add_argument("--scratch-root", type=Path, default=Path.home() / ".secret-scan-tmp")
    cached = p.add_mutually_exclusive_group()
    cached.add_argument("--binary", type=Path)
    cached.add_argument("--archive", type=Path)
    args = p.parse_args()
    if (args.mode in ("history", "replay")) != bool(args.repo):
        p.error("--repo is required only for history/replay")
    if (args.mode == "directory") != bool(args.directory):
        p.error("--directory is required only for directory mode")
    if bool(args.base) != bool(args.head) or (args.mode == "replay" and not args.base):
        p.error("replay requires both --base and --head; supply both or neither for history")
    if args.base and args.mode not in ("history", "replay"):
        p.error("commit range only applies to history/replay")
    if bool(args.config) != bool(args.config_sha256) or (
        args.config_sha256 and not re.fullmatch(r"[0-9a-f]{64}", args.config_sha256)):
        p.error("custom config requires a reviewed full lowercase SHA-256")
    if not 1 <= args.timeout_seconds <= 3600:
        p.error("timeout must be 1 to 3600 seconds")
    os.umask(0o077)
    try:
        return execute(args)
    except (ScanError, OSError, ValueError, KeyError, TypeError, AttributeError,
            tarfile.TarError) as exc:
        print("RESULT=ERROR: " + (str(exc) if isinstance(exc, ScanError)
                                  else type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
