"""Check a local release folder for accidental exposure of configuration secrets."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import stat
import sys


MAX_BYTES = 8 * 1024 * 1024
ARCHIVES = (".zip", ".tar", ".tgz", ".gz", ".xz", ".bz2", ".7z", ".whl", ".jar", ".asar")
TEMPLATES = (".example", ".sample", ".template", ".dist")

# Only count matches. Never capture a value for display or try it against a service.
PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----")
ASSIGNMENT = re.compile(
    r"""(?:^|[ \t,{;?&])["']?(?:[a-z0-9_.-]{1,80}[-_.])?"""
    r"""(?:password|passwd|passphrase|api[_-]?key|secret|token|access[_-]?key)"""
    r"""["']?[ \t]*+[:=][ \t]*+["']?+[ \t]*+"""
    r"""(?!null\b|true\b|false\b|process\.env\b|os\.(?:environ|getenv)\b)"""
    r"""[^ \t\r\n"'$#<>{}\[\],;&]""",
    re.IGNORECASE | re.MULTILINE | re.ASCII,
)
URL_PASSWORD = re.compile(
    r"""[a-z][a-z0-9+.-]{0,20}://[^\s:/@?#"']{1,128}:(?!\$\{)[^\s/@?#"']{1,512}@""",
    re.IGNORECASE | re.ASCII,
)


def categories(name: str, text: str) -> list[str]:
    findings = []
    name = name.casefold()
    if (name == ".env" or name.startswith(".env.")) and not name.endswith(TEMPLATES):
        findings.append("environment_file")
    if PEM.search(text):
        findings.append("private_key_header")
    if ("=" in text or ":" in text) and ASSIGNMENT.search(text):
        findings.append("possible_secret_assignment")
    if "://" in text and URL_PASSWORD.search(text):
        findings.append("password_in_url")
    return findings


def is_link(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_text(path: Path, expected: os.stat_result) -> str | None:
    """Open only regular files. Reject changed identities and reads over the limit."""
    flags = os.O_RDONLY
    for option in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, option, 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(expected, opened):
            raise OSError("input changed")
        data = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
    if len(data) != expected.st_size or after.st_mtime_ns != expected.st_mtime_ns:
        raise OSError("input changed")
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def audit(root: Path, dry_run: bool = False) -> tuple[dict, int]:
    """Return a filename-free summary and a process exit code."""
    pending = [root]
    skipped: Counter[str] = Counter()
    counts: Counter[str] = Counter()
    regular = eligible = checked = flagged = 0
    while pending:
        path = pending.pop()
        try:
            info = path.lstat()
            if is_link(info):
                skipped["link"] += 1
            elif stat.S_ISDIR(info.st_mode):
                if path.name.casefold() in {".git", ".svn", ".hg"}:
                    skipped["repository_metadata"] += 1
                else:
                    pending.extend(path.iterdir())
            elif path == root:
                skipped["expected_directory"] += 1
            elif not stat.S_ISREG(info.st_mode):
                skipped["special_file"] += 1
            else:
                regular += 1
                if path.name.casefold().endswith(ARCHIVES):
                    skipped["archive"] += 1
                    continue
                if info.st_size > MAX_BYTES:
                    skipped["oversize"] += 1
                    continue
                eligible += 1
                if dry_run:
                    continue
                text = read_text(path, info)
                if text is None:
                    skipped["binary_or_non_utf8"] += 1
                    continue
                checked += 1
                matches = categories(path.name, text)
                if matches:
                    flagged += 1
                    counts.update(matches)
        except OSError:
            skipped["unreadable_or_changed"] += 1

    if not regular and not skipped:
        skipped["empty_directory"] += 1
    if skipped:
        status, code = "incomplete", 2
    elif dry_run:
        status, code = "inventory", 0
    elif flagged:
        status, code = "review", 1
    else:
        status, code = "no_matches", 0
    return {
        "mode": "inventory" if dry_run else "audit",
        "status": status,
        "regular_files": regular,
        "eligible_files": eligible,
        "checked_files": checked,
        "flagged_files": None if dry_run else flagged,
        "findings": None if dry_run else dict(sorted(counts.items())),
        "skipped": dict(sorted(skipped.items())),
    }, code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path, help="unpacked release directory")
    parser.add_argument("--dry-run", action="store_true", help="inventory without reading contents")
    parser.add_argument("--json", action="store_true", help="return a machine-readable summary")
    args = parser.parse_args()
    result, code = audit(args.folder, args.dry_run)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"Mode: {result['mode']}   Status: {result['status']}")
        print(f"Regular files: {result['regular_files']}   Eligible: {result['eligible_files']}")
        if args.dry_run:
            print("No file contents read.")
        else:
            print(f"Checked: {result['checked_files']}   Flagged: {result['flagged_files']}")
            for key, value in result["findings"].items():
                print(f"  {key}: {value}")
        for key, value in result["skipped"].items():
            print(f"  skipped / {key}: {value}")
    return code


if __name__ == "__main__":
    sys.exit(main())
