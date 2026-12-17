#!/usr/bin/env python3
"""Scan files for host/build path leaks that must not ship in a release.

Usage:
    leak_scan.py [--include-binary] PATH [PATH ...]

Directories are walked in sorted order. ELF files are skipped unless
--include-binary is given (the release binary is checked with remap flags).
"""

import os
import re
import sys

PATTERNS = [
    (re.compile(r"/home/"), "host home path"),
    (re.compile(r"/Users/"), "macOS home path"),
    (re.compile(r"/tmp/opencode"), "build temp path"),
    (re.compile(r"sentinel-dev"), "build host alias"),
    (re.compile(r"spark-[A-Za-z0-9_-]*"), "build host prefix"),
    (re.compile(r"(?<![A-Za-z0-9_])/root/"), "root home path"),
    (re.compile(r"[A-Za-z]:\\Users\\"), "Windows home path"),
]


def scan_file(path, include_binary):
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            if head == b"\x7fELF" and not include_binary:
                return []
            data = head + fh.read()
    except OSError as exc:
        print(f"[leak] ERROR: cannot read {path}: {exc}", file=sys.stderr)
        raise SystemExit(1)
    text = data.decode("utf-8", errors="replace")
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern, label in PATTERNS:
            if pattern.search(line):
                hits.append(f"{path}:{lineno}: {label}: {line.strip()[:160]}")
    return hits


def main():
    args = sys.argv[1:]
    include_binary = False
    if args and args[0] == "--include-binary":
        include_binary = True
        args = args[1:]
    if not args:
        print("[leak] ERROR: usage: leak_scan.py [--include-binary] PATH ...", file=sys.stderr)
        raise SystemExit(2)
    hits = []
    for root in args:
        if os.path.isfile(root) or os.path.islink(root):
            hits.extend(scan_file(root, include_binary))
        elif os.path.isdir(root):
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames.sort()
                for name in sorted(filenames):
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue
                    hits.extend(scan_file(full, include_binary))
        else:
            print(f"[leak] ERROR: path not found: {root}", file=sys.stderr)
            raise SystemExit(2)
    if hits:
        for hit in hits:
            print(f"[leak] FAIL {hit}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
