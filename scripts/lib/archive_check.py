#!/usr/bin/env python3
"""Validate a Sentinel release tarball without extracting it.

On success prints the single top-level directory name and exits 0. On any
violation prints [archive] ERROR: ... to stderr and exits 1.

Constants can be lowered with SENTINEL_ARCHIVE_* environment variables for
negative tests; the defaults cap resource exhaustion attempts.
"""

import os
import sys
import tarfile

MAX_ENTRIES = int(os.environ.get("SENTINEL_ARCHIVE_MAX_ENTRIES", "10000"))
MAX_FILE_BYTES = int(os.environ.get("SENTINEL_ARCHIVE_MAX_FILE_BYTES", str(1 << 30)))
MAX_TOTAL_BYTES = int(os.environ.get("SENTINEL_ARCHIVE_MAX_TOTAL_BYTES", str(2 << 30)))
MAX_ARCHIVE_BYTES = int(os.environ.get("SENTINEL_ARCHIVE_MAX_ARCHIVE_BYTES", str(512 << 20)))


def fail(message):
    print(f"[archive] ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main():
    if len(sys.argv) != 2:
        fail("usage: archive_check.py TARBALL")
    archive = sys.argv[1]
    try:
        st = os.lstat(archive)
    except OSError as exc:
        fail(f"cannot stat archive: {exc}")
    if not os.path.isfile(archive) or os.path.islink(archive):
        fail(f"archive is not a regular file: {archive}")
    if st.st_size > MAX_ARCHIVE_BYTES:
        fail(f"archive is larger than {MAX_ARCHIVE_BYTES} bytes: {st.st_size}")

    names = set()
    top_levels = set()
    top_is_dir = False
    top_name = None
    count = 0
    total = 0

    try:
        tf = tarfile.open(archive, mode="r|gz")
    except (tarfile.TarError, OSError) as exc:
        fail(f"cannot open gzip tar archive: {exc}")

    try:
        for member in tf:
            count += 1
            if count > MAX_ENTRIES:
                fail(f"too many archive entries (limit {MAX_ENTRIES})")

            if member.issparse():
                fail(f"archive contains a sparse member: {member.name!r}")
            if member.isdir():
                kind = "dir"
            elif member.isreg():
                kind = "file"
            elif member.issym():
                fail(f"archive contains a symlink: {member.name!r}")
            elif member.islnk():
                fail(f"archive contains a hardlink: {member.name!r}")
            elif member.ischr() or member.isblk():
                fail(f"archive contains a device node: {member.name!r}")
            elif member.isfifo():
                fail(f"archive contains a FIFO: {member.name!r}")
            else:
                fail(f"archive contains an unsupported member type: {member.name!r}")

            raw = member.name
            if not isinstance(raw, str) or raw == "":
                fail("archive contains an empty member name")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
                fail(f"archive member name contains a control character: {raw!r}")
            if "\\" in raw:
                fail(f"archive member uses a backslash path: {raw!r}")
            if raw.startswith("/"):
                fail(f"archive contains an absolute path: {raw!r}")
            name = raw
            if kind == "dir" and name.endswith("/"):
                name = name[:-1]
            elif name.endswith("/"):
                fail(f"non-directory member ends with '/': {raw!r}")
            if name == "" or "//" in name:
                fail(f"archive member has an empty path component: {raw!r}")
            parts = name.split("/")
            if any(part in ("", ".", "..") for part in parts):
                fail(f"archive member has a forbidden path component: {raw!r}")
            if name in names:
                fail(f"duplicate archive member: {raw!r}")
            names.add(name)

            top = parts[0]
            top_levels.add(top)
            if len(parts) == 1:
                if kind != "dir":
                    fail(f"top-level entry is not a directory: {raw!r}")
                top_name = top
                top_is_dir = True

            if member.uid != 0 or member.gid != 0:
                fail(f"archive member has owner {member.uid}:{member.gid}, expected 0:0: {raw!r}")

            mode = member.mode
            if mode & 0o7000:
                fail(f"archive member has setuid/setgid/sticky bits: {raw!r} ({mode:o})")
            if mode & 0o022:
                fail(f"archive member is group/other writable: {raw!r} ({mode:o})")
            if kind == "dir":
                if mode != 0o755:
                    fail(f"archive directory mode must be 0755: {raw!r} ({mode:o})")
            else:
                if not (mode & 0o400):
                    fail(f"archive file is not owner readable: {raw!r} ({mode:o})")

            size = member.size
            if not isinstance(size, int) or size < 0:
                fail(f"invalid member size for {raw!r}")
            if size > MAX_FILE_BYTES:
                fail(f"archive member is larger than {MAX_FILE_BYTES} bytes: {raw!r}")
            total += size
            if total > MAX_TOTAL_BYTES:
                fail(f"archive expands beyond {MAX_TOTAL_BYTES} bytes")
    except (tarfile.TarError, OSError) as exc:
        fail(f"invalid tar archive: {exc}")
    finally:
        try:
            tf.close()
        except Exception:
            pass

    if count == 0:
        fail("archive is empty")
    if len(top_levels) != 1:
        fail(f"archive must have exactly one top-level directory, found {sorted(top_levels)!r}")
    top = next(iter(top_levels))
    if not top.startswith("sentinel-"):
        fail(f"unexpected top-level directory: {top!r}")
    if not top_is_dir or top_name != top:
        fail(f"archive is missing the top-level directory entry: {top!r}")
    print(top)


if __name__ == "__main__":
    main()
