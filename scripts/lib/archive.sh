#!/usr/bin/env bash
# Shared safe-archive helpers for package/verify/install scripts.
#
# This file is sourced, never executed. It expects the caller to use
# `set -euo pipefail` and provides archive_die().
#
# Layout: this file lives in scripts/lib/ alongside archive_check.py. The
# release package copies both into share/sentinel/scripts/lib/ so the packaged
# install script can source them from its own directory.

_archive_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

archive_die() {
    printf '[archive] ERROR: %s\n' "$*" >&2
    exit 1
}

archive_check() {
    local tarball="$1"
    command -v python3 >/dev/null || archive_die "python3 is required for archive validation"
    python3 "${_archive_lib_dir}/archive_check.py" "${tarball}"
}

# Copy one regular input file (no-follow) into a private destination using
# O_NOFOLLOW/O_EXCL so a swapped source symlink or pre-existing destination
# link cannot redirect the read or write. Destination mode is 0600.
archive_copy_regular() {
    local src="$1" dst="$2"
    command -v python3 >/dev/null || archive_die "python3 is required to stage archive inputs"
    python3 - "${src}" "${dst}" <<'PY' || archive_die "failed to stage regular input: ${src}"
import os
import stat
import sys

src, dst = sys.argv[1], sys.argv[2]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
try:
    in_fd = os.open(src, flags)
except OSError as exc:
    print(f"[archive] ERROR: cannot open regular input {src}: {exc}", file=sys.stderr)
    raise SystemExit(1)
try:
    st = os.fstat(in_fd)
    if not stat.S_ISREG(st.st_mode):
        print(f"[archive] ERROR: input is not a regular file: {src}", file=sys.stderr)
        raise SystemExit(1)
    out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        while True:
            chunk = os.read(in_fd, 1 << 20)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                try:
                    written = os.write(out_fd, view)
                except InterruptedError:
                    continue
                if written <= 0:
                    raise OSError("short write while copying input")
                view = view[written:]
    finally:
        os.close(out_fd)
finally:
    os.close(in_fd)
os.chmod(dst, 0o600)
PY
}

# Copy the tarball into the caller's private 0700 work dir and print the
# private path. All subsequent sidecar/hash/archive/extract operations use this
# fixed copy, so replacing the original path afterwards cannot change what is
# verified or unpacked.
archive_stage_tarball() {
    local src="$1" work="$2" base dir dst
    [[ -f "${src}" && ! -L "${src}" ]] \
        || archive_die "tarball is not a regular file: ${src}"
    base="$(basename -- "${src}")"
    dir="${work}/input"
    mkdir -p -- "${dir}"
    chmod 0700 -- "${dir}"
    dst="${dir}/${base}"
    rm -f -- "${dst}" "${dst}.sha256"
    archive_copy_regular "${src}" "${dst}"
    printf '%s\n' "${dst}"
}

# Copy <source-tarball>.sha256 next to the private tarball copy. Sidecar
# filename validation later uses the private basename (identical to the source
# basename).
archive_stage_sidecar() {
    local src_tar="$1" private_tar="$2" sidecar_src
    sidecar_src="${src_tar}.sha256"
    [[ -f "${sidecar_src}" && ! -L "${sidecar_src}" ]] \
        || archive_die "sidecar checksum missing or not a regular file: ${sidecar_src}"
    rm -f -- "${private_tar}.sha256"
    archive_copy_regular "${sidecar_src}" "${private_tar}.sha256"
}

archive_extract() {
    local tarball="$1" dest="$2"
    mkdir -p -- "${dest}"
    chmod 0700 -- "${dest}"
    tar --no-same-owner -xzf "${tarball}" -C "${dest}" \
        || archive_die "failed to extract ${tarball}"
}

archive_read_sidecar() {
    local tarball="$1" sidecar="${2:-$1.sha256}"
    local line_count line sha name base
    [[ -f "${sidecar}" && ! -L "${sidecar}" ]] \
        || archive_die "sidecar checksum missing or not a regular file: ${sidecar}"
    line_count="$(awk 'END { print NR }' "${sidecar}")"
    [[ "${line_count}" == "1" ]] \
        || archive_die "sidecar checksum must contain exactly one line: ${sidecar}"
    line="$(head -n 1 -- "${sidecar}")"
    [[ "${line}" =~ ^([0-9a-f]{64})\ \ (.+)$ ]] \
        || archive_die "malformed sidecar checksum line in ${sidecar}"
    sha="${BASH_REMATCH[1]}"
    name="${BASH_REMATCH[2]}"
    base="$(basename -- "${tarball}")"
    [[ "${name}" == "${base}" ]] \
        || archive_die "sidecar checksum names '${name}', expected '${base}'"
    printf '%s\n' "${sha}"
}

archive_verify_sha256() {
    local tarball="$1" expected="$2" actual
    [[ -f "${tarball}" && ! -L "${tarball}" ]] \
        || archive_die "tarball is not a regular file: ${tarball}"
    actual="$(sha256sum -- "${tarball}" | awk '{print $1}')"
    [[ "${actual}" == "${expected}" ]] \
        || archive_die "tarball sha256 mismatch: expected ${expected}, got ${actual}"
}

archive_verify_sidecar() {
    local tarball="$1" sha
    sha="$(archive_read_sidecar "${tarball}")" || exit $?
    archive_verify_sha256 "${tarball}" "${sha}"
}

# Validate checksum + archive members, extract with --no-same-owner into a
# 0700 directory, confirm the extracted tree has no symlinks, and print the
# absolute package root.
# Caller MUST pass a private staged copy from archive_stage_tarball (with its
# sidecar from archive_stage_sidecar), never the original user path.
archive_extract_package() {
    local tarball="$1" dest="$2" top pkgroot link
    if [[ -n "${SENTINEL_INSTALL_SHA256:-}" ]]; then
        archive_verify_sha256 "${tarball}" "${SENTINEL_INSTALL_SHA256}"
    else
        archive_verify_sidecar "${tarball}"
    fi
    top="$(archive_check "${tarball}")" || exit $?
    mkdir -p -- "${dest}"
    chmod 0700 -- "${dest}"
    archive_extract "${tarball}" "${dest}"
    pkgroot="${dest}/${top}"
    [[ -d "${pkgroot}" && ! -L "${pkgroot}" ]] \
        || archive_die "top-level directory missing or not a directory: ${top}"
    link="$(find "${pkgroot}" -type l -print -quit)"
    [[ -z "${link}" ]] || archive_die "extracted tree contains a symlink: ${link}"
    printf '%s\n' "${pkgroot}"
}
