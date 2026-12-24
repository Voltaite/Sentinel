#!/usr/bin/env bash
# Verify a Sentinel release tarball without touching the host.
#
# Usage:
#   scripts/verify-package.sh TARBALL [--keep]
#
# Checks:
#   - required sidecar checksum (single line, exact filename, matching hash)
#   - archive members: regular files/dirs only, owner 0/0, safe modes,
#     no symlinks/hardlinks/devices/FIFOs, no absolute/../duplicate names,
#     entry/size limits
#   - extraction with --no-same-owner into a 0700 temp dir
#   - required layout and all file/dir modes
#   - SHA256SUMS completeness and hashes
#   - manifest.json against the extracted files and binary (all paths inside
#     the extracted root, exact version handling)
#   - bin/sentinel --version and config check
#   - embedded WebUI token, and absence of the NO_WEB_BUILD placeholder
#   - host/build path leak scan of package text, docs, scripts and binary
#   - systemd-analyze verify on a copy with ExecStart pointed at the binary
#     (when systemd-analyze is installed)
#
# The temporary extraction directory is removed on exit unless --keep is given.
set -euo pipefail
umask 022

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

log() { printf '[verify] %s\n' "$*"; }
fail() { printf '[verify] FAIL %s\n' "$*" >&2; exit 1; }

tarball=""
keep=0
while (($#)); do
    case "$1" in
        --keep) keep=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*)
            printf '[verify] unknown option: %s\n' "$1" >&2; exit 2 ;;
        *)
            [[ -z "${tarball}" ]] || { printf '[verify] unexpected argument: %s\n' "$1" >&2; exit 2; }
            tarball="$1"; shift ;;
    esac
done

[[ -n "${tarball}" ]] || { usage >&2; exit 2; }
[[ -f "${tarball}" && ! -L "${tarball}" ]] || fail "tarball not found or not a regular file: ${tarball}"
command -v python3 >/dev/null || fail "python3 is required for package verification"

tarball_dir="$(cd "$(dirname "${tarball}")" && pwd)"
tarball_base="$(basename "${tarball}")"
input_tarball="${tarball_dir}/${tarball_base}"

# shellcheck source=scripts/lib/archive.sh
source "${repo_root}/scripts/lib/archive.sh"

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-verify.XXXXXX")"
chmod 0700 "${work_dir}"
cleanup() {
    if ((keep)); then
        printf '[verify] kept temporary directory %s\n' "${work_dir}"
    else
        rm -rf "${work_dir}"
    fi
}
trap cleanup EXIT

# Stage a private snapshot of tarball + sidecar before any checks so a later
# replacement of the original paths cannot change what is verified/extracted.
private_tar="$(archive_stage_tarball "${input_tarball}" "${work_dir}")" || exit 1
archive_stage_sidecar "${input_tarball}" "${private_tar}" || exit 1

# --- sidecar checksum (required) -----------------------------------------

sidecar="${input_tarball}.sha256"
archive_verify_sidecar "${private_tar}" || exit 1
log "OK sidecar ${sidecar}"

# --- safe archive listing and extraction ---------------------------------

pkg_name="$(archive_check "${private_tar}")" || exit 1
[[ "${pkg_name}" == sentinel-* ]] || fail "unexpected top-level directory: ${pkg_name}"
log "OK archive members (${pkg_name})"

archive_extract "${private_tar}" "${work_dir}/extract" || exit 1
pkgroot="${work_dir}/extract/${pkg_name}"
[[ -d "${pkgroot}" && ! -L "${pkgroot}" ]] || fail "top-level directory missing after extraction: ${pkg_name}"
tree_summary="$(python3 - "${pkgroot}" <<'PY'
import os
import stat
import sys

root = sys.argv[1]


def fail(msg):
    print(f"[verify] FAIL extracted tree: {msg}", file=sys.stderr)
    raise SystemExit(1)


count = 0
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(dirnames) + sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            fail(f"symlink in extracted tree: {rel}")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            fail(f"non-regular/non-directory entry in extracted tree: {rel}")
        count += 1
print(count)
PY
)" || fail "extracted tree validation failed"
log "OK extracted tree types (${tree_summary} regular files/directories)"

# --- required layout ------------------------------------------------------

required_files=(
    bin/sentinel
    manifest.json
    SHA256SUMS
    lib/systemd/system/sentinel.service
    lib/systemd/system/sentinel-control.socket
    lib/systemd/system/sentinel-control@.service
    lib/systemd/system/suricata.service.d/sentinel.conf
    lib/systemd/system/clickhouse-server.service.d/sentinel.conf
    etc/sentinel/sentinel.toml
    share/sentinel/rules/README.md
    share/sentinel/rules/LICENSES.md
    share/sentinel/rules/overrides/disable.conf
    share/sentinel/rules/overrides/enable.conf
    share/sentinel/rules/overrides/modify.conf
    share/sentinel/suricata/README.md
    share/sentinel/suricata/suricata-af-packet.yaml.tmpl
    share/sentinel/suricata/suricata-af-xdp.yaml.tmpl
    share/sentinel/suricata/rules/sentinel.rules
    share/sentinel/clickhouse/backfill-et-classification.sql
    share/sentinel/scripts/backup.sh
    share/sentinel/scripts/restore.sh
    share/sentinel/scripts/upgrade.sh
    share/sentinel/scripts/rollback.sh
    share/sentinel/scripts/install.sh
    share/sentinel/scripts/uninstall.sh
    share/sentinel/scripts/service-control-helper.py
    share/sentinel/scripts/lib/archive.sh
    share/sentinel/scripts/lib/archive_check.py
    share/sentinel/scripts/lib/paths.sh
    share/doc/sentinel/LICENSE
    share/doc/sentinel/THIRD_PARTY.md
    share/doc/sentinel/SUPPLY_CHAIN.md
    share/doc/sentinel/INSTALL.md
    share/doc/sentinel/PACKAGING.md
    share/doc/sentinel/UPGRADE.md
    share/doc/sentinel/ADMIN.md
    share/doc/sentinel/USER.md
    share/doc/sentinel/RUNBOOK.md
    share/doc/sentinel/KNOWN_ISSUES.md
    share/doc/sentinel/CHANGELOG.md
    share/doc/sentinel/sbom/sentinel-sbom.cdx.json
)
for rel in "${required_files[@]}"; do
    [[ -f "${pkgroot}/${rel}" && ! -L "${pkgroot}/${rel}" ]] \
        || fail "required package file missing or not a regular file: ${rel}"
done
log "OK layout (${#required_files[@]} required files present)"

# --- all file and directory modes ----------------------------------------

mode_summary="$(python3 - "${pkgroot}" <<'PY'
import os
import stat
import sys

root = sys.argv[1]


def fail(msg):
    print(f"[verify] FAIL permissions: {msg}", file=sys.stderr)
    raise SystemExit(1)


count = 0
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(dirnames) + sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        st = os.lstat(full)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            fail(f"symlink in package: {rel}")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            fail(f"unexpected file type in package: {rel}")
        if mode & 0o7000:
            fail(f"special permission bits set on {rel} ({mode:o})")
        if mode & 0o022:
            fail(f"group/other writable file or directory: {rel} ({mode:o})")
        if stat.S_ISDIR(st.st_mode) and mode != 0o755:
            fail(f"directory mode must be 0755: {rel} ({mode:o})")
        if stat.S_ISREG(st.st_mode) and not (mode & 0o400):
            fail(f"file is not owner readable: {rel} ({mode:o})")
        count += 1
print(count)
PY
)" || fail "permission validation failed"
log "OK permissions (${mode_summary} entries checked)"

mode_of() { stat -c '%a' "${pkgroot}/$1"; }
[[ "$(mode_of bin/sentinel)" == "755" ]] || fail "bin/sentinel mode is $(mode_of bin/sentinel), expected 755"
[[ "$(mode_of etc/sentinel/sentinel.toml)" == "640" ]] \
    || fail "etc/sentinel/sentinel.toml mode is $(mode_of etc/sentinel/sentinel.toml), expected 640"
[[ "$(mode_of lib/systemd/system/sentinel.service)" == "644" ]] \
    || fail "sentinel.service mode is not 644"
[[ "$(mode_of share/sentinel/clickhouse/backfill-et-classification.sql)" == "644" ]] \
    || fail "share/sentinel/clickhouse/backfill-et-classification.sql mode is not 644"
for unit in sentinel-control.socket sentinel-control@.service; do
    [[ "$(mode_of "lib/systemd/system/${unit}")" == "644" ]] \
        || fail "${unit} mode is not 644"
done
script_count=0
for script in "${pkgroot}"/share/sentinel/scripts/*.sh; do
    [[ -f "${script}" ]] || continue
    script_count=$((script_count + 1))
    [[ "$(stat -c '%a' "${script}")" == "755" ]] \
        || fail "share/sentinel/scripts/$(basename "${script}") is not executable (0755)"
done
((script_count > 0)) || fail "no operations scripts found under share/sentinel/scripts"
[[ "$(mode_of share/sentinel/scripts/service-control-helper.py)" == "755" ]] \
    || fail "share/sentinel/scripts/service-control-helper.py is not executable (0755)"
for rel in share/sentinel/scripts/lib/archive.sh share/sentinel/scripts/lib/archive_check.py share/sentinel/scripts/lib/paths.sh; do
    [[ "$(mode_of "${rel}")" == "644" ]] || fail "${rel} mode is $(mode_of "${rel}"), expected 644"
done
log "OK required file modes"

# --- SHA256SUMS -----------------------------------------------------------

sha_summary="$(python3 - "${pkgroot}" <<'PY'
import hashlib
import os
import re
import stat
import sys

root = os.path.realpath(sys.argv[1])


def fail(msg):
    print(f"[verify] FAIL SHA256SUMS: {msg}", file=sys.stderr)
    raise SystemExit(1)


sums_path = os.path.join(root, "SHA256SUMS")
try:
    with open(sums_path, "rb") as fh:
        raw = fh.read()
except OSError as exc:
    fail(f"cannot read SHA256SUMS: {exc}")

try:
    text = raw.decode("utf-8")
except UnicodeDecodeError:
    fail("not valid UTF-8")
if "\r" in text or any((ord(ch) < 32 and ch != "\n") or ord(ch) == 127 for ch in text):
    fail("contains control characters")
if not text or not text.endswith("\n"):
    fail("must be non-empty and end with a newline")
lines = text.split("\n")[:-1]
if not lines:
    fail("is empty")

seen = []
seen_set = set()
for lineno, line in enumerate(lines, 1):
    match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
    if not match:
        fail(f"line {lineno}: expected '64hex + two spaces + relative path'")
    digest, rel = match.groups()
    if rel.startswith("/") or "\\" in rel:
        fail(f"line {lineno}: path is not a safe relative path: {rel!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel):
        fail(f"line {lineno}: path contains a control character")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail(f"line {lineno}: path has a forbidden component: {rel!r}")
    if rel in seen_set:
        fail(f"line {lineno}: duplicate path: {rel!r}")
    cur = root
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            fail(f"line {lineno}: path traverses a symlink: {rel!r}")
    if not os.path.lexists(cur):
        fail(f"line {lineno}: listed file missing: {rel!r}")
    st = os.lstat(cur)
    if not stat.S_ISREG(st.st_mode):
        fail(f"line {lineno}: listed path is not a regular file: {rel!r}")
    real = os.path.realpath(cur)
    if not (real == root or real.startswith(root + os.sep)):
        fail(f"line {lineno}: path escapes package root: {rel!r}")
    h = hashlib.sha256()
    with open(cur, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != digest:
        fail(f"line {lineno}: sha256 mismatch for {rel!r}")
    seen.append(rel)
    seen_set.add(rel)

if seen != sorted(seen):
    fail("entries are not sorted by path")

actual = set()
for dirpath, _dirnames, filenames in os.walk(root):
    for name in filenames:
        rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
        if rel == "SHA256SUMS":
            continue
        actual.add(rel)
if seen_set != actual:
    fail("does not cover exactly the packaged files")
print(len(seen))
PY
)" || fail "SHA256SUMS verification failed"
log "OK SHA256SUMS (${sha_summary} files, parsed and verified)"

# --- manifest and path-safety checks -------------------------------------

summary="$(python3 - "${pkgroot}" "${pkg_name}" <<'PY'
import hashlib
import json
import os
import re
import sys

root = os.path.realpath(sys.argv[1])
pkg_name = sys.argv[2]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    print(f"[verify] FAIL manifest: {msg}", file=sys.stderr)
    raise SystemExit(1)


def safe_path(rel, what):
    if not isinstance(rel, str) or not rel:
        fail(f"{what} path missing")
    if rel.startswith("/") or "\\" in rel or "\x00" in rel:
        fail(f"{what} path is not a safe relative path: {rel!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel):
        fail(f"{what} path contains a control character: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail(f"{what} path has a forbidden component: {rel!r}")
    cur = root
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            fail(f"{what} path traverses a symlink: {rel!r}")
    real = os.path.realpath(cur)
    if not (real == root or real.startswith(root + os.sep)):
        fail(f"{what} path escapes the package root: {rel!r}")
    return cur


manifest_path = os.path.join(root, "manifest.json")
try:
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
except Exception as exc:
    fail(f"cannot parse manifest.json: {exc}")

if manifest.get("schema_version") != 1:
    fail(f"unsupported schema_version: {manifest.get('schema_version')!r}")

pkg = manifest.get("package", {})
version = pkg.get("version")
if not isinstance(version, str) or not version or not re.fullmatch(r"[A-Za-z0-9._+-]+", version):
    fail("package.version missing or invalid")
if pkg.get("name") != "sentinel":
    fail("package.name is not sentinel")
if not re.fullmatch(rf"sentinel-{re.escape(version)}-linux-(x86_64|aarch64)", pkg_name):
    fail(f"archive directory {pkg_name!r} does not match version {version!r}")
if pkg.get("archive") != f"{pkg_name}.tar.gz":
    fail("package.archive does not match the tarball name")

sentinel = manifest.get("sentinel", {})
if sentinel.get("version") != version:
    fail("sentinel.version differs from package.version")
binary_rel = sentinel.get("binary")
if binary_rel != "bin/sentinel":
    fail(f"sentinel.binary must be 'bin/sentinel', got {binary_rel!r}")
binary_path = safe_path(binary_rel, "binary")
if not os.path.isfile(binary_path) or os.path.islink(binary_path):
    fail("binary path missing or not a regular file")
if sha256(binary_path) != sentinel.get("binary_sha256"):
    fail("binary sha256 differs from manifest")
if os.path.getsize(binary_path) != sentinel.get("binary_size"):
    fail("binary size differs from manifest")

listed = manifest.get("files")
if not isinstance(listed, list) or not listed:
    fail("files list missing")
listed_paths = set()
for item in listed:
    rel = item.get("path")
    full = safe_path(rel, "files[]")
    if not os.path.isfile(full) or os.path.islink(full):
        fail(f"manifest file missing or not regular: {rel}")
    if rel in listed_paths:
        fail(f"duplicate path in manifest: {rel}")
    listed_paths.add(rel)
    if os.path.getsize(full) != item.get("size"):
        fail(f"size mismatch for {rel}")
    if sha256(full) != item.get("sha256"):
        fail(f"sha256 mismatch for {rel}")

actual_payload = set()
for dirpath, _dirnames, filenames in os.walk(root):
    for name in filenames:
        rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
        if rel in ("manifest.json", "SHA256SUMS"):
            continue
        actual_payload.add(rel)
if listed_paths != actual_payload:
    fail("manifest files do not match the archived payload")

web = manifest.get("web", {})
web_version = web.get("version")
if not isinstance(web_version, str) or not re.fullmatch(r"[A-Za-z0-9._+:-]{1,128}", web_version):
    fail("web.version missing or invalid")
token = web.get("asset_token")
if not isinstance(token, str) or not (1 <= len(token) <= 256):
    fail("web.asset_token missing or too long")
if not re.fullmatch(r"_app/immutable/[A-Za-z0-9._/-]+\.js", token):
    fail(f"web.asset_token has an unexpected shape: {token!r}")
if any(part in ("", ".", "..") for part in token.split("/")):
    fail(f"web.asset_token has a forbidden component: {token!r}")
digest = web.get("tree_sha256")
if not (isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
    fail("web.tree_sha256 invalid")
if not isinstance(web.get("file_count"), int) or web["file_count"] <= 0:
    fail("web.file_count invalid")

licenses = manifest.get("licenses", {})
for key in ("license_file", "third_party", "supply_chain", "sbom"):
    rel = licenses.get(key)
    full = safe_path(rel, f"licenses.{key}")
    if not os.path.isfile(full) or os.path.islink(full):
        fail(f"licenses.{key} missing or not a regular file: {rel!r}")

print(version)
print(sentinel.get("binary_sha256"))
print(token)
print(sentinel.get("build_time", ""))
PY
)" || fail "manifest validation failed"

mapfile -t manifest_values <<< "${summary}"
manifest_version="${manifest_values[0]}"
manifest_bin_sha="${manifest_values[1]}"
manifest_token="${manifest_values[2]}"
manifest_build_time="${manifest_values[3]}"
log "OK manifest (version ${manifest_version}, built ${manifest_build_time}, binary ${manifest_bin_sha})"

# --- host/build path leak scan -------------------------------------------

python3 "${repo_root}/scripts/lib/leak_scan.py" --include-binary "${pkgroot}" \
    || fail "host/build path leak detected in package"
log "OK host/build path scan"

# --- runtime checks -------------------------------------------------------

version_out="$("${pkgroot}/bin/sentinel" --version 2>&1)" \
    || fail "bin/sentinel --version failed: ${version_out}"
version_first="${version_out%%$'\n'*}"
[[ "${version_first}" == "sentinel ${manifest_version}" ]] \
    || fail "bin/sentinel --version '${version_first}' does not exactly match 'sentinel ${manifest_version}'"
log "OK --version (${version_first})"

config_out="$("${pkgroot}/bin/sentinel" config check \
    --config "${pkgroot}/etc/sentinel/sentinel.toml" 2>&1)" \
    || fail "config check failed: ${config_out}"
case "${config_out}" in
    *"is valid"*) ;;
    *) fail "unexpected config check output: ${config_out}" ;;
esac
log "OK config check (${config_out})"

if ! grep -a -F -q -- "${manifest_token}" "${pkgroot}/bin/sentinel"; then
    fail "binary does not contain manifest WebUI asset token ${manifest_token}"
fi
if grep -a -F -q -- 'NO_WEB_BUILD' "${pkgroot}/bin/sentinel"; then
    fail "binary contains the NO_WEB_BUILD placeholder"
fi
if ! grep -a -qE '_app/immutable/[A-Za-z0-9._/-]+\.js' "${pkgroot}/bin/sentinel"; then
    fail "binary has no hashed _app/immutable asset paths"
fi
log "OK embedded WebUI (${manifest_token})"

# --- systemd unit ---------------------------------------------------------

unit_file="${pkgroot}/lib/systemd/system/sentinel.service"
exec_count="$(grep -c '^ExecStart=' "${unit_file}" || true)"
[[ "${exec_count}" == "1" ]] || fail "sentinel.service must contain exactly one ExecStart line"
expected_exec="ExecStart=/usr/bin/sentinel serve --config /etc/sentinel/sentinel.toml"
grep -Fxq -- "${expected_exec}" "${unit_file}" \
    || fail "sentinel.service ExecStart is not '${expected_exec}'"

control_socket="${pkgroot}/lib/systemd/system/sentinel-control.socket"
control_unit="${pkgroot}/lib/systemd/system/sentinel-control@.service"
for expected in \
    'ListenStream=/run/sentinel-control/control.sock' \
    'Accept=yes' \
    'MaxConnections=8' \
    'MaxConnectionsPerSource=2' \
    'TriggerLimitIntervalSec=10' \
    'TriggerLimitBurst=20' \
    'SocketUser=sentinel' \
    'SocketGroup=sentinel-capture' \
    'SocketMode=0600' \
    'DirectoryMode=0755' \
    'RemoveOnStop=yes' \
    'WantedBy=sockets.target'; do
    grep -Fxq -- "${expected}" "${control_socket}" \
        || fail "sentinel-control.socket missing '${expected}'"
done
control_exec_count="$(grep -c '^ExecStart=' "${control_unit}" || true)"
[[ "${control_exec_count}" == "1" ]] \
    || fail "sentinel-control@.service must contain exactly one ExecStart line"
expected_control_exec="ExecStart=/usr/lib/sentinel/scripts/service-control-helper.py"
grep -Fxq -- "${expected_control_exec}" "${control_unit}" \
    || fail "sentinel-control@.service ExecStart is not '${expected_control_exec}'"
for expected in \
    'StandardInput=socket' \
    'StandardOutput=socket' \
    'StandardError=journal' \
    'Type=oneshot' \
    'ReadWritePaths=-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d'; do
    grep -Fxq -- "${expected}" "${control_unit}" \
        || fail "sentinel-control@.service missing '${expected}'"
done
if ! grep -Eq '^TimeoutStartSec=[0-9]+$' "${control_unit}"; then
    fail "sentinel-control@.service missing numeric TimeoutStartSec"
fi

if command -v systemd-analyze >/dev/null; then
    unit_dir="${work_dir}/unit"
    mkdir -p "${unit_dir}"
    python3 - "${unit_file}" "${unit_dir}/sentinel.service" "${pkgroot}/bin/sentinel" <<'PY'
import sys

src, dst, binary = sys.argv[1:4]
with open(src, encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
for line in lines:
    if line.startswith("ExecStart=/usr/bin/sentinel"):
        line = "ExecStart=" + binary + line[len("ExecStart=/usr/bin/sentinel"):]
    out.append(line)
with open(dst, "w", encoding="utf-8", newline="\n") as fh:
    fh.writelines(out)
PY
    cp "${control_socket}" "${unit_dir}/sentinel-control.socket"
    python3 - "${control_unit}" "${unit_dir}/sentinel-control@.service" \
        "${pkgroot}/share/sentinel/scripts/service-control-helper.py" <<'PY'
import sys

src, dst, helper = sys.argv[1:4]
original = "ExecStart=/usr/lib/sentinel/scripts/service-control-helper.py"
with open(src, encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
for line in lines:
    if line.startswith(original):
        line = "ExecStart=" + helper + line[len(original):]
    out.append(line)
with open(dst, "w", encoding="utf-8", newline="\n") as fh:
    fh.writelines(out)
PY
    verify_out="$(systemd-analyze verify --man=no "${unit_dir}/sentinel.service" 2>&1)" \
        || fail "systemd-analyze verify failed: ${verify_out}"
    control_verify_out="$(systemd-analyze verify --man=no \
        "${unit_dir}/sentinel-control.socket" \
        "${unit_dir}/sentinel-control@.service" 2>&1)" \
        || fail "systemd-analyze verify failed for control units: ${control_verify_out}"
    for dropin in \
        "${pkgroot}/lib/systemd/system/suricata.service.d/sentinel.conf" \
        "${pkgroot}/lib/systemd/system/clickhouse-server.service.d/sentinel.conf"; do
        grep -q '^\[Service\]' "${dropin}" || fail "drop-in lacks [Service]: ${dropin##*/}"
        if grep -Ev '^($|#.*|\[Service\]|[A-Za-z0-9_.-]+=[^=].*)$' "${dropin}" | grep -q .; then
            fail "drop-in has unexpected lines: ${dropin##*/}"
        fi
    done
    log "OK systemd-analyze verify (sentinel + control units) + drop-in structure"
else
    log "SKIP systemd-analyze verify (tool not installed)"
fi

printf '[verify] OK %s\n' "${input_tarball}"
