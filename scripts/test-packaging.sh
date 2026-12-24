#!/usr/bin/env bash
# Negative and safety tests for packaging, verification, install and uninstall.
#
# Usage:
#   scripts/test-packaging.sh [TARBALL]
#
# Without an argument, the newest target/dist/sentinel-*-linux-x86_64.tar.gz
# is used. All mutations and staging happen in a temporary directory that is
# removed on exit; host users, system paths and systemd are never touched.
set -euo pipefail
umask 022

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

log() { printf '[test] %s\n' "$*"; }
ok() { printf '[test] OK %s\n' "$*"; }
fail() { printf '[test] FAIL %s\n' "$*" >&2; exit 1; }

if [[ $# -ge 1 ]]; then
    valid_tar="$1"
else
    valid_tar="$(ls -1t target/dist/sentinel-*-linux-x86_64.tar.gz 2>/dev/null | head -n 1 || true)"
fi
[[ -n "${valid_tar}" && -f "${valid_tar}" ]] \
    || fail "release tarball not found; run scripts/package.sh first or pass a tarball path"
valid_tar="$(cd "$(dirname "${valid_tar}")" && pwd)/$(basename "${valid_tar}")"
valid_sidecar="${valid_tar}.sha256"
[[ -f "${valid_sidecar}" ]] || fail "sidecar companion missing for baseline tarball: ${valid_sidecar}"

verify=(bash "${repo_root}/scripts/verify-package.sh")
install=(bash "${repo_root}/scripts/install.sh")
uninstall=(bash "${repo_root}/scripts/uninstall.sh")
fixtures=(python3 "${repo_root}/scripts/lib/test_fixtures.py")

work="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-pkgtest.XXXXXX")"
chmod 0700 "${work}"
cleanup() {
    if [[ -n "${work:-}" && -d "${work}" ]]; then
        rm -rf "${work}"
    fi
}
trap cleanup EXIT

expect_fail() {
    local desc="$1" pattern="$2"
    shift 2
    local out rc
    set +e
    out="$("$@" 2>&1)"
    rc=$?
    set -e
    if ((rc == 0)); then
        fail "${desc}: expected non-zero exit, got 0; output:\n${out}"
    fi
    if [[ -n "${pattern}" && ! "${out}" =~ ${pattern} ]]; then
        fail "${desc}: output did not match /${pattern}/; output:\n${out}"
    fi
    ok "${desc}"
}

expect_ok() {
    local desc="$1"
    shift
    local out
    if ! out="$("$@" 2>&1)"; then
        fail "${desc}: command failed; output:\n${out}"
    fi
    ok "${desc}"
}

required_docs=(
    LICENSE THIRD_PARTY.md SUPPLY_CHAIN.md INSTALL.md PACKAGING.md UPGRADE.md
    ADMIN.md USER.md RUNBOOK.md KNOWN_ISSUES.md CHANGELOG.md
)
assert_staged_docs() {
    local stage="$1" label="$2" doc
    for doc in "${required_docs[@]}"; do
        [[ -f "${stage}/usr/share/doc/sentinel/${doc}" && ! -L "${stage}/usr/share/doc/sentinel/${doc}" ]] \
            || fail "${label}: missing staged doc ${doc}"
        [[ "$(stat -c %a "${stage}/usr/share/doc/sentinel/${doc}")" == "644" ]] \
            || fail "${label}: staged doc ${doc} mode is $(stat -c %a "${stage}/usr/share/doc/sentinel/${doc}"), expected 644"
    done
    [[ -f "${stage}/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json" ]] \
        || fail "${label}: missing staged SBOM"
    [[ "$(stat -c %a "${stage}/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json")" == "644" ]] \
        || fail "${label}: staged SBOM mode is not 644"
    local backfill_sql="${stage}/usr/share/sentinel/clickhouse/backfill-et-classification.sql"
    [[ -f "${backfill_sql}" && ! -L "${backfill_sql}" ]] \
        || fail "${label}: missing staged ClickHouse backfill SQL"
    [[ "$(stat -c %a "${backfill_sql}")" == "644" ]] \
        || fail "${label}: staged ClickHouse backfill SQL mode is not 644"
}

tar_base="$(basename "${valid_tar}")"
base_dir="${work}/base"
mkdir -p "${base_dir}"
base_tar="${base_dir}/${tar_base}"
cp "${valid_tar}" "${base_tar}"
cp "${valid_sidecar}" "${base_tar}.sha256"

# --- baseline -------------------------------------------------------------

expect_ok "baseline verify-package passes" "${verify[@]}" "${base_tar}"
tmp_link_real="${work}/tmp-real"
tmp_link="${work}/tmp-link"
mkdir -p "${tmp_link_real}"
ln -s "${tmp_link_real}" "${tmp_link}"
expect_ok "verify works when TMPDIR is a symlink" \
    env TMPDIR="${tmp_link}" "${verify[@]}" "${base_tar}"

# --- sidecar checks -------------------------------------------------------

no_sidecar_dir="${work}/no-sidecar"
mkdir -p "${no_sidecar_dir}"
no_sidecar_tar="${no_sidecar_dir}/${tar_base}"
cp "${valid_tar}" "${no_sidecar_tar}"
expect_fail "verify requires sidecar" "sidecar checksum missing" "${verify[@]}" "${no_sidecar_tar}"
no_sidecar_dest="${work}/no-sidecar-dest"
expect_fail "install requires sidecar" "sidecar checksum missing" \
    "${install[@]}" --from "${no_sidecar_tar}" --destdir "${no_sidecar_dest}" --no-systemd --no-admin
[[ ! -e "${no_sidecar_dest}" ]] || fail "install created destdir despite missing sidecar"

bad_hash_dir="${work}/bad-hash"
mkdir -p "${bad_hash_dir}"
bad_hash_tar="${bad_hash_dir}/${tar_base}"
cp "${valid_tar}" "${bad_hash_tar}"
cp "${valid_sidecar}" "${bad_hash_tar}.sha256"
sed -i 's/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' \
    "${bad_hash_tar}.sha256"
expect_fail "verify rejects sidecar hash mismatch" "sha256 mismatch|hash" "${verify[@]}" "${bad_hash_tar}"
expect_fail "install rejects sidecar hash mismatch" "sha256 mismatch|hash" \
    "${install[@]}" --from "${bad_hash_tar}" --destdir "${work}/bad-hash-dest" --no-systemd --no-admin

wrong_name_dir="${work}/wrong-name"
mkdir -p "${wrong_name_dir}"
wrong_name_tar="${wrong_name_dir}/${tar_base}"
cp "${valid_tar}" "${wrong_name_tar}"
good_sha="$(sha256sum "${valid_tar}" | awk '{print $1}')"
printf '%s  other-%s\n' "${good_sha}" "${tar_base}" > "${wrong_name_tar}.sha256"
expect_fail "verify rejects sidecar wrong filename" "sidecar checksum names" "${verify[@]}" "${wrong_name_tar}"
expect_fail "install rejects sidecar wrong filename" "sidecar checksum names" \
    "${install[@]}" --from "${wrong_name_tar}" --destdir "${work}/wrong-name-dest" --no-systemd --no-admin

multi_dir="${work}/multi-sidecar"
mkdir -p "${multi_dir}"
multi_tar="${multi_dir}/${tar_base}"
cp "${valid_tar}" "${multi_tar}"
cp "${valid_sidecar}" "${multi_tar}.sha256"
printf '%s  %s\n' "${good_sha}" "${tar_base}" >> "${multi_tar}.sha256"
expect_fail "verify rejects multi-line sidecar" "exactly one line" "${verify[@]}" "${multi_tar}"

# --- explicit --sha256 alternative for install -----------------------------

sha_dest="${work}/sha-dest"
expect_ok "install accepts explicit --sha256 without sidecar" \
    "${install[@]}" --from "${no_sidecar_tar}" --sha256 "${good_sha}" \
    --destdir "${sha_dest}" --no-systemd --no-admin
[[ -x "${sha_dest}/usr/bin/sentinel" ]] || fail "install with --sha256 did not place binary"
expect_fail "install rejects wrong --sha256" "sha256 mismatch" \
    "${install[@]}" --from "${no_sidecar_tar}" --sha256 "$(printf '0%.0s' {1..64})" \
    --destdir "${work}/wrong-sha-dest" --no-systemd --no-admin
expect_fail "install rejects malformed --sha256" "64 hex" \
    "${install[@]}" --from "${no_sidecar_tar}" --sha256 "abc" \
    --destdir "${work}/malformed-sha-dest" --no-systemd --no-admin

# --- archive/member/manifest negative fixtures ----------------------------

make_fixture() {
    local mode="$1" dir_name="$2"
    local dir="${work}/fixtures/${dir_name}"
    mkdir -p "${dir}"
    local dst="${dir}/${tar_base}"
    "${fixtures[@]}" repack "${base_tar}" "${dst}" "${mode}" || fail "fixture ${mode} failed"
    printf '%s\n' "${dst}"
}

tamper_tar="$(make_fixture tamper-file tamper)"
expect_fail "verify detects tampered file content" "SHA256SUMS" "${verify[@]}" "${tamper_tar}"

symlink_tar="$(make_fixture add-symlink symlink)"
expect_fail "verify rejects symlink member" "symlink" "${verify[@]}" "${symlink_tar}"
symlink_dest="${work}/symlink-install-dest"
expect_fail "install rejects symlink member" "symlink" \
    "${install[@]}" --from "${symlink_tar}" --destdir "${symlink_dest}" --no-systemd --no-admin
[[ ! -e "${symlink_dest}" ]] || fail "install created destdir for symlink archive"

hardlink_tar="$(make_fixture add-hardlink hardlink)"
expect_fail "verify rejects hardlink member" "hardlink" "${verify[@]}" "${hardlink_tar}"

dotdot_tar="$(make_fixture add-dotdot dotdot)"
expect_fail "verify rejects ../ member" "forbidden path component" "${verify[@]}" "${dotdot_tar}"
dotdot_dest="${work}/dotdot-install-dest"
expect_fail "install rejects ../ member" "forbidden path component" \
    "${install[@]}" --from "${dotdot_tar}" --destdir "${dotdot_dest}" --no-systemd --no-admin

absolute_tar="$(make_fixture add-absolute absolute)"
expect_fail "verify rejects absolute member" "absolute path" "${verify[@]}" "${absolute_tar}"

duplicate_tar="$(make_fixture add-duplicate duplicate)"
expect_fail "verify rejects duplicate member" "duplicate archive member" "${verify[@]}" "${duplicate_tar}"

setuid_tar="$(make_fixture setuid-mode setuid)"
expect_fail "verify rejects setuid mode" "setuid/setgid/sticky" "${verify[@]}" "${setuid_tar}"

groupwrite_tar="$(make_fixture group-write group-write)"
expect_fail "verify rejects group/other writable mode" "group/other writable" "${verify[@]}" "${groupwrite_tar}"

control_tar="$(make_fixture add-control add-control)"
expect_fail "verify rejects control-character member name" "control character" "${verify[@]}" "${control_tar}"

sparse_tar="$(make_fixture add-sparse add-sparse)"
expect_fail "verify rejects sparse member" "sparse" "${verify[@]}" "${sparse_tar}"

dirmode_tar="$(make_fixture dir-mode dir-mode)"
expect_fail "verify rejects non-0755 directory" "directory mode must be 0755" "${verify[@]}" "${dirmode_tar}"

sums_escape_tar="$(make_fixture sums-escape sums-escape)"
expect_fail "verify rejects SHA256SUMS path escape" "SHA256SUMS" "${verify[@]}" "${sums_escape_tar}"

sums_control_tar="$(make_fixture sums-control sums-control)"
expect_fail "verify rejects SHA256SUMS control character" "SHA256SUMS" "${verify[@]}" "${sums_control_tar}"

manifest_escape_tar="$(make_fixture manifest-escape manifest-escape)"
expect_fail "verify rejects manifest files path escape" "manifest" "${verify[@]}" "${manifest_escape_tar}"

license_escape_tar="$(make_fixture manifest-license-escape license-escape)"
expect_fail "verify rejects manifest license path escape" "manifest" "${verify[@]}" "${license_escape_tar}"

token_bad_tar="$(make_fixture token-bad token-bad)"
expect_fail "verify rejects invalid asset_token" "asset_token" "${verify[@]}" "${token_bad_tar}"

leak_tar="$(make_fixture leak-doc leak-doc)"
expect_fail "verify detects host path leak" "leak" "${verify[@]}" "${leak_tar}"

# --- N2: source symlink rejection and private copy snapshot --------------

symlink_src_dir="${work}/symlink-source"
mkdir -p "${symlink_src_dir}"
ln -s "${base_tar}" "${symlink_src_dir}/${tar_base}"
copy_sidecar_to() {
    local src="$1" dst="$2"
    cp "${src}" "${dst}"
}
copy_sidecar_to "${base_tar}.sha256" "${symlink_src_dir}/${tar_base}.sha256"
expect_fail "verify rejects symlink source tarball" "regular file" \
    "${verify[@]}" "${symlink_src_dir}/${tar_base}"
expect_fail "install rejects symlink source tarball" "regular file" \
    "${install[@]}" --from "${symlink_src_dir}/${tar_base}" \
    --destdir "${work}/symlink-src-dest" --no-systemd --no-admin

n2_src_dir="${work}/n2/src"
n2_priv_root="${work}/n2/private"
mkdir -p "${n2_src_dir}"
cp "${base_tar}" "${n2_src_dir}/${tar_base}"
cp "${base_tar}.sha256" "${n2_src_dir}/${tar_base}.sha256"
n2_private="$(bash -c '
    set -euo pipefail
    source "$1"
    priv=$(archive_stage_tarball "$3" "$2")
    archive_stage_sidecar "$3" "$priv"
    printf "%s" "$priv"
' _ "${repo_root}/scripts/lib/archive.sh" "${n2_priv_root}" "${n2_src_dir}/${tar_base}")" \
    || fail "failed to stage private N2 copy"
[[ "${n2_private}" == "${n2_priv_root}/input/${tar_base}" ]] \
    || fail "private copy is not in the 0700 work/input directory: ${n2_private}"
printf 'garbage-replaced-original' > "${n2_src_dir}/${tar_base}"
printf 'garbage-sidecar' > "${n2_src_dir}/${tar_base}.sha256"
expect_ok "private snapshot survives original path replacement" \
    bash -c '
        set -euo pipefail
        source "$1"
        archive_verify_sidecar "$2"
        archive_check "$2" >/dev/null
    ' _ "${repo_root}/scripts/lib/archive.sh" "${n2_private}"

# --- N1: live-root helper rejects symlink components ----------------------

n1_root="${work}/n1tree"
n1_outside="${work}/n1-outside"
mkdir -p "${n1_root}/var/lib/sentinel" "${n1_outside}"
ln -s "${n1_outside}" "${n1_root}/var/lib/sentinel/pcap"
expect_fail "live-root path helper rejects symlink component" "symlink path component" \
    bash -c '
        set -euo pipefail
        paths_die() { printf "[paths] ERROR: %s\n" "$*" >&2; exit 1; }
        source "$1"
        checked_system_path "$2"
    ' _ "${repo_root}/scripts/lib/paths.sh" "${n1_root}/var/lib/sentinel/pcap"
n1_clean="${work}/n1-clean"
mkdir -p "${n1_clean}/var/lib/sentinel/pcap"
expect_ok "live-root path helper accepts real directories" \
    bash -c '
        set -euo pipefail
        paths_die() { printf "[paths] ERROR: %s\n" "$*" >&2; exit 1; }
        source "$1"
        checked_system_path "$2" >/dev/null
    ' _ "${repo_root}/scripts/lib/paths.sh" "${n1_clean}/var/lib/sentinel/pcap"
ln -s "${work}/does-not-exist" "${n1_clean}/var/lib/sentinel/dangling"
expect_fail "live-root path helper rejects dangling symlink" "symlink path component" \
    bash -c '
        set -euo pipefail
        paths_die() { printf "[paths] ERROR: %s\n" "$*" >&2; exit 1; }
        source "$1"
        checked_system_path "$2"
    ' _ "${repo_root}/scripts/lib/paths.sh" "${n1_clean}/var/lib/sentinel/dangling"

# --- archive entry/size limits -------------------------------------------

expect_fail "verify enforces archive entry limit" "too many archive entries" \
    env SENTINEL_ARCHIVE_MAX_ENTRIES=3 "${verify[@]}" "${base_tar}"
expect_fail "verify enforces archive file size limit" "larger than" \
    env SENTINEL_ARCHIVE_MAX_FILE_BYTES=10 "${verify[@]}" "${base_tar}"

# --- exact version token check (fake binary reports 0.1.0-rc) -------------

fake_dir="${work}/fake"
mkdir -p "${fake_dir}"
fake_tar="${fake_dir}/sentinel-0.1.0-linux-x86_64.tar.gz"
"${fixtures[@]}" fake-package "${fake_tar}" || fail "fake package generation failed"
expect_fail "verify requires exact version token" "does not exactly match" "${verify[@]}" "${fake_tar}"

# --- leak scanner direct tests -------------------------------------------

leak_dir="${work}/leak-scan"
mkdir -p "${leak_dir}"
printf 'path=/home/alice/secret/file\n' > "${leak_dir}/doc.txt"
expect_fail "leak scanner flags host home path" "host home path" \
    python3 "${repo_root}/scripts/lib/leak_scan.py" "${leak_dir}"
printf 'path=C:\\Users\\alice\\file\n' > "${leak_dir}/doc.txt"
expect_fail "leak scanner flags Windows user path" "Windows home path" \
    python3 "${repo_root}/scripts/lib/leak_scan.py" "${leak_dir}"
printf 'path=/build/sentinel\n' > "${leak_dir}/doc.txt"
expect_ok "leak scanner accepts clean file" \
    python3 "${repo_root}/scripts/lib/leak_scan.py" "${leak_dir}"

# --- package.sh early version consistency gate ----------------------------

expect_fail "package.sh rejects --version mismatch" "does not match Cargo.toml" \
    bash "${repo_root}/scripts/package.sh" --version 9.9.9 --out "${work}/pkg-out"

# --- install prefix/destdir guards ---------------------------------------

for bad_prefix in "/../../usr" "relative/usr" "/usr/../etc" "/"; do
    expect_fail "install rejects prefix ${bad_prefix}" "prefix" \
        "${install[@]}" --from "${base_tar}" --prefix "${bad_prefix}" \
        --destdir "${work}/prefix-dest" --no-systemd --no-admin
done
expect_fail "install rejects prefix empty" "prefix" \
    "${install[@]}" --from "${base_tar}" --prefix= --destdir "${work}/prefix-dest" --no-systemd --no-admin
expect_fail "install rejects prefix special chars" "unsupported characters" \
    "${install[@]}" --from "${base_tar}" --prefix "/usr/local&evil" \
    --destdir "${work}/prefix-dest" --no-systemd --no-admin

expect_fail "install rejects --destdir /" "destdir" \
    "${install[@]}" --from "${base_tar}" --destdir / --no-systemd --no-admin
expect_fail "install rejects --destdir empty" "must not be empty" \
    "${install[@]}" --from "${base_tar}" --destdir= --no-systemd --no-admin
expect_fail "install rejects relative --destdir" "must be absolute" \
    "${install[@]}" --from "${base_tar}" --destdir relative/stage --no-systemd --no-admin
expect_fail "install rejects --destdir with .." "forbidden path component" \
    "${install[@]}" --from "${base_tar}" --destdir "${work}/../escape" --no-systemd --no-admin

mkdir -p "${work}/outside-dest"
ln -s "${work}/outside-dest" "${work}/link-dest"
expect_fail "install rejects symlink --destdir" "must not be a symlink" \
    "${install[@]}" --from "${base_tar}" --destdir "${work}/link-dest" --no-systemd --no-admin

escape_stage="${work}/escape-stage"
escape_out="${work}/escape-outside"
mkdir -p "${escape_stage}/dest" "${escape_out}"
ln -s "${escape_out}" "${escape_stage}/dest/etc"
expect_fail "install rejects symlink inside destdir" "symlink path component" \
    "${install[@]}" --from "${base_tar}" --destdir "${escape_stage}/dest" --no-systemd --no-admin
[[ -z "$(ls -A "${escape_out}")" ]] || fail "install escaped destdir via symlink"
[[ ! -e "${escape_stage}/dest/usr/bin/sentinel" ]] || fail "install wrote files despite symlink guard"

# --- staging auto no-user, no host commands, config protection -----------

fakebin="${work}/fakebin"
fakecalls="${work}/fake-calls.log"
mkdir -p "${fakebin}"
for cmd in useradd groupadd usermod chown userdel groupdel systemctl; do
    cat > "${fakebin}/${cmd}" <<EOF
#!/bin/sh
printf '%s %s\\n' "${cmd}" "\$*" >> "${fakecalls}"
exit 97
EOF
    chmod +x "${fakebin}/${cmd}"
done

stage="${work}/stage"
install_out=""
if ! install_out="$(PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${stage}" --no-systemd --no-admin 2>&1)"; then
    fail "staging install without --no-user failed:\n${install_out}"
fi
[[ "${install_out}" == *"user/group creation and ownership changes are disabled"* ]] \
    || fail "staging install did not warn about forced no-user:\n${install_out}"
[[ "${install_out}" == *"user/group creation and ownership changes were disabled"* ]] \
    || fail "staging summary is not truthful:\n${install_out}"
[[ ! -s "${fakecalls}" ]] || fail "staging install invoked host user/systemd commands:\n$(cat "${fakecalls}")"
[[ "$(stat -c %a "${stage}/etc/sentinel/sentinel.toml")" == "640" ]] || fail "staged config mode is not 640"
[[ -x "${stage}/usr/bin/sentinel" ]] || fail "staged binary missing"
[[ -f "${stage}/usr/lib/sentinel/scripts/lib/archive_check.py" ]] || fail "staged libs missing"
[[ -x "${stage}/usr/lib/sentinel/scripts/service-control-helper.py" ]] \
    || fail "staged service-control-helper.py missing or not executable"
[[ -d "${stage}/var/lib/sentinel/upgrade" ]] \
    || fail "staged upgrade state directory is not a directory"
[[ "$(stat -c %a "${stage}/var/lib/sentinel/upgrade")" == "700" ]] \
    || fail "staged upgrade state directory mode is not 700"
[[ -d "${stage}/etc/systemd/timesyncd.conf.d" \
    && ! -L "${stage}/etc/systemd/timesyncd.conf.d" ]] \
    || fail "staged NTP timesyncd.conf.d directory missing"
[[ "$(stat -c %a "${stage}/etc/systemd/timesyncd.conf.d")" == "755" ]] \
    || fail "staged NTP timesyncd.conf.d mode is $(stat -c %a "${stage}/etc/systemd/timesyncd.conf.d"), expected 755"
[[ -z "$(ls -A "${stage}/etc/systemd/timesyncd.conf.d")" ]] \
    || fail "staging install wrote NTP configuration content"
[[ ! -e "${stage}/etc/chrony/sources.d" ]] \
    || fail "staging install created chrony sources.d without /etc/chrony"
[[ ! -e "${stage}/etc/systemd/system/sentinel-control.socket" ]] \
    || fail "staging --no-systemd installed control socket unit"
assert_staged_docs "${stage}" "staging install"
ok "staging install forces no-user and avoids host commands"

expect_fail "install rejects --init-admin with --destdir" "not supported with --destdir" \
    "${install[@]}" --from "${base_tar}" --destdir "${work}/stage-admin" --no-systemd --init-admin=admin
[[ ! -e "${work}/stage-admin" ]] || fail "install created destdir for rejected --init-admin"

expect_fail "installed-copy install.sh needs --from" "installed copy.*--from|--from PATH" \
    env PATH="${fakebin}:${PATH}" bash "${stage}/usr/lib/sentinel/scripts/install.sh" \
    --destdir "${work}/installed-copy-dest" --no-systemd --no-admin
[[ ! -e "${work}/installed-copy-dest" ]] || fail "installed-copy detection created destdir"

# N1 real install.sh call path through test-only virtual live root
live_ok="${work}/live-ok"
mkdir -p "${live_ok}"
expect_ok "test-only virtual live root install succeeds" \
    env SENTINEL_TEST_LIVE_ROOT="${live_ok}" SENTINEL_INSTALL_TEST_LIVE_ROOT=1 \
    PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --no-systemd --no-user --no-start --no-admin
[[ -x "${live_ok}/usr/bin/sentinel" ]] || fail "virtual live-root binary missing"
[[ "$(stat -c %a "${live_ok}/etc/sentinel/sentinel.toml")" == "640" ]] \
    || fail "virtual live-root config mode is not 640"
assert_staged_docs "${live_ok}" "virtual live-root install"
[[ ! -s "${fakecalls}" ]] || fail "virtual live-root install invoked host commands:\\n$(cat "${fakecalls}")"

live_nouser="${work}/live-nouser"
mkdir -p "${live_nouser}"
live_nouser_out="$(env SENTINEL_TEST_LIVE_ROOT="${live_nouser}" SENTINEL_INSTALL_TEST_LIVE_ROOT=1 \
    PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --no-systemd --no-start --no-admin 2>&1)" \
    || fail "virtual live root without --no-user failed:\\n${live_nouser_out}"
[[ "${live_nouser_out}" == *"--no-user forced"* ]] \
    || fail "virtual live root without --no-user did not warn about forced no-user:\\n${live_nouser_out}"
[[ "${live_nouser_out}" == *"user/group creation and ownership changes were disabled (forced no-user)"* ]] \
    || fail "virtual live-root summary is not truthful:\\n${live_nouser_out}"
[[ -x "${live_nouser}/usr/bin/sentinel" ]] || fail "virtual live-root (forced no-user) binary missing"
[[ "$(stat -c %a "${live_nouser}/etc/sentinel/sentinel.toml")" == "640" ]] \
    || fail "virtual live-root (forced no-user) config mode is not 640"
assert_staged_docs "${live_nouser}" "virtual live-root (forced no-user) install"
[[ ! -s "${fakecalls}" ]] || fail "virtual live-root without --no-user invoked host commands:\\n$(cat "${fakecalls}")"
ok "virtual live root forces no-user when omitted (no host commands, truthful summary)"

live_noopt="${work}/live-noopt"
mkdir -p "${live_noopt}"
expect_fail "test live root requires explicit opt-in switch" "test-only override" \
    env SENTINEL_TEST_LIVE_ROOT="${live_noopt}" PATH="${fakebin}:${PATH}" \
    "${install[@]}" --from "${base_tar}" --no-systemd --no-user --no-start --no-admin
[[ ! -e "${live_noopt}/etc" ]] || fail "test live root wrote despite missing opt-in"

live_bad="${work}/live-bad"
live_out="${work}/live-outside"
mkdir -p "${live_bad}/var/lib" "${live_out}"
chmod 0700 "${live_out}"
ln -s "${live_out}" "${live_bad}/var/lib/sentinel"
expect_fail "virtual live root install rejects intermediate symlink" "symlink path component" \
    env SENTINEL_TEST_LIVE_ROOT="${live_bad}" SENTINEL_INSTALL_TEST_LIVE_ROOT=1 \
    PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --no-systemd --no-user --no-start --no-admin
[[ "$(stat -c %a "${live_out}")" == "700" ]] || fail "virtual live-root symlink target was chmod'ed"
[[ -z "$(ls -A "${live_out}")" ]] || fail "virtual live-root install wrote through symlink"
[[ ! -s "${fakecalls}" ]] || fail "failed virtual live-root install invoked host commands"

live_dang="${work}/live-dang"
mkdir -p "${live_dang}/usr/bin"
dangling_target="${work}/outside-dangling-file"
ln -s "${dangling_target}" "${live_dang}/usr/bin/sentinel"
expect_fail "virtual live root install rejects dangling final symlink" "symlink path component" \
    env SENTINEL_TEST_LIVE_ROOT="${live_dang}" SENTINEL_INSTALL_TEST_LIVE_ROOT=1 \
    PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --no-systemd --no-user --no-start --no-admin
[[ ! -e "${dangling_target}" && ! -L "${dangling_target}" ]] \
    || fail "virtual live-root dangling symlink target was created outside root"

# packaged install.sh finds its own ../lib and works from the tarball
unpacked="${work}/unpacked"
mkdir -p "${unpacked}"
tar -xzf "${base_tar}" -C "${unpacked}"
pkg_dir="${unpacked}/$(basename "${tar_base}" .tar.gz)"
[[ -f "${pkg_dir}/share/sentinel/scripts/install.sh" ]] || fail "packaged install.sh missing"
[[ -f "${pkg_dir}/share/sentinel/clickhouse/backfill-et-classification.sql" ]] \
    || fail "packaged ClickHouse backfill SQL missing"
expect_ok "packaged install.sh uses bundled libs" \
    env PATH="${fakebin}:${PATH}" bash "${pkg_dir}/share/sentinel/scripts/install.sh" \
    --from "${base_tar}" --destdir "${work}/stage-pkg" --no-systemd --no-admin
assert_staged_docs "${work}/stage-pkg" "packaged install"
[[ ! -s "${fakecalls}" ]] || fail "packaged install invoked host user/systemd commands"
expect_ok "packaged install.sh auto-detects extracted package without --from" \
    env PATH="${fakebin}:${PATH}" bash "${pkg_dir}/share/sentinel/scripts/install.sh" \
    --destdir "${work}/stage-pkg-auto" --no-systemd --no-admin
[[ -x "${work}/stage-pkg-auto/usr/bin/sentinel" ]] || fail "auto-detected package install missing binary"
assert_staged_docs "${work}/stage-pkg-auto" "auto-detected packaged install"

# Repository-checkout install path (uses target/release/sentinel built by package.sh)
repo_stage="${work}/stage-repo"
expect_ok "repository checkout staging install" \
    env PATH="${fakebin}:${PATH}" bash "${repo_root}/scripts/install.sh" \
    --from "${repo_root}" --destdir "${repo_stage}" --no-systemd --no-admin
assert_staged_docs "${repo_stage}" "repository checkout install"
[[ ! -s "${fakecalls}" ]] || fail "repository checkout install invoked host user/systemd commands"

# config preservation and --force backup
cfg_stage="${work}/stage-cfg"
expect_ok "config protection: initial install" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${cfg_stage}" --no-systemd --no-admin
printf '\n# local edit\n' >> "${cfg_stage}/etc/sentinel/sentinel.toml"
cfg_out="$(PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${cfg_stage}" --no-systemd --no-admin 2>&1)" \
    || fail "config protection rerun failed:\n${cfg_out}"
[[ "${cfg_out}" == *"preserved"* ]] || fail "config protection did not warn:\n${cfg_out}"
grep -q '# local edit' "${cfg_stage}/etc/sentinel/sentinel.toml" || fail "existing config was overwritten"
expect_ok "config protection: --force backup" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${cfg_stage}" --no-systemd --no-admin --force
! grep -q '# local edit' "${cfg_stage}/etc/sentinel/sentinel.toml" || fail "--force did not replace config"
compgen -G "${cfg_stage}/etc/sentinel/sentinel.toml.bak.*" >/dev/null \
    || fail "--force did not create config backup"
cfg_bak="$(compgen -G "${cfg_stage}/etc/sentinel/sentinel.toml.bak.*" | head -n 1)"
[[ "$(stat -c %a "${cfg_bak}")" == "640" ]] \
    || fail "backup config mode is $(stat -c %a "${cfg_bak}"), expected 640"
grep -q '# local edit' "${cfg_bak}" || fail "backup config does not contain the previous content"

# N3: --force backup path must reject a dangling symlink and not write outside
datebin="${work}/datebin"
mkdir -p "${datebin}"
cat > "${datebin}/date" <<'EOF'
#!/bin/sh
printf '20260101T000000Z\n'
EOF
chmod +x "${datebin}/date"
dangling_stage="${work}/stage-dangling"
expect_ok "dangling backup setup install" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${dangling_stage}" --no-systemd --no-admin
printf '\n# dangling backup edit\n' >> "${dangling_stage}/etc/sentinel/sentinel.toml"
dangling_outside="${work}/dangling-outside-escape"
ln -s "${dangling_outside}" \
    "${dangling_stage}/etc/sentinel/sentinel.toml.bak.20260101T000000Z"
expect_fail "install --force rejects dangling symlink backup path" "symlink path component|refusing symlink" \
    env PATH="${datebin}:${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${dangling_stage}" --no-systemd --no-admin --force
[[ ! -e "${dangling_outside}" ]] || fail "dangling backup symlink wrote outside destdir"
grep -q '# dangling backup edit' "${dangling_stage}/etc/sentinel/sentinel.toml" \
    || fail "config changed despite rejected backup"

dirlink_stage="${work}/stage-dirlink"
expect_ok "directory-symlink backup setup install" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${dirlink_stage}" --no-systemd --no-admin
printf '\n# dirlink backup edit\n' >> "${dirlink_stage}/etc/sentinel/sentinel.toml"
dirlink_outside="${work}/dirlink-outside"
mkdir -p "${dirlink_outside}"
ln -s "${dirlink_outside}" \
    "${dirlink_stage}/etc/sentinel/sentinel.toml.bak.20260101T000000Z"
expect_fail "install --force rejects directory-symlink backup path" "symlink path component|refusing symlink" \
    env PATH="${datebin}:${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${dirlink_stage}" --no-systemd --no-admin --force
[[ -z "$(ls -A "${dirlink_outside}")" ]] || fail "directory-symlink backup wrote outside destdir"
grep -q '# dirlink backup edit' "${dirlink_stage}/etc/sentinel/sentinel.toml" \
    || fail "config changed despite rejected directory-symlink backup"

# prefix unit rewrite and reverse uninstall (systemd units staged, no systemctl)
local_stage="${work}/stage-local"
expect_ok "prefix unit rewrite staging install" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --prefix /usr/local --destdir "${local_stage}" --systemd --no-admin
unit_local="${local_stage}/etc/systemd/system/sentinel.service"
[[ -f "${unit_local}" ]] || fail "staged systemd unit missing"
grep -Fxq 'ExecStart=/usr/local/bin/sentinel serve --config /etc/sentinel/sentinel.toml' "${unit_local}" \
    || fail "unit ExecStart was not rewritten safely"
control_socket_local="${local_stage}/etc/systemd/system/sentinel-control.socket"
control_service_local="${local_stage}/etc/systemd/system/sentinel-control@.service"
[[ -f "${control_socket_local}" ]] || fail "staged control socket unit missing"
[[ -f "${control_service_local}" ]] || fail "staged control helper unit missing"
[[ "$(stat -c %a "${control_socket_local}")" == "644" ]] \
    || fail "staged control socket unit mode is not 644"
[[ "$(stat -c %a "${control_service_local}")" == "644" ]] \
    || fail "staged control helper unit mode is not 644"
grep -Fxq 'ListenStream=/run/sentinel-control/control.sock' "${control_socket_local}" \
    || fail "staged control socket ListenStream mismatch"
grep -Fxq 'SocketMode=0600' "${control_socket_local}" \
    || fail "staged control socket mode mismatch"
grep -Fxq 'MaxConnections=8' "${control_socket_local}" \
    || fail "staged control socket MaxConnections mismatch"
grep -Fxq 'TriggerLimitBurst=20' "${control_socket_local}" \
    || fail "staged control socket TriggerLimitBurst mismatch"
grep -Fxq 'ExecStart=/usr/local/lib/sentinel/scripts/service-control-helper.py' \
    "${control_service_local}" \
    || fail "control helper ExecStart was not rewritten safely"
[[ -x "${local_stage}/usr/local/lib/sentinel/scripts/service-control-helper.py" ]] \
    || fail "prefixed control helper missing or not executable"
[[ "$(stat -c %a "${local_stage}/usr/local/lib/sentinel/scripts/service-control-helper.py")" == "755" ]] \
    || fail "prefixed control helper mode is not 755"
[[ -x "${local_stage}/usr/local/bin/sentinel" ]] || fail "prefixed binary missing"
expect_ok "staged unit uninstall" \
    env PATH="${fakebin}:${PATH}" "${uninstall[@]}" --prefix /usr/local \
    --destdir "${local_stage}" --systemd --purge --no-user
[[ ! -e "${unit_local}" ]] || fail "staged unit not removed"
[[ ! -e "${control_socket_local}" ]] || fail "staged control socket not removed"
[[ ! -e "${control_service_local}" ]] || fail "staged control helper unit not removed"
[[ ! -e "${local_stage}/usr/local/lib/sentinel/scripts/service-control-helper.py" ]] \
    || fail "staged control helper script not removed"
[[ ! -s "${fakecalls}" ]] || fail "staging/uninstall invoked host user/systemd commands:\n$(cat "${fakecalls}")"

# NTP drop-in directories on install and sentinel-only cleanup on uninstall
ntp_stage="${work}/stage-ntp"
mkdir -p "${ntp_stage}/etc/chrony"
expect_ok "staging install creates NTP drop-in directories" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${ntp_stage}" --no-systemd --no-admin
ntp_ts_dir="${ntp_stage}/etc/systemd/timesyncd.conf.d"
ntp_chrony_dir="${ntp_stage}/etc/chrony/sources.d"
[[ -d "${ntp_ts_dir}" && ! -L "${ntp_ts_dir}" ]] \
    || fail "staged timesyncd.conf.d missing"
[[ "$(stat -c %a "${ntp_ts_dir}")" == "755" ]] \
    || fail "staged timesyncd.conf.d mode is $(stat -c %a "${ntp_ts_dir}"), expected 755"
[[ -d "${ntp_chrony_dir}" && ! -L "${ntp_chrony_dir}" ]] \
    || fail "staged chrony sources.d missing when /etc/chrony exists"
[[ "$(stat -c %a "${ntp_chrony_dir}")" == "755" ]] \
    || fail "staged chrony sources.d mode is $(stat -c %a "${ntp_chrony_dir}"), expected 755"
[[ -z "$(ls -A "${ntp_ts_dir}")" && -z "$(ls -A "${ntp_chrony_dir}")" ]] \
    || fail "staging install wrote NTP configuration files"
printf 'managed\n' > "${ntp_ts_dir}/sentinel.conf"
printf 'managed\n' > "${ntp_chrony_dir}/sentinel.sources"
expect_ok "staged uninstall removes sentinel NTP drop-ins and empty dirs" \
    env PATH="${fakebin}:${PATH}" "${uninstall[@]}" --destdir "${ntp_stage}" \
    --systemd --no-user
[[ ! -e "${ntp_ts_dir}/sentinel.conf" && ! -e "${ntp_ts_dir}" ]] \
    || fail "staged uninstall left sentinel timesyncd drop-in or empty dir"
[[ ! -e "${ntp_chrony_dir}/sentinel.sources" && ! -e "${ntp_chrony_dir}" ]] \
    || fail "staged uninstall left sentinel chrony drop-in or empty dir"
[[ ! -s "${fakecalls}" ]] || fail "staged NTP uninstall invoked host commands"
ok "staged uninstall removes only sentinel NTP drop-ins"

ntp_keep_stage="${work}/stage-ntp-keep"
mkdir -p "${ntp_keep_stage}/etc/chrony"
expect_ok "staging install for NTP keep test" \
    env PATH="${fakebin}:${PATH}" "${install[@]}" --from "${base_tar}" \
    --destdir "${ntp_keep_stage}" --no-systemd --no-admin
keep_ts_dir="${ntp_keep_stage}/etc/systemd/timesyncd.conf.d"
keep_chrony_dir="${ntp_keep_stage}/etc/chrony/sources.d"
printf 'managed\n' > "${keep_ts_dir}/sentinel.conf"
printf 'keep\n' > "${keep_ts_dir}/other.conf"
printf 'managed\n' > "${keep_chrony_dir}/sentinel.sources"
printf 'keep\n' > "${keep_chrony_dir}/other.sources"
expect_ok "staged uninstall keeps non-sentinel NTP files" \
    env PATH="${fakebin}:${PATH}" "${uninstall[@]}" --destdir "${ntp_keep_stage}" \
    --systemd --no-user
[[ ! -e "${keep_ts_dir}/sentinel.conf" ]] \
    || fail "staged uninstall left sentinel.conf"
[[ -f "${keep_ts_dir}/other.conf" && "$(cat "${keep_ts_dir}/other.conf")" == "keep" ]] \
    || fail "staged uninstall removed or changed non-sentinel timesyncd file"
[[ ! -e "${keep_chrony_dir}/sentinel.sources" ]] \
    || fail "staged uninstall left sentinel.sources"
[[ -f "${keep_chrony_dir}/other.sources" \
    && "$(cat "${keep_chrony_dir}/other.sources")" == "keep" ]] \
    || fail "staged uninstall removed or changed non-sentinel chrony file"
[[ -d "${keep_ts_dir}" && -d "${keep_chrony_dir}" ]] \
    || fail "staged uninstall removed non-empty NTP directories"
[[ ! -s "${fakecalls}" ]] || fail "staged NTP keep uninstall invoked host commands"
ok "staged uninstall keeps non-sentinel NTP drop-in files"

# uninstall staged auto mode (no --no-user) never invokes user commands
expect_ok "staging uninstall without --no-user avoids host users" \
    env PATH="${fakebin}:${PATH}" "${uninstall[@]}" --destdir "${stage}" --purge
[[ ! -s "${fakecalls}" ]] || fail "staging uninstall invoked host user commands:\n$(cat "${fakecalls}")"
[[ ! -e "${stage}/etc/sentinel" && ! -e "${stage}/usr/bin/sentinel" ]] || fail "staging uninstall purge left files"

# --- uninstall guards and symlink-safe purge -----------------------------

expect_fail "uninstall rejects --destdir /" "destdir" \
    "${uninstall[@]}" --destdir / --purge
expect_fail "uninstall rejects --destdir empty" "must not be empty" \
    "${uninstall[@]}" --destdir= --purge
expect_fail "uninstall rejects relative --destdir" "must be absolute" \
    "${uninstall[@]}" --destdir relative --purge
expect_fail "uninstall rejects --destdir with .." "forbidden path component" \
    "${uninstall[@]}" --destdir "${work}/../escape" --purge
ln -s "${work}/outside-dest" "${work}/uninst-link"
expect_fail "uninstall rejects symlink --destdir" "must not be a symlink" \
    "${uninstall[@]}" --destdir "${work}/uninst-link" --purge
if [[ "$(id -u)" -ne 0 ]]; then
    expect_fail "uninstall live root requires root" "requires root" \
        "${uninstall[@]}" --no-systemd
fi

safe_final="${work}/purge-final"
safe_target="${work}/purge-target"
mkdir -p "${safe_final}/dest/etc" "${safe_target}"
printf 'keep\n' > "${safe_target}/marker"
ln -s "${safe_target}" "${safe_final}/dest/etc/sentinel"
expect_ok "purge removes final symlink safely" \
    "${uninstall[@]}" --destdir "${safe_final}/dest" --purge --no-user
[[ ! -L "${safe_final}/dest/etc/sentinel" ]] || fail "purge left final symlink behind"
[[ -f "${safe_target}/marker" ]] || fail "purge followed final symlink and deleted its target"

safe_inter="${work}/purge-inter"
safe_out2="${work}/purge-outside2"
mkdir -p "${safe_inter}/dest" "${safe_out2}"
printf 'keep2\n' > "${safe_out2}/marker"
ln -s "${safe_out2}" "${safe_inter}/dest/etc"
expect_fail "purge rejects symlink intermediate component" "symlink path component" \
    "${uninstall[@]}" --destdir "${safe_inter}/dest" --purge --no-user
[[ -f "${safe_out2}/marker" ]] || fail "purge followed an intermediate symlink"

expect_ok "service-control-helper isolated tests" \
    bash "${repo_root}/scripts/test-service-control.sh"

log "all packaging negative tests passed"
