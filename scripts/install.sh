#!/usr/bin/env bash
# Install Sentinel from a release tarball, an extracted package directory or a
# repository checkout.
#
# Usage:
#   sudo scripts/install.sh --from sentinel-<version>-linux-x86_64.tar.gz [options]
#   sudo share/sentinel/scripts/install.sh --from sentinel-<version>-linux-x86_64.tar.gz
#   sudo scripts/install.sh [--from PATH] [options]
#
# Options:
#   --from PATH          Release tarball (.tar.gz), extracted package dir, or
#                        repository root. Default: detect from this script's
#                        location.
#   --sha256 HEX         Explicit tarball sha256 (64 hex chars). Required
#                        alternative to the mandatory <tarball>.sha256 sidecar
#                        when installing from a tarball.
#   --prefix PATH        Installation prefix (default: /usr -> /usr/bin/sentinel).
#                        Restricted to [A-Za-z0-9._/-], absolute, not /, and no
#                        . or .. components.
#   --destdir DIR        Stage every target path under DIR (default: live root).
#                        DIR must be absolute, non-empty, no .. components and
#                        must not resolve to / or be a symlink. Staging forces
#                        --no-user and refuses --init-admin.
#   --systemd            Install systemd units and (on the live root) reload,
#                        enable and start sentinel.service and
#                        sentinel-control.socket.
#   --no-systemd         Do not install systemd units or call systemctl.
#                        Default: enabled unless --destdir is used.
#   --no-user            Skip sentinel/sentinel-capture user and group creation
#                        and ownership changes; file modes are still applied.
#                        Forced automatically with --destdir. On the live root
#                        it is refused with --systemd and warned with
#                        --no-systemd.
#   --config PATH        Use PATH as the sentinel configuration source instead
#                        of the packaged etc/sentinel/sentinel.toml.
#   --force              Overwrite an existing differing config or override
#                        file after saving a timestamped .bak copy.
#   --init-admin[=NAME]  Create an administrator (default name: admin) with a
#                        one-time random password printed once to stdout.
#                        Rejected with --destdir.
#   --no-admin           Do not create an administrator.
#   --no-start           With systemd, enable sentinel.service and
#                        sentinel-control.socket but do not start or restart
#                        them.
#   -h, --help           Show this help.
#
# Defaults:
#   - Existing config/override files are never overwritten silently. If they
#     differ from the package they are preserved with a warning; --force backs
#     them up to <file>.bak.<UTC timestamp> first.
#   - On a fresh live systemd install (root, no --destdir, no --no-systemd) an
#     administrator is created unless --no-admin is given. The password is sent
#     to `sentinel user add --password-stdin` on stdin and printed once to
#     stdout; change it immediately with `sentinel user passwd NAME`. Do not
#     redirect stdout to persistent logs while this runs.
#   - Installing from a tarball requires python3 for archive validation.
set -euo pipefail
umask 022

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

log() { printf '[install] %s\n' "$*"; }
warn() { printf '[install] WARN %s\n' "$*" >&2; }
die() { printf '[install] ERROR: %s\n' "$*" >&2; exit 1; }
paths_die() { die "$*"; }
need_arg() { [[ $2 -ge 2 ]] || die "$1 needs a value"; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "${script_dir}/lib/archive.sh" || ! -f "${script_dir}/lib/paths.sh" ]]; then
    die "shared libs missing next to install.sh: ${script_dir}/lib"
fi
# shellcheck source=scripts/lib/archive.sh
source "${script_dir}/lib/archive.sh"
# shellcheck source=scripts/lib/paths.sh
source "${script_dir}/lib/paths.sh"

from_path=""
prefix="/usr"
destdir_raw=""
destdir_set=0
destdir=""
live_root=""
systemd_opt=""
no_user=0
config_src_arg=""
force=0
admin_mode="auto"
admin_name=""
no_start=0
sha256_opt=""

while (($#)); do
    case "$1" in
        --from) need_arg "$1" "$#"; from_path="$2"; shift 2 ;;
        --from=*) from_path="${1#--from=}"; shift ;;
        --prefix) need_arg "$1" "$#"; prefix="$2"; shift 2 ;;
        --prefix=*) prefix="${1#--prefix=}"; shift ;;
        --destdir) need_arg "$1" "$#"; destdir_set=1; destdir_raw="$2"; shift 2 ;;
        --destdir=*) destdir_set=1; destdir_raw="${1#--destdir=}"; shift ;;
        --sha256) need_arg "$1" "$#"; sha256_opt="$2"; shift 2 ;;
        --sha256=*) sha256_opt="${1#--sha256=}"; shift ;;
        --systemd) systemd_opt=1; shift ;;
        --no-systemd) systemd_opt=0; shift ;;
        --no-user) no_user=1; shift ;;
        --config) need_arg "$1" "$#"; config_src_arg="$2"; shift 2 ;;
        --config=*) config_src_arg="${1#--config=}"; shift ;;
        --force) force=1; shift ;;
        --init-admin) admin_mode="on"; admin_name="admin"; shift ;;
        --init-admin=*) admin_mode="on"; admin_name="${1#--init-admin=}"; shift ;;
        --no-admin) admin_mode="off"; shift ;;
        --no-start) no_start=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

prefix="$(validate_prefix "${prefix}")" || exit $?

if ((destdir_set)); then
    destdir="$(validate_destdir "${destdir_raw}")" || exit $?
else
    destdir=""
fi

if [[ -z "${systemd_opt}" ]]; then
    if [[ -n "${destdir}" ]]; then
        systemd_opt=0
    else
        systemd_opt=1
    fi
fi
systemd_enabled="${systemd_opt}"

if [[ -n "${sha256_opt}" ]]; then
    sha256_opt="$(printf '%s' "${sha256_opt}" | tr 'A-F' 'a-f')"
    [[ "${sha256_opt}" =~ ^[0-9a-f]{64}$ ]] || die "--sha256 must be exactly 64 hex characters"
fi

if [[ -n "${destdir}" ]]; then
    if ((no_user == 0)); then
        warn "--destdir staging: user/group creation and ownership changes are disabled"
    fi
    no_user=1
    if [[ "${admin_mode}" == "on" ]]; then
        die "--init-admin is not supported with --destdir staging; install the files and run 'bin/sentinel --config <your-config> user add ...' manually (see docs/INSTALL.md)"
    fi
fi

# Test-only virtual live root: requires an explicit opt-in switch, cannot be
# combined with --destdir/systemd/admin actions, and is only used by
# scripts/test-packaging.sh to exercise the live-root path checks without root.
if [[ -n "${SENTINEL_TEST_LIVE_ROOT:-}" ]]; then
    [[ "${SENTINEL_INSTALL_TEST_LIVE_ROOT:-}" == "1" ]] \
        || die "SENTINEL_TEST_LIVE_ROOT is a test-only override; set SENTINEL_INSTALL_TEST_LIVE_ROOT=1 to enable"
    [[ -z "${destdir}" ]] || die "SENTINEL_TEST_LIVE_ROOT cannot be combined with --destdir"
    ((systemd_enabled == 0)) || die "SENTINEL_TEST_LIVE_ROOT requires --no-systemd"
    [[ "${admin_mode}" != "on" ]] || die "--init-admin is not supported with SENTINEL_TEST_LIVE_ROOT"
    if ((no_user == 0)); then
        warn "test-only virtual live root: --no-user forced (host user/group creation and chown disabled)"
    fi
    no_user=1
    live_root="$(validate_system_root "${SENTINEL_TEST_LIVE_ROOT}")" || exit $?
    log "TEST-ONLY virtual live root: ${live_root} (forced no-user; systemd/admin operations disabled)"
fi

if [[ -z "${destdir}" && -z "${live_root}" && "${EUID}" -ne 0 ]]; then
    die "installing into the live system requires root; use --destdir DIR for a staging install"
fi
if [[ -z "${destdir}" ]] && ((no_user == 1)) && ((systemd_enabled == 1)); then
    die "--no-user is only supported for --destdir staging or live --no-systemd installs"
fi
if [[ -z "${destdir}" && -z "${live_root}" ]] && ((no_user == 1)); then
    warn "--no-user on the live root: user/group creation and ownership changes are disabled"
fi
if [[ -n "${admin_name}" && ! "${admin_name}" =~ ^[A-Za-z0-9._@-]+$ ]]; then
    die "invalid administrator name: ${admin_name}"
fi

if ((systemd_enabled)); then
    command -v python3 >/dev/null \
        || die "python3 is required to rewrite/install systemd unit files (use --no-systemd to skip)"
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-install.XXXXXX")"
chmod 0700 "${work_dir}"
cleanup() {
    if [[ -n "${work_dir:-}" && -d "${work_dir}" ]]; then
        rm -rf "${work_dir}"
    fi
}
trap cleanup EXIT

# --- resolve source layout ------------------------------------------------

if [[ -z "${from_path}" ]]; then
    if [[ -f "${script_dir}/../deploy/systemd/sentinel.service" ]]; then
        from_path="${script_dir}/.."
    elif [[ "${script_dir}" == */lib/sentinel/scripts ]]; then
        die "this install.sh is an installed copy under ${script_dir} and cannot act as a package source; pass --from PATH (release tarball, extracted package directory or repository checkout) or use scripts/upgrade.sh"
    elif [[ -f "${script_dir}/../../../bin/sentinel" ]]; then
        from_path="${script_dir}/../../.."
    else
        die "cannot detect package or source tree; pass --from PATH"
    fi
fi

if [[ -f "${from_path}" ]]; then
    case "${from_path}" in
        *.tar.gz|*.tgz) ;;
        *) die "--from file must be a .tar.gz release tarball: ${from_path}" ;;
    esac
    command -v python3 >/dev/null || die "python3 is required to validate and unpack the release tarball"
    private_tar="$(archive_stage_tarball "${from_path}" "${work_dir}")" || exit 1
    if [[ -n "${sha256_opt}" ]]; then
        export SENTINEL_INSTALL_SHA256="${sha256_opt}"
    else
        unset SENTINEL_INSTALL_SHA256 || true
        archive_stage_sidecar "${from_path}" "${private_tar}" || exit 1
    fi
    from_root="$(archive_extract_package "${private_tar}" "${work_dir}/pkg")" || exit 1
    unset SENTINEL_INSTALL_SHA256 || true
elif [[ -d "${from_path}" ]]; then
    [[ -z "${sha256_opt}" ]] || die "--sha256 is only valid when --from is a tarball"
    from_root="$(cd "${from_path}" && pwd)"
else
    die "--from path not found: ${from_path}"
fi

if [[ -f "${from_root}/bin/sentinel" ]]; then
    layout="package"
    src_binary="${from_root}/bin/sentinel"
    src_unit="${from_root}/lib/systemd/system/sentinel.service"
    src_control_socket="${from_root}/lib/systemd/system/sentinel-control.socket"
    src_control_service="${from_root}/lib/systemd/system/sentinel-control@.service"
    src_suricata_dropin="${from_root}/lib/systemd/system/suricata.service.d/sentinel.conf"
    src_clickhouse_dropin="${from_root}/lib/systemd/system/clickhouse-server.service.d/sentinel.conf"
    src_config="${from_root}/etc/sentinel/sentinel.toml"
    src_rules_root="${from_root}/share/sentinel/rules"
    src_suricata_root="${from_root}/share/sentinel/suricata"
    src_clickhouse_root="${from_root}/share/sentinel/clickhouse"
    src_scripts_root="${from_root}/share/sentinel/scripts"
    src_doc_root="${from_root}/share/doc/sentinel"
elif [[ -f "${from_root}/deploy/systemd/sentinel.service" ]]; then
    layout="repo"
    src_binary="${SENTINEL_BINARY:-${from_root}/target/release/sentinel}"
    src_unit="${from_root}/deploy/systemd/sentinel.service"
    src_control_socket="${from_root}/deploy/systemd/sentinel-control.socket"
    src_control_service="${from_root}/deploy/systemd/sentinel-control@.service"
    src_suricata_dropin="${from_root}/deploy/systemd/suricata.service.d/sentinel.conf"
    src_clickhouse_dropin="${from_root}/deploy/systemd/clickhouse-server.service.d/sentinel.conf"
    src_config="${from_root}/config/sentinel.example.toml"
    src_rules_root="${from_root}/deploy/rules"
    src_suricata_root="${from_root}/deploy/suricata"
    src_clickhouse_root="${from_root}/deploy/clickhouse"
    src_scripts_root="${from_root}/scripts"
    src_doc_root=""
else
    die "unrecognized --from directory (expected bin/sentinel or deploy/systemd/sentinel.service): ${from_root}"
fi

if [[ -n "${config_src_arg}" ]]; then
    src_config="${config_src_arg}"
fi

require_regular() {
    local path="$1" label="$2"
    [[ -f "${path}" && ! -L "${path}" ]] \
        || die "required ${label} missing or not a regular file: ${path}"
}

require_regular "${src_binary}" "sentinel binary"
[[ -x "${src_binary}" ]] || die "sentinel binary is not executable: ${src_binary}"
require_regular "${src_config}" "config source"
require_regular "${src_unit}" "systemd unit"
require_regular "${src_control_socket}" "systemd control socket unit"
require_regular "${src_control_service}" "systemd control helper unit"
require_regular "${src_suricata_dropin}" "Suricata drop-in"
require_regular "${src_clickhouse_dropin}" "ClickHouse drop-in"
require_regular "${src_rules_root}/README.md" "rules README"
require_regular "${src_rules_root}/overrides/disable.conf" "rule override disable.conf"
[[ -d "${src_scripts_root}" && ! -L "${src_scripts_root}" ]] \
    || die "operations scripts directory missing: ${src_scripts_root}"

doc_src() {
    local name="$1"
    if [[ "${layout}" == "package" ]]; then
        case "${name}" in
            original-sbom) printf '%s\n' "${src_doc_root}/sbom/sentinel-sbom.cdx.json" ;;
            *) printf '%s\n' "${src_doc_root}/${name}" ;;
        esac
    else
        case "${name}" in
            original-sbom) printf '%s\n' "${from_root}/docs/sbom/sentinel-sbom.cdx.json" ;;
            LICENSE) printf '%s\n' "${from_root}/LICENSE" ;;
            *) printf '%s\n' "${from_root}/docs/${name}" ;;
        esac
    fi
}

for doc in LICENSE THIRD_PARTY.md SUPPLY_CHAIN.md INSTALL.md PACKAGING.md UPGRADE.md ADMIN.md USER.md RUNBOOK.md KNOWN_ISSUES.md CHANGELOG.md; do
    require_regular "$(doc_src "${doc}")" "document ${doc}"
done
require_regular "$(doc_src original-sbom)" "SBOM"
require_regular "${src_suricata_root}/suricata-af-packet.yaml.tmpl" "Suricata template"
require_regular "${src_suricata_root}/suricata-af-xdp.yaml.tmpl" "Suricata template"
require_regular "${src_suricata_root}/README.md" "Suricata README"
require_regular "${src_clickhouse_root}/backfill-et-classification.sql" \
    "ClickHouse backfill SQL"

ops_scripts=(backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh service-control-helper.py)
for s in "${ops_scripts[@]}"; do
    require_regular "${src_scripts_root}/${s}" "operations script ${s}"
done
script_libs=(archive.sh archive_check.py paths.sh)
for lib in "${script_libs[@]}"; do
    require_regular "${src_scripts_root}/lib/${lib}" "shared library ${lib}"
done

# --- prepare staging root -------------------------------------------------

if [[ -n "${destdir}" ]]; then
    mkdir -p -- "${destdir}" || die "cannot create --destdir: ${destdir}"
    [[ -d "${destdir}" && ! -L "${destdir}" ]] \
        || die "--destdir is not a directory or is a symlink: ${destdir}"
    destdir="$(realpath -m -- "${destdir}")" || die "cannot resolve --destdir: ${destdir_raw}"
    [[ "${destdir}" != "/" ]] || die "--destdir resolves to /: ${destdir_raw}"
fi

# --- helpers --------------------------------------------------------------

dest_path() {
    if [[ -n "${destdir}" ]]; then
        checked_install_path "${destdir}" "$1"
    else
        checked_system_path "$1" "${live_root}"
    fi
}

chown_if_allowed() {
    local path="$1" owner="$2" group="$3"
    if ((no_user == 0)) && [[ "${EUID}" -eq 0 ]]; then
        chown "${owner}:${group}" "${path}"
    fi
}

ensure_dir() {
    local rel="$1" mode="$2" owner="$3" group="$4"
    local p
    p="$(dest_path "${rel}")"
    if [[ -e "${p}" && ! -d "${p}" ]]; then
        die "refusing to replace non-directory path with directory: ${p}"
    fi
    install -d -m "${mode}" "${p}"
    chmod "${mode}" "${p}"
    chown_if_allowed "${p}" "${owner}" "${group}"
}

install_file() {
    local src="$1" rel="$2" mode="$3" owner="$4" group="$5"
    local p
    p="$(dest_path "${rel}")"
    if [[ -e "${p}" && ! -f "${p}" ]]; then
        die "refusing to install file over non-regular path: ${p}"
    fi
    install -D -m "${mode}" "${src}" "${p}"
    chmod "${mode}" "${p}"
    chown_if_allowed "${p}" "${owner}" "${group}"
}

install_keep_file() {
    local src="$1" rel="$2" mode="$3" owner="$4" group="$5" label="$6"
    local p backup stamp backup_rel backup_dir backup_base backup_tmp suffix
    p="$(dest_path "${rel}")"
    if [[ -e "${p}" && ! -f "${p}" ]]; then
        die "refusing to treat non-regular path as ${label}: ${p}"
    fi
    if [[ -e "${p}" ]]; then
        chmod "${mode}" "${p}" 2>/dev/null || true
        chown_if_allowed "${p}" "${owner}" "${group}"
        if cmp -s "${src}" "${p}"; then
            log "kept existing ${label}: ${p}"
            return 0
        fi
        if ((force == 0)); then
            warn "existing ${label} differs and is preserved: ${p} (use --force to replace with backup)"
            return 0
        fi
        stamp="$(date -u +%Y%m%dT%H%M%SZ)"
        backup_rel="${rel}.bak.${stamp}"
        backup="$(dest_path "${backup_rel}")"
        suffix=0
        while [[ -e "${backup}" || -L "${backup}" ]]; do
            suffix=$((suffix + 1))
            backup_rel="${rel}.bak.${stamp}.${suffix}"
            backup="$(dest_path "${backup_rel}")"
        done
        backup_dir="$(dirname -- "${p}")"
        backup_base="$(basename -- "${p}")"
        backup_tmp="$(mktemp -- "${backup_dir}/.${backup_base}.bak.XXXXXX")" \
            || die "cannot create backup temp file in ${backup_dir}"
        if ! cp -p -- "${p}" "${backup_tmp}"; then
            rm -f -- "${backup_tmp}"
            die "failed to copy ${label} for backup"
        fi
        # Atomic no-clobber link with -T (treat LINK_NAME as a file, never as
        # a directory symlink target). Fails if the checked backup path
        # appeared concurrently or as a symlink.
        if ! ln -T -- "${backup_tmp}" "${backup}" 2>/dev/null; then
            rm -f -- "${backup_tmp}"
            die "refusing to overwrite existing backup path: ${backup}"
        fi
        rm -f -- "${backup_tmp}"
        log "backed up ${label} to ${backup}"
    fi
    install -D -m "${mode}" "${src}" "${p}"
    chmod "${mode}" "${p}"
    chown_if_allowed "${p}" "${owner}" "${group}"
    log "installed ${label}: ${p}"
}

# --- users and groups -----------------------------------------------------

if ((no_user == 0)); then
    log "ensuring sentinel system user and sentinel-capture group"
    getent group sentinel-capture >/dev/null || groupadd --system sentinel-capture
    getent group sentinel >/dev/null || groupadd --system sentinel
    if ! getent passwd sentinel >/dev/null; then
        useradd --system --gid sentinel --no-create-home \
            --shell /usr/sbin/nologin sentinel
    fi
    # The service runs with Group=sentinel-capture; adding sentinel as a
    # supplementary member lets CLI commands run as the sentinel user read
    # /etc/sentinel (0750 root:sentinel-capture, config 0640).
    if command -v usermod >/dev/null; then
        usermod -aG sentinel-capture sentinel
    fi
fi

# --- directories ----------------------------------------------------------

log "creating directories"
ensure_dir /etc/sentinel 0750 root sentinel-capture
ensure_dir /etc/sentinel/rules 0750 root sentinel-capture
ensure_dir /etc/sentinel/rules/overrides 0750 root sentinel-capture
# Installation only creates the empty NTP drop-in directories and never writes
# NTP configuration; the helper refuses to create directories below /etc
# itself. The first delivery is triggered by an administrator using "apply
# configuration to host" (下发配置到主机) on the settings page, or by a later
# apply after NTP configuration changes.
ensure_dir /etc/systemd/timesyncd.conf.d 0755 root root
chrony_etc="$(dest_path /etc/chrony)"
if [[ -d "${chrony_etc}" && ! -L "${chrony_etc}" ]]; then
    ensure_dir /etc/chrony/sources.d 0755 root root
fi
ensure_dir /var/lib/sentinel 0750 sentinel sentinel
ensure_dir /var/lib/sentinel/upgrade 0700 root root
ensure_dir /var/lib/sentinel/pcap 0750 sentinel sentinel
ensure_dir /var/lib/sentinel/pcap/ring 0770 sentinel sentinel-capture
ensure_dir /var/log/sentinel 0750 sentinel sentinel
ensure_dir /run/sentinel 0750 sentinel sentinel-capture
ensure_dir "${prefix}/lib/sentinel/scripts" 0755 root root
ensure_dir "${prefix}/lib/sentinel/scripts/lib" 0755 root root
ensure_dir "${prefix}/share/sentinel/rules/overrides" 0755 root root
ensure_dir "${prefix}/share/sentinel/suricata/rules" 0755 root root
ensure_dir "${prefix}/share/sentinel/clickhouse" 0755 root root
ensure_dir "${prefix}/share/doc/sentinel/sbom" 0755 root root

# --- binary, scripts, support files, docs ---------------------------------

log "installing binary to $(dest_path "${prefix}/bin/sentinel")"
install_file "${src_binary}" "${prefix}/bin/sentinel" 0755 root root

log "installing operations scripts to $(dest_path "${prefix}/lib/sentinel/scripts")"
for s in "${ops_scripts[@]}"; do
    install_file "${src_scripts_root}/${s}" "${prefix}/lib/sentinel/scripts/${s}" 0755 root root
done
for lib in "${script_libs[@]}"; do
    install_file "${src_scripts_root}/lib/${lib}" "${prefix}/lib/sentinel/scripts/lib/${lib}" 0644 root root
done

log "installing rules support files"
install_file "${src_rules_root}/README.md" "${prefix}/share/sentinel/rules/README.md" 0644 root root
if [[ -f "${src_rules_root}/LICENSES.md" && ! -L "${src_rules_root}/LICENSES.md" ]]; then
    install_file "${src_rules_root}/LICENSES.md" "${prefix}/share/sentinel/rules/LICENSES.md" 0644 root root
fi
for f in disable.conf enable.conf modify.conf; do
    require_regular "${src_rules_root}/overrides/${f}" "rule override ${f}"
    install_file "${src_rules_root}/overrides/${f}" \
        "${prefix}/share/sentinel/rules/overrides/${f}" 0644 root root
done

log "installing Suricata templates"
for f in README.md suricata-af-packet.yaml.tmpl suricata-af-xdp.yaml.tmpl rules/sentinel.rules; do
    require_regular "${src_suricata_root}/${f}" "Suricata template ${f}"
    install_file "${src_suricata_root}/${f}" "${prefix}/share/sentinel/suricata/${f}" 0644 root root
done

log "installing ClickHouse backfill SQL"
install_file "${src_clickhouse_root}/backfill-et-classification.sql" \
    "${prefix}/share/sentinel/clickhouse/backfill-et-classification.sql" 0644 root root

log "installing documentation and license files"
for doc in LICENSE THIRD_PARTY.md SUPPLY_CHAIN.md INSTALL.md PACKAGING.md UPGRADE.md ADMIN.md USER.md RUNBOOK.md KNOWN_ISSUES.md CHANGELOG.md; do
    install_file "$(doc_src "${doc}")" "${prefix}/share/doc/sentinel/${doc}" 0644 root root
done
install_file "$(doc_src original-sbom)" \
    "${prefix}/share/doc/sentinel/sbom/sentinel-sbom.cdx.json" 0644 root root

# --- configuration --------------------------------------------------------

config_dest="$(dest_path /etc/sentinel/sentinel.toml)"
fresh_config=0
if [[ ! -e "${config_dest}" ]]; then
    fresh_config=1
fi
install_keep_file "${src_config}" /etc/sentinel/sentinel.toml 0640 root sentinel-capture "configuration"

for f in disable.conf enable.conf modify.conf; do
    install_keep_file "${src_rules_root}/overrides/${f}" \
        "/etc/sentinel/rules/overrides/${f}" 0644 root sentinel-capture "rule override ${f}"
done

# --- systemd units --------------------------------------------------------

if ((systemd_enabled)); then
    log "installing systemd units"
    unit_tmp="${work_dir}/sentinel.service"
    python3 - "${src_unit}" "${unit_tmp}" "${prefix}/bin/sentinel" <<'PY' \
        || die "cannot rewrite ExecStart in systemd unit safely"
import sys

src, dst, binary = sys.argv[1:4]
expected = f"ExecStart={binary} serve --config /etc/sentinel/sentinel.toml"
with open(src, encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
exec_lines = 0
for line in lines:
    if line.startswith("ExecStart="):
        exec_lines += 1
        if line.startswith("ExecStart=/usr/bin/sentinel"):
            line = "ExecStart=" + binary + line[len("ExecStart=/usr/bin/sentinel"):]
    out.append(line)
if exec_lines != 1:
    print(f"expected exactly one ExecStart line, found {exec_lines}", file=sys.stderr)
    raise SystemExit(1)
exec_final = [line.rstrip("\n") for line in out if line.startswith("ExecStart=")]
if exec_final != [expected]:
    print(f"unexpected ExecStart after rewrite: {exec_final!r} (expected {expected!r})", file=sys.stderr)
    raise SystemExit(1)
with open(dst, "w", encoding="utf-8", newline="\n") as fh:
    fh.writelines(out)
PY
    control_unit_tmp="${work_dir}/sentinel-control@.service"
    python3 - "${src_control_service}" "${control_unit_tmp}" "${prefix}/lib/sentinel/scripts/service-control-helper.py" <<'PY' \
        || die "cannot rewrite ExecStart in systemd control helper unit safely"
import sys

src, dst, helper = sys.argv[1:4]
expected = f"ExecStart={helper}"
original = "ExecStart=/usr/lib/sentinel/scripts/service-control-helper.py"
with open(src, encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
exec_lines = 0
for line in lines:
    if line.startswith("ExecStart="):
        exec_lines += 1
        if line.startswith(original):
            line = "ExecStart=" + helper + line[len(original):]
    out.append(line)
if exec_lines != 1:
    print(f"expected exactly one ExecStart line, found {exec_lines}", file=sys.stderr)
    raise SystemExit(1)
exec_final = [line.rstrip("\n") for line in out if line.startswith("ExecStart=")]
if exec_final != [expected]:
    print(f"unexpected ExecStart after rewrite: {exec_final!r} (expected {expected!r})", file=sys.stderr)
    raise SystemExit(1)
with open(dst, "w", encoding="utf-8", newline="\n") as fh:
    fh.writelines(out)
PY
    install_file "${unit_tmp}" /etc/systemd/system/sentinel.service 0644 root root
    install_file "${src_control_socket}" \
        /etc/systemd/system/sentinel-control.socket 0644 root root
    install_file "${control_unit_tmp}" \
        /etc/systemd/system/sentinel-control@.service 0644 root root
    install_file "${src_suricata_dropin}" \
        /etc/systemd/system/suricata.service.d/sentinel.conf 0644 root root
    install_file "${src_clickhouse_dropin}" \
        /etc/systemd/system/clickhouse-server.service.d/sentinel.conf 0644 root root
else
    log "systemd units not installed (--no-systemd or --destdir)"
fi

# --- optional administrator initialization --------------------------------

do_admin=0
if [[ "${admin_mode}" == "off" ]]; then
    do_admin=0
elif [[ "${admin_mode}" == "on" ]]; then
    admin_name="${admin_name:-admin}"
    do_admin=1
elif [[ "${fresh_config}" -eq 1 && "${systemd_enabled}" -eq 1 && -z "${destdir}" && -z "${live_root}" ]]; then
    admin_name="admin"
    do_admin=1
fi

if ((do_admin)); then
    [[ -z "${destdir}" ]] || die "--init-admin is not supported with --destdir staging"
    command -v python3 >/dev/null || die "python3 is required for --init-admin password generation"
    log "creating initial administrator '${admin_name}'"
    bin_path="$(dest_path "${prefix}/bin/sentinel")"
    cfg_path="$(dest_path /etc/sentinel/sentinel.toml)"
    password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')" \
        || die "cannot generate a random password (python3 required)"
    if [[ "${EUID}" -eq 0 ]] && ((no_user == 0)) && getent passwd sentinel >/dev/null; then
        if [[ -x /usr/sbin/runuser ]]; then
            run_bin=(/usr/sbin/runuser -u sentinel -g sentinel-capture --)
        elif [[ -x /usr/bin/runuser ]]; then
            run_bin=(/usr/bin/runuser -u sentinel -g sentinel-capture --)
        else
            die "runuser is required to create the administrator as the sentinel user"
        fi
    else
        run_bin=()
    fi
    if ! add_out="$(
        printf '%s\n' "${password}" \
            | "${run_bin[@]}" "${bin_path}" --config "${cfg_path}" user add "${admin_name}" \
                --role admin --password-stdin 2>&1
    )"; then
        printf '%s\n' "${add_out}" >&2
        die "failed to create administrator '${admin_name}' in ${cfg_path}"
    fi
    printf '%s\n' "${add_out}"
    printf '\n'
    printf 'Initial administrator: %s\n' "${admin_name}"
    printf 'One-time password (shown once, not stored by the installer): %s\n' "${password}"
    printf 'Change it now:\n'
    if [[ "${prefix}" == "/usr" && -z "${destdir}" ]]; then
        printf '  sudo sentinel --config /etc/sentinel/sentinel.toml user passwd %s\n' "${admin_name}"
    else
        printf '  %s --config %s user passwd %s\n' "${bin_path}" "${cfg_path}" "${admin_name}"
    fi
    printf 'The password is also usable once for the WebUI login at http://127.0.0.1:8080/ .\n'
    printf '\n'
    unset password add_out
fi

# --- systemd activation ---------------------------------------------------

if ((systemd_enabled)); then
    if [[ -n "${destdir}" ]]; then
        log "systemd units staged under ${destdir}; systemctl not run"
    else
        command -v systemctl >/dev/null || die "systemctl not found (use --no-systemd or --destdir)"
        if [[ ! -d /run/systemd/system ]] && ! systemctl is-system-running >/dev/null 2>&1; then
            die "systemd is not running on this host (use --no-systemd or --destdir)"
        fi
        systemctl daemon-reload || die "systemctl daemon-reload failed"
        systemctl enable sentinel.service || die "systemctl enable sentinel.service failed"
        systemctl enable sentinel-control.socket || die "systemctl enable sentinel-control.socket failed"
        if ((no_start == 0)); then
            if systemctl is-active --quiet sentinel-control.socket; then
                systemctl restart sentinel-control.socket || die "systemctl restart sentinel-control.socket failed"
            else
                systemctl start sentinel-control.socket || die "systemctl start sentinel-control.socket failed"
            fi
            socket_active=0
            for _ in $(seq 1 15); do
                if systemctl is-active --quiet sentinel-control.socket; then
                    socket_active=1
                    break
                fi
                sleep 1
            done
            if ((socket_active == 0)); then
                systemctl status --no-pager sentinel-control.socket >&2 || true
                die "sentinel-control.socket did not become active after start"
            fi
            if systemctl is-active --quiet sentinel.service; then
                systemctl restart sentinel.service || die "systemctl restart sentinel.service failed"
            else
                systemctl start sentinel.service || die "systemctl start sentinel.service failed"
            fi
            active=0
            for _ in $(seq 1 15); do
                if systemctl is-active --quiet sentinel.service; then
                    active=1
                    break
                fi
                sleep 1
            done
            if ((active == 0)); then
                systemctl status --no-pager sentinel.service >&2 || true
                die "sentinel.service did not become active after start"
            fi
            log "sentinel.service is active"
        fi
    fi
fi

# --- summary --------------------------------------------------------------

log "installation complete (layout=${layout}, prefix=${prefix}, destdir=${destdir:-live-root}, test_live_root=${live_root:-none}, no_user=${no_user})"
if [[ -n "${destdir}" ]]; then
    log "staged files are under ${destdir}; user/group creation and ownership changes were disabled; systemctl was not run; administrator initialization was not run"
    if ((systemd_enabled)); then
        log "systemd unit files were staged under ${destdir}/etc/systemd/system"
    fi
elif [[ -n "${live_root}" ]]; then
    log "files were written under the test-only virtual live root ${live_root}; user/group creation and ownership changes were disabled (forced no-user); no real system path, systemd service or administrator was touched"
    log "config: ${live_root}/etc/sentinel/sentinel.toml"
elif ((systemd_enabled)); then
    log "check status: systemctl status sentinel.service sentinel-control.socket"
    log "follow logs: journalctl -u sentinel.service -f"
    log "control helper logs: journalctl -u 'sentinel-control@*'"
    if ((no_start == 1)); then
        log "units were enabled but not started (--no-start); start them manually: systemctl start sentinel-control.socket sentinel.service"
    fi
    log "config: /etc/sentinel/sentinel.toml"
    log "next: review ClickHouse/settings in the config, then run sentinel doctor if applicable"
else
    log "systemd units were not installed (--no-systemd); config: /etc/sentinel/sentinel.toml"
    if ((no_user == 1)); then
        log "user/group creation and ownership changes were disabled (--no-user)"
    fi
fi
