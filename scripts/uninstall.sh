#!/usr/bin/env bash
# Uninstall Sentinel program files. Configuration and data are kept unless
# --purge is given.
#
# Usage:
#   sudo scripts/uninstall.sh [options]
#
# Options:
#   --prefix PATH     Installation prefix used at install time (default: /usr).
#                     Same validation as install.sh (absolute, no . or ..
#                     components, not /, restricted character set).
#   --destdir DIR     Remove files staged under DIR instead of the live root.
#                     DIR must be absolute, non-empty, no .. components, must
#                     not be a symlink and must not resolve to /. Omitting
#                     --destdir always means the live root.
#   --systemd         Remove systemd units and, on the live root, disable and
#                     stop sentinel-control.socket and sentinel.service first
#                     (default).
#   --no-systemd      Leave systemd units and service state untouched.
#   --purge           Also remove /etc/sentinel, /var/lib/sentinel,
#                     /var/log/sentinel and /run/sentinel. On the live root,
#                     with root and without --no-user, also remove the sentinel
#                     user and the sentinel / sentinel-capture groups. Never
#                     touches host users/groups with --destdir.
#   --no-user         Do not touch system users or groups (even with --purge).
#   -h, --help        Show this help.
#
# Always removed: the sentinel binary, installed operations scripts (including
# service-control-helper.py), installed share/doc and share/sentinel trees,
# and (with --systemd) the unit and drop-in files including
# sentinel-control.socket and sentinel-control@.service, plus the two
# Sentinel-managed NTP drop-in files
# (/etc/systemd/timesyncd.conf.d/sentinel.conf and
# /etc/chrony/sources.d/sentinel.sources) and their empty directories. On the
# live root, active NTP services are restarted so they drop the Sentinel
# configuration. Symlinks at a target path are removed as links; their targets
# are never followed. The script is idempotent: missing files are ignored, but
# systemd stop/disable failures are reported and abort before file removal.
set -euo pipefail
umask 022

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

log() { printf '[uninstall] %s\n' "$*"; }
warn() { printf '[uninstall] WARN %s\n' "$*" >&2; }
die() { printf '[uninstall] ERROR: %s\n' "$*" >&2; exit 1; }
paths_die() { die "$*"; }
need_arg() { [[ $2 -ge 2 ]] || die "$1 needs a value"; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "${script_dir}/lib/paths.sh" ]]; then
    die "shared path helpers missing next to uninstall.sh: ${script_dir}/lib"
fi
# shellcheck source=scripts/lib/paths.sh
source "${script_dir}/lib/paths.sh"

prefix="/usr"
destdir_raw=""
destdir_set=0
destdir=""
systemd_opt=""
purge=0
no_user=0

while (($#)); do
    case "$1" in
        --prefix) need_arg "$1" "$#"; prefix="$2"; shift 2 ;;
        --prefix=*) prefix="${1#--prefix=}"; shift ;;
        --destdir) need_arg "$1" "$#"; destdir_set=1; destdir_raw="$2"; shift 2 ;;
        --destdir=*) destdir_set=1; destdir_raw="${1#--destdir=}"; shift ;;
        --systemd) systemd_opt=1; shift ;;
        --no-systemd) systemd_opt=0; shift ;;
        --purge) purge=1; shift ;;
        --no-user) no_user=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

prefix="$(validate_prefix "${prefix}")" || exit $?

if ((destdir_set)); then
    destdir="$(validate_destdir "${destdir_raw}")" || exit $?
    [[ -d "${destdir}" ]] || { log "nothing to remove: ${destdir} does not exist"; exit 0; }
    [[ ! -L "${destdir}" ]] || die "--destdir must not be a symlink: ${destdir_raw}"
else
    destdir=""
fi

if [[ -z "${systemd_opt}" ]]; then
    systemd_opt=1
fi
systemd_enabled="${systemd_opt}"

if [[ -z "${destdir}" && "${EUID}" -ne 0 ]]; then
    die "removing from the live system requires root; pass --destdir DIR for a staged install"
fi
if [[ -n "${destdir}" && "${destdir}" == "/" ]]; then
    die "--destdir resolves to /"
fi

safe_target() {
    checked_remove_path "${destdir}" "$1"
}

remove_file() {
    local rel="$1" p
    p="$(safe_target "${rel}")" || exit $?
    if [[ -L "${p}" || -e "${p}" ]]; then
        safe_remove_file "${destdir}" "${rel}"
        log "removed ${p}"
    fi
}

remove_dir() {
    local rel="$1" p
    p="$(safe_target "${rel}")" || exit $?
    if [[ -L "${p}" || -e "${p}" ]]; then
        safe_remove_dir "${destdir}" "${rel}"
        log "removed directory ${p}"
    fi
}

rmdir_if_empty() {
    local rel="$1" p
    p="$(safe_target "${rel}")" || exit $?
    if [[ -d "${p}" && ! -L "${p}" ]]; then
        rmdir -- "${p}" 2>/dev/null || true
    fi
}

# --- systemd --------------------------------------------------------------

live_systemd=0
if [[ -z "${destdir}" ]] && ((systemd_enabled)); then
    command -v systemctl >/dev/null || die "systemctl not found (use --no-systemd)"
    if [[ ! -d /run/systemd/system ]] && ! systemctl is-system-running >/dev/null 2>&1; then
        die "systemd is not running on this host (use --no-systemd)"
    fi
    socket_active=0
    socket_enabled=0
    if systemctl is-active --quiet sentinel-control.socket; then
        socket_active=1
    fi
    if systemctl is-enabled --quiet sentinel-control.socket >/dev/null 2>&1; then
        socket_enabled=1
    fi
    if ((socket_active || socket_enabled)); then
        systemctl disable --now sentinel-control.socket \
            || die "failed to disable/stop sentinel-control.socket; refusing to remove files"
    fi
    if systemctl is-active --quiet sentinel-control.socket; then
        die "sentinel-control.socket is still active after stop; refusing to remove files"
    fi
    active=0
    enabled=0
    if systemctl is-active --quiet sentinel.service; then
        active=1
    fi
    if systemctl is-enabled --quiet sentinel.service >/dev/null 2>&1; then
        enabled=1
    fi
    if ((active || enabled)); then
        systemctl disable --now sentinel.service \
            || die "failed to disable/stop sentinel.service; refusing to remove files"
    fi
    if systemctl is-active --quiet sentinel.service; then
        die "sentinel.service is still active after stop; refusing to remove files"
    fi
    live_systemd=1
fi

if ((systemd_enabled)); then
    remove_file /etc/systemd/system/sentinel.service
    remove_file /etc/systemd/system/sentinel-control.socket
    remove_file /etc/systemd/system/sentinel-control@.service
    remove_file /etc/systemd/system/suricata.service.d/sentinel.conf
    remove_file /etc/systemd/system/clickhouse-server.service.d/sentinel.conf
    rmdir_if_empty /etc/systemd/system/suricata.service.d
    rmdir_if_empty /etc/systemd/system/clickhouse-server.service.d
    remove_file /etc/systemd/timesyncd.conf.d/sentinel.conf
    remove_file /etc/chrony/sources.d/sentinel.sources
    rmdir_if_empty /etc/systemd/timesyncd.conf.d
    rmdir_if_empty /etc/chrony/sources.d
    if ((live_systemd)); then
        systemctl daemon-reload || die "systemctl daemon-reload failed after unit removal"
        if systemctl is-active --quiet systemd-timesyncd.service; then
            if ! systemctl restart systemd-timesyncd.service; then
                warn "failed to restart systemd-timesyncd.service after removing sentinel NTP drop-in"
            else
                log "restarted systemd-timesyncd.service"
            fi
        fi
        if systemctl is-active --quiet chrony.service; then
            if ! systemctl reload-or-restart chrony.service; then
                warn "failed to reload-or-restart chrony.service after removing sentinel NTP drop-in"
            else
                log "reloaded chrony.service"
            fi
        fi
    elif [[ -n "${destdir}" ]]; then
        log "staged systemd units removed; systemctl not run"
    fi
fi

# --- program files --------------------------------------------------------

remove_file "${prefix}/bin/sentinel"
remove_dir "${prefix}/lib/sentinel/scripts"
rmdir_if_empty "${prefix}/lib/sentinel"
remove_dir "${prefix}/share/sentinel"
remove_dir "${prefix}/share/doc/sentinel"

# --- configuration and data -----------------------------------------------

if ((purge)); then
    log "--purge: removing configuration, data, log and runtime directories"
    for rel in /etc/sentinel /var/lib/sentinel /var/log/sentinel /run/sentinel; do
        case "${rel}" in
            /etc/sentinel|/var/lib/sentinel|/var/log/sentinel|/run/sentinel) ;;
            *) die "internal error: refusing unexpected purge target: ${rel}" ;;
        esac
        if [[ -z "${destdir}" ]]; then
            resolved="$(realpath -m -- "${rel}")" || die "cannot resolve ${rel}"
            [[ "${resolved}" != "/" ]] || die "refusing to purge /"
        else
            target="${destdir}${rel}"
            resolved="$(realpath -m -- "$(dirname -- "${target}")")" || die "cannot resolve parent of ${target}"
            case "${resolved}" in
                "${destdir}"|"${destdir}/"*) ;;
                *) die "purge target escapes --destdir: ${target}" ;;
            esac
        fi
        remove_dir "${rel}"
    done

    if ((no_user == 0)); then
        if [[ -z "${destdir}" && "${EUID}" -eq 0 ]]; then
            if getent passwd sentinel >/dev/null; then
                userdel sentinel >/dev/null 2>&1 || warn "userdel sentinel failed"
                log "removed user sentinel"
            fi
            for g in sentinel sentinel-capture; do
                if getent group "${g}" >/dev/null; then
                    groupdel "${g}" >/dev/null 2>&1 || warn "groupdel ${g} failed"
                    log "removed group ${g}"
                fi
            done
        else
            log "system users/groups not modified (staging --destdir; use live root to remove them)"
        fi
    fi
else
    log "kept configuration and data (/etc/sentinel, /var/lib/sentinel, /var/log/sentinel, /run/sentinel)"
    log "use --purge to remove them"
fi

log "uninstall complete (prefix=${prefix}, destdir=${destdir:-live-root})"
