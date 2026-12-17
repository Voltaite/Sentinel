#!/usr/bin/env bash
# Roll back an installed Sentinel binary to the previous version saved by
# scripts/upgrade.sh, optionally restoring the pre-upgrade backup bundle.
#
# The default rollback replaces only the binary: configuration (config_versions
# applied row), rules, SQLite and ClickHouse data stay as they are, which is
# safe because schema migrations are forward-compatible. Use
# `--restore-backup BUNDLE --force` when a destructive migration requires the
# pre-upgrade database/configuration/secrets/PCAP state back.
#
# Usage:
#   scripts/rollback.sh [options]
#
# Selection:
#   --state-dir DIR                  Default: /var/lib/sentinel/upgrade
#   --metadata PATH                  Upgrade metadata JSON (default:
#                                    <state-dir>/previous/latest.json)
#   --config PATH                    Default: metadata config, else
#                                    /etc/sentinel/sentinel.toml
#   --binary-target PATH             Binary to replace (default: metadata
#                                    target, else resolved service binary)
#
# Service control (defaults come from metadata when omitted):
#   --service-mode systemd|pidfile   Default: metadata, else systemd
#   --unit NAME                      Default: sentinel
#   --pid-file PATH                  pidfile mode: pid file (required)
#   --start-command CMD              pidfile mode: background command that
#                                    foreground-execs the service
#   --log-file PATH                  pidfile mode log file
#   --stop-timeout SECONDS           Default: 30
#   --health-url URL                 Default: metadata, else derived from
#                                    [server].bind
#   --health-timeout SECONDS         Default: 60
#
# Data restore / inspection:
#   --restore-backup BUNDLE          Run `sentinel backup restore BUNDLE --force`
#                                    before starting the previous binary
#   --force                          Required with --restore-backup
#   --force-schema                   Allow binary-only rollback even when
#                                    metadata records new schema migrations
#   --restore-binary PATH            Binary used for `backup restore` (default:
#                                    the currently installed target binary;
#                                    the previous binary may predate backup CLI)
#   --clickhouse-server-dir PATH     Passed to `backup restore`
#   --clickhouse-local-dir PATH      Passed to `backup restore`
#   --inspect-binary PATH            Newer binary used for post-rollback
#                                    `schema status`/`config export` checks.
#                                    By default a temporary copy of the
#                                    current target binary is used when it
#                                    supports those commands.
#
# Exit codes: 0 success, 1 operational/verification failure (scene preserved
# and reported), 2 usage or precondition error.
#
# Suricata and ClickHouse are never stopped or restarted by this script.
set -euo pipefail
umask 077

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
state_dir="/var/lib/sentinel/upgrade"
metadata=""
config=""
binary_target=""
service_mode=""
unit=""
pid_file=""
start_command=""
log_file=""
stop_timeout="30"
health_url=""
health_timeout="60"
restore_backup=""
force=0
force_schema=0
restore_binary=""
inspect_binary=""
ch_server_dir=""
ch_local_dir=""

die() {
    echo "error: $*" >&2
    exit 2
}

log() {
    printf '[rollback] %s\n' "$*"
}

path_has_symlink_component() {
    local path="$1"
    local prefix=""
    local rest=""
    local comp=""
    [[ "$path" == /* ]] || path="${PWD}/${path}"
    rest="${path#/}"
    while [[ -n "$rest" ]]; do
        comp="${rest%%/*}"
        if [[ "$rest" == "$comp" ]]; then
            rest=""
        else
            rest="${rest#*/}"
        fi
        [[ -n "$comp" ]] || continue
        prefix="${prefix}/${comp}"
        if [[ -L "$prefix" ]]; then
            return 0
        fi
    done
    return 1
}

while (($#)); do
    case "$1" in
        --state-dir)
            [[ $# -ge 2 ]] || die "--state-dir needs a directory"
            state_dir="$2"; shift 2 ;;
        --metadata)
            [[ $# -ge 2 ]] || die "--metadata needs a path"
            metadata="$2"; shift 2 ;;
        --config)
            [[ $# -ge 2 ]] || die "--config needs a path"
            config="$2"; shift 2 ;;
        --binary-target)
            [[ $# -ge 2 ]] || die "--binary-target needs a path"
            binary_target="$2"; shift 2 ;;
        --service-mode)
            [[ $# -ge 2 ]] || die "--service-mode needs a value"
            service_mode="$2"; shift 2 ;;
        --unit)
            [[ $# -ge 2 ]] || die "--unit needs a value"
            unit="$2"; shift 2 ;;
        --pid-file)
            [[ $# -ge 2 ]] || die "--pid-file needs a path"
            pid_file="$2"; shift 2 ;;
        --start-command)
            [[ $# -ge 2 ]] || die "--start-command needs a command"
            start_command="$2"; shift 2 ;;
        --log-file)
            [[ $# -ge 2 ]] || die "--log-file needs a path"
            log_file="$2"; shift 2 ;;
        --stop-timeout)
            [[ $# -ge 2 ]] || die "--stop-timeout needs seconds"
            stop_timeout="$2"; shift 2 ;;
        --health-url)
            [[ $# -ge 2 ]] || die "--health-url needs a URL"
            health_url="$2"; shift 2 ;;
        --health-timeout)
            [[ $# -ge 2 ]] || die "--health-timeout needs seconds"
            health_timeout="$2"; shift 2 ;;
        --restore-backup)
            [[ $# -ge 2 ]] || die "--restore-backup needs a bundle directory"
            restore_backup="$2"; shift 2 ;;
        --force)
            force=1; shift ;;
        --force-schema)
            force_schema=1; shift ;;
        --restore-binary)
            [[ $# -ge 2 ]] || die "--restore-binary needs a path"
            restore_binary="$2"; shift 2 ;;
        --inspect-binary)
            [[ $# -ge 2 ]] || die "--inspect-binary needs a path"
            inspect_binary="$2"; shift 2 ;;
        --clickhouse-server-dir)
            [[ $# -ge 2 ]] || die "--clickhouse-server-dir needs a path"
            ch_server_dir="$2"; shift 2 ;;
        --clickhouse-local-dir)
            [[ $# -ge 2 ]] || die "--clickhouse-local-dir needs a path"
            ch_local_dir="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if [[ -n "$restore_backup" && "$force" != "1" ]]; then
    die "--restore-backup requires --force (it wipes and restores the target data)"
fi
if [[ -z "$metadata" ]]; then
    metadata="${state_dir}/previous/latest.json"
fi
[[ -f "$metadata" && -r "$metadata" ]] || die "no previous-binary metadata found at ${metadata} (run scripts/upgrade.sh first or pass --metadata)"
command -v python3 >/dev/null 2>&1 || die "required command not found: python3"
for required_cmd in sha256sum curl stat cp mv chmod mkdir sync flock mktemp readlink id; do
    command -v "$required_cmd" >/dev/null 2>&1 || die "required command not found: $required_cmd"
done
[[ "$health_timeout" =~ ^[0-9]+$ ]] || die "--health-timeout must be an integer"
[[ "$stop_timeout" =~ ^[0-9]+$ ]] || die "--stop-timeout must be an integer"

if path_has_symlink_component "$state_dir"; then
    die "state directory must not contain symlink components: $state_dir"
fi
if path_has_symlink_component "$metadata"; then
    die "metadata path must not contain symlink components: $metadata"
fi
if [[ -L "$metadata" || ! -f "$metadata" || ! -r "$metadata" ]]; then
    die "metadata must be a readable regular file (not a symlink): $metadata"
fi
metadata_trust="$(stat -c '%u %a' -- "$metadata" 2>/dev/null || true)"
read -r metadata_uid metadata_mode <<<"$metadata_trust"
if [[ "$metadata_uid" != "0" && "$metadata_uid" != "$(id -u)" ]]; then
    die "metadata is not owned by root or the current user: $metadata"
fi
if (( (8#$metadata_mode & 0022) != 0 )); then
    die "metadata must not be group/other writable: $metadata"
fi

if ! mkdir -p -- "$state_dir"; then
    die "failed to create state directory: $state_dir"
fi
if ! chmod 0700 -- "$state_dir" 2>/dev/null; then
    die "failed to restrict state directory permissions: $state_dir"
fi
state_meta="$(stat -c '%u %a' -- "$state_dir" 2>/dev/null || true)"
read -r state_uid state_mode <<<"$state_meta"
if [[ "$state_uid" != "0" && "$state_uid" != "$(id -u)" ]]; then
    die "state directory is not owned by root or the current user: $state_dir"
fi
if (( (8#$state_mode & 0022) != 0 )); then
    die "state directory allows group/other writes: $state_dir"
fi
lock_file="${state_dir}/.upgrade-rollback.lock"
if [[ -L "$lock_file" ]]; then
    die "lock file must not be a symlink: $lock_file"
fi
if ! : > "$lock_file"; then
    die "cannot create lock file: $lock_file"
fi
if ! exec 9<>"$lock_file"; then
    die "cannot open lock file: $lock_file"
fi
if ! flock -n 9; then
    echo "error: another upgrade/rollback is already running for state directory ${state_dir}" >&2
    exit 1
fi

# Read metadata fields as NUL-separated values.
mapfile -d '' -t meta < <(python3 - "$metadata" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
service = m.get("service") or {}
fields = [
    m.get("binary") or "",
    m.get("sha256") or "",
    m.get("version") or "",
    m.get("target") or "",
    m.get("config") or "",
    m.get("backup") or "",
    m.get("health_url") or "",
    service.get("mode") or "",
    service.get("unit") or "",
    service.get("pid_file") or "",
    service.get("start_command") or "",
    service.get("log_file") or "",
    m.get("backup_dir") or "",
    json.dumps(m.get("schema_before")) if m.get("schema_before") is not None else "",
    json.dumps(m.get("schema_after")) if m.get("schema_after") is not None else "",
    json.dumps(m.get("migrations_applied")) if m.get("migrations_applied") is not None else "",
]
sys.stdout.buffer.write(b"\0".join(field.encode() for field in fields))
PY
)
if [[ "${#meta[@]}" -lt 12 ]]; then
    die "cannot parse previous-binary metadata: ${metadata}"
fi
meta_binary="${meta[0]}"
meta_sha="${meta[1]}"
meta_version="${meta[2]}"
meta_target="${meta[3]}"
meta_config="${meta[4]}"
meta_backup="${meta[5]}"
meta_health_url="${meta[6]}"
meta_service_mode="${meta[7]}"
meta_unit="${meta[8]}"
meta_pid_file="${meta[9]}"
meta_start_command="${meta[10]}"
meta_log_file="${meta[11]}"
meta_backup_dir="${meta[12]:-}"
meta_schema_before="${meta[13]:-}"
meta_schema_after="${meta[14]:-}"
meta_migrations_applied="${meta[15]:-}"

new_migrations="$(META_BEFORE="$meta_schema_before" META_AFTER="$meta_schema_after" META_APPLIED="$meta_migrations_applied" python3 - <<'PY'
import json, os
def parse(name):
    try:
        value = json.loads(os.environ.get(name) or "null")
        return value if isinstance(value, dict) else None
    except Exception:
        return None
before = parse("META_BEFORE")
after = parse("META_AFTER")
applied = parse("META_APPLIED")
new_sqlite = []
new_ch = []
if applied:
    new_sqlite = list(applied.get("sqlite") or [])
    new_ch = list(applied.get("clickhouse") or [])
elif before and after:
    new_sqlite = sorted(set(after.get("sqlite") or []) - set(before.get("sqlite") or []))
    new_ch = sorted(set(after.get("clickhouse") or []) - set(before.get("clickhouse") or []))
if new_sqlite or new_ch:
    print("new:sqlite=" + ",".join(map(str, new_sqlite)) + ";clickhouse=" + ",".join(map(str, new_ch)))
else:
    print("none")
PY
)"
if [[ "$new_migrations" == new:* ]]; then
    if [[ -n "$restore_backup" ]]; then
        log "NOTE: metadata records new schema migrations (${new_migrations#new:}); allowed because --restore-backup restores pre-upgrade data"
    elif (( force_schema )); then
        log "WARN: metadata records new schema migrations (${new_migrations#new:}); proceeding because --force-schema was given"
    else
        die "upgrade applied new schema migrations (${new_migrations#new:}); refusing binary-only rollback because the previous binary may not understand the new schema. Use --restore-backup BUNDLE --force, or pass --force-schema if the old binary is known compatible"
    fi
fi

[[ -n "$config" ]] || config="${meta_config:-/etc/sentinel/sentinel.toml}"
[[ -n "$binary_target" ]] || binary_target="$meta_target"
[[ -n "$health_url" ]] || health_url="$meta_health_url"
[[ -n "$service_mode" ]] || service_mode="${meta_service_mode:-systemd}"
[[ -n "$unit" ]] || unit="${meta_unit:-sentinel}"
[[ -n "$pid_file" ]] || pid_file="$meta_pid_file"
[[ -n "$start_command" ]] || start_command="$meta_start_command"
[[ -n "$log_file" ]] || log_file="$meta_log_file"

case "$service_mode" in
    systemd|pidfile) ;;
    *) die "--service-mode must be systemd or pidfile" ;;
esac
if [[ "$service_mode" == "pidfile" && -z "$pid_file" ]]; then
    die "--pid-file PATH is required in pidfile mode"
fi
if [[ "$service_mode" == "systemd" ]]; then
    command -v systemctl >/dev/null 2>&1 || die "systemctl is required in systemd mode"
fi
[[ -f "$config" && -r "$config" ]] || die "configuration file not found or unreadable: $config"
[[ -f "$meta_binary" && -x "$meta_binary" ]] || die "previous binary not found or not executable: $meta_binary"
[[ ! -L "$meta_binary" ]] || die "previous binary must not be a symlink: $meta_binary"
if path_has_symlink_component "$meta_binary"; then
    die "previous binary path must not contain symlink components: $meta_binary"
fi
binary_trust="$(stat -c '%u %a' -- "$meta_binary" 2>/dev/null || true)"
read -r binary_uid binary_mode <<<"$binary_trust"
if [[ "$binary_uid" != "0" && "$binary_uid" != "$(id -u)" ]]; then
    die "previous binary is not owned by root or the current user: $meta_binary"
fi
if (( (8#$binary_mode & 0022) != 0 )); then
    die "previous binary must not be group/other writable: $meta_binary"
fi
saved_sha="$(sha256sum -- "$meta_binary" | awk '{print $1}')"
[[ "$saved_sha" == "$meta_sha" ]] || die "previous binary sha256 does not match metadata (expected ${meta_sha}, got ${saved_sha})"
if [[ -z "$binary_target" ]]; then
    if [[ "$service_mode" == "systemd" ]]; then
        exec_start="$(systemctl show -p ExecStart --value "$unit" 2>/dev/null || true)"
        binary_target="$(printf '%s\n' "$exec_start" | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)"
    else
        if [[ -f "$pid_file" ]]; then
            pid_value="$(cat "$pid_file" 2>/dev/null || true)"
            if [[ "$pid_value" =~ ^[0-9]+$ ]] && kill -0 "$pid_value" 2>/dev/null; then
                binary_target="$(readlink "/proc/$pid_value/exe" 2>/dev/null || true)"
            fi
        fi
    fi
    binary_target="${binary_target:-/usr/bin/sentinel}"
fi
[[ -f "$binary_target" && ! -L "$binary_target" ]] || die "binary target must be an existing regular file: $binary_target"
[[ -w "$(dirname -- "$binary_target")" ]] || die "binary target directory is not writable: $(dirname -- "$binary_target")"
current_sha="$(sha256sum -- "$binary_target" | awk '{print $1}')"
[[ "$current_sha" != "$meta_sha" ]] || die "binary target already has the previous sha256 (${meta_sha}); nothing to roll back"

if [[ -z "$health_url" ]]; then
    bind="$(awk '
        /^[[:space:]]*\[/ {
            line = $0
            sub(/[[:space:]]*#.*$/, "", line)
            gsub(/[[:space:]]/, "", line)
            section = line
            next
        }
        section == "[server]" && /^[[:space:]]*bind[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=[[:space:]]*/, "", line)
            sub(/[[:space:]]*#.*$/, "", line)
            gsub(/^["'"'"']|["'"'"'][[:space:]]*$/, "", line)
            print line
            exit
        }
    ' "$config")"
    bind="${bind:-127.0.0.1:8080}"
    case "$bind" in
        0.0.0.0:*) bind="127.0.0.1:${bind#0.0.0.0:}" ;;
        "[::]:"*) bind="[::1]:${bind#\[::\]:}" ;;
    esac
    if [[ "$bind" == http://* || "$bind" == https://* ]]; then
        health_url="${bind%/}/api/v1/health"
    else
        health_url="http://${bind}/api/v1/health"
    fi
fi

if [[ -n "$restore_backup" ]]; then
    [[ -d "$restore_backup" ]] || die "--restore-backup bundle not found: $restore_backup"
    if [[ -z "$restore_binary" ]]; then
        restore_binary="$binary_target"
    fi
    [[ -x "$restore_binary" ]] || die "restore binary not executable: $restore_binary"
    if ! "$restore_binary" backup restore --help >/dev/null 2>&1; then
        die "restore binary does not support 'backup restore': ${restore_binary} (pass --restore-binary PATH with a supporting binary)"
    fi
fi

# --- state and report paths ------------------------------------------------
run_ts="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${state_dir}/runs/rollback-${run_ts}"
if [[ -e "$run_dir" ]]; then
    run_dir="${run_dir}-$$"
fi
if ! mkdir -p -- "$run_dir"; then
    die "failed to create run directory: $run_dir"
fi
chmod 0700 -- "$run_dir" 2>/dev/null || true
report_path="${state_dir}/rollback-${run_ts}.json"
if [[ -e "$report_path" ]]; then
    report_path="${state_dir}/rollback-${run_ts}-$$.json"
fi

inspect_temp=""
cleanup_inspect() {
    if [[ -n "$inspect_temp" ]]; then
        rm -f -- "$inspect_temp" 2>/dev/null || true
    fi
}
trap cleanup_inspect EXIT

has_inspect=0
if [[ -z "$inspect_binary" ]]; then
    if "$binary_target" schema status --help >/dev/null 2>&1 &&
        "$binary_target" config export --help >/dev/null 2>&1; then
        if ! inspect_temp="$(mktemp -- "${run_dir}/sentinel-inspect.XXXXXX")"; then
            die "cannot create temporary inspect binary in ${run_dir}"
        fi
        cp -- "$binary_target" "$inspect_temp"
        chmod 0755 -- "$inspect_temp"
        inspect_binary="$inspect_temp"
    fi
fi
if [[ -n "$inspect_binary" ]]; then
    [[ -x "$inspect_binary" ]] || die "inspect binary not executable: $inspect_binary"
    has_inspect=1
fi

started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
report_ok=false
report_failure=""
service_stopped=0
binary_replaced=0
restore_performed=false
restore_ok=false
old_version_output=""
new_version_output=""
report_written=0
handled_exit=0
pre_rules_rc=0

write_report() {
    local ok="$1"
    local failure="$2"
    REPORT_OK="$ok" \
    REPORT_FAILURE="$failure" \
    REPORT_PATH="$report_path" \
    REPORT_STARTED_AT="$started_at" \
    REPORT_FINISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    REPORT_CONFIG="$config" \
    REPORT_TARGET="$binary_target" \
    REPORT_SERVICE_MODE="$service_mode" \
    REPORT_UNIT="$unit" \
    REPORT_PID_FILE="$pid_file" \
    REPORT_LOG_FILE="${log_file:-}" \
    REPORT_HEALTH_URL="$health_url" \
    REPORT_METADATA="$metadata" \
    REPORT_PREV_BINARY="$meta_binary" \
    REPORT_PREV_SHA="$meta_sha" \
    REPORT_PREV_VERSION="$meta_version" \
    REPORT_REPLACED_SHA="$current_sha" \
    REPORT_REPLACED_VERSION="$new_version_output" \
    REPORT_INSTALLED_SHA="$([[ -f "$binary_target" ]] && sha256sum -- "$binary_target" | awk '{print $1}' || true)" \
    REPORT_INSTALLED_VERSION="$old_version_output" \
    REPORT_RESTORE_BACKUP="$restore_backup" \
    REPORT_RESTORE_PERFORMED="$restore_performed" \
    REPORT_RESTORE_OK="$restore_ok" \
    REPORT_CHECKS_FILE="${run_dir}/checks.json" \
    python3 - <<'PY'
import json, os, tempfile
environ = os.environ
def env(name, default=None):
    value = environ.get(name)
    return value if value not in (None, "") else default
def boolean(name):
    return environ.get(name) == "true"
checks = []
if env("REPORT_CHECKS_FILE") and os.path.isfile(environ["REPORT_CHECKS_FILE"]):
    try:
        checks = json.load(open(environ["REPORT_CHECKS_FILE"], encoding="utf-8"))
    except Exception as exc:
        checks = [{"name": "checks_file", "ok": False, "detail": str(exc)}]
report = {
    "kind": "rollback",
    "ok": boolean("REPORT_OK"),
    "started_at": env("REPORT_STARTED_AT"),
    "finished_at": env("REPORT_FINISHED_AT"),
    "config": env("REPORT_CONFIG"),
    "binary_target": env("REPORT_TARGET"),
    "health_url": env("REPORT_HEALTH_URL"),
    "service": {
        "mode": env("REPORT_SERVICE_MODE"),
        "unit": env("REPORT_UNIT") or None,
        "pid_file": env("REPORT_PID_FILE") or None,
        "log_file": env("REPORT_LOG_FILE") or None,
    },
    "metadata": env("REPORT_METADATA"),
    "previous_binary": {
        "path": env("REPORT_PREV_BINARY"),
        "sha256": env("REPORT_PREV_SHA"),
        "version": env("REPORT_PREV_VERSION"),
    },
    "replaced_binary": {
        "sha256": env("REPORT_REPLACED_SHA"),
        "version": env("REPORT_REPLACED_VERSION"),
    },
    "installed_binary": {
        "path": env("REPORT_TARGET"),
        "sha256": env("REPORT_INSTALLED_SHA"),
        "version": env("REPORT_INSTALLED_VERSION"),
    },
    "restore_backup": {
        "bundle": env("REPORT_RESTORE_BACKUP"),
        "performed": boolean("REPORT_RESTORE_PERFORMED"),
        "ok": boolean("REPORT_RESTORE_OK"),
    },
    "checks": checks,
    "failure": env("REPORT_FAILURE"),
}
directory = os.path.dirname(environ["REPORT_PATH"]) or "."
fd, tmp = tempfile.mkstemp(prefix=".rollback-report-", dir=directory)
os.close(fd)
os.chmod(tmp, 0o600)
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
os.replace(tmp, environ["REPORT_PATH"])
PY
    rc=$?
    if (( rc != 0 )); then
        return 1
    fi
    report_written=1
    return 0
}

terminate_started_child() {
    local pid="$1"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 0
    kill -TERM "$pid" 2>/dev/null || true
    for _ in 1 2 3; do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 1
    done
    kill -KILL "$pid" 2>/dev/null || true
    return 0
}

pid_matches_target() {
    local pid="$1"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    local exe=""
    exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
    local want=""
    want="$(readlink -f -- "$binary_target" 2>/dev/null || printf '%s' "$binary_target")"
    [[ -n "$exe" && -n "$want" && "$exe" == "$want" ]] || return 1
    if [[ -r "/proc/$pid/cmdline" ]]; then
        local cmdline=""
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
        if [[ "$cmdline" != *" serve"* ]]; then
            return 1
        fi
        return 0
    fi
    return 0
}

service_process_valid() {
    if [[ "$service_mode" == "systemd" ]]; then
        systemctl is-active --quiet "$unit" || return 1
        local pid=""
        pid="$(systemctl show -p MainPID --value "$unit" 2>/dev/null || true)"
        pid_matches_target "$pid"
        return $?
    fi
    [[ -f "$pid_file" && ! -L "$pid_file" ]] || return 1
    local pid=""
    pid="$(cat -- "$pid_file" 2>/dev/null || true)"
    pid_matches_target "$pid"
}

service_is_active() {
    service_process_valid
}

stop_service() {
    if [[ "$service_mode" == "systemd" ]]; then
        systemctl stop "$unit" || return 1
        local deadline=$(( $(date +%s) + stop_timeout ))
        while [[ "$(date +%s)" -le "$deadline" ]]; do
            if ! systemctl is-active --quiet "$unit"; then
                return 0
            fi
            sleep 1
        done
        return 1
    fi
    if [[ ! -e "$pid_file" && ! -L "$pid_file" ]]; then
        return 0
    fi
    if [[ -L "$pid_file" || ! -f "$pid_file" ]]; then
        log "ERROR: pid file is not a regular file: ${pid_file}"
        return 1
    fi
    local pid=""
    pid="$(cat -- "$pid_file" 2>/dev/null || true)"
    if [[ -z "$pid" ]] || ! [[ "$pid" =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null; then
        rm -f -- "$pid_file" 2>/dev/null || true
        return 0
    fi
    if ! pid_matches_target "$pid"; then
        log "ERROR: refusing to signal pid ${pid}: /proc/${pid}/exe is not ${binary_target} (stale or reused pidfile ${pid_file})"
        return 1
    fi
    kill -TERM "$pid" 2>/dev/null || true
    local deadline=$(( $(date +%s) + stop_timeout ))
    while kill -0 "$pid" 2>/dev/null && [[ "$(date +%s)" -le "$deadline" ]]; do
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        log "process $pid did not exit within ${stop_timeout}s; sending SIGKILL"
        kill -KILL "$pid" 2>/dev/null || true
        sleep 1
    fi
    if kill -0 "$pid" 2>/dev/null; then
        return 1
    fi
    rm -f -- "$pid_file" 2>/dev/null || true
    return 0
}

start_service() {
    if [[ "$service_mode" == "systemd" ]]; then
        systemctl start "$unit" || return 1
        return 0
    fi
    [[ -x "$binary_target" ]] || { log "ERROR: binary not executable: ${binary_target}"; return 1; }
    local out_log="${log_file:-${pid_file}.log}"
    if [[ -d "$pid_file" || -L "$pid_file" ]]; then
        log "ERROR: pid file path is not a regular file: ${pid_file}"
        return 1
    fi
    if ! mkdir -p -- "$(dirname -- "$out_log")" || ! mkdir -p -- "$(dirname -- "$pid_file")"; then
        log "ERROR: cannot create log/pid directories for ${pid_file}"
        return 1
    fi
    local child=""
    if [[ -n "$start_command" ]]; then
        SENTINEL_BINARY="$binary_target" \
        SENTINEL_CONFIG="$config" \
        SENTINEL_PID_FILE="$pid_file" \
            nohup bash -c "$start_command" 9>&- >>"$out_log" 2>&1 </dev/null &
        child=$!
    else
        nohup "$binary_target" serve --config "$config" 9>&- >>"$out_log" 2>&1 </dev/null &
        child=$!
    fi
    local pid_tmp=""
    if ! pid_tmp="$(mktemp -- "${pid_file}.tmp.XXXXXX")"; then
        log "ERROR: cannot create temporary pid file under $(dirname -- "$pid_file")"
        terminate_started_child "$child"
        return 1
    fi
    if ! printf '%s\n' "$child" > "$pid_tmp" || ! chmod 0600 -- "$pid_tmp"; then
        rm -f -- "$pid_tmp" 2>/dev/null || true
        log "ERROR: cannot write pid file ${pid_file}"
        terminate_started_child "$child"
        return 1
    fi
    if ! mv -f -- "$pid_tmp" "$pid_file"; then
        rm -f -- "$pid_tmp" 2>/dev/null || true
        log "ERROR: cannot install pid file ${pid_file}"
        terminate_started_child "$child"
        return 1
    fi
    return 0
}

wait_health() {
    local timeout="$1"
    local url="$2"
    local deadline=$(( $(date +%s) + timeout ))
    local body=""
    while [[ "$(date +%s)" -le "$deadline" ]]; do
        if service_process_valid; then
            if body="$(curl -fsS -m 3 "$url" 2>/dev/null)" &&
                printf '%s' "$body" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"'; then
                return 0
            fi
        elif [[ "$service_mode" == "pidfile" && -f "$pid_file" && ! -L "$pid_file" ]]; then
            local pid=""
            pid="$(cat -- "$pid_file" 2>/dev/null || true)"
            if [[ "$pid" =~ ^[0-9]+$ ]] && ! kill -0 "$pid" 2>/dev/null; then
                return 1
            fi
        fi
        sleep 1
    done
    return 1
}

atomic_install_binary() {
    local src="$1"
    local target="$2"
    local dir=""
    dir="$(dirname -- "$target")"
    [[ -d "$dir" && -w "$dir" ]] || return 1
    local meta mode uid gid
    meta="$(stat -c '%a %u %g' -- "$target" 2>/dev/null)" || return 1
    read -r mode uid gid <<<"$meta"
    if [[ "$(id -u)" != "0" && "$uid" != "$(id -u)" ]]; then
        return 1
    fi
    local tmp=""
    if ! tmp="$(mktemp -- "${dir}/.$(basename -- "$target").rollback.XXXXXX")"; then
        return 1
    fi
    if ! cp -- "$src" "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    if ! chmod "$mode" "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    if [[ "$(id -u)" == "0" ]]; then
        if ! chown "$uid:$gid" "$tmp"; then
            rm -f -- "$tmp"
            return 1
        fi
    else
        chgrp "$gid" "$tmp" 2>/dev/null || true
    fi
    if ! sync "$tmp" 2>/dev/null; then
        sync 2>/dev/null || true
    fi
    if ! mv -f -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    sync 2>/dev/null || true
    return 0
}

# --- exit / signal recovery -----------------------------------------------
on_exit() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    cleanup_inspect
    if (( handled_exit )) || (( report_written )); then
        return
    fi
    if (( rc == 0 )); then
        return
    fi
    local reason="unexpected failure (exit ${rc})"
    log "ERROR: $reason"
    if (( service_stopped )); then
        if [[ "$restore_performed" == "true" && "$restore_ok" != "true" ]]; then
            log "ERROR: service left stopped after failed or partial backup restore"
            write_report false "$reason; service left stopped after failed restore" || true
        elif (( binary_replaced )); then
            log "starting the rolled-back binary after unexpected failure"
            if start_service; then
                wait_health "$health_timeout" "$health_url" || log "WARN: previous service unhealthy after unexpected failure"
            fi
            write_report false "$reason" || true
        elif [[ "$restore_performed" == "true" && "$restore_ok" == "true" ]]; then
            log "ERROR: data restored to previous backup state but binary was not replaced; leaving service stopped"
            write_report false "$reason; restore succeeded but binary not replaced; service left stopped" || true
        else
            log "restarting current service after unexpected failure"
            if start_service; then
                wait_health "$health_timeout" "$health_url" || log "WARN: current service unhealthy after unexpected failure"
            fi
            write_report false "$reason" || true
        fi
    else
        write_report false "$reason" || true
    fi
    log "rollback FAILED; report: ${report_path}"
    exit 1
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- capture pre-rollback state -------------------------------------------
new_version_output="$("$binary_target" --version 2>&1 || true)"
if [[ -n "$inspect_binary" ]]; then
    "$inspect_binary" --config "$config" schema status --json > "${run_dir}/pre-schema.json" 2>"${run_dir}/pre-schema.err" || true
    "$inspect_binary" --config "$config" config export --format json > "${run_dir}/pre-config-export.json" 2>"${run_dir}/pre-export.err" || true
fi
pre_rules_rc=0
"$binary_target" --config "$config" rules status --json > "${run_dir}/pre-rules-status.json" 2>"${run_dir}/pre-rules.err" || pre_rules_rc=$?
log "rolling back ${binary_target} from sha256=${current_sha} (${new_version_output}) to sha256=${meta_sha} (${meta_version})"

# --- stop, optional data restore, atomic binary replacement ----------------
log "stopping Sentinel service (Suricata and ClickHouse are not touched)"
if ! stop_service; then
    log "ERROR: failed to stop the Sentinel service"
    write_report false "failed to stop the Sentinel service" || true
    exit 1
fi
service_stopped=1

if [[ -n "$restore_backup" ]]; then
    log "restoring pre-upgrade backup ${restore_backup} with ${restore_binary}"
    restore_args=("$restore_binary" --config "$config" backup restore "$restore_backup" --force)
    if [[ -n "$ch_server_dir" ]]; then
        restore_args+=(--clickhouse-server-dir "$ch_server_dir")
    fi
    if [[ -n "$ch_local_dir" ]]; then
        restore_args+=(--clickhouse-local-dir "$ch_local_dir")
    fi
    restore_performed=true
    if ! "${restore_args[@]}" > "${run_dir}/restore.log" 2>&1; then
        cat "${run_dir}/restore.log" >&2 || true
        log "ERROR: backup restore failed; binary was NOT replaced and the service is left stopped for inspection"
        write_report false "backup restore failed; binary unchanged, service stopped" || true
        exit 1
    fi
    if ! grep -q 'backup restore: OK' "${run_dir}/restore.log"; then
        cat "${run_dir}/restore.log" >&2 || true
        log "ERROR: backup restore reported failure; binary was NOT replaced and the service is left stopped for inspection"
        write_report false "backup restore verification failed; binary unchanged, service stopped" || true
        exit 1
    fi
    restore_ok=true
    log "backup restore verified: ${restore_backup}"
fi

log "installing previous binary at ${binary_target}"
if ! atomic_install_binary "$meta_binary" "$binary_target"; then
    if [[ "$restore_performed" == "true" ]]; then
        log "ERROR: failed to install the previous binary after restoring backup data; refusing to start the current (new) binary against restored data; service left stopped"
        write_report false "backup restore succeeded but atomic binary replacement failed; binary unchanged (new), service left stopped for inspection" || true
    else
        log "ERROR: failed to install the previous binary; restarting current binary"
        if start_service; then
            wait_health "$health_timeout" "$health_url" || log "WARN: current service unhealthy after restart"
        fi
        write_report false "failed to atomically install the previous binary" || true
    fi
    exit 1
fi
binary_replaced=1
installed_sha="$(sha256sum -- "$binary_target" | awk '{print $1}')"
if [[ "$installed_sha" != "$meta_sha" ]]; then
    log "ERROR: installed binary checksum ${installed_sha} differs from previous ${meta_sha}; leaving service stopped"
    write_report false "installed binary checksum mismatch after rollback; service left stopped" || true
    exit 1
fi
log "installed previous binary sha256=${installed_sha}"

log "starting previous Sentinel service"
if ! start_service; then
    log "ERROR: failed to start the previous service; scene preserved (binary rolled back, service stopped)"
    write_report false "failed to start the previous service" || true
    exit 1
fi
health_ok=0
if wait_health "$health_timeout" "$health_url"; then
    health_ok=1
    curl -fsS -m 5 "$health_url" > "${run_dir}/post-health.json" 2>/dev/null || true
    log "previous service healthy: ${health_url}"
else
    log "ERROR: previous service did not become healthy within ${health_timeout}s at ${health_url}"
    if [[ "$service_mode" == "pidfile" ]]; then
        tail -n 50 -- "${log_file:-${pid_file}.log}" >&2 2>/dev/null || true
    fi
    write_report false "previous service health check failed after rollback" || true
    exit 1
fi
old_version_output="$("$binary_target" --version 2>&1 || true)"
service_active=0
if service_is_active; then
    service_active=1
fi

# --- post-rollback verification -------------------------------------------
post_schema_rc=0
post_export_rc=0
if [[ -n "$inspect_binary" ]]; then
    "$inspect_binary" --config "$config" schema status --json > "${run_dir}/post-schema.json" 2>"${run_dir}/post-schema.err" || post_schema_rc=$?
    "$inspect_binary" --config "$config" config export --format json > "${run_dir}/post-config-export.json" 2>"${run_dir}/post-export.err" || post_export_rc=$?
fi
post_rules_rc=0
"$binary_target" --config "$config" rules status --json > "${run_dir}/post-rules-status.json" 2>"${run_dir}/post-rules.err" || post_rules_rc=$?
verify_manifest="${meta_backup}/manifest.json"
if [[ "$restore_performed" == "true" ]]; then
    verify_manifest="${restore_backup}/manifest.json"
fi
failed_checks_file="${run_dir}/failed-checks.txt"
verify_rc=0
python3 - \
    "${run_dir}/pre-schema.json" "${run_dir}/post-schema.json" \
    "$verify_manifest" \
    "${run_dir}/pre-config-export.json" "${run_dir}/post-config-export.json" \
    "${run_dir}/pre-rules-status.json" "${run_dir}/post-rules-status.json" \
    "$installed_sha" "$meta_sha" "$current_sha" "$old_version_output" "$meta_version" \
    "$service_active" "$health_ok" "$restore_performed" "$restore_ok" \
    "$post_schema_rc" "$post_export_rc" "$post_rules_rc" "$pre_rules_rc" "$has_inspect" \
    "$config" \
    "${run_dir}/pre-rules.err" "${run_dir}/post-rules.err" \
    "${run_dir}/post-schema.err" "${run_dir}/post-export.err" \
    "${run_dir}/checks.json" "$failed_checks_file" <<'PY' || verify_rc=$?
import json, os, sqlite3, sys

(
    pre_schema_path,
    post_schema_path,
    manifest_path,
    pre_export_path,
    post_export_path,
    pre_rules_path,
    post_rules_path,
    installed_sha,
    old_sha,
    replaced_sha,
    installed_version,
    old_version,
    service_active,
    health_ok,
    restore_performed,
    restore_ok,
    post_schema_rc,
    post_export_rc,
    post_rules_rc,
    pre_rules_rc,
    has_inspect,
    config_path,
    pre_rules_err,
    post_rules_err,
    post_schema_err,
    post_export_err,
    checks_out,
    failed_out,
) = sys.argv[1:]

service_active = service_active == "1"
health_ok = health_ok == "1"
restore_performed = restore_performed == "true"
restore_ok = restore_ok == "true"
post_schema_rc = int(post_schema_rc)
post_export_rc = int(post_export_rc)
post_rules_rc = int(post_rules_rc)
pre_rules_rc = int(pre_rules_rc)
has_inspect = has_inspect == "1"

checks = []
failures = []

def add(name, ok, detail):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    if not ok:
        failures.append(f"{name}: {detail}")

def load_json(path, label, required=True):
    if not os.path.isfile(path):
        if required:
            add(label, False, f"missing {path}")
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception as exc:
        if required:
            add(label, False, f"cannot read {path}: {exc}")
        return None

def read_detail(path, json_keys=None):
    if json_keys and path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
            for key in json_keys:
                node = data
                for part in key.split("."):
                    node = node.get(part) if isinstance(node, dict) else None
                if node:
                    return " ".join(str(node).split())[:600]
        except Exception:
            pass
    if path and os.path.isfile(path):
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
            return " ".join(text.split())[:600]
        except Exception as exc:
            return f"cannot read {path}: {exc}"
    return ""

def hash_file(path):
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()

def config_flows_dir(path):
    try:
        import tomllib
        data = tomllib.load(open(path, "rb"))
        flows = data.get("pcap", {}).get("flows_dir")
        if isinstance(flows, str) and flows:
            return flows
    except Exception:
        pass
    return None

def sqlite_snapshot_from_file(db_path):
    if not db_path or not os.path.isfile(db_path):
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        cur = con.cursor()
        names = [r[0] for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        tables = {name: cur.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0] for name in names}
        applied = None
        if "config_versions" in names:
            row = cur.execute(
                "SELECT version FROM config_versions WHERE status='applied' ORDER BY version DESC LIMIT 1"
            ).fetchone()
            applied = row[0] if row else None
        migrations = []
        if "_sqlx_migrations" in names:
            migrations = [r[0] for r in cur.execute("SELECT version FROM _sqlx_migrations ORDER BY version")]
        con.close()
        return {"tables": tables, "applied_config_version": applied, "migrations": migrations}
    except Exception as exc:
        return {"error": str(exc)}

def sqlite_db_path_from_config(path):
    try:
        import tomllib
        data = tomllib.load(open(path, "rb"))
        return data.get("storage", {}).get("sqlite", {}).get("path")
    except Exception:
        return None

manifest = load_json(manifest_path, "backup_manifest")
pre_schema = load_json(pre_schema_path, "pre_schema", required=False)
post_schema = None
if has_inspect:
    if post_schema_rc != 0:
        hint = read_detail(post_schema_path, ["clickhouse.error", "error"]) or read_detail(post_schema_err) or "no error output"
        add("schema_status", False, f"post-rollback schema status exited {post_schema_rc}: {hint}")
    elif not os.path.isfile(post_schema_path):
        add("schema_status", False, "post-rollback schema status produced no output file")
    else:
        post_schema = load_json(post_schema_path, "schema_status")
else:
    add("schema_status", True, "no inspect binary; SQLite checked directly and ClickHouse content checks skipped")

pre_export = load_json(pre_export_path, "config_export", required=False)
post_export = None
if has_inspect:
    if post_export_rc != 0:
        add("config_export", False, f"post-rollback config export exited {post_export_rc}: {read_detail(post_export_err) or 'no error output'}")
    elif not os.path.isfile(post_export_path):
        add("config_export", False, "post-rollback config export produced no output file")
    else:
        post_export = load_json(post_export_path, "config_export")
else:
    add("config_export", True, "no inspect binary; configuration content comparison skipped (SQLite applied version checked)")

# SQLite fallback when no inspect binary is available.
post_sqlite_fallback = None
if post_schema is None:
    pre_sqlite_fallback = sqlite_snapshot_from_file(sqlite_db_path_from_config(config_path))
    post_sqlite_fallback = pre_sqlite_fallback

# 1. binary and service identity
add(
    "binary_sha256",
    installed_sha == old_sha and installed_sha != replaced_sha,
    f"installed={installed_sha} previous={old_sha} replaced={replaced_sha}",
)
add(
    "binary_version",
    installed_version.strip() == old_version.strip(),
    f"installed={installed_version.strip()!r} previous={old_version.strip()!r}",
)
add("service_active", service_active, "service process is running the target binary" if service_active else "service is not active or runs a different binary")
add("health", health_ok, "GET /api/v1/health returned status=ok" if health_ok else "health check failed")

# 2. restored backup checks
if restore_performed:
    add("restore_backup", restore_ok, "sentinel backup restore reported OK" if restore_ok else "backup restore failed")

if manifest is not None:
    # schema versions
    pre_mig = [m["version"] if isinstance(m, dict) else m for m in manifest["sqlite"]["migrations"]]
    if post_schema is not None:
        post_mig = [m["version"] for m in post_schema["sqlite"]["migrations"]]
        post_ch_schema = post_schema["clickhouse"].get("schema_versions", [])
        post_ch_ok = post_schema["clickhouse"].get("reachable", False)
    else:
        post_mig = (post_sqlite_fallback or {}).get("migrations", [])
        post_ch_schema = []
        post_ch_ok = False
    sqlite_schema_ok = all(v in post_mig for v in pre_mig)
    add("sqlite_schema_versions", sqlite_schema_ok, f"baseline={pre_mig} post={post_mig}")
    if post_schema is not None:
        pre_ch_schema = manifest["clickhouse"]["schema_versions"]
        add(
            "clickhouse_schema_versions",
            post_ch_ok and all(v in post_ch_schema for v in pre_ch_schema),
            f"reachable={post_ch_ok} baseline={pre_ch_schema} post={post_ch_schema}",
        )
    elif has_inspect:
        add("clickhouse_schema_versions", False, "schema status unavailable; ClickHouse schema versions not checked")
    else:
        add("clickhouse_schema_versions", True, "skipped: no inspect binary for ClickHouse queries")

    # rows
    if post_schema is not None:
        post_sqlite_tables = post_schema["sqlite"]["tables"]
        post_ch_tables = post_schema["clickhouse"].get("tables", {})
        post_ch_reachable = post_schema["clickhouse"].get("reachable", False)
        post_sqlite_applied = post_schema["sqlite"].get("applied_config_version")
    else:
        post_sqlite_tables = (post_sqlite_fallback or {}).get("tables", {})
        post_ch_tables = {}
        post_ch_reachable = False
        post_sqlite_applied = (post_sqlite_fallback or {}).get("applied_config_version")

    pre_sqlite_tables = None
    pre_ch_tables = None
    if pre_schema is not None:
        pre_sqlite_tables = pre_schema["sqlite"]["tables"]
        pre_ch_tables = pre_schema["clickhouse"].get("tables", {}) or None
    manifest_sqlite_tables = manifest["sqlite"]["tables"]
    manifest_ch_tables = {t["name"]: t["rows"] for t in manifest["clickhouse"]["tables"]}

    if restore_performed:
        # Exact match to the backup manifest after restore.
        sqlite_bad = [
            f"{t}: expected {rows}, got {post_sqlite_tables.get(t)}"
            for t, rows in manifest_sqlite_tables.items()
            if post_sqlite_tables.get(t) != rows
        ]
        add("sqlite_rows", not sqlite_bad, f"{len(manifest_sqlite_tables)} restored tables match manifest" if not sqlite_bad else "; ".join(sqlite_bad))
        if post_schema is not None:
            ch_bad = []
            if not post_ch_reachable:
                ch_bad.append("clickhouse unreachable")
            else:
                for t, rows in manifest_ch_tables.items():
                    if t == "schema_migrations_lock":
                        continue
                    if post_ch_tables.get(t) != rows:
                        ch_bad.append(f"{t}: expected {rows}, got {post_ch_tables.get(t)}")
            detail = f"{len(manifest_ch_tables)} restored tables match manifest (transient schema_migrations_lock excluded)" if not ch_bad else "; ".join(ch_bad)
            add("clickhouse_rows", not ch_bad, detail)
        elif has_inspect:
            add("clickhouse_rows", False, "schema status unavailable; ClickHouse rows not checked")
        else:
            add("clickhouse_rows", True, "skipped: no inspect binary for ClickHouse queries")
    else:
        baseline_sqlite = pre_sqlite_tables if pre_sqlite_tables is not None else manifest_sqlite_tables
        baseline_ch = pre_ch_tables if pre_ch_tables is not None else manifest_ch_tables
        sqlite_bad = []
        notes = []
        for t, before in baseline_sqlite.items():
            after = post_sqlite_tables.get(t)
            if after is None:
                sqlite_bad.append(f"{t}: {before}->missing")
            elif after < before:
                if t in ("sessions", "api_tokens"):
                    notes.append(f"{t}: {before}->{after} (expired credential cleanup)")
                else:
                    sqlite_bad.append(f"{t}: {before}->{after}")
        detail = f"{len(baseline_sqlite)} tables preserved"
        if notes:
            detail += "; " + "; ".join(notes)
        if sqlite_bad:
            detail += "; decreased: " + "; ".join(sqlite_bad)
        add("sqlite_rows", not sqlite_bad, detail)
        if post_schema is not None:
            ch_missing = []
            ch_decreasing = []
            if not post_ch_reachable:
                ch_missing.append("clickhouse unreachable: " + str(post_schema["clickhouse"].get("error")))
            else:
                for t, before in baseline_ch.items():
                    after = post_ch_tables.get(t)
                    if after is None:
                        ch_missing.append(f"{t}: {before}->missing")
                    elif after < before:
                        ch_decreasing.append(f"{t}: {before}->{after}")
            detail = f"{len(baseline_ch)} tables checked"
            if ch_missing:
                detail += "; missing: " + "; ".join(ch_missing)
            if ch_decreasing:
                detail += "; decreased (allowed: ClickHouse TTL/merge): " + "; ".join(ch_decreasing)
            add("clickhouse_rows", not ch_missing, detail)
        elif has_inspect:
            add("clickhouse_rows", False, "schema status unavailable; ClickHouse rows not checked")
        else:
            add("clickhouse_rows", True, "skipped: no inspect binary for ClickHouse queries")

    # applied configuration version and content
    manifest_applied = manifest.get("config", {}).get("applied_version")
    if restore_performed:
        post_version = post_export.get("version") if post_export else post_sqlite_applied
        add(
            "config_applied_version",
            post_version == manifest_applied,
            f"manifest={manifest_applied} post={post_version}",
        )
    elif pre_export is not None and post_export is not None:
        same = (
            pre_export.get("config_toml") == post_export.get("config_toml")
            and pre_export.get("version") == post_export.get("version")
            and pre_export.get("secrets_configured") == post_export.get("secrets_configured")
        )
        add(
            "config_export",
            same,
            f"version={post_export.get('version')} content_match={same}",
        )
    else:
        post_version = post_export.get("version") if post_export else post_sqlite_applied
        ok = post_version is not None and (manifest_applied is None or post_version >= manifest_applied)
        add("config_applied_version", ok, f"baseline={manifest_applied} post={post_version}")

    # PCAP files still present and unchanged
    pcap = manifest.get("pcap", {})
    if pcap.get("skipped"):
        add("pcap_files", True, "pcap not included in backup (skipped)")
    else:
        flows_dir = config_flows_dir(config_path) or pcap.get("source_flows_dir", "")
        pcap_bad = []
        for entry in pcap.get("files", []):
            path = os.path.join(flows_dir, entry["path"])
            try:
                digest = hash_file(path)
            except Exception as exc:
                pcap_bad.append(f"{entry['path']}: {exc}")
                continue
            if digest != entry.get("sha256"):
                pcap_bad.append(f"{entry['path']}: sha256 mismatch")
        add(
            "pcap_files",
            not pcap_bad,
            f"{len(pcap.get('files', []))} file(s) match backup hashes" if not pcap_bad else "; ".join(pcap_bad),
        )

# 3. rules current version preserved
if pre_rules_rc != 0:
    add(
        "rules_current_version",
        False,
        f"pre-rollback rules status exited {pre_rules_rc}: {read_detail(pre_rules_err) or 'no error output'}",
    )
elif post_rules_rc != 0:
    add(
        "rules_current_version",
        False,
        f"post-rollback rules status exited {post_rules_rc}: {read_detail(post_rules_err) or 'no error output'}",
    )
elif not os.path.isfile(pre_rules_path) or not os.path.isfile(post_rules_path):
    add("rules_current_version", False, "rules status output file missing")
else:
    pre_rules = load_json(pre_rules_path, "rules_status")
    post_rules = load_json(post_rules_path, "rules_status")
    if pre_rules is not None and post_rules is not None:
        before = pre_rules.get("current_version")
        after = post_rules.get("current_version")
        add(
            "rules_current_version",
            (before is None and after is None) or before == after,
            f"pre={before} post={after}",
        )

with open(checks_out, "w", encoding="utf-8") as handle:
    json.dump(checks, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
with open(failed_out, "w", encoding="utf-8") as handle:
    for failure in failures:
        handle.write(failure + "\n")

for check in checks:
    print(f"[{' OK ' if check['ok'] else 'FAIL'}] {check['name']}: {check['detail']}")
sys.exit(0 if not failures else 1)
PY
if (( verify_rc != 0 )); then
    if [[ -f "$failed_checks_file" ]]; then
        cat "$failed_checks_file" >&2 || true
    fi
    log "ERROR: post-rollback verification failed; scene preserved (previous binary installed)"
    write_report false "post-rollback verification failed" || true
    log "rollback FAILED; report: ${report_path}"
    exit 1
fi

write_report true ""
log "rollback OK"
log "installed previous binary: ${binary_target} sha256=${meta_sha} version=${old_version_output}"
log "replaced binary sha256=${current_sha}"
if [[ "$restore_performed" == "true" ]]; then
    log "restored backup: ${restore_backup}"
fi
log "report: ${report_path}"
exit 0
