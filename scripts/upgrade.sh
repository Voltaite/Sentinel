#!/usr/bin/env bash
# Upgrade an installed Sentinel binary in place with a stop-the-world backup,
# explicit schema migration, health/doctor/post data checks and automatic
# rollback on failure (PLAN.md §11.2).
#
# Usage:
#   scripts/upgrade.sh --new-binary PATH [options]
#
# Required:
#   --new-binary PATH                New sentinel binary to install
#
# Service control:
#   --service-mode systemd|pidfile   Default: systemd
#   --unit NAME                      systemd unit (default: sentinel)
#   --pid-file PATH                  pidfile mode: pid file (required)
#   --start-command CMD              pidfile mode: command started in the
#                                    background; it must foreground-exec the
#                                    service (e.g. "exec $SENTINEL_BINARY serve
#                                    --config $SENTINEL_CONFIG"). Without it the
#                                    script starts `$BINARY serve --config
#                                    $CONFIG` itself.
#   --log-file PATH                  pidfile mode stdout/stderr log
#                                    (default: <pid-file>.log)
#   --stop-timeout SECONDS           Default: 30
#
# Paths and health:
#   --config PATH                    Default: /etc/sentinel/sentinel.toml
#   --current-binary PATH            Old binary (default: resolved from the
#                                    systemd ExecStart or pidfile process, else
#                                    /usr/bin/sentinel)
#   --binary-target PATH             In-place binary to replace (default:
#                                    --current-binary)
#   --state-dir DIR                  Previous binary, metadata, reports
#                                    (default: /var/lib/sentinel/upgrade)
#   --backup-dir DIR                 Pre-upgrade backup root
#                                    (default: <state-dir>/backups)
#   --health-url URL                 Default: derived from [server].bind
#   --health-timeout SECONDS         Default: 60
#
# Options:
#   --include-pcap                   Include pcap.flows_dir in the backup and
#                                    verify the files still match afterwards
#   --clickhouse-server-dir PATH     Passed to `backup create`
#   --clickhouse-local-dir PATH      Passed to `backup create`
#   --allow-doctor-fail              Record a failing `sentinel doctor` but do
#                                    not treat it as an upgrade failure
#   --skip-doctor                    Do not run `sentinel doctor`
#   --no-auto-rollback               On migrate/start/verification failure leave
#                                    the scene intact and print the rollback
#                                    command instead of restoring automatically
#   --skip-pre-health                Do not require the old instance to be
#                                    healthy before stopping it
#
# This script only stops/starts Sentinel. Suricata and ClickHouse are left
# running; the backup is strict-consistency (Sentinel writes are stopped) and
# must succeed before the binary is replaced. Run as root for systemd installs
# or as the owner of the target binary/directories for pidfile deployments.
set -euo pipefail
umask 077

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
service_mode="systemd"
unit="sentinel"
pid_file=""
start_command=""
log_file=""
stop_timeout="30"
current_binary=""
binary_target=""
new_binary=""
config="/etc/sentinel/sentinel.toml"
state_dir="/var/lib/sentinel/upgrade"
backup_dir=""
health_url=""
health_timeout="60"
include_pcap=0
ch_server_dir=""
ch_local_dir=""
allow_doctor_fail=0
skip_doctor=0
auto_rollback=1
skip_pre_health=0

die() {
    echo "error: $*" >&2
    exit 2
}

log() {
    printf '[upgrade] %s\n' "$*"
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

extract_error_detail() {
    local json_file="$1"
    local err_file="$2"
    python3 - "$json_file" "$err_file" <<'PY'
import json, sys
detail = ""
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    if isinstance(data, dict):
        ch = data.get("clickhouse")
        if isinstance(ch, dict) and ch.get("error"):
            detail = str(ch["error"])
        elif data.get("error"):
            detail = str(data["error"])
except Exception:
    pass
if not detail:
    try:
        detail = open(sys.argv[2], encoding="utf-8", errors="replace").read()
    except Exception:
        detail = ""
detail = " ".join(detail.split())
print(detail[:800] if detail else "no error output")
PY
}

while (($#)); do
    case "$1" in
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
        --current-binary)
            [[ $# -ge 2 ]] || die "--current-binary needs a path"
            current_binary="$2"; shift 2 ;;
        --binary-target)
            [[ $# -ge 2 ]] || die "--binary-target needs a path"
            binary_target="$2"; shift 2 ;;
        --new-binary)
            [[ $# -ge 2 ]] || die "--new-binary needs a path"
            new_binary="$2"; shift 2 ;;
        --config)
            [[ $# -ge 2 ]] || die "--config needs a path"
            config="$2"; shift 2 ;;
        --state-dir)
            [[ $# -ge 2 ]] || die "--state-dir needs a directory"
            state_dir="$2"; shift 2 ;;
        --backup-dir)
            [[ $# -ge 2 ]] || die "--backup-dir needs a directory"
            backup_dir="$2"; shift 2 ;;
        --health-url)
            [[ $# -ge 2 ]] || die "--health-url needs a URL"
            health_url="$2"; shift 2 ;;
        --health-timeout)
            [[ $# -ge 2 ]] || die "--health-timeout needs seconds"
            health_timeout="$2"; shift 2 ;;
        --clickhouse-server-dir)
            [[ $# -ge 2 ]] || die "--clickhouse-server-dir needs a path"
            ch_server_dir="$2"; shift 2 ;;
        --clickhouse-local-dir)
            [[ $# -ge 2 ]] || die "--clickhouse-local-dir needs a path"
            ch_local_dir="$2"; shift 2 ;;
        --include-pcap)
            include_pcap=1; shift ;;
        --allow-doctor-fail)
            allow_doctor_fail=1; shift ;;
        --skip-doctor)
            skip_doctor=1; shift ;;
        --no-auto-rollback)
            auto_rollback=0; shift ;;
        --skip-pre-health)
            skip_pre_health=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

[[ -n "$new_binary" ]] || { echo "error: --new-binary PATH is required" >&2; usage >&2; exit 2; }
case "$service_mode" in
    systemd|pidfile) ;;
    *) die "--service-mode must be systemd or pidfile" ;;
esac
[[ -f "$config" && -r "$config" ]] || die "configuration file not found or unreadable: $config"
[[ -f "$new_binary" && -x "$new_binary" ]] || die "new binary not found or not executable: $new_binary"
[[ ! -L "$new_binary" ]] || die "new binary must not be a symlink: $new_binary"
if [[ "$service_mode" == "pidfile" && -z "$pid_file" ]]; then
    die "--pid-file PATH is required in pidfile mode"
fi
[[ "$health_timeout" =~ ^[0-9]+$ ]] || die "--health-timeout must be an integer"
[[ "$stop_timeout" =~ ^[0-9]+$ ]] || die "--stop-timeout must be an integer"
for required_cmd in sha256sum python3 curl stat cp mv chmod mkdir sync flock mktemp readlink id; do
    command -v "$required_cmd" >/dev/null 2>&1 || die "required command not found: $required_cmd"
done
if [[ "$service_mode" == "systemd" ]]; then
    command -v systemctl >/dev/null 2>&1 || die "systemctl is required in systemd mode"
fi

if [[ -z "$backup_dir" ]]; then
    backup_dir="${state_dir}/backups"
fi

# Resolve the binary currently installed/used by the service.
if [[ -z "$current_binary" ]]; then
    if [[ "$service_mode" == "systemd" ]]; then
        exec_start="$(systemctl show -p ExecStart --value "$unit" 2>/dev/null || true)"
        current_binary="$(printf '%s\n' "$exec_start" | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)"
    else
        if [[ -f "$pid_file" ]]; then
            pid_value="$(cat "$pid_file" 2>/dev/null || true)"
            if [[ "$pid_value" =~ ^[0-9]+$ ]] && kill -0 "$pid_value" 2>/dev/null; then
                current_binary="$(readlink "/proc/$pid_value/exe" 2>/dev/null || true)"
            fi
        fi
    fi
    current_binary="${current_binary:-/usr/bin/sentinel}"
fi
if [[ -z "$binary_target" ]]; then
    binary_target="$current_binary"
fi
[[ -f "$current_binary" && -x "$current_binary" ]] || die "current binary not found or not executable: $current_binary"
[[ -f "$binary_target" && ! -L "$binary_target" ]] || die "binary target must be an existing regular file: $binary_target"
[[ -w "$(dirname -- "$binary_target")" ]] || die "binary target directory is not writable: $(dirname -- "$binary_target")"

# Derive http://<bind>/api/v1/health from the configuration when not given.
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

# --- state and report paths ------------------------------------------------
if path_has_symlink_component "$state_dir"; then
    die "state directory must not contain symlink components: $state_dir"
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
run_ts="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${state_dir}/runs/${run_ts}"
if [[ -e "$run_dir" ]]; then
    run_dir="${run_dir}-$$"
fi
if ! mkdir -p -- "$run_dir"; then
    die "failed to create run directory: $run_dir"
fi
chmod 0700 -- "$run_dir" 2>/dev/null || true
report_path="${state_dir}/upgrade-${run_ts}.json"
if [[ -e "$report_path" ]]; then
    report_path="${state_dir}/upgrade-${run_ts}-$$.json"
fi

started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
report_ok=false
report_failure=""
backup_out=""
backup_verified=false
prev_dir=""
prev_bin=""
prev_metadata=""
rollback_performed=false
rollback_ok=false
rollback_cmd=""
rollback_error=""
migrate_status="not_run"
doctor_status="not_run"
service_stopped=0
service_started_new=0
binary_replaced=0
report_written=0
handled_exit=0

old_sha=""
new_sha=""
old_version=""
new_version=""
pre_rules_rc=0

export REPORT_PATH="$report_path"
export REPORT_STARTED_AT="$started_at"
export REPORT_SERVICE_MODE="$service_mode"
export REPORT_CONFIG="$config"
export REPORT_BINARY_TARGET="$binary_target"

write_report() {
    local ok="$1"
    local failure="$2"
    local backup_manifest=""
    if [[ -n "$backup_out" ]]; then
        backup_manifest="${backup_out}/manifest.json"
    fi
    REPORT_OK="$ok" \
    REPORT_FAILURE="$failure" \
    REPORT_FINISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    REPORT_OLD_BINARY="$current_binary" \
    REPORT_OLD_SHA="$old_sha" \
    REPORT_OLD_VERSION="$old_version" \
    REPORT_NEW_BINARY="$new_binary" \
    REPORT_NEW_SHA="$new_sha" \
    REPORT_NEW_VERSION="$new_version" \
    REPORT_BACKUP_PATH="$backup_out" \
    REPORT_BACKUP_MANIFEST="$backup_manifest" \
    REPORT_UNIT="$unit" \
    REPORT_PID_FILE="$pid_file" \
    REPORT_LOG_FILE="$log_file" \
    REPORT_BACKUP_VERIFIED="$backup_verified" \
    REPORT_PREV_DIR="$prev_dir" \
    REPORT_PREV_BIN="$prev_bin" \
    REPORT_PREV_METADATA="$prev_metadata" \
    REPORT_MIGRATE_STATUS="$migrate_status" \
    REPORT_DOCTOR_STATUS="$doctor_status" \
    REPORT_ROLLBACK_PERFORMED="$rollback_performed" \
    REPORT_ROLLBACK_OK="$rollback_ok" \
    REPORT_ROLLBACK_COMMAND="$rollback_cmd" \
    REPORT_ROLLBACK_ERROR="$rollback_error" \
    REPORT_CHECKS_FILE="${run_dir}/checks.json" \
    REPORT_HEALTH_URL="$health_url" \
    python3 - <<'PY'
import json, os, tempfile
path = os.environ["REPORT_PATH"]
environ = os.environ

def env(name, default=None):
    value = environ.get(name)
    return value if value not in (None, "") else default

def boolean(name):
    return environ.get(name) == "true" or environ.get(name) == "1"

backup_path = env("REPORT_BACKUP_PATH")
manifest_path = env("REPORT_BACKUP_MANIFEST")
backup = {
    "path": backup_path,
    "manifest": manifest_path,
    "verified": boolean("REPORT_BACKUP_VERIFIED"),
}
if manifest_path and os.path.isfile(manifest_path):
    try:
        manifest = json.load(open(manifest_path, encoding="utf-8"))
        backup["applied_config_version"] = manifest.get("config", {}).get("applied_version")
        backup["sqlite_migrations"] = [
            m.get("version") for m in manifest.get("sqlite", {}).get("migrations", [])
        ]
        backup["clickhouse_schema_versions"] = (
            manifest.get("clickhouse", {}).get("schema_versions", [])
        )
        backup["consistency"] = manifest.get("consistency")
        backup["pcap_skipped"] = manifest.get("pcap", {}).get("skipped")
    except Exception as exc:  # pragma: no cover - report best effort
        backup["manifest_error"] = str(exc)

checks = []
checks_path = environ.get("REPORT_CHECKS_FILE")
if checks_path and os.path.isfile(checks_path):
    try:
        checks = json.load(open(checks_path, encoding="utf-8"))
    except Exception as exc:  # pragma: no cover
        checks = [{"name": "checks_file", "ok": False, "detail": str(exc)}]

machine = {
    "service_mode": env("REPORT_SERVICE_MODE"),
    "log_file": env("REPORT_LOG_FILE"),
}
if env("REPORT_UNIT"):
    machine["unit"] = env("REPORT_UNIT")
if env("REPORT_PID_FILE"):
    machine["pid_file"] = env("REPORT_PID_FILE")

report = {
    "kind": "upgrade",
    "ok": boolean("REPORT_OK"),
    "started_at": env("REPORT_STARTED_AT"),
    "finished_at": env("REPORT_FINISHED_AT"),
    "config": env("REPORT_CONFIG"),
    "binary_target": env("REPORT_BINARY_TARGET"),
    "service": machine,
    "health_url": env("REPORT_HEALTH_URL"),
    "old_binary": {
        "path": env("REPORT_OLD_BINARY"),
        "sha256": env("REPORT_OLD_SHA"),
        "version": env("REPORT_OLD_VERSION"),
    },
    "new_binary": {
        "path": env("REPORT_NEW_BINARY"),
        "sha256": env("REPORT_NEW_SHA"),
        "version": env("REPORT_NEW_VERSION"),
    },
    "backup": backup,
    "previous_binary": {
        "dir": env("REPORT_PREV_DIR"),
        "binary": env("REPORT_PREV_BIN"),
        "metadata": env("REPORT_PREV_METADATA"),
    },
    "migrate": env("REPORT_MIGRATE_STATUS", "not_run"),
    "doctor": env("REPORT_DOCTOR_STATUS", "not_run"),
    "checks": checks,
    "rollback": {
        "performed": boolean("REPORT_ROLLBACK_PERFORMED"),
        "ok": boolean("REPORT_ROLLBACK_OK"),
        "command": env("REPORT_ROLLBACK_COMMAND"),
        "error": env("REPORT_ROLLBACK_ERROR"),
    },
    "failure": env("REPORT_FAILURE"),
}
directory = os.path.dirname(path) or "."
fd, tmp = tempfile.mkstemp(prefix=".upgrade-report-", dir=directory)
os.close(fd)
os.chmod(tmp, 0o600)
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
os.replace(tmp, path)
PY
    rc=$?
    if (( rc != 0 )); then
        return 1
    fi
    report_written=1
    return 0
}

# --- service control -------------------------------------------------------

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

# --- binary helpers --------------------------------------------------------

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
    if ! tmp="$(mktemp -- "${dir}/.$(basename -- "$target").new.XXXXXX")"; then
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

sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

rollback_command() {
    local cmd="bash $(printf '%q' "${script_dir}/rollback.sh")"
    cmd+=" --state-dir $(printf '%q' "$state_dir")"
    if [[ -n "$prev_metadata" ]]; then
        cmd+=" --metadata $(printf '%q' "$prev_metadata")"
    fi
    cmd+=" --config $(printf '%q' "$config")"
    cmd+=" --binary-target $(printf '%q' "$binary_target")"
    if [[ "$service_mode" == "systemd" ]]; then
        cmd+=" --service-mode systemd --unit $(printf '%q' "$unit")"
    else
        cmd+=" --service-mode pidfile --pid-file $(printf '%q' "$pid_file")"
        if [[ -n "$start_command" ]]; then
            cmd+=" --start-command $(printf '%q' "$start_command")"
        fi
        if [[ -n "$log_file" ]]; then
            cmd+=" --log-file $(printf '%q' "$log_file")"
        fi
    fi
    cmd+=" --health-url $(printf '%q' "$health_url")"
    printf '%s' "$cmd"
}

# Abort before the binary was replaced: restart the old service if stopped.
abort_before_replace() {
    local reason="$1"
    handled_exit=1
    log "ERROR: $reason"
    if (( service_stopped )) && (( ! binary_replaced )); then
        if start_service; then
            if wait_health "$health_timeout" "$health_url"; then
                log "restarted the previous service; it is healthy"
            else
                rollback_error="restarted previous service but health check failed"
                log "WARN: restarted the previous service but health check did not pass"
                reason="${reason}; ${rollback_error}"
            fi
        else
            rollback_error="failed to restart previous service"
            log "ERROR: failed to restart the previous service"
            reason="${reason}; ${rollback_error}"
        fi
    fi
    write_report false "$reason" || true
    log "upgrade FAILED; report: $report_path"
    exit 1
}

fail_and_maybe_rollback() {
    local reason="$1"
    handled_exit=1
    log "ERROR: $reason"
    local restored=0
    local errors=()
    if (( auto_rollback )) && (( binary_replaced || service_started_new )); then
        if (( service_started_new )); then
            log "stopping the unhealthy new service"
            if ! stop_service; then
                errors+=("failed to stop the new service cleanly")
                log "WARN: failed to stop the new service cleanly"
            fi
            service_started_new=0
        fi
        if (( binary_replaced )); then
            log "restoring previous binary from ${prev_bin}"
            if atomic_install_binary "$prev_bin" "$binary_target" &&
                [[ "$(sha256_of "$binary_target")" == "$old_sha" ]]; then
                binary_replaced=0
                restored=1
                rollback_performed=true
            else
                errors+=("failed to restore the previous binary")
                log "ERROR: failed to restore the previous binary"
            fi
        else
            restored=1
        fi
        if (( restored )) && (( service_stopped )); then
            log "starting the previous service"
            if start_service && wait_health "$health_timeout" "$health_url"; then
                rollback_ok=true
                log "previous service is healthy after automatic rollback"
            else
                errors+=("previous service did not start or become healthy after automatic rollback")
                log "WARN: previous service did not become healthy after automatic rollback"
            fi
        fi
        if (( ${#errors[@]} > 0 )); then
            rollback_error="$(printf '%s; ' "${errors[@]}")"
            rollback_error="${rollback_error%; }"
        fi
    elif (( ! auto_rollback )); then
        rollback_error="automatic rollback disabled by --no-auto-rollback"
    fi
    if [[ -z "$rollback_cmd" ]]; then
        rollback_cmd="$(rollback_command)"
    fi
    if [[ "$rollback_performed" == "true" && "$rollback_ok" == "true" ]]; then
        log "automatic rollback completed (old binary restored and healthy)"
    else
        log "manual rollback command: $rollback_cmd"
    fi
    if [[ -n "$rollback_error" ]]; then
        log "rollback error detail: ${rollback_error}"
    fi
    write_report false "$reason" || true
    log "upgrade FAILED; report: $report_path"
    exit 1
}

on_exit() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if (( handled_exit )); then
        return
    fi
    if (( rc == 0 )); then
        return
    fi
    local reason="unexpected failure (exit ${rc})"
    log "ERROR: $reason"
    if (( service_stopped )); then
        if (( binary_replaced || service_started_new )); then
            fail_and_maybe_rollback "$reason"
        else
            abort_before_replace "$reason"
        fi
    else
        handled_exit=1
        write_report false "$reason" || true
        log "upgrade FAILED (service untouched); report: ${report_path}"
        exit 1
    fi
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- preflight -------------------------------------------------------------

log "preflight: new=${new_binary} config=${config} service_mode=${service_mode}"
new_sha="$(sha256_of "$new_binary")"
old_sha="$(sha256_of "$current_binary")"
[[ "$new_sha" != "$old_sha" ]] || abort_before_replace "new binary has the same sha256 as the current binary ($new_sha)"
if ! new_version="$("$new_binary" --version 2>&1)"; then
    abort_before_replace "new binary --version failed: $new_version"
fi
if ! old_version="$("$current_binary" --version 2>&1)"; then
    abort_before_replace "current binary --version failed: $old_version"
fi
if ! check_out="$("$new_binary" --config "$config" config check 2>&1)"; then
    abort_before_replace "config check failed with the new binary: $check_out"
fi
log "old sha256=${old_sha} version=${old_version}"
log "new sha256=${new_sha} version=${new_version}"
log "config check: ${check_out}"

if (( ! skip_pre_health )); then
    if wait_health 1 "$health_url" &&
        pre_health="$(curl -fsS -m 5 "$health_url" 2>/dev/null)" &&
        printf '%s' "$pre_health" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"'; then
        printf '%s\n' "$pre_health" > "${run_dir}/pre-health.json"
        log "pre-upgrade health ok: ${health_url}"
    else
        abort_before_replace "current service health check failed at ${health_url} (use --skip-pre-health to override)"
    fi
else
    log "pre-upgrade health check skipped (--skip-pre-health)"
fi

if ! "$new_binary" --config "$config" schema status --json > "${run_dir}/pre-schema.json" 2>"${run_dir}/pre-schema.err"; then
    pre_schema_detail="$(extract_error_detail "${run_dir}/pre-schema.json" "${run_dir}/pre-schema.err")"
    abort_before_replace "cannot record pre-upgrade schema status: ${pre_schema_detail}"
fi
if ! "$new_binary" --config "$config" config export --format json > "${run_dir}/pre-config-export.json" 2>"${run_dir}/pre-export.err"; then
    abort_before_replace "cannot export pre-upgrade configuration: $(tr '\n' ' ' < "${run_dir}/pre-export.err")"
fi
pre_rules_rc=0
"$new_binary" --config "$config" rules status --json > "${run_dir}/pre-rules-status.json" 2>"${run_dir}/pre-rules.err" || pre_rules_rc=$?
if (( pre_rules_rc != 0 )); then
    log "WARN: rules status failed before upgrade (exit ${pre_rules_rc}): $(tr '\n' ' ' < "${run_dir}/pre-rules.err")"
fi
if service_is_active; then
    log "service is active before upgrade"
else
    log "WARN: service did not report active before upgrade"
fi

# --- stop Sentinel (Suricata and ClickHouse stay up) ----------------------
log "stopping Sentinel service (Suricata and ClickHouse are not touched)"
if ! stop_service; then
    abort_before_replace "failed to stop the Sentinel service"
fi
service_stopped=1

# --- strict pre-upgrade backup --------------------------------------------
# The service is stopped. Checkpoint any leftover SQLite WAL so the strict
# backup's read-only SQLite inspection never sees a -wal without its -shm.
log "checkpointing SQLite before backup"
if ! python3 - "$config" <<'PY'
import os, sqlite3, sys, tomllib
try:
    config = tomllib.load(open(sys.argv[1], "rb"))
except Exception as exc:
    print(f"cannot read config for SQLite checkpoint: {exc}", file=sys.stderr)
    sys.exit(1)
path = config.get("storage", {}).get("sqlite", {}).get("path")
if not path or not os.path.isfile(path):
    sys.exit(0)
try:
    con = sqlite3.connect(path)
    row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    con.close()
    if row and row[0]:
        print(f"SQLite checkpoint busy (busy={row[0]})", file=sys.stderr)
        sys.exit(1)
    for suffix in ("-wal", "-shm"):
        sidecar = path + suffix
        if os.path.isfile(sidecar) and os.path.getsize(sidecar) == 0:
            try:
                os.remove(sidecar)
            except OSError:
                pass
except Exception as exc:
    print(f"SQLite checkpoint failed: {exc}", file=sys.stderr)
    sys.exit(1)
PY
then
    abort_before_replace "failed to checkpoint SQLite before backup"
fi
if ! mkdir -p -- "$backup_dir"; then
    abort_before_replace "failed to create backup directory ${backup_dir}"
fi
backup_out="${backup_dir}/pre-upgrade-${run_ts}"
if [[ -e "$backup_out" ]]; then
    backup_out="${backup_out}-$$"
fi
backup_args=("$new_binary" --config "$config" backup create --out "$backup_out")
if (( include_pcap )); then
    backup_args+=(--include-pcap)
fi
if [[ -n "$ch_server_dir" ]]; then
    backup_args+=(--clickhouse-server-dir "$ch_server_dir")
fi
if [[ -n "$ch_local_dir" ]]; then
    backup_args+=(--clickhouse-local-dir "$ch_local_dir")
fi
log "creating strict pre-upgrade backup at ${backup_out}"
if ! "${backup_args[@]}" > "${run_dir}/backup-create.log" 2>&1; then
    cat "${run_dir}/backup-create.log" >&2 || true
    abort_before_replace "pre-upgrade backup failed; refusing to upgrade without a verified backup"
fi
if ! "$new_binary" backup verify "$backup_out" > "${run_dir}/backup-verify.log" 2>&1; then
    cat "${run_dir}/backup-verify.log" >&2 || true
    abort_before_replace "pre-upgrade backup verification failed"
fi
backup_verified=true
log "backup verified: ${backup_out}"

# --- save previous binary + metadata --------------------------------------
previous_base="${state_dir}/previous"
if ! mkdir -p -- "$previous_base" || ! chmod 0700 -- "$previous_base" 2>/dev/null; then
    abort_before_replace "failed to prepare previous-binary directory ${previous_base}"
fi
prev_dir="${previous_base}/${run_ts}"
if [[ -e "$prev_dir" ]]; then
    prev_dir="${prev_dir}-$$"
fi
if ! mkdir -p -- "$prev_dir" || ! chmod 0700 -- "$prev_dir" 2>/dev/null; then
    abort_before_replace "failed to create previous-binary directory ${prev_dir}"
fi
prev_bin="${prev_dir}/sentinel"
old_mode="$(stat -c '%a' -- "$current_binary")"
if ! save_tmp="$(mktemp -- "${prev_dir}/.sentinel.XXXXXX")"; then
    abort_before_replace "failed to create temporary previous-binary file in ${prev_dir}"
fi
if ! cp -- "$current_binary" "$save_tmp"; then
    rm -f -- "$save_tmp" 2>/dev/null || true
    abort_before_replace "failed to save the previous binary to ${prev_bin}"
fi
if ! chmod "$old_mode" "$save_tmp" 2>/dev/null; then
    if ! chmod 0755 "$save_tmp"; then
        rm -f -- "$save_tmp" 2>/dev/null || true
        abort_before_replace "failed to set permissions on the saved previous binary"
    fi
fi
if ! sync "$save_tmp" 2>/dev/null; then
    sync 2>/dev/null || true
fi
if ! mv -f -- "$save_tmp" "$prev_bin"; then
    rm -f -- "$save_tmp" 2>/dev/null || true
    abort_before_replace "failed to atomically install the saved previous binary at ${prev_bin}"
fi
if [[ "$(sha256_of "$prev_bin")" != "$old_sha" ]]; then
    abort_before_replace "saved previous binary checksum does not match the current binary"
fi
prev_metadata="${prev_dir}/metadata.json"
if ! REPORT_METADATA_PATH="$prev_metadata" \
    PREV_SCHEMA_BEFORE="${run_dir}/pre-schema.json" \
    PREV_BIN="$prev_bin" PREV_TIMESTAMP="$run_ts" PREV_TARGET="$binary_target" PREV_CONFIG="$config" \
    PREV_BACKUP="$backup_out" PREV_OLD_SHA="$old_sha" PREV_NEW_SHA="$new_sha" \
    PREV_OLD_VERSION="$old_version" PREV_NEW_VERSION="$new_version" \
    PREV_SERVICE_MODE="$service_mode" PREV_UNIT="$unit" PREV_PID_FILE="$pid_file" \
    PREV_START_COMMAND="$start_command" PREV_LOG_FILE="$log_file" \
    PREV_HEALTH_URL="$health_url" PREV_BACKUP_DIR="$backup_dir" \
    python3 - <<'PY'
import json, os, tempfile
env = os.environ
def schema_versions(path):
    try:
        data = json.load(open(path, encoding="utf-8"))
        return {
            "sqlite": [m.get("version") for m in data.get("sqlite", {}).get("migrations", [])],
            "clickhouse": data.get("clickhouse", {}).get("schema_versions", []),
        }
    except Exception:
        return None
metadata = {
    "kind": "sentinel-upgrade-previous",
    "timestamp": env["PREV_TIMESTAMP"],
    "binary": env["PREV_BIN"],
    "sha256": env["PREV_OLD_SHA"],
    "version": env["PREV_OLD_VERSION"],
    "new_sha256": env["PREV_NEW_SHA"],
    "new_version": env["PREV_NEW_VERSION"],
    "target": env["PREV_TARGET"],
    "config": env["PREV_CONFIG"],
    "backup": env["PREV_BACKUP"],
    "health_url": env["PREV_HEALTH_URL"],
    "backup_dir": env["PREV_BACKUP_DIR"],
    "schema_before": schema_versions(env["PREV_SCHEMA_BEFORE"]),
    "schema_after": None,
    "service": {
        "mode": env["PREV_SERVICE_MODE"],
        "unit": env.get("PREV_UNIT") or None,
        "pid_file": env.get("PREV_PID_FILE") or None,
        "start_command": env.get("PREV_START_COMMAND") or None,
        "log_file": env.get("PREV_LOG_FILE") or None,
    },
}
def write_json(path, data):
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".metadata-", dir=directory)
    os.close(fd)
    os.chmod(tmp, 0o600)
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(tmp, path)
write_json(env["REPORT_METADATA_PATH"], metadata)
write_json(os.path.normpath(os.path.join(os.path.dirname(env["REPORT_METADATA_PATH"]), "..", "latest.json")), metadata)
PY
then
    abort_before_replace "failed to write previous-binary metadata ${prev_metadata}"
fi
log "previous binary saved: ${prev_bin} (sha256=${old_sha})"

# --- atomic binary replacement --------------------------------------------
log "installing new binary at ${binary_target}"
if ! atomic_install_binary "$new_binary" "$binary_target"; then
    abort_before_replace "failed to atomically install the new binary at ${binary_target}"
fi
binary_replaced=1
if [[ "$(sha256_of "$binary_target")" != "$new_sha" ]]; then
    fail_and_maybe_rollback "installed binary checksum differs from the new binary"
fi
log "installed binary sha256=${new_sha}"

# --- explicit migrations ---------------------------------------------------
log "running SQLite and ClickHouse migrations with the installed binary"
set +e
"$binary_target" --config "$config" migrate > "${run_dir}/migrate.log" 2>&1
migrate_rc=$?
set -e
if (( migrate_rc != 0 )); then
    cat "${run_dir}/migrate.log" >&2 || true
    migrate_status="failed(exit=${migrate_rc})"
    fail_and_maybe_rollback "schema migration failed (exit ${migrate_rc})"
fi
migrate_status="ok"
cat "${run_dir}/migrate.log"
if ! "$binary_target" --config "$config" schema status --json > "${run_dir}/schema-after-migrate.json" 2>"${run_dir}/schema-after-migrate.err"; then
    schema_after_detail="$(extract_error_detail "${run_dir}/schema-after-migrate.json" "${run_dir}/schema-after-migrate.err")"
    fail_and_maybe_rollback "post-migration schema status failed: ${schema_after_detail}"
fi
if ! REPORT_METADATA_PATH="$prev_metadata" SCHEMA_AFTER_JSON="${run_dir}/schema-after-migrate.json" python3 - <<'PY'
import json, os, tempfile
env = os.environ
path = env["REPORT_METADATA_PATH"]
metadata = json.load(open(path, encoding="utf-8"))
after = json.load(open(env["SCHEMA_AFTER_JSON"], encoding="utf-8"))
schema_after = {
    "sqlite": [m.get("version") for m in after.get("sqlite", {}).get("migrations", [])],
    "clickhouse": after.get("clickhouse", {}).get("schema_versions", []),
}
metadata["schema_after"] = schema_after
before = metadata.get("schema_before") or {}
metadata["migrations_applied"] = {
    "sqlite": sorted(set(schema_after["sqlite"]) - set(before.get("sqlite") or [])),
    "clickhouse": sorted(set(schema_after["clickhouse"]) - set(before.get("clickhouse") or [])),
}
def write_json(target, data):
    directory = os.path.dirname(target) or "."
    fd, tmp = tempfile.mkstemp(prefix=".metadata-", dir=directory)
    os.close(fd)
    os.chmod(tmp, 0o600)
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(tmp, target)
write_json(path, metadata)
write_json(os.path.normpath(os.path.join(os.path.dirname(path), "..", "latest.json")), metadata)
PY
then
    fail_and_maybe_rollback "failed to record post-migration schema versions in metadata"
fi
log "migrations applied"

# --- start new service and wait for health --------------------------------
log "starting Sentinel service"
if ! start_service; then
    fail_and_maybe_rollback "failed to start the Sentinel service"
fi
service_started_new=1
if ! wait_health "$health_timeout" "$health_url"; then
    if [[ "$service_mode" == "pidfile" ]]; then
        tail -n 50 -- "${log_file:-${pid_file}.log}" >&2 2>/dev/null || true
    fi
    fail_and_maybe_rollback "health check did not become ok within ${health_timeout}s at ${health_url}"
fi
curl -fsS -m 5 "$health_url" > "${run_dir}/post-health.json" 2>/dev/null || true
log "new service healthy: ${health_url}"

# --- post-upgrade verification --------------------------------------------
post_schema_rc=0
"$binary_target" --config "$config" schema status --json > "${run_dir}/post-schema.json" 2>"${run_dir}/post-schema.err" || post_schema_rc=$?
post_export_rc=0
"$binary_target" --config "$config" config export --format json > "${run_dir}/post-config-export.json" 2>"${run_dir}/post-export.err" || post_export_rc=$?
post_rules_rc=0
"$binary_target" --config "$config" rules status --json > "${run_dir}/post-rules-status.json" 2>"${run_dir}/post-rules.err" || post_rules_rc=$?
installed_sha="$(sha256_of "$binary_target")"
installed_version="$("$binary_target" --version 2>&1 || true)"
doctor_rc=0
if (( skip_doctor )); then
    doctor_status="skipped"
else
    set +e
    "$binary_target" --config "$config" doctor --json > "${run_dir}/doctor.json" 2>"${run_dir}/doctor.stderr"
    doctor_rc=$?
    set -e
    doctor_status="exit=${doctor_rc}"
fi
service_active=0
if service_is_active; then
    service_active=1
fi

failed_checks_file="${run_dir}/failed-checks.txt"
verify_rc=0
python3 - \
    "${run_dir}/pre-schema.json" "${run_dir}/post-schema.json" \
    "${backup_out}/manifest.json" \
    "${run_dir}/pre-config-export.json" "${run_dir}/post-config-export.json" \
    "${run_dir}/pre-rules-status.json" "${run_dir}/post-rules-status.json" \
    "$installed_sha" "$new_sha" "$old_sha" "$installed_version" "$new_version" \
    "$doctor_rc" "$skip_doctor" "$allow_doctor_fail" \
    "$post_schema_rc" "$post_export_rc" "$post_rules_rc" "$pre_rules_rc" "$service_active" \
    "${run_dir}/pre-rules.err" "${run_dir}/post-rules.err" \
    "${run_dir}/post-schema.err" "${run_dir}/post-export.err" \
    "${run_dir}/checks.json" "$failed_checks_file" <<'PY' || verify_rc=$?
import hashlib, json, os, sys

(
    pre_schema_path,
    post_schema_path,
    manifest_path,
    pre_export_path,
    post_export_path,
    pre_rules_path,
    post_rules_path,
    installed_sha,
    new_sha,
    old_sha,
    installed_version,
    new_version,
    doctor_rc,
    skip_doctor,
    allow_doctor_fail,
    post_schema_rc,
    post_export_rc,
    post_rules_rc,
    pre_rules_rc,
    service_active,
    pre_rules_err,
    post_rules_err,
    post_schema_err,
    post_export_err,
    checks_out,
    failed_out,
) = sys.argv[1:]

doctor_rc = int(doctor_rc)
skip_doctor = skip_doctor == "1"
allow_doctor_fail = allow_doctor_fail == "1"
post_schema_rc = int(post_schema_rc)
post_export_rc = int(post_export_rc)
post_rules_rc = int(post_rules_rc)
pre_rules_rc = int(pre_rules_rc)
service_active = service_active == "1"

checks = []
failures = []

def add(name, ok, detail):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    if not ok:
        failures.append(f"{name}: {detail}")

def read_detail(path, json_keys=None):
    if json_keys and os.path.isfile(path):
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

def load_json(path, label):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception as exc:
        add(label, False, f"cannot read {path}: {exc}")
        return None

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

# 1. installed binary identity
add(
    "binary_sha256",
    installed_sha == new_sha and new_sha != old_sha,
    f"installed={installed_sha} new={new_sha} old={old_sha}",
)
add(
    "binary_version",
    installed_version.strip() == new_version.strip(),
    f"installed={installed_version.strip()!r} new={new_version.strip()!r}",
)
add("service_active", service_active, "service process is running the target binary" if service_active else "service is not active or runs a different binary")

# 2. configuration export preserved (ignoring exported_at)
pre_export = load_json(pre_export_path, "config_export")
post_export = load_json(post_export_path, "config_export") if post_export_rc == 0 else None
if pre_export is not None and post_export is not None and post_export_rc == 0:
    same = (
        pre_export.get("config_toml") == post_export.get("config_toml")
        and pre_export.get("version") == post_export.get("version")
        and pre_export.get("secrets_configured") == post_export.get("secrets_configured")
    )
    add(
        "config_export",
        same,
        f"version={post_export.get('version')} secrets_configured={len(post_export.get('secrets_configured', []))} content_match={same}",
    )
elif post_export_rc != 0:
    add("config_export", False, f"post-upgrade config export exited {post_export_rc}: {read_detail(post_export_err) or 'no error output'}")
else:
    add("config_export", False, "pre/post config export missing")

# 3. schema versions and row counts against the pre-upgrade backup manifest
manifest = load_json(manifest_path, "backup_manifest")
pre_schema = load_json(pre_schema_path, "schema_status")
post_schema = None
if post_schema_rc != 0:
    schema_hint = read_detail(post_schema_path, ["clickhouse.error", "error"]) or read_detail(post_schema_err) or "no error output"
    add(
        "schema_status",
        False,
        f"post-upgrade schema status exited {post_schema_rc}: {schema_hint}",
    )
elif not os.path.isfile(post_schema_path):
    add("schema_status", False, "post-upgrade schema status produced no output file")
else:
    post_schema = load_json(post_schema_path, "schema_status")

if manifest is not None and post_schema is not None:
    pre_migrations = [m["version"] for m in manifest["sqlite"]["migrations"]]
    post_migrations = [m["version"] for m in post_schema["sqlite"]["migrations"]]
    sqlite_schema_ok = all(v in post_migrations for v in pre_migrations)
    add(
        "sqlite_schema_versions",
        sqlite_schema_ok,
        f"pre={pre_migrations} post={post_migrations}",
    )
    pre_tables = manifest["sqlite"]["tables"]
    post_tables = post_schema["sqlite"]["tables"]
    decreasing = []
    notes = []
    for table, before in pre_tables.items():
        after = post_tables.get(table)
        if after is None:
            decreasing.append(f"{table}: {before}->missing")
        elif after < before:
            if table in ("sessions", "api_tokens"):
                notes.append(f"{table}: {before}->{after} (expired credential cleanup)")
            else:
                decreasing.append(f"{table}: {before}->{after}")
    detail = f"{len(pre_tables)} tables preserved"
    if notes:
        detail += "; " + "; ".join(notes)
    if decreasing:
        detail += "; decreased: " + "; ".join(decreasing)
    add("sqlite_rows", not decreasing, detail)

    pre_ch_schema = manifest["clickhouse"]["schema_versions"]
    post_ch_schema = post_schema["clickhouse"].get("schema_versions", [])
    ch_reachable = post_schema["clickhouse"].get("reachable", False)
    ch_schema_ok = ch_reachable and all(v in post_ch_schema for v in pre_ch_schema)
    add(
        "clickhouse_schema_versions",
        ch_schema_ok,
        f"reachable={ch_reachable} pre={pre_ch_schema} post={post_ch_schema}",
    )
    pre_ch_tables = {t["name"]: t["rows"] for t in manifest["clickhouse"]["tables"]}
    post_ch_tables = post_schema["clickhouse"].get("tables", {})
    ch_missing = []
    ch_decreasing = []
    if ch_reachable:
        for table, before in pre_ch_tables.items():
            after = post_ch_tables.get(table)
            if after is None:
                ch_missing.append(f"{table}: {before}->missing")
            elif after < before:
                ch_decreasing.append(f"{table}: {before}->{after}")
        detail = f"{len(pre_ch_tables)} tables checked"
        if ch_missing:
            detail += "; missing: " + "; ".join(ch_missing)
        if ch_decreasing:
            detail += "; decreased (allowed: ClickHouse TTL/merge): " + "; ".join(ch_decreasing)
        add("clickhouse_rows", not ch_missing, detail)
    else:
        add(
            "clickhouse_rows",
            False,
            "clickhouse unreachable: " + str(post_schema["clickhouse"].get("error")),
        )

    # PCAP files recorded in the backup must still exist with the same hash.
    pcap = manifest.get("pcap", {})
    if pcap.get("skipped"):
        add("pcap_files", True, "pcap not included in backup (skipped); pcap table rows checked above")
    else:
        flows_dir = pcap.get("source_flows_dir", "")
        pcap_problems = []
        for entry in pcap.get("files", []):
            path = os.path.join(flows_dir, entry["path"])
            try:
                digest = hash_file(path)
            except Exception as exc:
                pcap_problems.append(f"{entry['path']}: {exc}")
                continue
            if digest != entry.get("sha256"):
                pcap_problems.append(f"{entry['path']}: sha256 mismatch")
        add(
            "pcap_files",
            not pcap_problems,
            f"{len(pcap.get('files', []))} file(s) match backup hashes"
            if not pcap_problems
            else "; ".join(pcap_problems),
        )

# 4. rules current version preserved
if pre_rules_rc != 0:
    add(
        "rules_current_version",
        False,
        f"pre-upgrade rules status exited {pre_rules_rc}: {read_detail(pre_rules_err) or 'no error output'}",
    )
elif post_rules_rc != 0:
    add(
        "rules_current_version",
        False,
        f"post-upgrade rules status exited {post_rules_rc}: {read_detail(post_rules_err) or 'no error output'}",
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

# 5. doctor
if skip_doctor:
    add("doctor", True, "skipped (--skip-doctor)")
elif doctor_rc == 0:
    add("doctor", True, "sentinel doctor: 0 failing checks")
elif allow_doctor_fail:
    add("doctor", True, f"sentinel doctor exited {doctor_rc} (allowed by --allow-doctor-fail)")
else:
    add("doctor", False, f"sentinel doctor exited {doctor_rc}")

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
    fail_and_maybe_rollback "post-upgrade verification failed"
fi

write_report true ""
log "upgrade OK"
log "old binary: ${current_binary} sha256=${old_sha} version=${old_version}"
log "new binary: ${binary_target} sha256=${new_sha} version=${new_version}"
log "backup: ${backup_out} (verified)"
log "previous binary: ${prev_bin}"
log "report: ${report_path}"
exit 0
