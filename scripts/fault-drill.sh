#!/usr/bin/env bash
# Fault injection drills for Sentinel (docs/PLAN.md §10, §12.6, G4).
#
# Safe to run on a shared host: every scenario uses its own random temporary
# directory, random port and random database in one throwaway ClickHouse
# container (random name and password, fixed random host port, created with
# --pull=never). Everything created is removed on exit (success or failure),
# except that a SIGKILL of this script cannot run its EXIT trap and needs
# manual cleanup of the printed work_root and container name.
# It never touches the system `sentinel` service, Suricata, or the production
# `sentinel` ClickHouse database.
#
# Scenarios:
#   clickhouse-down      ClickHouse outage, spooling, API 503, replay without loss
#   spool-backpressure   Small spool cap, non-alert drops, alerts kept, corrupt file
#   disk-full            Temporary tmpfs at 85%/100% (disk_high, retention, spool
#                        write failures, extraction failures, SQLite errors)
#   suricata-restart     EVE disconnect/socket removal, reconnect, no_events path
#   service-kill         SIGKILL with/without ClickHouse, SIGTERM graceful stop
#   bad-rules            Bad candidate rejected by suricata -T / reload; recovery
#   span-unidirectional  Synthetic one-way EVE events (real SPAN not available)
#
# Usage:
#   SENTINEL_BIN=target/debug/sentinel bash scripts/fault-drill.sh --all
#   SENTINEL_BIN=target/debug/sentinel bash scripts/fault-drill.sh --scenario clickhouse-down
set -euo pipefail

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${SENTINEL_BIN:-${repo_root}/target/debug/sentinel}"
all_scenarios=(
    clickhouse-down
    spool-backpressure
    disk-full
    suricata-restart
    service-kill
    bad-rules
    span-unidirectional
)
selected=()
want_all=false

while (($#)); do
    case "$1" in
        --scenario)
            [[ $# -ge 2 ]] || { echo "error: --scenario needs a name" >&2; exit 2; }
            selected+=("$2")
            shift 2
            ;;
        --scenario=*)
            selected+=("${1#*=}")
            shift
            ;;
        --all)
            want_all=true
            shift
            ;;
        --list)
            printf '%s\n' "${all_scenarios[@]}"
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if $want_all || ((${#selected[@]} == 0)); then
    selected=("${all_scenarios[@]}")
fi
for name in "${selected[@]}"; do
    found=false
    for known in "${all_scenarios[@]}"; do
        [[ "$name" == "$known" ]] && found=true
    done
    $found || { echo "error: unknown scenario: $name" >&2; exit 2; }
done

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: required command not found: $1" >&2; exit 2; }
}
for cmd in docker python3 curl sqlite3 dd df stat mktemp timeout; do
    need_cmd "$cmd"
done
[[ -f "$bin" && -x "$bin" ]] || {
    echo "error: sentinel binary not found: $bin (set SENTINEL_BIN)" >&2
    exit 2
}
bin="$(cd "$(dirname -- "$bin")" && pwd)/$(basename -- "$bin")"
eve_helper="${repo_root}/scripts/lib/fault_eve.py"
[[ -f "$eve_helper" ]] || { echo "error: missing helper $eve_helper" >&2; exit 2; }
suricata_bin="/usr/bin/suricata"
if [[ ! -x "$suricata_bin" ]]; then
    suricata_bin="$(command -v suricata || true)"
fi

tmp_base="${SENTINEL_DRILL_TMP:-/tmp/opencode}"
mkdir -p "$tmp_base"
work_root="$(mktemp -d "$tmp_base/sentinel-p4-fault-drill.XXXXXX")"
printf 'drill: sentinel=%s\n' "$bin"
printf 'drill: work_root=%s\n' "$work_root"

# --- shared throwaway ClickHouse -------------------------------------------
ch_image="clickhouse/clickhouse-server:26.8"
ch_id=""
ch_port=""
ch_pass=""
ch_name=""

random_hex() {
    python3 -c 'import secrets; print(secrets.token_hex(int(__import__("sys").argv[1])))' "$1"
}

ch_sql() {
    curl -sS -f -m 60 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" --data-binary "$1"
}

wait_ch_ping() {
    local timeout="$1"
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        if curl -fsS -m 2 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
            return 0
        fi
        if [[ -n "$ch_id" ]] && ! docker inspect -f '{{.State.Running}}' "$ch_id" 2>/dev/null | grep -q true; then
            docker logs "$ch_id" >&2 2>/dev/null || true
            return 1
        fi
        sleep 0.3
    done
    return 1
}

start_ch() {
    if ! docker image inspect "$ch_image" >/dev/null 2>&1; then
        echo "error: required Docker image ${ch_image} is not present locally (the drill never pulls images)" >&2
        exit 2
    fi
    local attempt created cid port
    ch_pass="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    for attempt in 1 2 3; do
        ch_name="sentinel-p4-fault-$(random_hex 6)"
        port="$(free_port)"
        if ! created="$(docker create --pull=never --name "$ch_name" -p "127.0.0.1:${port}:8123" \
            -e CLICKHOUSE_USER=default -e CLICKHOUSE_PASSWORD="$ch_pass" \
            "$ch_image" 2>/dev/null)"; then
            ch_id=""
            continue
        fi
        # Record the id immediately so cleanup can remove a container that
        # was created but failed to start.
        printf '%s\n' "$created" > "$work_root/ch-container-id"
        ch_id="$created"
        ch_port="$port"
        if docker start "$ch_id" >/dev/null 2>&1; then
            break
        fi
        docker rm -f "$ch_id" >/dev/null 2>&1 || true
        ch_id=""
    done
    [[ -n "$ch_id" ]] || { echo "cannot start throwaway ClickHouse container" >&2; exit 1; }
    echo "drill: ClickHouse container $ch_name ($ch_id) on 127.0.0.1:$ch_port"
    wait_ch_ping 120 || { fail "throwaway ClickHouse did not start"; }
}

ensure_ch() {
    if [[ -z "$ch_id" ]]; then
        start_ch
        return 0
    fi
    if ! docker inspect -f '{{.State.Running}}' "$ch_id" 2>/dev/null | grep -q true; then
        docker start "$ch_id" >/dev/null || fail "cannot restart ClickHouse container $ch_id"
    fi
    if ! curl -fsS -m 2 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
        wait_ch_ping 60 || fail "ClickHouse container is not answering"
    fi
}

stop_ch_container() {
    docker stop -t 2 "$ch_id" >/dev/null
    local deadline=$((SECONDS + 30))
    while ((SECONDS < deadline)); do
        if ! docker inspect -f '{{.State.Running}}' "$ch_id" 2>/dev/null | grep -q true; then
            break
        fi
        sleep 0.2
    done
    while ((SECONDS < deadline)); do
        if ! curl -fsS -m 1 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "ClickHouse ping still succeeds after stop" >&2
    return 1
}

start_ch_container() {
    docker start "$ch_id" >/dev/null
    wait_ch_ping 60 || fail "ClickHouse container did not come back"
}

new_db() {
    local tag="$1"
    local db="sentinel_p4_fault_${tag}_$(random_hex 4)"
    printf '%s\n' "$db" >> "$work_root/dbs.txt"
    echo "$db"
}

# --- generic helpers -------------------------------------------------------

fail() {
    echo "FAIL: $*" >&2
    if [[ -n "${SCENARIO_LOG:-}" && -f "$SCENARIO_LOG" ]]; then
        echo "--- tail of $SCENARIO_LOG ---" >&2
        tail -n 30 "$SCENARIO_LOG" >&2 || true
    fi
    exit 1
}

json_assert() {
    local file="$1" expr="$2" desc="${3:-$2}"
    python3 - "$file" "$expr" "$desc" <<'PY'
import json, sys
path, expr, desc = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    ok = bool(eval(expr, {"__builtins__": __builtins__}, {"d": data}))
except Exception as exc:
    print(f"json assertion error ({desc}): {exc}", file=sys.stderr)
    sys.exit(1)
if not ok:
    print(f"json assertion failed ({desc}): expr={expr}", file=sys.stderr)
    sys.exit(1)
PY
}

json_get() {
    python3 - "$1" "$2" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
print(eval(sys.argv[2], {"__builtins__": __builtins__}, {"d": data}))
PY
}

wait_until() {
    local timeout="$1" desc="$2"
    shift 2
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out after ${timeout}s waiting for ${desc}" >&2
    return 1
}

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

http_code() {
    local port="$1" path="$2" out="$3"
    local code
    if code="$(curl -sS -m 10 -o "$out" -w '%{http_code}' "http://127.0.0.1:${port}${path}" 2>/dev/null)"; then
        printf '%s' "$code"
    else
        printf '000'
    fi
}

api_json() {
    local port="$1" path="$2" out="$3"
    local code
    code="$(http_code "$port" "$path" "$out")"
    if [[ "$code" != "200" ]]; then
        echo "GET $path returned HTTP $code" >&2
        [[ -f "$out" ]] && head -c 500 "$out" >&2
        return 1
    fi
    return 0
}

wait_api_condition() {
    local port="$1" path="$2" expr="$3" timeout="$4" desc="$5"
    local out="$SCEN_WORK/api-poll.json"
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        local code
        code="$(http_code "$port" "$path" "$out")"
        if [[ "$code" == "200" ]] && json_assert "$out" "$expr" "$desc" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for $desc ($path: $expr)" >&2
    [[ -f "$out" ]] && { head -c 800 "$out" >&2; echo >&2; }
    return 1
}

wait_health_status() {
    local port="$1" want_code="$2" want_status="$3" timeout="$4"
    local out="$SCEN_WORK/health-poll.json"
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        local code
        code="$(http_code "$port" /api/v1/health "$out")"
        if [[ "$code" == "$want_code" ]] && grep -q "\"status\":\"${want_status}\"" "$out" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for health code=${want_code} status=${want_status}" >&2
    [[ -f "$out" ]] && cat "$out" >&2 || true
    return 1
}

wait_serve_ready() {
    local port="$1" socket="$2" timeout="${3:-60}"
    wait_health_status "$port" 200 ok "$timeout" || return 1
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        [[ -S "$socket" ]] && break
        sleep 0.1
    done
    [[ -S "$socket" ]] || { echo "timed out waiting for EVE socket $socket" >&2; return 1; }
    if [[ -n "${SCENARIO_LOG:-}" && -f "$SCENARIO_LOG" ]]; then
        local offset=0
        if [[ -n "${SENTINEL_PIDFILE:-}" && -f "${SENTINEL_PIDFILE}.offset" ]]; then
            offset="$(cat "${SENTINEL_PIDFILE}.offset")"
        fi
        while ((SECONDS < deadline)); do
            if tail -n "+$((offset + 1))" "$SCENARIO_LOG" 2>/dev/null | grep -q 'ClickHouse schema is ready'; then
                return 0
            fi
            sleep 0.1
        done
        echo "timed out waiting for ClickHouse schema ready in $SCENARIO_LOG" >&2
        return 1
    fi
    return 0
}

wait_ch_count() {
    local sql="$1" expected="$2" timeout="$3" desc="$4"
    local deadline=$((SECONDS + timeout))
    local actual=""
    while ((SECONDS < deadline)); do
        actual="$(ch_sql "$sql" 2>/dev/null | tr -d '\r\n' || true)"
        if [[ "$actual" == "$expected" ]]; then
            return 0
        fi
        sleep 0.25
    done
    echo "timed out waiting for ClickHouse ${desc}: expected ${expected}, got '${actual}' (${sql})" >&2
    return 1
}

ch_count() {
    ch_sql "SELECT count() FROM $1" | tr -d '\r\n'
}

ch_uniq() {
    ch_sql "SELECT uniqExact(alert_id) FROM $1" | tr -d '\r\n'
}

make_work() {
    local work="$1"
    mkdir -p "$work"/{data/spool,log,run,pcap/ring,pcap/flows,rules/sources,rules/staging,rules/overrides,geoip}
    chmod 0700 "$work/data" "$work/pcap" "$work/rules"
    : > "$work/pids"
}

proc_start_time() {
    awk '{print $22}' "/proc/$1/stat" 2>/dev/null || true
}

# Track `<pid> <starttime>` instead of a bare pid so cleanup never signals an
# unrelated process that reused the number after our child exited.
track_pid() {
    local pid="$1" start
    [[ -n "$pid" ]] || return 0
    start="$(proc_start_time "$pid")"
    if [[ -z "$start" ]]; then
        echo "warning: cannot read /proc/$pid/stat; not tracking pid $pid" >&2
        return 0
    fi
    printf '%s %s\n' "$pid" "$start" >> "$SCEN_PIDS"
}

pid_matches() {
    local pid="$1" start="$2" current
    [[ "$pid" =~ ^[0-9]+$ && "$start" =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    current="$(proc_start_time "$pid")"
    [[ -n "$current" && "$current" == "$start" ]]
}

pid_matches_alive() {
    local pid="$1" start="$2" state
    pid_matches "$pid" "$start" || return 1
    state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
    [[ "$state" != "Z" ]]
}

pid_alive() {
    local pid="$1"
    kill -0 "$pid" 2>/dev/null || return 1
    if [[ -r "/proc/$pid/stat" ]]; then
        local stat
        stat="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
        [[ "$stat" == "Z" ]] && return 1
    fi
    return 0
}

cleanup_pids() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    local entries=()
    local pid start
    while read -r pid start; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        if [[ -z "${start:-}" || ! "$start" =~ ^[0-9]+$ ]]; then
            continue
        fi
        entries+=("$pid $start")
        if pid_matches_alive "$pid" "$start"; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done < "$file"
    local deadline=$((SECONDS + 5))
    local alive entry
    while ((SECONDS < deadline)); do
        alive=false
        for entry in "${entries[@]}"; do
            read -r pid start <<<"$entry"
            if pid_matches_alive "$pid" "$start"; then alive=true; fi
        done
        $alive || break
        sleep 0.1
    done
    for entry in "${entries[@]}"; do
        read -r pid start <<<"$entry"
        if pid_matches_alive "$pid" "$start"; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        if pid_matches "$pid" "$start"; then
            wait "$pid" 2>/dev/null || true
        fi
    done
}

stop_pid() {
    local pid="$1"
    if [[ -z "$pid" ]] || ! pid_alive "$pid"; then
        return 0
    fi
    kill -TERM "$pid" 2>/dev/null || true
    local deadline=$((SECONDS + 10))
    while ((SECONDS < deadline)); do
        if ! pid_alive "$pid"; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
    sleep 0.1
    wait "$pid" 2>/dev/null || true
}

start_sentinel() {
    local cfg="$1" log="$2" pidfile="$3"
    local offset=0
    [[ -f "$log" ]] && offset="$(wc -l < "$log")"
    printf '%s\n' "$offset" > "${pidfile}.offset"
    nohup "$bin" serve --config "$cfg" >> "$log" 2>&1 </dev/null &
    local pid=$!
    printf '%s\n' "$pid" > "$pidfile"
    track_pid "$pid"
    SENTINEL_PID="$pid"
    SENTINEL_PIDFILE="$pidfile"
}

write_config() {
    local cfg="$1" work="$2" port="$3" db="$4" sensor_id="$5" pcap_enabled="${6:-false}"
    local spool_bytes="${CFG_SPOOL_MAX_BYTES:-2097152}"
    local spool_files="${CFG_SPOOL_MAX_FILES:-200}"
    local flush_interval="${CFG_FLUSH_INTERVAL_MS:-200}"
    local flush_rows="${CFG_FLUSH_MAX_ROWS:-100}"
    local op_timeout="${CFG_OP_TIMEOUT_MS:-5000}"
    local pcap_retention_days="${CFG_PCAP_RETENTION_DAYS:-3650}"
    local pcap_max_bytes="${CFG_PCAP_MAX_BYTES:-1073741824}"
    local pcap_watermark="${CFG_PCAP_WATERMARK:-0.80}"
    local doctor_min_free="${CFG_DOCTOR_MIN_FREE:-1048576}"
    local doctor_disk="${CFG_DOCTOR_DISK:-false}"
    local doctor_ch="${CFG_DOCTOR_CH:-false}"
    local doctor_perm="${CFG_DOCTOR_PERM:-false}"
    local doctor_paths="${CFG_DOCTOR_PATHS:-false}"
    cat > "$cfg" <<TOML
[sensor]
id = "$sensor_id"
interface = "lo"

[capture]
ring_dir = "$work/pcap/ring"

[syslog]
enabled = false

[paths]
data_dir = "$work/data"
log_dir = "$work/log"
run_dir = "$work/run"
pcap_dir = "$work/pcap"

[storage.sqlite]
path = "$work/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:${ch_port}"
database = "$db"
user = "default"
password = "$ch_pass"
spool_dir = "$work/data/spool"
flush_interval_ms = $flush_interval
flush_max_rows = $flush_rows
spool_max_bytes = $spool_bytes
spool_max_files = $spool_files
operation_timeout_ms = $op_timeout

[pcap]
enabled = $pcap_enabled
flows_dir = "$work/pcap/flows"
retention_days = $pcap_retention_days
max_bytes = $pcap_max_bytes
disk_high_watermark = $pcap_watermark
per_flow_max_bytes = 10485760
extract_before_sec = 60
extract_after_sec = 60

[rules]
enabled = false
rules_dir = "$work/rules"
sources_dir = "$work/rules/sources"
staging_dir = "$work/rules/staging"
overrides_dir = "$work/rules/overrides"
max_failed_rules = 0
reload_settle_ms = 500

[geoip]
dir = "$work/geoip"
enabled = false

[auth]
require_auth = false
cookie_secure = false

[server]
bind = "127.0.0.1:$port"

[suricata]
binary = "${suricata_bin:-/usr/bin/suricata}"
eve_socket = "$work/run/eve.sock"
command_socket = "$work/run/suricata-command.socket"
socket_group = "sentinel-capture"

[doctor]
min_free_bytes = $doctor_min_free
required_kernel_major = 1

[doctor.checks]
kernel_version = false
interfaces = false
capture = false
suricata = false
clickhouse = $doctor_ch
disk_space = $doctor_disk
permissions = $doctor_perm
paths = $doctor_paths
TOML
}

send_eve() {
    local sock="$1" fixture="$2" count="$3" base="$4" label="${5:-}"
    local before=0
    if [[ -n "${API_PORT:-}" ]]; then
        if [[ "$(http_code "$API_PORT" /api/v1/sensor "$SCEN_WORK/send-poll.json")" == "200" ]]; then
            before="$(json_get "$SCEN_WORK/send-poll.json" 'd["ingest"]["events_total"]')"
        fi
    fi
    local out
    out="$(python3 "$eve_helper" send --socket "$sock" --fixture "$fixture" \
        --count "$count" --base-flow-id "$base")" || return 1
    echo "drill: $out (${label:-$fixture})"
    if [[ -n "${API_PORT:-}" ]]; then
        local want=$((before + count))
        local deadline=$((SECONDS + 15))
        while ((SECONDS < deadline)); do
            if [[ "$(http_code "$API_PORT" /api/v1/sensor "$SCEN_WORK/send-poll.json")" == "200" ]] &&
                json_assert "$SCEN_WORK/send-poll.json" \
                    "d[\"ingest\"][\"events_total\"] >= ${want} and d[\"capture\"][\"eve_connected\"] is False" \
                    "send wait" >/dev/null 2>&1; then
                sleep 0.05
                return 0
            fi
            sleep 0.1
        done
        echo "timed out waiting for sent events to be consumed (want events_total >= ${want})" >&2
        return 1
    fi
}

spool_table_counts() {
    local spool_dir="$1"
    python3 - "$spool_dir" <<'PY'
import collections, glob, json, os, sys
counts = collections.Counter()
files = sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl")))
for path in files:
    with open(path, encoding="utf-8") as handle:
        next(handle, None)
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            counts[row.get("table", "?")] += 1
print(" ".join(f"{key}={value}" for key, value in sorted(counts.items())))
PY
}

wait_spool_exact() {
    local spool_dir="$1" expected="$2" timeout="$3" desc="${4:-spool contents}"
    local deadline=$((SECONDS + timeout)) counts=""
    while ((SECONDS < deadline)); do
        counts="$(spool_table_counts "$spool_dir")"
        if [[ "$counts" == "$expected" ]]; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for ${desc}: expected '${expected}', got '${counts}'" >&2
    return 1
}

# --- cleanup ---------------------------------------------------------------

SCEN_WORK=""
SCEN_PIDS=""
SCEN_CH_DB=""
SCENARIO_LOG=""
SENTINEL_PID=""
SENTINEL_PIDFILE=""
API_PORT=""

cleanup_scenario() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -n "$SCEN_PIDS" ]]; then
        cleanup_pids "$SCEN_PIDS"
    fi
    exit "$rc"
}

cleanup_all() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if [[ -n "${work_root:-}" && -d "$work_root" ]]; then
        local f
        for f in "$work_root"/*/pids; do
            [[ -f "$f" ]] && cleanup_pids "$f"
        done
    fi
    local cleanup_ch_id="${ch_id:-}"
    if [[ -z "$cleanup_ch_id" && -n "${work_root:-}" && -f "$work_root/ch-container-id" ]]; then
        cleanup_ch_id="$(cat "$work_root/ch-container-id" 2>/dev/null || true)"
    fi
    if [[ -n "$cleanup_ch_id" ]]; then
        if ! docker inspect -f '{{.State.Running}}' "$cleanup_ch_id" 2>/dev/null | grep -q true; then
            docker start "$cleanup_ch_id" >/dev/null 2>&1 || true
        fi
        if [[ -n "${work_root:-}" && -f "$work_root/dbs.txt" && -n "${ch_port:-}" && -n "${ch_pass:-}" ]]; then
            local db
            while read -r db; do
                [[ "$db" =~ ^sentinel_p4_fault_[a-z]+_[0-9a-f]+$ ]] || continue
                local deadline=$((SECONDS + 30))
                while ((SECONDS < deadline)); do
                    if curl -fsS -m 2 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
                        break
                    fi
                    sleep 0.3
                done
                ch_sql "DROP DATABASE IF EXISTS ${db}" >/dev/null 2>&1 || true
            done < "$work_root/dbs.txt"
        fi
        docker rm -f "$cleanup_ch_id" >/dev/null 2>&1 || true
    fi
    if [[ -n "${work_root:-}" && -d "$work_root" ]]; then
        if [[ "${SENTINEL_DRILL_KEEP:-0}" == "1" ]]; then
            echo "drill: keeping $work_root (SENTINEL_DRILL_KEEP=1)" >&2
        else
            chmod -R u+rwX "$work_root" 2>/dev/null || true
            rm -rf "$work_root"
        fi
    fi
    exit "$rc"
}

handle_signal() {
    local code="$1"
    trap - INT TERM
    set +e
    if [[ -n "${work_root:-}" && -d "$work_root" ]]; then
        local f
        for f in "$work_root"/*/pids; do
            [[ -f "$f" ]] && cleanup_pids "$f"
        done
    fi
    exit "$code"
}

trap cleanup_all EXIT
trap 'handle_signal 130' INT
trap 'handle_signal 143' TERM

run_scenario() {
    local name="$1"
    local log="$work_root/${name}.log"
    local rc=0
    echo
    echo "=== scenario: $name ==="
    local fn="scenario_${name//-/_}"
    ( "$fn" ) 2>&1 | tee "$log" || rc=$?
    if ((rc == 0)); then
        if [[ -f "$work_root/${name}.degraded" ]]; then
            echo "=== ${name}: DEGRADED ==="
            RESULTS+=("${name}:DEGRADED")
            DEGRADED_RESULTS+=("$name")
            return 0
        fi
        echo "=== ${name}: PASS ==="
        RESULTS+=("${name}:PASS")
        return 0
    fi
    echo "=== ${name}: FAIL (exit ${rc}) ===" >&2
    RESULTS+=("${name}:FAIL")
    return 1
}

# --- scenario 1: ClickHouse down -------------------------------------------

scenario_clickhouse_down() {
    local work="$work_root/clickhouse-down"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db chdown)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    API_PORT="$port"
    local cfg="$work/sentinel.toml"
    write_config "$cfg" "$work" "$port" "$db" "drill-s1" false
    trap cleanup_scenario EXIT

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    local pid="$SENTINEL_PID"
    wait_serve_ready "$port" "$work/run/eve.sock" 60 || fail "serve did not become ready"
    echo "drill: serve ready on 127.0.0.1:${port}, database=${db}"

    local alert_fixture="$repo_root/fixtures/eve/alert.jsonl"
    local flow_fixture="$repo_root/fixtures/eve/flow.jsonl"
    local dns_fixture="$repo_root/fixtures/eve/dns.jsonl"
    local tls_fixture="$repo_root/fixtures/eve/tls.jsonl"
    local http_fixture="$repo_root/fixtures/eve/http.jsonl"
    local stats_fixture="$repo_root/fixtures/eve/stats.jsonl"
    local sock="$work/run/eve.sock"

    send_eve "$sock" "$alert_fixture" 4 110000 "alerts-before"
    send_eve "$sock" "$flow_fixture" 3 120000 "flows-before"
    send_eve "$sock" "$dns_fixture" 2 130000 "dns-before"
    send_eve "$sock" "$tls_fixture" 2 140000 "tls-before"
    send_eve "$sock" "$http_fixture" 2 150000 "http-before"
    send_eve "$sock" "$stats_fixture" 2 160000 "stats-before"

    wait_ch_count "SELECT count() FROM ${db}.alerts" 4 30 "alerts before outage" || fail "initial alerts not stored"
    wait_ch_count "SELECT count() FROM ${db}.flows" 3 30 "flows before outage" || fail "initial flows not stored"
    wait_ch_count "SELECT count() FROM ${db}.dns" 2 30 "dns before outage" || fail "initial dns not stored"
    wait_ch_count "SELECT count() FROM ${db}.tls" 2 30 "tls before outage" || fail "initial tls not stored"
    wait_ch_count "SELECT count() FROM ${db}.http" 2 30 "http before outage" || fail "initial http not stored"
    wait_ch_count "SELECT count() FROM ${db}.sensor_stats" 2 30 "stats before outage" || fail "initial stats not stored"
    wait_api_condition "$port" /api/v1/sensor \
        'd["ingest"]["events_total"] == 15 and d["ingest"]["alerts_total"] == 4 and d["ingest"]["clickhouse_healthy"] is True' \
        20 "initial ingest counters" || fail "initial sensor counters mismatch"
    echo "drill: initial load stored: alerts=4 flows=3 dns=2 tls=2 http=2 sensor_stats=2"

    stop_ch_container || fail "could not stop ClickHouse container"
    wait_health_status "$port" 503 degraded 20 || fail "health did not turn 503 degraded"
    local health_code
    health_code="$(http_code "$port" /api/v1/health "$work/health-down.json")"
    [[ "$health_code" == "503" ]] || fail "health during outage returned ${health_code}, expected 503"
    json_assert "$work/health-down.json" 'd["status"] == "degraded" and d["clickhouse"] == "degraded"' "health degraded body"
    echo "drill: health during outage: $(cat "$work/health-down.json")"

    send_eve "$sock" "$alert_fixture" 5 170000 "alerts-during-outage"
    send_eve "$sock" "$flow_fixture" 2 180000 "flows-during-outage"
    send_eve "$sock" "$dns_fixture" 1 185000 "dns-during-outage"
    send_eve "$sock" "$http_fixture" 1 186000 "http-during-outage"

    wait_spool_exact "$work/data/spool" "alerts=5 dns=1 flows=2 http=1" 30 "all 9 outage events on spool" \
        || fail "spool did not contain all 9 outage events: $(spool_table_counts "$work/data/spool")"
    wait_api_condition "$port" /api/v1/sensor \
        'd["ingest"]["clickhouse_healthy"] is False and d["spool"]["files"] > 0 and d["spool"]["bytes"] > 0 and d["ingest"]["spooled_batches"] >= 1' \
        30 "spooling during outage" || fail "writer did not spool while ClickHouse was down"
    api_json "$port" /api/v1/sensor "$work/sensor-down.json"
    local spool_line
    spool_line="$(json_get "$work/sensor-down.json" '"files=" + str(d["spool"]["files"]) + " bytes=" + str(d["spool"]["bytes"]) + " spooled_batches=" + str(d["ingest"]["spooled_batches"]) + " clickhouse_healthy=" + str(d["ingest"]["clickhouse_healthy"])')"
    echo "drill: sensor during outage: $spool_line"
    json_assert "$work/sensor-down.json" 'any(a["code"] == "clickhouse_unavailable" for a in d["alerts"])' "sensor clickhouse_unavailable alert"

    timeout 60 "$bin" --config "$cfg" sensor status --json > "$work/sensor-status-down.json" \
        || fail "sensor status command failed during outage"
    json_assert "$work/sensor-status-down.json" \
        'd["clickhouse"]["available"] is False and any(a["code"] == "clickhouse_unavailable" for a in d["alerts"]) and d["spool"]["files"] > 0' \
        "CLI clickhouse_unavailable and spool"
    echo "drill: CLI sensor status reports clickhouse_unavailable; spool files=$(json_get "$work/sensor-status-down.json" 'd["spool"]["files"]')"

    local code
    code="$(http_code "$port" "/api/v1/alerts?limit=1" "$work/alerts-down.json")"
    [[ "$code" == "503" ]] || fail "GET /api/v1/alerts during outage returned ${code}, expected 503"
    grep -q 'clickhouse is unavailable' "$work/alerts-down.json" \
        || fail "503 body missing 'clickhouse is unavailable': $(head -c 300 "$work/alerts-down.json")"
    kill -0 "$pid" 2>/dev/null || fail "serve process died during outage"
    echo "drill: API query during outage: HTTP 503 $(cat "$work/alerts-down.json")"
    echo "drill: spool before recovery: $(spool_table_counts "$work/data/spool")"
    local spool_before
    spool_before="$(json_get "$work/sensor-down.json" 'd["spool"]["bytes"]')"

    start_ch_container || fail "ClickHouse did not restart"
    wait_health_status "$port" 200 ok 30 || fail "health did not recover after ClickHouse start"
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["files"] == 0 and d["spool"]["bytes"] == 0 and d["ingest"]["clickhouse_healthy"] is True and d["ingest"]["replayed_batches"] >= 1' \
        90 "spool replay after recovery" || fail "spool was not replayed after ClickHouse recovered"

    wait_ch_count "SELECT count() FROM ${db}.alerts" 9 30 "alerts after replay" || fail "alerts lost after replay"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 9 30 "unique alerts after replay" || fail "duplicate alerts after replay"
    wait_ch_count "SELECT count() FROM ${db}.flows" 5 10 "flows after replay" || fail "flows lost after replay"
    wait_ch_count "SELECT count() FROM ${db}.dns" 3 10 "dns after replay" || fail "dns lost after replay"
    wait_ch_count "SELECT count() FROM ${db}.http" 3 10 "http after replay" || fail "http lost after replay"
    wait_ch_count "SELECT count() FROM ${db}.tls" 2 10 "tls after replay" || fail "tls lost after replay"

    send_eve "$sock" "$alert_fixture" 1 190000 "alert-after-recovery"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 10 20 "live alert after recovery" || fail "live path did not insert alert after recovery"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 10 10 "unique alerts final" || fail "duplicate alerts after live insert"

    api_json "$port" /api/v1/sensor "$work/sensor-recovered.json"
    json_assert "$work/sensor-recovered.json" 'd["storage"]["clickhouse"] == "ok" and d["storage"]["schema_ready"] is True' "storage recovered"
    local spool_files_left
    spool_files_left="$(find "$work/data/spool" -maxdepth 1 -name '*.jsonl' | wc -l | tr -d ' ')"
    [[ "$spool_files_left" == "0" ]] || fail "spool files remain after replay: ${spool_files_left}"
    echo "drill: recovery OK: injected alerts=10 stored=10 unique=10; spool bytes ${spool_before} -> 0; replayed_batches=$(json_get "$work/sensor-recovered.json" 'd["ingest"]["replayed_batches"]')"
}

# --- scenario 2: spool backlog ---------------------------------------------

scenario_spool_backpressure() {
    local work="$work_root/spool-backpressure"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db spool)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    API_PORT="$port"
    local cfg="$work/sentinel.toml"
    CFG_SPOOL_MAX_BYTES=65536 CFG_SPOOL_MAX_FILES=3 CFG_FLUSH_MAX_ROWS=5 \
        CFG_FLUSH_INTERVAL_MS=150 CFG_OP_TIMEOUT_MS=5000 \
        write_config "$cfg" "$work" "$port" "$db" "drill-s2" false
    trap cleanup_scenario EXIT

    printf 'not a valid spool header\n' > "$work/data/spool/spool-corrupt-0000000000000-1-0.jsonl"
    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$work/run/eve.sock" 60 || fail "serve did not become ready"
    echo "drill: serve ready on 127.0.0.1:${port}, spool_max_bytes=65536 spool_max_files=3"

    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["corrupt_files"] >= 1 and d["spool"]["files"] == 0' 25 "corrupt spool quarantine" \
        || fail "corrupt spool file was not quarantined"
    ls "$work/data/spool"/*.bad >/dev/null 2>&1 || fail "quarantined .bad file missing"
    echo "drill: corrupt spool file quarantined: $(basename "$(ls "$work/data/spool"/*.bad | head -n 1)")"

    local sock="$work/run/eve.sock"
    local alert_fixture="$repo_root/fixtures/eve/alert.jsonl"
    local flow_fixture="$repo_root/fixtures/eve/flow.jsonl"

    stop_ch_container || fail "could not stop ClickHouse"
    wait_health_status "$port" 503 degraded 20 || fail "health did not degrade"

    local flow_base=210000
    local i
    for i in 1 2 3 4; do
        send_eve "$sock" "$flow_fixture" 5 "$flow_base" "flow-batch-${i}"
        flow_base=$((flow_base + 10000))
        if ((i < 4)); then
            wait_api_condition "$port" /api/v1/sensor \
                "d[\"ingest\"][\"spooled_batches\"] >= ${i} and d[\"spool\"][\"files\"] == ${i}" \
                25 "flow spool file ${i}" || fail "expected ${i} spooled flow file(s)"
        fi
    done
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["files"] == 3 and d["spool"]["dropped_non_alert"] >= 5' 25 "non-alert drop on full spool" \
        || fail "non-alert rows were not dropped when spool was full"
    api_json "$port" /api/v1/sensor "$work/sensor-spool-full.json"
    echo "drill: spool full: files=$(json_get "$work/sensor-spool-full.json" 'd["spool"]["files"]') dropped_non_alert=$(json_get "$work/sensor-spool-full.json" 'd["spool"]["dropped_non_alert"]')"

    local alert_base=250000
    for i in 1 2 3; do
        send_eve "$sock" "$alert_fixture" 1 "$alert_base" "alert-spooled-${i}"
        alert_base=$((alert_base + 1000))
        wait_api_condition "$port" /api/v1/sensor \
            "d[\"ingest\"][\"spooled_batches\"] >= $((3 + i)) and d[\"spool\"][\"files\"] == 3" \
            25 "alert spooled ${i}" || fail "alert ${i} was not spooled (evicting non-alert files)"
    done
    echo "drill: after alert eviction spool entries: $(spool_table_counts "$work/data/spool")"

    send_eve "$sock" "$alert_fixture" 1 254000 "alert-backpressure"
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["backpressure_count"] >= 1' 25 "backpressure on full alert-only spool" \
        || fail "backpressure was not applied when only alert files remained"
    send_eve "$sock" "$alert_fixture" 2 255000 "alerts-queued-under-backpressure"
    api_json "$port" /api/v1/sensor "$work/sensor-backpressure.json"
    json_assert "$work/sensor-backpressure.json" \
        'd["spool"]["files"] == 3 and d["spool"]["dropped_non_alert"] >= 5 and d["spool"]["backpressure_count"] >= 1 and d["ingest"]["clickhouse_healthy"] is False' \
        "backpressure counters"
    echo "drill: backpressure: files=$(json_get "$work/sensor-backpressure.json" 'd["spool"]["files"]') dropped_non_alert=$(json_get "$work/sensor-backpressure.json" 'd["spool"]["dropped_non_alert"]') backpressure_count=$(json_get "$work/sensor-backpressure.json" 'd["spool"]["backpressure_count"]') corrupt_files=$(json_get "$work/sensor-backpressure.json" 'd["spool"]["corrupt_files"]')"
    echo "drill: spool before recovery: $(spool_table_counts "$work/data/spool")"

    start_ch_container || fail "ClickHouse did not restart"
    wait_health_status "$port" 200 ok 30 || fail "health did not recover"
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["files"] == 0 and d["ingest"]["clickhouse_healthy"] is True and d["ingest"]["replayed_batches"] >= 3' \
        90 "spool replay and release" || fail "spool did not drain after recovery"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 6 30 "all alerts stored" || fail "alerts lost in spool pressure scenario"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 6 20 "unique alerts after pressure" || fail "duplicate alerts after replay"
    wait_ch_count "SELECT count() FROM ${db}.sensor_stats" 0 5 "no stats expected"
    local left
    left="$(find "$work/data/spool" -maxdepth 1 -name '*.jsonl' | wc -l | tr -d ' ')"
    [[ "$left" == "0" ]] || fail "spool jsonl files remain: ${left}"
    api_json "$port" /api/v1/sensor "$work/sensor-recovered.json"
    echo "drill: recovery OK: alerts stored=6 unique=6 spool_dropped_non_alert=$(json_get "$work/sensor-recovered.json" 'd["spool"]["dropped_non_alert"]') backpressure_count=$(json_get "$work/sensor-recovered.json" 'd["spool"]["backpressure_count"]') corrupt_files=$(json_get "$work/sensor-recovered.json" 'd["spool"]["corrupt_files"]') replayed_batches=$(json_get "$work/sensor-recovered.json" 'd["ingest"]["replayed_batches"]')"
}

# --- scenario 3: disk 85% / 100% -------------------------------------------
# Runs inside a user+mount namespace so a small tmpfs can be mounted without
# root and filled to 85% and 100%. The outer work directory (logs/evidence)
# stays on the host filesystem.

scenario_disk_full() {
    local work="$work_root/disk-full"
    mkdir -p "$work/run"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db disk)"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    : > "$SCEN_PIDS"
    SCENARIO_LOG="$work/sentinel.log"

    local can_userns=false
    if [[ "${SENTINEL_DRILL_FORCE_FALLBACK:-0}" == "1" ]]; then
        echo "drill: DEGRADED requested via SENTINEL_DRILL_FORCE_FALLBACK=1"
    elif timeout 20 unshare -r -m --propagation private true >/dev/null 2>&1; then
        local probe_dir="$work/ns-probe"
        mkdir -p "$probe_dir"
        if timeout 20 unshare -r -m --propagation private bash -c \
            'mount -t tmpfs -o size=1M tmpfs "$1" && touch "$1/x"' _ "$probe_dir" >/dev/null 2>&1; then
            can_userns=true
        fi
        rmdir "$probe_dir" 2>/dev/null || true
    fi

    if ! $can_userns; then
        echo "drill: WARNING: user namespace tmpfs mount unavailable; running degraded disk checks (real filesystem fill NOT verified)"
        scenario_disk_full_fallback "$work" "$port" "$db"
        return $?
    fi

    export DRILL_BIN="$bin" DRILL_WORK="$work" DRILL_PORT="$port" DRILL_DB="$db" \
        DRILL_CH_ID="$ch_id" DRILL_CH_PORT="$ch_port" DRILL_CH_PASS="$ch_pass" \
        DRILL_REPO="$repo_root" DRILL_EVE_HELPER="$eve_helper"

    local rc=0
    timeout 360 unshare -r -m --propagation private bash -s <<'INNER' || rc=$?
set -euo pipefail
cleanup_inner() {
    local code=$?
    trap - EXIT
    set +e
    if [[ -n "${sentinel_pid:-}" ]] && kill -0 "$sentinel_pid" 2>/dev/null; then
        kill -TERM "$sentinel_pid" 2>/dev/null || true
        for _ in $(seq 1 50); do kill -0 "$sentinel_pid" 2>/dev/null || break; sleep 0.1; done
        kill -KILL "$sentinel_pid" 2>/dev/null || true
        wait "$sentinel_pid" 2>/dev/null || true
    fi
    exit "$code"
}
trap cleanup_inner EXIT

bin="$DRILL_BIN"
work="$DRILL_WORK"
port="$DRILL_PORT"
db="$DRILL_DB"
ch_id="$DRILL_CH_ID"
ch_port="$DRILL_CH_PORT"
ch_pass="$DRILL_CH_PASS"
repo="$DRILL_REPO"
disk="$work/disk"
mkdir -p "$disk"
mount -t tmpfs -o size=32M,mode=0755 tmpfs "$disk"
mkdir -p "$disk/data/spool" "$disk/pcap/flows/2026/12/16" "$disk/pcap/ring"
chmod 0700 "$disk/data" "$disk/pcap"
mkdir -p "$work/log" "$work/run" "$work/rules/sources" "$work/rules/staging" \
    "$work/rules/overrides" "$work/geoip"
chmod 0700 "$work/rules"

cfg="$work/sentinel.toml"
cat > "$cfg" <<TOML
[sensor]
id = "drill-s3"
interface = "lo"

[capture]
ring_dir = "$disk/pcap/ring"

[syslog]
enabled = false

[paths]
data_dir = "$disk/data"
log_dir = "$work/log"
run_dir = "$work/run"
pcap_dir = "$disk/pcap"

[storage.sqlite]
path = "$disk/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:${ch_port}"
database = "$db"
user = "default"
password = "$ch_pass"
spool_dir = "$disk/data/spool"
flush_interval_ms = 200
flush_max_rows = 100
spool_max_bytes = 2097152
spool_max_files = 200
operation_timeout_ms = 5000

[pcap]
enabled = true
flows_dir = "$disk/pcap/flows"
retention_days = 3650
max_bytes = 1073741824
disk_high_watermark = 0.80
per_flow_max_bytes = 10485760
extract_before_sec = 60
extract_after_sec = 60

[rules]
enabled = false
rules_dir = "$work/rules"
sources_dir = "$work/rules/sources"
staging_dir = "$work/rules/staging"
overrides_dir = "$work/rules/overrides"

[geoip]
dir = "$work/geoip"
enabled = false

[auth]
require_auth = false
cookie_secure = false

[server]
bind = "127.0.0.1:$port"

[suricata]
binary = "/usr/bin/suricata"
eve_socket = "$work/run/eve.sock"
command_socket = "$work/run/suricata-command.socket"
socket_group = "sentinel-capture"

[doctor]
min_free_bytes = 6291456
required_kernel_major = 1

[doctor.checks]
kernel_version = false
interfaces = false
capture = false
suricata = false
clickhouse = true
disk_space = true
permissions = true
paths = true
TOML

ch() { curl -sS -f -m 60 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" --data-binary "$1"; }
api_code() { curl -sS -m 10 -o "$2" -w '%{http_code}' "http://127.0.0.1:${port}$1" 2>/dev/null || echo 000; }
json_assert() {
    python3 - "$1" "$2" "${3:-$2}" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    d = json.load(handle)
ok = bool(eval(sys.argv[2], {"__builtins__": __builtins__}, {"d": d}))
if not ok:
    print(f"json assertion failed ({sys.argv[3]}): {sys.argv[2]}", file=sys.stderr)
    sys.exit(1)
PY
}
json_get() {
    python3 - "$1" "$2" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    d = json.load(handle)
print(eval(sys.argv[2], {"__builtins__": __builtins__}, {"d": d}))
PY
}
wait_api() {
    local path="$1" expr="$2" timeout="$3" desc="$4"
    local deadline=$((SECONDS + timeout))
    while ((SECONDS < deadline)); do
        local code
        code="$(api_code "$path" "$work/api-poll.json")"
        if [[ "$code" == "200" ]] && json_assert "$work/api-poll.json" "$expr" "$desc" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for $desc" >&2
    [[ -f "$work/api-poll.json" ]] && cat "$work/api-poll.json" >&2 || true
    return 1
}

fill_to_percent() {
    local target="$1"
    local filler="$disk/filler.bin"
    while :; do
        local used total
        read -r used total < <(df -Pk "$disk" | awk 'NR==2 {print $3, $2}')
        if (( used * 100 >= target * total )); then
            return 0
        fi
        local target_kib=$(( (total * target + 99) / 100 ))
        local need=$(( target_kib - used ))
        (( need > 64 )) && need=64
        (( need <= 0 )) && return 0
        dd if=/dev/zero bs=1024 count="$need" >> "$filler" 2>/dev/null || return 0
    done
}
fill_to_full() {
    local filler="$disk/filler.bin"
    while :; do
        dd if=/dev/zero bs=1024 count=64 >> "$filler" 2>/dev/null || break
    done
    local free available
    read -r available < <(df -Pk "$disk" | awk 'NR==2 {print $4}')
    if (( available > 0 )); then
        # Keep writing until the filesystem really reports no free blocks.
        local tries=0
        while (( available > 0 && tries < 20 )); do
            dd if=/dev/zero bs=1024 count=4 >> "$filler" 2>/dev/null || true
            read -r available < <(df -Pk "$disk" | awk 'NR==2 {print $4}')
            tries=$((tries + 1))
        done
    fi
}

# Create three old capture files (2 MiB each) that retention can remove.
mkdir -p "$disk/pcap/flows/2026/12/16"
for item in "11111111.pcap.zst 3" "22222222.pcap.zst 2" "33333333.pcap.zst 1"; do
    set -- $item
    name="$1"
    age="$2"
    dd if=/dev/zero of="$disk/pcap/flows/2026/12/16/$name" bs=1024 count=2048 2>/dev/null
    touch -d "$age hours ago" "$disk/pcap/flows/2026/12/16/$name"
done

timeout 60 "$bin" --config "$cfg" migrate >"$work/migrate.log" 2>&1 || { cat "$work/migrate.log" >&2; exit 1; }
echo "drill: migrate OK"

fill_to_percent 85
read -r used total < <(df -Pk "$disk" | awk 'NR==2 {print $3, $2}')
percent=$(( (used * 100 + total - 1) / total ))
(( used * 100 >= 85 * total )) || { echo "failed to fill tmpfs to 85%: ${percent}%" >&2; exit 1; }
echo "drill: tmpfs filled: used=${used}KiB/${total}KiB (${percent}%)"

timeout 60 "$bin" --config "$cfg" sensor status --json >"$work/sensor-85.json"
json_assert "$work/sensor-85.json" 'any(a["code"] == "disk_high" for a in d["alerts"])' "sensor status disk_high at 85%"
disk_percent="$(json_get "$work/sensor-85.json" 'd["disk"]["used_percent"]')"
echo "drill: sensor status at >=85%: disk_high present, used_percent=${disk_percent}"

timeout 30 "$bin" --config "$cfg" doctor --json >"$work/doctor-85.json" || true
json_assert "$work/doctor-85.json" 'next(c for c in d["checks"] if c["name"] == "disk")["status"] == "fail"' "doctor disk fail at >=85%"
json_assert "$work/doctor-85.json" 'any(c["name"] == "permissions" for c in d["checks"])' "doctor permissions check present"
echo "drill: doctor at >=85%: disk=fail permissions=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next(c["status"] for c in d["checks"] if c["name"]=="permissions"))' "$work/doctor-85.json")"

sentinel_pid=""
nohup "$bin" serve --config "$cfg" >>"$work/sentinel.log" 2>&1 </dev/null &
sentinel_pid=$!
sentinel_start="$(awk '{print $22}' "/proc/${sentinel_pid}/stat")"
echo "${sentinel_pid} ${sentinel_start}" >> "$work/pids"
deadline=$((SECONDS + 60))
while ((SECONDS < deadline)); do
    code="$(api_code /api/v1/health "$work/health.json")"
    if [[ "$code" == "200" ]] && grep -q '"status":"ok"' "$work/health.json" 2>/dev/null; then break; fi
    sleep 0.3
done
[[ "$code" == "200" ]] || { echo "serve did not become healthy" >&2; cat "$work/sentinel.log" >&2; exit 1; }
deadline=$((SECONDS + 30))
while ((SECONDS < deadline)); do
    if grep -q 'ClickHouse schema is ready' "$work/sentinel.log" 2>/dev/null; then break; fi
    sleep 0.2
done
grep -q 'ClickHouse schema is ready' "$work/sentinel.log" || { echo "schema loop did not become ready" >&2; exit 1; }
echo "drill: serve ready (tmpfs mount namespace pid=${sentinel_pid})"

wait_api /api/v1/sensor 'd["pcap"]["retention_deleted_files"] >= 1' 20 "PCAP retention watermark deletion"
remaining=$(ls "$disk/pcap/flows/2026/12/16" | wc -l | tr -d ' ')
[[ "$remaining" == "2" ]] || { echo "expected retention to delete exactly 1 of 3 files, remaining=${remaining}" >&2; exit 1; }
api_code /api/v1/sensor "$work/sensor-retention.json" >/dev/null
json_assert "$work/sensor-retention.json" \
    'd["disk"]["used_percent"] < 80.0 and not any(a["code"] == "disk_high" for a in d["alerts"])' \
    "retention brought filesystem below watermark"
deleted_bytes="$(json_get "$work/sensor-retention.json" 'd["pcap"]["retention_deleted_bytes"]')"
after_percent="$(json_get "$work/sensor-retention.json" 'd["disk"]["used_percent"]')"
echo "drill: PCAP retention deleted 1 oldest file (bytes=${deleted_bytes}), remaining=2, used_percent=${after_percent}"

# Verify doctor disk check passes once below the configured min_free_bytes.
timeout 30 "$bin" --config "$cfg" doctor --json >"$work/doctor-below.json" || true
json_assert "$work/doctor-below.json" 'next(c for c in d["checks"] if c["name"] == "disk")["status"] in ("pass", "warn")' "doctor disk pass after retention"
echo "drill: doctor after retention: disk=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next(c["status"] for c in d["checks"] if c["name"]=="disk"))' "$work/doctor-below.json")"

# The next 60s retention pass would delete the remaining files when the disk
# is above the watermark again; remove them as test setup so the later 100%
# phase really has zero blocks free.
rm -f "$disk/pcap/flows/2026/12/16"/*.pcap.zst
note_remaining=$(ls "$disk/pcap/flows/2026/12/16" | wc -l | tr -d ' ')

fill_to_percent 85
wait_api /api/v1/sensor 'any(a["code"] == "disk_high" for a in d["alerts"])' 10 "API disk_high at >=85%"
api_code /api/v1/sensor "$work/sensor-api-high.json" >/dev/null
echo "drill: API disk_high at used_percent=$(json_get "$work/sensor-api-high.json" 'd["disk"]["used_percent"]')"

# Synthetic ring pcap matching the fixture alert tuple (192.0.2.10:54321 ->
# 198.51.100.20:80 TCP) so extraction is attempted for the alert below.
now_s="$(date +%s)"
python3 - "$disk/pcap/ring/sentinel-alert-1-${now_s}.pcap" "$now_s" <<'PY'
import struct, sys
path, now = sys.argv[1], int(sys.argv[2])
def frame(src, dst, sport, dport):
    eth = bytes([2,0,0,0,0,2, 2,0,0,0,0,1]) + struct.pack(">H", 0x0800)
    ip = bytearray(20)
    ip[0] = 0x45; ip[2:4] = struct.pack(">H", 40); ip[4:6] = struct.pack(">H", 1)
    ip[6:8] = struct.pack(">H", 0x4000); ip[8] = 64; ip[9] = 6
    ip[12:16] = bytes(src); ip[16:20] = bytes(dst)
    tcp = struct.pack(">HHII", sport, dport, 0, 0)[:12] + bytes(12)
    return eth + bytes(ip) + tcp
def pcap(packets):
    out = bytearray(24)
    struct.pack_into("<I", out, 0, 0xa1b2c3d4)
    struct.pack_into("<HH", out, 4, 2, 4)
    struct.pack_into("<I", out, 16, 262144)
    struct.pack_into("<I", out, 20, 1)
    for ts, data in packets:
        out += struct.pack("<IIII", ts, 0, len(data), len(data)) + data
    return bytes(out)
f = frame([192,0,2,10],[198,51,100,20],54321,80)
with open(path, "wb") as handle:
    handle.write(pcap([(now - 5, f), (now - 4, f)]))
PY

fill_to_full
read -r used total available < <(df -Pk "$disk" | awk 'NR==2 {print $3, $2, $4}')
full_percent=$(( used * 100 / total ))
(( available == 0 )) || { echo "expected 0 bytes free after fill_to_full, available=${available}KiB (${full_percent}%)" >&2; exit 1; }
echo "drill: tmpfs at 100%: used=${used}KiB/${total}KiB available=${available}KiB remaining_pcaps=${note_remaining}"

# 1) Extraction failure at 100%: alert inserts into ClickHouse, extraction
# tries to write the per-flow capture and fails with ENOSPC.
python3 "$DRILL_EVE_HELPER" send --socket "$work/run/eve.sock" \
    --fixture "$repo/fixtures/eve/alert.jsonl" --count 1 --base-flow-id 310000
wait_api /api/v1/sensor 'd["pcap"]["extraction_failures"] >= 1 and d["ingest"]["alerts_total"] >= 1' 25 "extraction failure at 100% disk"
api_code /api/v1/sensor "$work/sensor-extract-fail.json" >/dev/null
echo "drill: extraction failure at 100%: extraction_failures=$(json_get "$work/sensor-extract-fail.json" 'd["pcap"]["extraction_failures"]') written_files=$(json_get "$work/sensor-extract-fail.json" 'd["pcap"]["written_files"]')"
curl -sS -f -m 10 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" \
    --data-binary "SELECT count() FROM ${db}.alerts" > "$work/alerts-count.txt"
alerts_before_spool="$(tr -d '\r\n' < "$work/alerts-count.txt")"
[[ "$alerts_before_spool" == "1" ]] || { echo "expected 1 alert in ClickHouse before spool failure, got ${alerts_before_spool}" >&2; exit 1; }

# 2) SQLite and config/output writes at 100% return errors and do not corrupt.
if timeout 20 "$bin" --config "$cfg" asset add --name full-disk-test --type host --criticality low >"$work/asset-full.log" 2>&1; then
    echo "asset add unexpectedly succeeded on a 100% full filesystem" >&2
    exit 1
fi
echo "drill: SQLite write at 100% failed cleanly: $(tail -n 1 "$work/asset-full.log")"
if timeout 20 "$bin" --config "$cfg" config export --format toml --output "$disk/data/export.toml" >"$work/export-full.log" 2>&1; then
    echo "config export unexpectedly succeeded on a 100% full filesystem" >&2
    exit 1
fi
[[ ! -e "$disk/data/export.toml" ]] || { echo "partial export file left behind" >&2; exit 1; }
echo "drill: config export write at 100% failed cleanly: $(tail -n 1 "$work/export-full.log")"

# 3) ClickHouse stop: spool writes fail (ENOSPC), counted, process survives.
docker stop -t 2 "$ch_id" >/dev/null
for _ in $(seq 1 60); do
    if ! curl -fsS -m 1 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then break; fi
    sleep 0.2
done
python3 "$DRILL_EVE_HELPER" send --socket "$work/run/eve.sock" \
    --fixture "$repo/fixtures/eve/alert.jsonl" --count 2 --base-flow-id 320000
wait_api /api/v1/sensor 'd["spool"]["write_failures"] >= 1 and d["ingest"]["clickhouse_healthy"] is False' 25 "spool write failures at 100% disk"
kill -0 "$sentinel_pid" 2>/dev/null || { echo "serve process died while disk was full" >&2; exit 1; }
api_code /api/v1/sensor "$work/sensor-spool-fail.json" >/dev/null
spooled_at_fail="$(json_get "$work/sensor-spool-fail.json" 'd["ingest"]["spooled_batches"]')"
echo "drill: spool write failures at 100%: write_failures=$(json_get "$work/sensor-spool-fail.json" 'd["spool"]["write_failures"]') files=$(json_get "$work/sensor-spool-fail.json" 'd["spool"]["files"]') spooled_batches=${spooled_at_fail} alerts_total=$(json_get "$work/sensor-spool-fail.json" 'd["ingest"]["alerts_total"]')"

# 4) Free space: writer spools the alerts that were held in memory.
rm -f "$disk/filler.bin"
wait_api /api/v1/sensor 'd["spool"]["files"] >= 1 and d["ingest"]["spooled_batches"] >= 1' 25 "spool write after freeing space"
spool_entries="$(python3 - "$disk/data/spool" <<'PY'
import collections, glob, json, os, sys
counts = collections.Counter()
for path in glob.glob(os.path.join(sys.argv[1], "*.jsonl")):
    with open(path, encoding="utf-8") as handle:
        next(handle, None)
        for line in handle:
            if line.strip():
                counts[json.loads(line)["table"]] += 1
print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
PY
)"
echo "drill: after freeing space: spool entries ${spool_entries}"

integrity="$(sqlite3 "$disk/data/sentinel.db" 'PRAGMA integrity_check;' | tr -d '\r\n')"
[[ "$integrity" == "ok" ]] || { echo "SQLite integrity_check failed: ${integrity}" >&2; exit 1; }
echo "drill: SQLite integrity_check after full disk = ${integrity}"

timeout 20 "$bin" --config "$cfg" asset add --name after-free --type host --criticality low >/dev/null
echo "drill: SQLite write succeeds again after freeing space"

# 5) Restart ClickHouse and replay the spooled alerts.
docker start "$ch_id" >/dev/null
for _ in $(seq 1 120); do
    if curl -fsS -m 2 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then break; fi
    sleep 0.5
done
wait_api /api/v1/sensor 'd["spool"]["files"] == 0 and d["ingest"]["clickhouse_healthy"] is True' 90 "spool replay after disk recovery"
wait_api /api/v1/health 'd["status"] == "ok"' 10 "health ok after disk recovery" || true
code="$(api_code /api/v1/health "$work/health-recovered.json")"
[[ "$code" == "200" ]] || { echo "health not 200 after recovery: ${code}" >&2; exit 1; }
curl -sS -f -m 10 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" \
    --data-binary "SELECT count() FROM ${db}.alerts" > "$work/alerts-final.txt"
alerts_final="$(tr -d '\r\n' < "$work/alerts-final.txt")"
[[ "$alerts_final" == "3" ]] || { echo "expected 3 alerts after recovery (1 + 2 spooled), got ${alerts_final}" >&2; exit 1; }
curl -sS -f -m 10 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" \
    --data-binary "SELECT uniqExact(alert_id) FROM ${db}.alerts" > "$work/alerts-uniq.txt"
alerts_uniq="$(tr -d '\r\n' < "$work/alerts-uniq.txt")"
[[ "$alerts_uniq" == "3" ]] || { echo "expected 3 unique alerts, got ${alerts_uniq}" >&2; exit 1; }
api_code /api/v1/sensor "$work/sensor-final.json" >/dev/null
echo "drill: recovery OK: alerts stored=${alerts_final} unique=${alerts_uniq} extraction_failures=$(json_get "$work/sensor-final.json" 'd["pcap"]["extraction_failures"]') spool_write_failures=$(json_get "$work/sensor-final.json" 'd["spool"]["write_failures"]')"
echo "drill: disk-full PASS (real 32MiB tmpfs mounted with unshare -r -m; 85% and 100% filled)"
INNER

    # Also remove the temp script log if the inner exited early.
    if ((rc != 0)); then
        fail "disk-full inner scenario exited with ${rc}"
    fi
}

scenario_disk_full_fallback() {
    local work="$1" port="$2" db="$3"
    local cfg="$work/sentinel.toml"
    echo "drill: DEGRADED: unshare/tmpfs unavailable; running degraded fallback (NOT the full 85%/100% filesystem drill)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    API_PORT="$port"
    CFG_PCAP_WATERMARK=0.001 CFG_PCAP_RETENTION_DAYS=3650 CFG_FLUSH_INTERVAL_MS=200 \
        CFG_FLUSH_MAX_ROWS=100 CFG_OP_TIMEOUT_MS=5000 \
        write_config "$cfg" "$work" "$port" "$db" "drill-s3-fallback" false
    trap cleanup_scenario EXIT
    ensure_ch

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$work/run/eve.sock" 60 || fail "serve did not become ready (degraded fallback)"
    wait_api_condition "$port" /api/v1/sensor \
        'any(a["code"] == "disk_high" for a in d["alerts"])' 15 "disk_high with lowered watermark" \
        || fail "disk_high alert not raised with lowered watermark"
    echo "drill: DEGRADED: disk_high raised only by lowering pcap.disk_high_watermark=0.001; the filesystem is not 85% full"

    # Real IO failure on a non-writable spool directory while ClickHouse is down.
    chmod 0500 "$work/data/spool"
    stop_ch_container || fail "could not stop ClickHouse in degraded fallback"
    wait_health_status "$port" 503 degraded 20 || fail "health did not degrade in degraded fallback"
    send_eve "$work/run/eve.sock" "$repo_root/fixtures/eve/alert.jsonl" 2 310000 "degraded-fallback-spool-failure" \
        || fail "could not inject alerts in degraded fallback"
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["write_failures"] >= 1 and d["spool"]["files"] == 0 and d["ingest"]["clickhouse_healthy"] is False and d["ingest"]["alerts_total"] >= 2' \
        25 "spool write failures in degraded fallback" \
        || fail "degraded fallback did not observe spool_write_failures"
    pid_alive "$SENTINEL_PID" || fail "serve died during degraded spool failure check"
    if grep -qi 'panicked' "$SCENARIO_LOG" 2>/dev/null; then
        fail "serve log contains a panic during degraded spool failure check"
    fi
    api_json "$port" /api/v1/sensor "$work/sensor-fallback.json" \
        || fail "sensor API request failed in degraded fallback"
    json_assert "$work/sensor-fallback.json" \
        'd["spool"]["write_failures"] >= 1 and d["spool"]["files"] == 0 and any(a["code"] == "disk_high" for a in d["alerts"])' \
        "degraded fallback spool_write_failures counters"
    echo "drill: DEGRADED: non-writable spool produced write_failures=$(json_get "$work/sensor-fallback.json" 'd["spool"]["write_failures"]') files=$(json_get "$work/sensor-fallback.json" 'd["spool"]["files"]') alerts_total=$(json_get "$work/sensor-fallback.json" 'd["ingest"]["alerts_total"]'); process alive, no panic"

    chmod 0700 "$work/data/spool"
    start_ch_container || fail "ClickHouse did not restart in degraded fallback"
    wait_health_status "$port" 200 ok 30 || fail "health did not recover in degraded fallback"
    wait_api_condition "$port" /api/v1/sensor \
        'd["spool"]["files"] == 0 and d["ingest"]["clickhouse_healthy"] is True' \
        90 "degraded fallback spool replay" || fail "degraded fallback did not recover after spool permission restore"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 2 30 "degraded fallback alerts replayed" \
        || fail "degraded fallback alerts were not replayed after restoring spool permission"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 2 15 "degraded fallback unique alerts" \
        || fail "degraded fallback replay duplicated alerts"
    echo "drill: DEGRADED: spool permission restored, spool writable/replayed, alerts=2 unique=2"
    touch "$work_root/disk-full.degraded"
    echo "drill: DEGRADED: real 85%/100% filesystem, real watermark retention, ENOSPC extraction/spool and SQLite full-disk paths are NOT verified on this host"
}

# --- scenario 4: Suricata EVE restart / disconnect -------------------------

scenario_suricata_restart() {
    local work="$work_root/suricata-restart"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db suricata)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    local cfg="$work/sentinel.toml"
    write_config "$cfg" "$work" "$port" "$db" "drill-s4" false
    trap cleanup_scenario EXIT
    local sock="$work/run/eve.sock"
    local combined="$work/alert_stats.jsonl"
    head -n 1 "$repo_root/fixtures/eve/alert.jsonl" > "$combined"
    head -n 1 "$repo_root/fixtures/eve/stats.jsonl" >> "$combined"

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not become ready"
    echo "drill: serve ready on 127.0.0.1:${port} (simulated Suricata EVE client, no real Suricata/SPAN process)"

    python3 "$eve_helper" hold --socket "$sock" --fixture "$combined" --count 4 \
        --base-flow-id 410000 --ready-file "$work/ready1" --release-file "$work/release1" \
        --hold-timeout 60 > "$work/hold1.log" 2>&1 &
    local hold1=$!
    track_pid "$hold1"
    wait_until 15 "first EVE client connected" test -f "$work/ready1" || fail "first EVE client did not connect"
    wait_api_condition "$port" /api/v1/sensor \
        'd["capture"]["eve_connected"] is True and d["ingest"]["events_total"] >= 4 and d["last_event_at"] is not None' \
        20 "eve_connected true" || fail "eve_connected did not become true"
    api_json "$port" /api/v1/sensor "$work/sensor-connected.json"
    local last1
    last1="$(json_get "$work/sensor-connected.json" 'd["last_event_at"]')"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 2 25 "alerts from first session" || fail "first session alerts not stored"
    wait_ch_count "SELECT count() FROM ${db}.sensor_stats" 2 25 "stats from first session" || fail "first session stats not stored"
    echo "drill: connected: eve_connected=true events=$(json_get "$work/sensor-connected.json" 'd["ingest"]["events_total"]') last_event_at=${last1} alerts=2 sensor_stats=2"

    rm -f "$sock"
    touch "$work/release1"
    wait "$hold1" 2>/dev/null || true
    wait_api_condition "$port" /api/v1/sensor 'd["capture"]["eve_connected"] is False' 15 "eve_connected false after disconnect" \
        || fail "eve_connected stayed true after client disconnect"
    wait_until 15 "EVE socket re-created by consumer" test -S "$sock" || fail "consumer did not re-create EVE socket"
    echo "drill: disconnected and socket removed: eve_connected=false; listener re-created at ${sock}"

    python3 "$eve_helper" hold --socket "$sock" --fixture "$combined" --count 4 \
        --base-flow-id 420000 --ready-file "$work/ready2" --release-file "$work/release2" \
        --hold-timeout 60 > "$work/hold2.log" 2>&1 &
    local hold2=$!
    track_pid "$hold2"
    wait_until 15 "second EVE client connected" test -f "$work/ready2" || fail "second EVE client did not connect"
    wait_api_condition "$port" /api/v1/sensor \
        'd["capture"]["eve_connected"] is True and d["ingest"]["events_total"] >= 8' \
        20 "eve_connected true after reconnect" || fail "eve_connected did not return to true"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 4 25 "alerts after reconnect" || fail "reconnected alerts not stored"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 4 10 "unique alerts after reconnect" || fail "duplicate alerts after reconnect"
    wait_ch_count "SELECT count() FROM ${db}.sensor_stats" 4 25 "stats after reconnect" || fail "reconnected stats not stored"
    api_json "$port" /api/v1/sensor "$work/sensor-reconnected.json"
    local last2
    last2="$(json_get "$work/sensor-reconnected.json" 'd["last_event_at"]')"
    [[ "$last2" != "$last1" ]] || fail "last_event_at did not advance after reconnect (${last1})"
    python3 - "$last1" "$last2" <<'PY'
import datetime, sys
def parse(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
assert parse(sys.argv[2]) > parse(sys.argv[1]), (sys.argv[1], sys.argv[2])
PY
    echo "drill: reconnected: eve_connected=true last_event_at ${last1} -> ${last2}; alerts=4 unique=4 sensor_stats=4"

    touch "$work/release2"
    wait "$hold2" 2>/dev/null || true
    wait_api_condition "$port" /api/v1/sensor 'd["capture"]["eve_connected"] is False' 15 "eve_connected false after second disconnect" || true

    # no_events: the 600s threshold is covered by observe unit tests; here we
    # exercise the real alert path with a sensor id that has no stored events
    # (the CLI marks no_events_recorded without waiting ten minutes).
    local cfg_empty="$work/sentinel-noevents.toml"
    sed 's/id = "drill-s4"/id = "drill-s4-noevents"/' "$cfg" > "$cfg_empty"
    timeout 60 "$bin" --config "$cfg_empty" sensor status --json > "$work/sensor-noevents.json" \
        || fail "sensor status failed for empty sensor"
    json_assert "$work/sensor-noevents.json" \
        'any(a["code"] == "no_events" for a in d["alerts"]) and d["clickhouse"]["available"] is True' \
        "no_events alert for empty sensor"
    echo "drill: no_events alert path exercised via empty sensor id (no 600s wait; observe unit test covers the 10-minute boundary): $(json_get "$work/sensor-noevents.json" 'next(a["message"] for a in d["alerts"] if a["code"] == "no_events")')"
}

# --- scenario 5: kill -9 / SIGTERM -----------------------------------------

scenario_service_kill() {
    local work="$work_root/service-kill"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db kill)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    API_PORT="$port"
    local cfg="$work/sentinel.toml"
    write_config "$cfg" "$work" "$port" "$db" "drill-s5" false
    trap cleanup_scenario EXIT
    local sock="$work/run/eve.sock"
    local alert_fixture="$repo_root/fixtures/eve/alert.jsonl"
    local flow_fixture="$repo_root/fixtures/eve/flow.jsonl"

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    local pid="$SENTINEL_PID"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not become ready (cycle 1)"

    send_eve "$sock" "$alert_fixture" 3 510000 "alerts-kill-ch-up"
    send_eve "$sock" "$flow_fixture" 2 511000 "flows-kill-ch-up"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 3 25 "alerts committed before SIGKILL" || fail "initial alerts not committed"
    wait_ch_count "SELECT count() FROM ${db}.flows" 2 25 "flows committed before SIGKILL" || fail "initial flows not committed"

    kill -KILL "$pid"
    local rc=0
    wait "$pid" 2>/dev/null || rc=$?
    kill -0 "$pid" 2>/dev/null && fail "process still alive after SIGKILL"
    echo "drill: cycle1 SIGKILL (ClickHouse up): exit=${rc}"
    local integrity
    integrity="$(sqlite3 "$work/data/sentinel.db" 'PRAGMA integrity_check;' | tr -d '\r\n')"
    [[ "$integrity" == "ok" ]] || fail "SQLite integrity_check after SIGKILL: ${integrity}"
    echo "drill: SQLite PRAGMA integrity_check after SIGKILL = ${integrity}"

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not restart (cycle 1)"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 3 10 "alerts unchanged after restart" || fail "duplicate/lost alerts after restart"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 3 10 "unique alerts after restart" || fail "duplicate alerts after SIGKILL restart"
    wait_ch_count "SELECT count() FROM ${db}.flows" 2 10 "flows unchanged after restart" || fail "flow count changed after restart"
    send_eve "$sock" "$alert_fixture" 2 512000 "alerts-after-kill-restart"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 5 20 "new alerts after SIGKILL restart" || fail "new event not stored after restart"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 5 10 "unique alerts after new event" || fail "duplicate alerts after new event"
    echo "drill: cycle1 restart OK: alerts=5 unique=5 (3 before + 2 after), flows=2, health ok"

    # Cycle 2: SIGKILL while ClickHouse is down and alerts are on the spool.
    stop_ch_container || fail "could not stop ClickHouse"
    wait_health_status "$port" 503 degraded 20 || fail "health did not degrade (cycle 2)"
    send_eve "$sock" "$alert_fixture" 4 520000 "alerts-kill-ch-down"
    send_eve "$sock" "$flow_fixture" 2 521000 "flows-kill-ch-down"
    wait_spool_exact "$work/data/spool" "alerts=4 flows=2" 25 "all rows on spool before SIGKILL" \
        || fail "writer did not spool all rows before SIGKILL: $(spool_table_counts "$work/data/spool")"
    echo "drill: spool before SIGKILL: $(spool_table_counts "$work/data/spool")"

    pid="$(cat "$work/sentinel.pid")"
    kill -KILL "$pid"
    rc=0
    wait "$pid" 2>/dev/null || rc=$?
    kill -0 "$pid" 2>/dev/null && fail "process still alive after second SIGKILL"
    integrity="$(sqlite3 "$work/data/sentinel.db" 'PRAGMA integrity_check;' | tr -d '\r\n')"
    [[ "$integrity" == "ok" ]] || fail "SQLite integrity_check after second SIGKILL: ${integrity}"
    local spool_left
    spool_left="$(find "$work/data/spool" -maxdepth 1 -name '*.jsonl' | wc -l | tr -d ' ')"
    ((spool_left >= 1)) || fail "spool files disappeared across SIGKILL"
    echo "drill: cycle2 SIGKILL (ClickHouse down): exit=${rc}; spool files intact=${spool_left}; SQLite integrity=${integrity}"

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_health_status "$port" 503 degraded 30 || fail "restarted process did not serve while ClickHouse down"
    wait_until 15 "EVE socket after restart with ClickHouse down" test -S "$sock" || fail "socket not re-created after restart"
    start_ch_container || fail "ClickHouse did not restart (cycle 2)"
    wait_health_status "$port" 200 ok 30 || fail "health did not recover (cycle 2)"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 9 60 "alerts after spool replay" || fail "spooled alerts not replayed after SIGKILL restart"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 9 15 "unique alerts after spool replay" || fail "duplicate alerts after spool replay"
    wait_ch_count "SELECT count() FROM ${db}.flows" 4 20 "flows after spool replay" || fail "spooled flows not replayed"
    wait_api_condition "$port" /api/v1/sensor 'd["spool"]["files"] == 0 and d["ingest"]["replayed_batches"] >= 1' 30 "spool cleared after restart replay" \
        || fail "spool not cleared after restart replay"
    send_eve "$sock" "$alert_fixture" 2 522000 "alerts-after-restart-replay"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 11 20 "new alerts after replay" || fail "new alerts not stored after replay"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 11 10 "unique alerts final" || fail "duplicate alerts final"
    echo "drill: cycle2 restart OK: alerts=11 unique=11 (5 + 4 spooled + 2 live), flows=4, spool replayed"

    # Cycle 3: SIGTERM graceful stop with events still buffered (long flush
    # interval means they are in the queue/buffer, not in ClickHouse yet).
    stop_pid "$(cat "$work/sentinel.pid")"
    local cfg_buffered="$work/sentinel-buffered.toml"
    CFG_FLUSH_INTERVAL_MS=60000 CFG_FLUSH_MAX_ROWS=100000 write_config "$cfg_buffered" "$work" "$port" "$db" "drill-s5" false
    start_sentinel "$cfg_buffered" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not start for SIGTERM cycle"
    pid="$SENTINEL_PID"
    send_eve "$sock" "$alert_fixture" 3 530000 "alerts-buffered-before-SIGTERM"
    wait_api_condition "$port" /api/v1/sensor 'd["ingest"]["alerts_total"] >= 3' 15 "events queued in process" \
        || fail "events not accepted before SIGTERM"
    local before_sigterm
    before_sigterm="$(ch_count "${db}.alerts")"
    [[ "$before_sigterm" == "11" ]] || fail "buffered alerts were flushed too early (${before_sigterm})"
    kill -TERM "$pid"
    rc=0
    wait "$pid" 2>/dev/null || rc=$?
    ((rc == 0)) || fail "SIGTERM did not exit cleanly (exit ${rc})"
    kill -0 "$pid" 2>/dev/null && fail "process still alive after SIGTERM"
    local spool_sigterm
    spool_sigterm="$(spool_table_counts "$work/data/spool")"
    echo "drill: SIGTERM graceful exit=0; spool tail: ${spool_sigterm}"
    grep -q 'alerts=3' <<<"$spool_sigterm" || fail "SIGTERM tail did not persist 3 alerts to spool (${spool_sigterm})"

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not restart after SIGTERM"
    wait_ch_count "SELECT count() FROM ${db}.alerts" 14 60 "alerts after SIGTERM spool replay" || fail "SIGTERM buffered alerts not replayed"
    wait_ch_count "SELECT uniqExact(alert_id) FROM ${db}.alerts" 14 15 "unique alerts after SIGTERM" || fail "duplicate alerts after SIGTERM"
    echo "drill: SIGTERM restart OK: alerts=14 unique=14 (11 + 3 tail), no loss/duplicate"
    echo "drill: boundary: SIGKILL can lose events still in process memory before spool flush; committed rows and already-spooled files survived in this drill"
}

# --- scenario 6: bad rules ------------------------------------------------

scenario_bad_rules() {
    local work="$work_root/bad-rules"
    local db
    ensure_ch
    db="$(new_db rules)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG=""
    trap cleanup_scenario EXIT

    local http_port bind_port
    http_port="$(free_port)"
    bind_port="$(free_port)"
    local cfg="$work/sentinel.toml"
    cat > "$cfg" <<TOML
[sensor]
id = "drill-s6"
interface = "lo"

[syslog]
enabled = false

[paths]
data_dir = "$work/data"
log_dir = "$work/log"
run_dir = "$work/run"
pcap_dir = "$work/pcap"

[storage.sqlite]
path = "$work/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:${ch_port}"
database = "$db"
user = "default"
password = "$ch_pass"
spool_dir = "$work/data/spool"
operation_timeout_ms = 5000

[pcap]
enabled = false
flows_dir = "$work/pcap/flows"

[geoip]
dir = "$work/geoip"
enabled = false

[auth]
require_auth = false
cookie_secure = false

[server]
bind = "127.0.0.1:$bind_port"

[suricata]
binary = "${suricata_bin}"
eve_socket = "$work/run/eve.sock"
command_socket = "$work/run/suricata-command.socket"
socket_group = "sentinel-capture"

[rules]
enabled = false
rules_dir = "$work/rules"
sources_dir = "$work/rules/sources"
staging_dir = "$work/rules/staging"
overrides_dir = "$work/rules/overrides"
max_failed_rules = 0
min_rules_ratio = 0.5
max_versions = 5
check_timeout_ms = 30000
reload_settle_ms = 1000
allow_insecure_http = true

[[rules.sources]]
name = "drill/local"
url = "http://127.0.0.1:${http_port}/feed.rules"
format = "rules"
enabled = true
TOML
    [[ -x "$suricata_bin" ]] || fail "suricata binary not found for bad-rules drill"
    local suri_version
    suri_version="$(timeout 10 "$suricata_bin" -V 2>&1 | head -n 1 || true)"
    echo "drill: using real $suricata_bin (${suri_version})"

    local feed="$work/feed.rules"
    cp "$repo_root/fixtures/rules/local.rules" "$feed"
    local ready="$work/fake-http.port"
    cat > "$work/fake-http.py" <<'PY'
import http.server, sys
port = int(sys.argv[1])
feed = sys.argv[2]
ready = sys.argv[3]
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(feed, "rb") as handle:
            body = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
with open(ready, "w", encoding="utf-8") as handle:
    handle.write("ready\n")
server.serve_forever()
PY
    python3 "$work/fake-http.py" "$http_port" "$feed" "$ready" > "$work/fake-http.log" 2>&1 &
    track_pid $!
    wait_until 10 "fake HTTP rule source" test -f "$ready" || fail "fake rule source did not start"

    local cmd_socket="$work/run/suricata-command.socket"
    local reject_flag="$work/reject-reload"
    cat > "$work/fake-command.py" <<'PY'
import json, os, socket, sys
path, current_rules, reject_flag = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen(8)

def rule_count():
    try:
        with open(current_rules, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if line.strip() and not line.lstrip().startswith("#")]
        return len(lines)
    except OSError:
        return 0

while True:
    conn, _ = server.accept()
    with conn:
        stream = conn.makefile("rwb")
        line = stream.readline()
        if not line:
            continue
        stream.write(b'{"return":"OK"}\n')
        stream.flush()
        line = stream.readline()
        if not line:
            continue
        try:
            request = json.loads(line)
        except Exception:
            continue
        command = request.get("command", "")
        if command == "ruleset-reload-rules":
            if os.path.exists(reject_flag):
                try:
                    os.unlink(reject_flag)
                except OSError:
                    pass
                response = {"return": "nok", "message": "fake reload rejected"}
            else:
                response = {"return": "ok", "message": "reloaded"}
        elif command == "ruleset-stats":
            response = {"return": "ok", "message": {"rules_loaded": rule_count(), "rules_failed": 0}}
        elif command == "ruleset-failed-rules":
            response = {"return": "ok", "message": []}
        else:
            response = {"return": "nok", "message": f"unknown command {command}"}
        stream.write((json.dumps(response) + "\n").encode("utf-8"))
        stream.flush()
PY
    python3 "$work/fake-command.py" "$cmd_socket" "$work/rules/current/sentinel.rules" "$reject_flag" \
        > "$work/fake-command.log" 2>&1 &
    track_pid $!
    wait_until 10 "fake command socket" test -S "$cmd_socket" || fail "fake command socket did not start"

    local sock_delay=0
    while ((sock_delay < 50)); do
        [[ -S "$cmd_socket" ]] && break
        sleep 0.1
        sock_delay=$((sock_delay + 1))
    done

    local out
    if ! out="$(timeout 180 "$bin" --config "$cfg" rules update 2>&1)"; then
        echo "$out"
        fail "initial rules update failed"
    fi
    echo "$out"
    local v1
    v1="$(readlink "$work/rules/current")"
    [[ "$v1" == versions/* ]] || fail "current symlink is not a version directory: $v1"
    local v1_name="${v1#versions/}"
    export V1_NAME="$v1_name"
    timeout 60 "$bin" --config "$cfg" rules status --json > "$work/rules-status-1.json"
    json_assert "$work/rules-status-1.json" \
        'd["current_version"] == __import__("os").environ["V1_NAME"] and d["last_update"]["status"] == "success" and d["consecutive_failures"] == 0' \
        "initial rules update status"
    local rule_sids_1
    rule_sids_1="$(sqlite3 "$work/data/sentinel.db" 'SELECT count(*) FROM rule_sids;')"
    [[ "$rule_sids_1" == "2" ]] || fail "expected 2 rule_sids after initial update, got ${rule_sids_1}"
    ch_sql "SELECT count() FROM ${db}.rule_updates WHERE status = 'success'" > "$work/ru1.txt" || true
    echo "drill: initial valid rules accepted: current=${v1_name} rule_sids=${rule_sids_1} rule_updates_success=$(tr -d '\r\n' < "$work/ru1.txt")"

    # Bad candidate: Sentinel parses it, real `suricata -T` rejects it.
    cat > "$feed" <<'RULES'
# initial valid rule
alert tcp any any -> any any (msg:"SENTINEL drill good"; flags:S; classtype:attempted-recon; sid:9000101; rev:1;)
# sentinel parser accepts the option list; suricata rejects the unknown keyword
alert tcp any any -> any any (msg:"SENTINEL drill bad"; sid:9000102; rev:1; bogus_keyword;)
RULES
    local failed_update=false
    if out="$(timeout 180 "$bin" --config "$cfg" rules update 2>&1)"; then
        echo "$out"
        fail "bad rules candidate was accepted"
    else
        failed_update=true
        echo "$out"
        echo "drill: bad candidate rejected (exit non-zero)"
    fi
    $failed_update || fail "bad candidate update succeeded"
    local current_after_bad
    current_after_bad="$(readlink "$work/rules/current")"
    [[ "$current_after_bad" == "$v1" ]] || fail "current changed after bad candidate: ${current_after_bad}"
    timeout 60 "$bin" --config "$cfg" rules status --json > "$work/rules-status-bad.json"
    json_assert "$work/rules-status-bad.json" \
        'd["current_version"] == __import__("os").environ["V1_NAME"] and d["last_update"]["status"] in ("failed", "error") and d["consecutive_failures"] >= 1 and (("suricata -T" in d["last_update"]["message"]) or ("rejected" in d["last_update"]["message"]))' \
        "bad candidate status"
    local tmp_log="$work/suri-check"
    mkdir -p "$tmp_log"
    timeout 60 "$suricata_bin" -T -S "$work/rules/current/sentinel.rules" -l "$tmp_log" > "$work/suri-current-bad.log" 2>&1 \
        || fail "current ruleset is no longer valid under suricata -T"
    timeout 60 "$bin" --config "$cfg" sensor status --json > "$work/sensor-bad.json"
    json_assert "$work/sensor-bad.json" \
        'any(a["code"] == "rule_reload_failed" for a in d["alerts"]) and d["rules"]["last_update_status"] in ("failed", "error")' \
        "rule_reload_failed alert after bad candidate"
    echo "drill: bad candidate: current still ${v1_name}, consecutive_failures=$(json_get "$work/rules-status-bad.json" 'd["consecutive_failures"]'), status=$(json_get "$work/rules-status-bad.json" 'd["last_update"]["status"]'), message=$(json_get "$work/rules-status-bad.json" 'd["last_update"]["message"]')"
    echo "drill: sensor status reports rule_reload_failed; current sentinel.rules passes suricata -T"

    # Reload failure: valid candidate, fake command socket rejects the reload.
    cat > "$feed" <<'RULES'
alert tcp any any -> any any (msg:"SENTINEL drill good"; flags:S; classtype:attempted-recon; sid:9000101; rev:1;)
alert http any any -> any any (msg:"SENTINEL drill http"; flow:established,to_server; http.host; content:"example.test"; sid:9000102; rev:1;)
alert tcp any any -> any 7777 (msg:"SENTINEL drill local"; sid:9000103; rev:1;)
RULES
    touch "$reject_flag"
    if out="$(timeout 180 "$bin" --config "$cfg" rules update 2>&1)"; then
        echo "$out"
        fail "reload failure candidate unexpectedly succeeded"
    else
        echo "$out"
    fi
    local current_after_reload
    current_after_reload="$(readlink "$work/rules/current")"
    [[ "$current_after_reload" == "$v1" ]] || fail "current did not roll back after reload failure: ${current_after_reload}"
    local versions_left
    versions_left="$(find "$work/rules/versions" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')"
    [[ "$versions_left" == "1" ]] || fail "failed candidate version was not removed: ${versions_left} version dirs"
    timeout 60 "$bin" --config "$cfg" rules status --json > "$work/rules-status-reload.json"
    json_assert "$work/rules-status-reload.json" \
        'd["current_version"] == __import__("os").environ["V1_NAME"] and d["last_update"]["status"] in ("failed", "error") and d["consecutive_failures"] >= 2 and "reload" in d["last_update"]["message"].lower()' \
        "reload failure status"
    timeout 60 "$suricata_bin" -T -S "$work/rules/current/sentinel.rules" -l "$tmp_log" > "$work/suri-current-reload.log" 2>&1 \
        || fail "current ruleset invalid after reload failure"
    timeout 60 "$bin" --config "$cfg" sensor status --json > "$work/sensor-reload.json"
    json_assert "$work/sensor-reload.json" 'any(a["code"] == "rule_reload_failed" for a in d["alerts"])' \
        "rule_reload_failed after reload failure"
    echo "drill: reload failure rolled back: current=${v1_name}, versions=${versions_left}, consecutive_failures=$(json_get "$work/rules-status-reload.json" 'd["consecutive_failures"]'), message=$(json_get "$work/rules-status-reload.json" 'd["last_update"]["message"]')"

    # Recovery: valid candidate accepted again.
    cat > "$feed" <<'RULES'
alert tcp any any -> any any (msg:"SENTINEL drill good v2"; flags:S; classtype:attempted-recon; sid:9000101; rev:2;)
alert http any any -> any any (msg:"SENTINEL drill http"; flow:established,to_server; http.host; content:"example.test"; sid:9000102; rev:1;)
alert tcp any any -> any 7777 (msg:"SENTINEL drill local"; sid:9000103; rev:1;)
RULES
    if ! out="$(timeout 180 "$bin" --config "$cfg" rules update 2>&1)"; then
        echo "$out"
        fail "recovery rules update failed"
    fi
    echo "$out"
    local v2
    v2="$(readlink "$work/rules/current")"
    [[ "$v2" != "$v1" ]] || fail "current did not switch on recovery"
    local v2_name="${v2#versions/}"
    export V2_NAME="$v2_name"
    timeout 60 "$bin" --config "$cfg" rules status --json > "$work/rules-status-recovered.json"
    json_assert "$work/rules-status-recovered.json" \
        'd["current_version"] == __import__("os").environ["V2_NAME"] and d["last_update"]["status"] == "success" and d["consecutive_failures"] == 0' \
        "recovery status"
    local rule_sids_2
    rule_sids_2="$(sqlite3 "$work/data/sentinel.db" 'SELECT count(*) FROM rule_sids;')"
    [[ "$rule_sids_2" == "3" ]] || fail "expected 3 rule_sids after recovery, got ${rule_sids_2}"
    timeout 60 "$suricata_bin" -T -S "$work/rules/current/sentinel.rules" -l "$tmp_log" > "$work/suri-current-recovered.log" 2>&1 \
        || fail "recovered current ruleset failed suricata -T"
    timeout 60 "$bin" --config "$cfg" sensor status --json > "$work/sensor-recovered.json"
    json_assert "$work/sensor-recovered.json" \
        'not any(a["code"] == "rule_reload_failed" for a in d["alerts"]) and d["rules"]["last_update_status"] == "success"' \
        "recovery clears rule_reload_failed"
    local failed_rows success_rows
    failed_rows="$(ch_sql "SELECT count() FROM ${db}.rule_updates WHERE status IN ('failed', 'error')" | tr -d '\r\n')"
    success_rows="$(ch_sql "SELECT count() FROM ${db}.rule_updates WHERE status = 'success'" | tr -d '\r\n')"
    [[ "$success_rows" == "2" ]] || fail "expected 2 successful rule_updates rows (initial + recovery), got '${success_rows}'"
    [[ "$failed_rows" == "4" ]] || fail "expected 4 failed/error rule_updates rows (2 failures x source+pipeline), got '${failed_rows}'"
    echo "drill: recovery OK: current=${v2_name} rule_sids=${rule_sids_2} rule_updates_success=${success_rows} rule_updates_failed=${failed_rows} rule_reload_failed cleared"
    echo "drill: real suricata -T validated candidates; command socket was a simulated Suricata daemon (no real Suricata process)"
}

# --- scenario 7: synthetic unidirectional traffic --------------------------

scenario_span_unidirectional() {
    local work="$work_root/span-unidirectional"
    local port
    port="$(free_port)"
    local db
    ensure_ch
    db="$(new_db span)"
    make_work "$work"
    SCEN_WORK="$work"
    SCEN_PIDS="$work/pids"
    SCEN_CH_DB="$db"
    SCENARIO_LOG="$work/sentinel.log"
    API_PORT="$port"
    local cfg="$work/sentinel.toml"
    write_config "$cfg" "$work" "$port" "$db" "drill-s7" false
    trap cleanup_scenario EXIT
    local sock="$work/run/eve.sock"
    local combined="$work/unidirectional.jsonl"

    python3 - "$repo_root" "$combined" <<'PY'
import json, sys
repo, out = sys.argv[1], sys.argv[2]
def first_line(name):
    with open(f"{repo}/fixtures/eve/{name}.jsonl", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                return json.loads(line)
    raise SystemExit(f"empty fixture {name}")
alert = first_line("alert")
flow = first_line("flow")
dns = first_line("dns")
http = first_line("http")
stats = first_line("stats")
for event in (alert, flow):
    inner = event.get("flow")
    if isinstance(inner, dict):
        inner["pkts_toclient"] = 0
        inner["bytes_toclient"] = 0
dns["dns"]["type"] = "request"
http["http"]["http_method"] = "GET"
with open(out, "w", encoding="utf-8") as handle:
    for event in (alert, flow, dns, http, stats):
        handle.write(json.dumps(event, separators=(",", ":")) + "\n")
PY

    start_sentinel "$cfg" "$SCENARIO_LOG" "$work/sentinel.pid"
    wait_serve_ready "$port" "$sock" 60 || fail "serve did not become ready"
    send_eve "$sock" "$combined" 10 710000 "synthetic-one-way-events"

    wait_ch_count "SELECT count() FROM ${db}.alerts" 2 25 "one-way alerts" || fail "one-way alerts not stored"
    wait_ch_count "SELECT count() FROM ${db}.flows" 2 25 "one-way flows" || fail "one-way flows not stored"
    wait_ch_count "SELECT count() FROM ${db}.dns" 2 25 "one-way dns" || fail "one-way dns not stored"
    wait_ch_count "SELECT count() FROM ${db}.http" 2 25 "one-way http" || fail "one-way http not stored"
    wait_ch_count "SELECT count() FROM ${db}.sensor_stats" 2 25 "one-way stats" || fail "one-way stats not stored"
    wait_api_condition "$port" /api/v1/sensor \
        'd["ingest"]["events_total"] == 10 and d["ingest"]["alerts_total"] == 2 and d["ingest"]["flows_total"] == 2 and d["ingest"]["parse_errors"] == 0 and d["capture"] is not None and d["capture"]["kernel_packets"] > 0' \
        20 "sensor metrics after one-way events" || fail "sensor metrics not updated"
    api_json "$port" /api/v1/sensor "$work/sensor.json"
    kill -0 "$SENTINEL_PID" 2>/dev/null || fail "serve crashed after one-way events"
    echo "drill: synthetic unidirectional EVE events: alerts=2 flows=2 dns=2 http=2 sensor_stats=2 parse_errors=0; events_total=10; kernel_packets=$(json_get "$work/sensor.json" 'd["capture"]["kernel_packets"]')"
    echo "drill: LIMITATION: synthetic one-way EVE events only; no real SPAN port or one-way mirrored pcap was used or verified"
}

# --- main ------------------------------------------------------------------

# One throwaway ClickHouse container is shared by every scenario (each
# scenario uses its own database). It is started in this shell so the EXIT
# trap can always remove it.
start_ch
RESULTS=()
DEGRADED_RESULTS=()
overall=0
for name in "${selected[@]}"; do
    if ! run_scenario "$name"; then
        overall=1
    fi
done

echo
echo "=== fault drill summary ==="
for item in "${RESULTS[@]}"; do
    echo "$item"
done
if ((overall != 0)); then
    echo "fault drill: FAILED"
    exit 1
fi
if ((${#DEGRADED_RESULTS[@]} > 0)); then
    echo "fault drill: PASS (DEGRADED: ${DEGRADED_RESULTS[*]})"
else
    echo "fault drill: PASS"
fi
exit 0
