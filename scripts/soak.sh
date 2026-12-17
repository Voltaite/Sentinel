#!/usr/bin/env bash
# Reproducible continuous-ingest stability soak for Sentinel (PLAN.md §8, §12.6).
#
# What it does:
#   * creates a private 0700 temp dir, a temporary config, a random local port
#     and an independent ClickHouse test database `sentinel_p4_soak_<random>`
#     (dropped on exit, guarded like the Rust TestDatabaseGuard);
#   * migrates the test database, creates an admin user and a bearer token;
#   * starts `sentinel serve --config ...` and feeds synthetic EVE events
#     (alert/flow/dns/tls/http/stats) through the EVE UNIX socket at a paced
#     target rate via scripts/lib/soak_load.py;
#   * samples /api/v1/health, /api/v1/sensor, /proc/<pid>/{status,stat}, spool
#     dir size and periodic ClickHouse row counts into a JSON report;
#   * waits for drain, verifies per-table row counts and unique counts, checks
#     PRAGMA integrity_check, spool emptiness and a post-warmup memory trend;
#   * writes target/soak/soak-report.json + soak-summary.txt and always cleans
#     up (serve/loader stopped, test database dropped, temp dir removed); a
#     cleanup failure updates the report/result to FAIL and exits non-zero.
#
# Environment (all optional):
#   SOAK_DURATION_SECONDS        default 86400 (PLAN 24 h); drills may use 600
#   SOAK_RATE                    synthetic events/s (default 50)
#   SOAK_BATCH_INTERVAL_SECONDS  loader pacing tick seconds (default 0.2)
#   SOAK_SEND_TIMEOUT_SECONDS    max blocking time for one loader sendall (default 30)
#   SOAK_MIX                     event mix weights (default alert:10,flow:40,dns:20,tls:12,http:12,stats:6)
#   SOAK_SAMPLE_INTERVAL_SECONDS default 30 (finite number > 0; fractional allowed)
#   SOAK_CH_COUNT_INTERVAL_SECONDS default 60 (finite number > 0; row-count snapshots during run)
#   SOAK_DRAIN_TIMEOUT_SECONDS   default 120 (positive integer)
#   SOAK_WARMUP_SECONDS          default auto = min(max(10% duration, 30), 300); >= 0
#   SOAK_MEM_SLOPE_LIMIT_MB_PER_HOUR default 32
#   SOAK_MEM_GROWTH_LIMIT_MB     default 16
#   SOAK_MEM_TOTAL_GROWTH_LIMIT_MB default 64 (absolute post-warmup RSS growth cap)
#   SOAK_BIN / SENTINEL_BIN      sentinel binary (default target/debug/sentinel)
#   SOAK_CH_URL / SENTINEL_TEST_CLICKHOUSE_URL       default http://127.0.0.1:8123
#   SOAK_CH_USER / SENTINEL_TEST_CLICKHOUSE_USER     default default
#   SOAK_CH_PASSWORD / SENTINEL_TEST_CLICKHOUSE_PASSWORD (required when ClickHouse needs one;
#                                read from env once, never passed in argv or child env)
#   SOAK_DB_PREFIX               only "sentinel_p4_soak" is accepted
#   SOAK_TMP_BASE                default /tmp/opencode
#   SOAK_REPORT_DIR              default <repo>/target/soak
#   SOAK_FLUSH_INTERVAL_MS / SOAK_FLUSH_MAX_ROWS / SOAK_QUEUE_CAPACITY default 1000 / 10000 / 8192
#   --self-test                  offline validation checks (no ClickHouse/serve)
#
# Exit status: 0 = PASS, 1 = FAIL, 2 = usage / precondition error.
set -euo pipefail
umask 077

# Capture the CH password into a non-exported shell variable and remove the
# exported env names before running any child process. The value is handed to
# the 0600 helper files via stdin/redirection only and unset again right after
# config creation, so serve/loader/curl children never inherit it in env/argv.
unset -v SOAK_CH_SECRET 2>/dev/null || true
SOAK_CH_SECRET="${SOAK_CH_PASSWORD:-${SENTINEL_TEST_CLICKHOUSE_PASSWORD:-}}"
export -n SOAK_CH_SECRET 2>/dev/null || true
unset SOAK_CH_PASSWORD SENTINEL_TEST_CLICKHOUSE_PASSWORD 2>/dev/null || true

# Resolve the repository root from this file, even when sourced by
# scripts/perf-smoke.sh. Use shell builtins/parameter expansion so no child is
# spawned while the secret is still held.
_SOAK_SOURCE="${BASH_SOURCE[0]}"
_SOAK_DIR="${_SOAK_SOURCE%/*}"
if [[ "$_SOAK_DIR" == "$_SOAK_SOURCE" ]]; then
    _SOAK_DIR="."
fi
REPO_ROOT="$(cd "${_SOAK_DIR}/.." && pwd)"
unset _SOAK_SOURCE _SOAK_DIR

LOG_PREFIX="${LOG_PREFIX:-soak}"
SOAK_TMP_BASE="${SOAK_TMP_BASE:-/tmp/opencode}"
SOAK_BIN="${SOAK_BIN:-${SENTINEL_BIN:-${REPO_ROOT}/target/debug/sentinel}}"
SOAK_CH_URL="${SOAK_CH_URL:-${SENTINEL_TEST_CLICKHOUSE_URL:-http://127.0.0.1:8123}}"
SOAK_CH_USER="${SOAK_CH_USER:-${SENTINEL_TEST_CLICKHOUSE_USER:-default}}"
SOAK_DB_PREFIX="${SOAK_DB_PREFIX:-sentinel_p4_soak}"
SOAK_REPORT_DIR="${SOAK_REPORT_DIR:-${REPO_ROOT}/target/soak}"
SOAK_FLUSH_INTERVAL_MS="${SOAK_FLUSH_INTERVAL_MS:-1000}"
SOAK_FLUSH_MAX_ROWS="${SOAK_FLUSH_MAX_ROWS:-10000}"
SOAK_QUEUE_CAPACITY="${SOAK_QUEUE_CAPACITY:-8192}"
SOAK_BATCH_INTERVAL_SECONDS="${SOAK_BATCH_INTERVAL_SECONDS:-0.2}"
SOAK_SEND_TIMEOUT_SECONDS="${SOAK_SEND_TIMEOUT_SECONDS:-30}"
SOAK_MEM_TOTAL_GROWTH_LIMIT_MB="${SOAK_MEM_TOTAL_GROWTH_LIMIT_MB:-64}"

# Globals filled in by soak_init and consumed by cleanup / finalize.
WORK_ROOT=""
SOAK_DB=""
CFG=""
SENTINEL_PID=""
LOADER_PID=""
CH_CURL_CFG=""
API_CURL_CFG=""
EVE_SOCK=""
SPOOL_DIR=""
API_PORT=""
SENSOR_ID=""
BIN_PATH=""
BIN_SHA=""
BIN_VERSION=""
PROGRESS_FILE=""
LOADER_RESULT_FILE=""
SAMPLES_FILE=""
META_FILE=""
REPORT_JSON_FILE=""
REPORT_SUMMARY_FILE=""
REPORT_WRITTEN=0
ABORT_REPORT_FN=""
CURRENT_STEP="0"
SOAK_STOP_RESULT=""
SOAK_CLEANUP_FAILED=0
MAIN_SENTINEL_STOP_MODE=""
MAIN_LOADER_STOP_MODE=""

soak_log() {
    printf '[%s] %s\n' "$LOG_PREFIX" "$*" >&2
}

soak_fail() {
    printf '[%s] FAIL %s\n' "$LOG_PREFIX" "$*" >&2
    exit 1
}

soak_usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

# --- validation helpers (also exercised by --self-test) --------------------

soak_valid_db_prefix() {
    [[ "${1:-}" == "sentinel_p4_soak" ]]
}

soak_valid_db_name() {
    local name="${1:-}"
    [[ "$name" =~ ^sentinel_p4_soak_[0-9a-f]+$ ]] || return 1
    case "$name" in
        sentinel|system|default|INFORMATION_SCHEMA|information_schema) return 1 ;;
    esac
    return 0
}

soak_valid_ch_url() {
    local url="${1:-}"
    [[ "$url" =~ ^https?:// ]] || return 1
    [[ "$url" =~ [[:space:][:cntrl:]] ]] && return 1
    # Reject userinfo (user:pass@host or user@host) so credentials cannot leak
    # through argv/config/log output or be confused with SOAK_CH_USER/PASSWORD.
    if [[ "$url" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@ ]]; then
        return 1
    fi
    return 0
}

soak_validate_ch_url_or_exit() {
    if ! soak_valid_ch_url "$SOAK_CH_URL"; then
        printf '[%s] FAIL SOAK_CH_URL must be an http(s) URL without userinfo/credentials or whitespace; use SOAK_CH_USER/SOAK_CH_PASSWORD instead\n' "$LOG_PREFIX" >&2
        exit 2
    fi
}

soak_credential_safe() {
    local value="${1:-}"
    [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]]
}

soak_valid_event_target() {
    local duration="$1" rate="$2" batch_interval="$3"
    python3 - "$duration" "$rate" "$batch_interval" <<'PY'
import math, sys
duration, rate, interval = (float(x) for x in sys.argv[1:4])
target = int(math.floor(rate * duration + 1e-9))
tolerance = int(math.ceil(rate * interval))
min_expected = max(0, target - tolerance)
if duration <= interval or target <= 0 or min_expected <= 0:
    print(
        f"invalid event target configuration: duration={duration:g} rate={rate:g} "
        f"batch_interval={interval:g} target_events={target} tolerance_events={tolerance} "
        f"min_expected_events={min_expected}; require duration > batch_interval and min_expected_events > 0",
        file=sys.stderr,
    )
    sys.exit(1)
PY
}

soak_valid_positive_int() {
    [[ "${1:-}" =~ ^[1-9][0-9]*$ ]]
}

soak_valid_number() {
    local value="${1:-}" allow_zero="${2:-0}"
    python3 - "$value" "$allow_zero" <<'PY'
import math, sys
raw, allow_zero = sys.argv[1], sys.argv[2] == "1"
try:
    value = float(raw)
except ValueError:
    sys.exit(1)
if not math.isfinite(value):
    sys.exit(1)
sys.exit(0 if (value > 0 or (allow_zero and value == 0)) else 1)
PY
}

soak_valid_positive_number() {
    soak_valid_number "${1:-}" 0
}

soak_valid_nonneg_number() {
    soak_valid_number "${1:-}" 1
}

soak_require_positive_number() {
    local name="$1" value="$2"
    if ! soak_valid_positive_number "$value"; then
        printf '[%s] FAIL %s must be a finite number > 0, got %q\n' "$LOG_PREFIX" "$name" "$value" >&2
        exit 2
    fi
}

soak_require_positive_int() {
    local name="$1" value="$2"
    if ! soak_valid_positive_int "$value"; then
        printf '[%s] FAIL %s must be a positive integer, got %q\n' "$LOG_PREFIX" "$name" "$value" >&2
        exit 2
    fi
}

soak_validate_db_prefix_or_exit() {
    if ! soak_valid_db_prefix "$SOAK_DB_PREFIX"; then
        printf '[%s] FAIL SOAK_DB_PREFIX must be exactly sentinel_p4_soak (got %q); refusing to continue and no DROP will be attempted\n' \
            "$LOG_PREFIX" "$SOAK_DB_PREFIX" >&2
        exit 2
    fi
}

soak_validate_db_name_or_exit() {
    local name="$1"
    if ! soak_valid_db_name "$name"; then
        printf '[%s] FAIL generated/cleanup database name %q is not an allowed sentinel_p4_soak_<hex> identifier; refusing to continue and no DROP will be attempted\n' \
            "$LOG_PREFIX" "$name" >&2
        exit 2
    fi
}

soak_pid_alive() {
    local pid="$1"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    local stat
    stat="$(cat "/proc/${pid}/stat" 2>/dev/null)" || return 1
    local rest="${stat##*) }"
    local state="${rest%% *}"
    [[ "$state" != "Z" && "$state" != "X" ]]
}

soak_stop_pid() {
    local pid="$1" timeout="${2:-20}" mode="none"
    if soak_pid_alive "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        mode="term"
        local deadline=$((SECONDS + timeout))
        while (( SECONDS < deadline )); do
            if ! soak_pid_alive "$pid"; then
                break
            fi
            sleep 0.1
        done
        if soak_pid_alive "$pid"; then
            kill -KILL "$pid" 2>/dev/null || true
            mode="kill"
            local deadline2=$((SECONDS + 5))
            while (( SECONDS < deadline2 )) && soak_pid_alive "$pid"; do
                sleep 0.1
            done
        fi
    fi
    wait "$pid" 2>/dev/null || true
    SOAK_STOP_RESULT="$mode"
}

soak_random_hex() {
    python3 -c 'import secrets, sys; print(secrets.token_hex(int(sys.argv[1])))' "$1"
}

soak_free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

soak_ch_sql() {
    curl -sS -f -m "${SOAK_CH_TIMEOUT:-30}" -K "$CH_CURL_CFG" "$SOAK_CH_URL/" --data-binary "$1"
}

soak_ch_counts_file() {
    local out="$1"
    [[ -n "$SOAK_DB" && -f "$CH_CURL_CFG" ]] || return 1
    soak_valid_db_name "$SOAK_DB" || return 1
    local db="$SOAK_DB"
    local sql
    sql="SELECT 'alerts' AS t, toUInt64(count()) AS rows, toUInt64(uniqExact(flow_id)) AS u1, toUInt64(uniqExact(alert_id)) AS u2 FROM \`${db}\`.alerts
UNION ALL SELECT 'flows', toUInt64(count()), toUInt64(uniqExact(flow_id)), toUInt64(0) FROM \`${db}\`.flows
UNION ALL SELECT 'dns', toUInt64(count()), toUInt64(uniqExact(flow_id)), toUInt64(uniqExact(query)) FROM \`${db}\`.dns
UNION ALL SELECT 'tls', toUInt64(count()), toUInt64(uniqExact(flow_id)), toUInt64(uniqExact(sni)) FROM \`${db}\`.tls
UNION ALL SELECT 'http', toUInt64(count()), toUInt64(uniqExact(flow_id)), toUInt64(uniqExact(url)) FROM \`${db}\`.http
UNION ALL SELECT 'sensor_stats', toUInt64(count()), toUInt64(0), toUInt64(uniqExact(ts)) FROM \`${db}\`.sensor_stats
FORMAT TabSeparated"
    local tmp="${out}.tmp.$$"
    soak_ch_sql "$sql" > "$tmp" && mv -f "$tmp" "$out"
}

soak_write_ch_creds() {
    local file="$1"
    if ! soak_credential_safe "$SOAK_CH_USER" || ! soak_credential_safe "$SOAK_CH_SECRET"; then
        printf '[%s] FAIL ClickHouse user/password contains newline or CR; refusing to write curl credentials\n' "$LOG_PREFIX" >&2
        exit 1
    fi
    # Shell builtins only: the secret never appears in argv or a child env.
    local value="${SOAK_CH_USER}:${SOAK_CH_SECRET}"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    printf 'user = "%s"\n' "$value" > "$file"
    chmod 0600 "$file"
}

soak_write_api_auth() {
    local file="$1" token="$2"
    if ! soak_credential_safe "$token"; then
        printf '[%s] FAIL API token contains newline or CR; refusing to write curl auth config\n' "$LOG_PREFIX" >&2
        exit 1
    fi
    local value="$token"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    printf 'header = "Authorization: Bearer %s"\n' "$value" > "$file"
    chmod 0600 "$file"
}

soak_write_config() {
    # CH password comes through stdin (python -c code, no heredoc on stdin),
    # never argv or the child environment.
    local py
    py="$(cat <<'PY'
import json, os, sys

(cfg, url, user, database, work, port, sensor_id,
 flush_interval, flush_max_rows, queue_capacity) = sys.argv[1:11]
password = sys.stdin.buffer.read().decode("utf-8")

def q(value):
    return json.dumps(str(value))

suricata = "/usr/bin/suricata"
if not os.path.exists(suricata):
    suricata = "suricata"

text = f"""[sensor]
id = {q(sensor_id)}
interface = "lo"

[capture]
ring_dir = {q(work + "/pcap/ring")}

[ingest]
queue_capacity = {int(queue_capacity)}

[syslog]
enabled = false

[paths]
data_dir = {q(work + "/data")}
log_dir = {q(work + "/log")}
run_dir = {q(work + "/run")}
pcap_dir = {q(work + "/pcap")}

[storage.sqlite]
path = {q(work + "/data/sentinel.db")}

[storage.clickhouse]
url = {q(url)}
database = {q(database)}
user = {q(user)}
password = {q(password)}
spool_dir = {q(work + "/data/spool")}
flush_interval_ms = {int(flush_interval)}
flush_max_rows = {int(flush_max_rows)}
operation_timeout_ms = 10000
spool_max_bytes = 2147483648
spool_max_files = 20000

[pcap]
enabled = false
flows_dir = {q(work + "/pcap/flows")}

[rules]
enabled = false
rules_dir = {q(work + "/rules")}
sources_dir = {q(work + "/rules/sources")}
staging_dir = {q(work + "/rules/staging")}
overrides_dir = {q(work + "/rules/overrides")}

[geoip]
enabled = false
dir = {q(work + "/geoip")}

[auth]
require_auth = true
cookie_secure = false

[server]
bind = {q("127.0.0.1:" + str(port))}

[suricata]
binary = {q(suricata)}
eve_socket = {q(work + "/run/eve.sock")}
command_socket = {q(work + "/run/suricata-command.socket")}
socket_group = "sentinel-capture"
"""
with open(cfg, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
)"
    printf '%s' "$SOAK_CH_SECRET" | python3 -c "$py" "$CFG" "$SOAK_CH_URL" "$SOAK_CH_USER" "$SOAK_DB" \
        "$WORK_ROOT" "$API_PORT" "$SENSOR_ID" "$SOAK_FLUSH_INTERVAL_MS" \
        "$SOAK_FLUSH_MAX_ROWS" "$SOAK_QUEUE_CAPACITY"
    chmod 0600 "$CFG"
}

soak_api_meta() {
    local path="$1" out="$2"
    : > "$out"
    local meta
    if meta="$(curl -sS -m 10 -K "$API_CURL_CFG" -o "$out" -w '%{http_code} %{time_total}' \
        "http://127.0.0.1:${API_PORT}${path}" 2>/dev/null)"; then
        printf '%s\n' "$meta"
    else
        printf '000 0\n'
    fi
}

soak_health_meta() {
    local out="$1"
    : > "$out"
    local meta
    if meta="$(curl -sS -m 5 -o "$out" -w '%{http_code} %{time_total}' \
        "http://127.0.0.1:${API_PORT}/api/v1/health" 2>/dev/null)"; then
        printf '%s\n' "$meta"
    else
        printf '000 0\n'
    fi
}

soak_wait_ready() {
    local timeout="${1:-120}"
    local deadline=$((SECONDS + timeout))
    local health="$WORK_ROOT/ready-health.json" sensor="$WORK_ROOT/ready-sensor.json"
    while (( SECONDS < deadline )); do
        if [[ -n "${SENTINEL_PID:-}" ]] && ! soak_pid_alive "$SENTINEL_PID"; then
            soak_log "sentinel exited during startup; tail of log:"
            tail -n 30 "$WORK_ROOT/sentinel.log" >&2 || true
            return 1
        fi
        local hmeta smeta
        hmeta="$(soak_health_meta "$health")"
        read -r hcode _ <<< "$hmeta"
        if [[ "$hcode" == "200" ]] && python3 - "$health" <<'PY' >/dev/null 2>&1
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if d.get("status") == "ok" and d.get("schema_ready") is True else 1)
PY
        then
            smeta="$(soak_api_meta /api/v1/sensor "$sensor")"
            read -r scode _ <<< "$smeta"
            if [[ "$scode" == "200" && -S "$EVE_SOCK" ]]; then
                return 0
            fi
        fi
        sleep 0.2
    done
    soak_log "timed out waiting for serve readiness (health/sensor/eve socket)"
    tail -n 30 "$WORK_ROOT/sentinel.log" >&2 || true
    return 1
}

soak_init() {
    local tool="$1"

    # Validate the database prefix and ClickHouse URL before creating a temp
    # dir, trap or touching ClickHouse: a bad prefix/URL must never reach any
    # query/DROP.
    soak_validate_db_prefix_or_exit
    soak_validate_ch_url_or_exit

    local required=(python3 curl sha256sum awk mktemp)
    local cmd
    for cmd in "${required[@]}"; do
        command -v "$cmd" >/dev/null 2>&1 || {
            printf '[%s] FAIL required command not found: %s\n' "$LOG_PREFIX" "$cmd" >&2
            exit 2
        }
    done
    [[ -f "$SOAK_BIN" && -x "$SOAK_BIN" ]] || {
        printf '[%s] FAIL sentinel binary not found or not executable: %s (set SOAK_BIN or SENTINEL_BIN)\n' "$LOG_PREFIX" "$SOAK_BIN" >&2
        exit 2
    }
    BIN_PATH="$(cd "$(dirname -- "$SOAK_BIN")" && pwd)/$(basename -- "$SOAK_BIN")"
    [[ -f "$REPO_ROOT/scripts/lib/soak_load.py" ]] || {
        printf '[%s] FAIL missing scripts/lib/soak_load.py\n' "$LOG_PREFIX" >&2
        exit 2
    }
    if [[ "$tool" == "perf" ]]; then
        REPORT_JSON_FILE="$SOAK_REPORT_DIR/perf-smoke-report.json"
        REPORT_SUMMARY_FILE="$SOAK_REPORT_DIR/perf-smoke-summary.txt"
    else
        REPORT_JSON_FILE="$SOAK_REPORT_DIR/soak-report.json"
        REPORT_SUMMARY_FILE="$SOAK_REPORT_DIR/soak-summary.txt"
    fi
    mkdir -p "$SOAK_TMP_BASE"
    WORK_ROOT="$(mktemp -d "$SOAK_TMP_BASE/sentinel-p4-${tool}.XXXXXX")"
    # Install the cleanup trap immediately after mktemp so any later failure
    # still removes the temp directory / database / processes.
    trap 'soak_cleanup' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    chmod 0700 "$WORK_ROOT"

    mkdir -p "$WORK_ROOT"/{data/spool,log,run,pcap/ring,pcap/flows,rules/sources,rules/staging,rules/overrides,geoip}
    chmod 0700 "$WORK_ROOT" "$WORK_ROOT/data" "$WORK_ROOT/data/spool" "$WORK_ROOT/log" \
        "$WORK_ROOT/run" "$WORK_ROOT/pcap" "$WORK_ROOT/pcap/ring" "$WORK_ROOT/pcap/flows" \
        "$WORK_ROOT/rules" "$WORK_ROOT/geoip"

    SENSOR_ID="${tool}-$(soak_random_hex 4)"
    local db_candidate="${SOAK_DB_PREFIX}_$(soak_random_hex 5)"
    soak_validate_db_name_or_exit "$db_candidate"
    SOAK_DB="$db_candidate"
    API_PORT="$(soak_free_port)"
    CFG="$WORK_ROOT/sentinel.toml"
    EVE_SOCK="$WORK_ROOT/run/eve.sock"
    SPOOL_DIR="$WORK_ROOT/data/spool"
    CH_CURL_CFG="$WORK_ROOT/ch-curl.cfg"
    API_CURL_CFG="$WORK_ROOT/api-curl.cfg"
    PROGRESS_FILE="$WORK_ROOT/progress.json"
    LOADER_RESULT_FILE="$WORK_ROOT/loader-result.json"
    SAMPLES_FILE="$WORK_ROOT/samples.ndjson"
    META_FILE="$WORK_ROOT/meta.json"

    BIN_SHA="$(sha256sum "$BIN_PATH" | awk '{print $1}')"
    BIN_VERSION="$("$BIN_PATH" --version 2>/dev/null | head -n 1 || true)"

    soak_write_ch_creds "$CH_CURL_CFG"
    soak_write_config
    # The secret is now only in the two 0600 files (curl creds + sentinel
    # config); drop it from the shell before any serve/loader/other child.
    unset SOAK_CH_SECRET
    if ! soak_ch_sql "SELECT 1" >/dev/null 2>"$WORK_ROOT/ch-ping.err"; then
        soak_log "cannot reach ClickHouse at $SOAK_CH_URL (set SOAK_CH_PASSWORD/SENTINEL_TEST_CLICKHOUSE_PASSWORD): $(tail -c 300 "$WORK_ROOT/ch-ping.err" 2>/dev/null || true)"
        exit 2
    fi

    "$BIN_PATH" --config "$CFG" config check >"$WORK_ROOT/config-check.log" 2>&1 || {
        soak_log "config check failed:"
        tail -n 20 "$WORK_ROOT/config-check.log" >&2 || true
        exit 2
    }

    "$BIN_PATH" --config "$CFG" migrate --json >"$WORK_ROOT/migrate.json" 2>"$WORK_ROOT/migrate.err" || {
        soak_log "migrate failed: $(tail -c 400 "$WORK_ROOT/migrate.err" 2>/dev/null || true)"
        exit 1
    }

    local admin_pw
    admin_pw="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    if ! printf '%s\n' "$admin_pw" | "$BIN_PATH" --config "$CFG" user add admin --role admin --password-stdin \
        >"$WORK_ROOT/user-add.log" 2>&1; then
        soak_log "creating admin user failed:"
        tail -n 20 "$WORK_ROOT/user-add.log" >&2 || true
        unset admin_pw
        exit 1
    fi
    unset admin_pw

    local token
    token="$("$BIN_PATH" --config "$CFG" user token create admin --scope write --name "$tool-token" 2>"$WORK_ROOT/token.err")" || {
        soak_log "creating API token failed: $(tail -c 300 "$WORK_ROOT/token.err" 2>/dev/null || true)"
        exit 1
    }
    [[ -n "$token" ]] || { soak_log "creating API token returned empty output"; exit 1; }
    soak_write_api_auth "$API_CURL_CFG" "$token"
    unset token
    unset -v SOAK_CH_SECRET SOAK_CH_PASSWORD SENTINEL_TEST_CLICKHOUSE_PASSWORD 2>/dev/null || true

    local python_bin
    python_bin="$(command -v python3)"
    nohup "$BIN_PATH" serve --config "$CFG" >>"$WORK_ROOT/sentinel.log" 2>&1 </dev/null &
    SENTINEL_PID=$!
    soak_log "work_root=$WORK_ROOT database=$SOAK_DB port=$API_PORT pid=$SENTINEL_PID binary=$BIN_PATH"
    if ! soak_wait_ready 120; then
        soak_log "serve did not become ready"
        exit 1
    fi
    soak_log "serve ready (health ok, schema ready, admin token works, EVE socket bound)"

    python3 - "$META_FILE" "$tool" "$WORK_ROOT" "$SOAK_DB" "$API_PORT" "$SENSOR_ID" \
        "$BIN_PATH" "$BIN_SHA" "$BIN_VERSION" "$SOAK_CH_URL" "$python_bin" <<'PY'
import datetime, json, os, platform, sys, time

(meta_path, tool, work, db, port, sensor_id, binary, sha, version,
 ch_url, python_bin) = sys.argv[1:12]

def read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""

mem_total_kb = 0
for line in read("/proc/meminfo").splitlines():
    if line.startswith("MemTotal:"):
        mem_total_kb = int(line.split()[1])
        break

meta = {
    "tool": tool,
    "schema": "sentinel-soak-meta/v1",
    "started_at": time.time(),
    "started_at_iso": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "work_root": work,
    "database": db,
    "api_port": port,
    "sensor_id": sensor_id,
    "binary": binary,
    "binary_sha256": sha,
    "binary_version": version,
    "binary_profile": "debug" if "/target/debug/" in binary or os.path.basename(os.path.dirname(binary)) == "debug" else "unknown",
    "clickhouse_url": ch_url,
    "python": python_bin,
    "host": {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "mem_total_kb": mem_total_kb,
    },
}
with open(meta_path, "w", encoding="utf-8") as handle:
    json.dump(meta, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
PY
}

soak_update_report_cleanup() {
    local json="$1" summary="$2" db_dropped="$3" db_verified="$4" work_removed="$5" \
        cleanup_failed="$6" reason="$7" loader_stop="$8" sentinel_stop="$9"
    python3 - "$json" "$summary" "$db_dropped" "$db_verified" "$work_removed" \
        "$cleanup_failed" "$reason" "$loader_stop" "$sentinel_stop" <<'PY'
import json, os, sys

json_path, summary_path, db_dropped, db_verified, work_removed, cleanup_failed, reason, loader_stop, sentinel_stop = sys.argv[1:10]

def parse_opt(value):
    if value == "na":
        return None
    return value == "1"

failed_now = cleanup_failed == "1"
reason_text = reason or ""
payload = {
    "db_dropped": parse_opt(db_dropped),
    "db_drop_verified": parse_opt(db_verified),
    "work_removed": work_removed == "1",
    "loader_stopped": loader_stop or "not_running_at_cleanup",
    "sentinel_stopped": sentinel_stop or "not_running_at_cleanup",
    "cleanup_failed": failed_now,
    "reason": reason_text or None,
}
updated_summary = False
if os.path.exists(summary_path):
    try:
        with open(summary_path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        line = (
            f"cleanup: db_dropped={payload['db_dropped']} db_drop_verified={payload['db_drop_verified']} "
            f"work_removed={payload['work_removed']} loader_stopped={payload['loader_stopped']} "
            f"sentinel_stopped={payload['sentinel_stopped']} cleanup_failed={payload['cleanup_failed']}"
            + (f" reason={reason_text}" if reason_text else "")
        )
        if failed_now:
            lines = ["result: FAIL" if l.startswith("result:") else l for l in lines]
            lines.append(f"cleanup failure: {reason_text or 'cleanup failed'}")
        lines.append(line)
        tmp = summary_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        os.replace(tmp, summary_path)
        os.chmod(summary_path, 0o600)
        updated_summary = True
    except Exception as exc:
        print(f"cannot update summary {summary_path}: {exc}", file=sys.stderr)
else:
    print(f"summary missing at cleanup time: {summary_path}", file=sys.stderr)

if not updated_summary:
    failed_now = True
    if reason_text:
        reason_text += "; "
    reason_text += "summary update failed"
    payload["cleanup_failed"] = True
    payload["reason"] = reason_text
    try:
        with open(summary_path, "w", encoding="utf-8") as handle:
            handle.write(
                "Sentinel cleanup report\nresult: FAIL\n"
                f"cleanup failure: {reason_text}\n"
                f"cleanup: db_dropped={payload['db_dropped']} db_drop_verified={payload['db_drop_verified']} "
                f"work_removed={payload['work_removed']} loader_stopped={payload['loader_stopped']} "
                f"sentinel_stopped={payload['sentinel_stopped']} cleanup_failed=True reason={reason_text}\n"
            )
        os.chmod(summary_path, 0o600)
    except Exception:
        pass

updated_json = False
if os.path.exists(json_path):
    try:
        with open(json_path, encoding="utf-8") as handle:
            report = json.load(handle)
        report["cleanup"] = payload
        if failed_now:
            report["ok"] = False
            report["result"] = "FAIL"
            failures = report.setdefault("failures", [])
            failures.append("cleanup: " + (reason_text or "cleanup failed"))
        tmp = json_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, json_path)
        os.chmod(json_path, 0o600)
        updated_json = True
    except Exception as exc:
        print(f"cannot update report {json_path}: {exc}", file=sys.stderr)
else:
    print(f"report missing at cleanup time: {json_path}", file=sys.stderr)

sys.exit(0 if (updated_json and updated_summary) else 1)
PY
}

soak_cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    local notes=()
    local cleanup_failed=0
    local cleanup_reason=""
    local loader_stop="not_running_at_cleanup"
    local sentinel_stop="not_running_at_cleanup"

    if [[ -n "${LOADER_PID:-}" ]] && soak_pid_alive "$LOADER_PID"; then
        soak_stop_pid "$LOADER_PID" 5
        loader_stop="stopped_by_cleanup:$SOAK_STOP_RESULT"
        notes+=("loader_stopped=$loader_stop")
        LOADER_PID=""
    elif [[ -n "${MAIN_LOADER_STOP_MODE:-}" ]]; then
        loader_stop="stopped_by_main:$MAIN_LOADER_STOP_MODE"
    fi
    if [[ -n "${SENTINEL_PID:-}" ]] && soak_pid_alive "$SENTINEL_PID"; then
        soak_stop_pid "$SENTINEL_PID" 20
        sentinel_stop="stopped_by_cleanup:$SOAK_STOP_RESULT"
        notes+=("sentinel_stopped=$sentinel_stop")
        SENTINEL_PID=""
    elif [[ -n "${MAIN_SENTINEL_STOP_MODE:-}" ]]; then
        sentinel_stop="stopped_by_main:$MAIN_SENTINEL_STOP_MODE"
    fi

    if (( REPORT_WRITTEN == 0 )) && [[ -n "${ABORT_REPORT_FN:-}" ]] && declare -F "$ABORT_REPORT_FN" >/dev/null 2>&1; then
        "$ABORT_REPORT_FN" "aborted before final checks (exit ${rc})" >/dev/null 2>&1 || true
        REPORT_WRITTEN=1
    fi

    local db_dropped="na"
    local db_verified="na"
    if [[ -n "${SOAK_DB:-}" ]]; then
        if ! soak_valid_db_name "$SOAK_DB"; then
            db_dropped="0"
            db_verified="0"
            cleanup_failed=1
            cleanup_reason="refusing DROP for non-whitelisted database name '${SOAK_DB}'"
        elif [[ -z "${CH_CURL_CFG:-}" || ! -f "${CH_CURL_CFG:-}" ]]; then
            db_dropped="0"
            db_verified="0"
            cleanup_failed=1
            cleanup_reason="ClickHouse curl credentials file missing; cannot drop ${SOAK_DB}"
        else
            local attempt
            db_dropped="0"
            for attempt in 1 2 3; do
                if curl -sS -f -m 15 -K "$CH_CURL_CFG" "$SOAK_CH_URL/" \
                    --data-binary "DROP DATABASE IF EXISTS \`${SOAK_DB}\`" >/dev/null 2>&1; then
                    db_dropped="1"
                    break
                fi
                sleep 0.5
            done
            if [[ "$db_dropped" == "1" ]]; then
                local count
                count="$(curl -sS -f -m 15 -K "$CH_CURL_CFG" "$SOAK_CH_URL/" \
                    --data-binary "SELECT count() FROM system.databases WHERE name = '${SOAK_DB}'" 2>/dev/null | tr -d '\r\n' || true)"
                if [[ "$count" == "0" ]]; then
                    db_verified="1"
                else
                    db_verified="0"
                    cleanup_failed=1
                    cleanup_reason="database ${SOAK_DB} still present after DROP (count='${count}')"
                fi
            else
                db_verified="0"
                cleanup_failed=1
                cleanup_reason="DROP DATABASE ${SOAK_DB} failed after 3 attempts"
            fi
        fi
        notes+=("db_dropped=$db_dropped" "db_verified=$db_verified")
    fi

    local work_removed="1"
    if [[ -n "${WORK_ROOT:-}" && -e "${WORK_ROOT:-}" ]]; then
        rm -rf "$WORK_ROOT" 2>/dev/null || true
        if [[ -e "$WORK_ROOT" ]]; then
            work_removed="0"
            cleanup_failed=1
            cleanup_reason="${cleanup_reason:+${cleanup_reason}; }temp dir ${WORK_ROOT} still exists after rm -rf"
        fi
        notes+=("work_removed=$work_removed")
    fi

    if [[ -n "${REPORT_JSON_FILE:-}" ]]; then
        if ! soak_update_report_cleanup "$REPORT_JSON_FILE" "${REPORT_SUMMARY_FILE:-}" \
            "$db_dropped" "$db_verified" "$work_removed" "$cleanup_failed" "$cleanup_reason" \
            "$loader_stop" "$sentinel_stop"; then
            cleanup_failed=1
            cleanup_reason="${cleanup_reason:+${cleanup_reason}; }failed to update report/summary"
            notes+=("report_update=failed")
        else
            notes+=("report_updated=1")
        fi
    else
        cleanup_failed=1
        cleanup_reason="${cleanup_reason:+${cleanup_reason}; }report path not configured"
    fi
    SOAK_CLEANUP_FAILED="$cleanup_failed"
    soak_log "cleanup: ${notes[*]:-nothing to clean}${cleanup_reason:+ reason=${cleanup_reason}}"
    if (( cleanup_failed == 1 )); then
        [[ "$rc" -ne 0 ]] || rc=1
    fi
    exit "$rc"
}

# Append one sample line to SAMPLES_FILE. Args: tag samples_file extra_file counts_file start_epoch
soak_sample_once() {
    local tag="$1" samples_file="$2" extra_file="${3:-}" counts_file="${4:-}" start_epoch="$5"
    local health_file="$WORK_ROOT/.sample-health.json"
    local sensor_file="$WORK_ROOT/.sample-sensor.json"
    local hmeta smeta hcode htime scode stime
    hmeta="$(soak_health_meta "$health_file")"
    read -r hcode htime <<< "$hmeta"
    smeta="$(soak_api_meta /api/v1/sensor "$sensor_file")"
    read -r scode stime <<< "$smeta"

    python3 - "$tag" "$samples_file" "$PROGRESS_FILE" "$health_file" "$hcode" "$htime" \
        "$sensor_file" "$scode" "$stime" "${SENTINEL_PID:-}" "$SPOOL_DIR" "$counts_file" \
        "$extra_file" "$start_epoch" "$CURRENT_STEP" <<'PY'
import datetime, json, os, sys, time

(tag, samples_file, progress_file, health_file, hcode, htime, sensor_file,
 scode, stime, pid, spool_dir, counts_file, extra_file, start_epoch, step) = sys.argv[1:16]

def load_json(path):
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None

def parse_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

def read_proc(pid):
    info = {"pid": pid, "alive": False}
    if not pid:
        return info
    try:
        status = {}
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if ":" in line:
                    key, value = line.split(":", 1)
                    status[key.strip()] = value.strip()
        info["alive"] = True
        info["vmrss_kb"] = parse_int(status.get("VmRSS", "").split()[0] if status.get("VmRSS") else 0)
        info["vmhwm_kb"] = parse_int(status.get("VmHWM", "").split()[0] if status.get("VmHWM") else 0)
        info["threads"] = parse_int(status.get("Threads", "").split()[0] if status.get("Threads") else 0)
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            raw = handle.read()
        rest = raw.rsplit(")", 1)[1].split()
        state = rest[0]
        utime = parse_int(rest[11])
        stime = parse_int(rest[12])
        clk = os.sysconf("SC_CLK_TCK")
        info["state"] = state
        info["alive"] = state not in ("Z", "X")
        info["cpu_ticks_utime"] = utime
        info["cpu_ticks_stime"] = stime
        info["cpu_seconds"] = round((utime + stime) / clk, 6)
    except (OSError, ValueError, IndexError):
        info["alive"] = False
    return info

progress = load_json(progress_file) or {}
health = load_json(health_file) or {}
sensor_raw = load_json(sensor_file) or {}
health_obj = {
    "http": parse_int(hcode),
    "latency_ms": round(float(htime or 0.0) * 1000.0, 3),
    "status": health.get("status"),
    "clickhouse": health.get("clickhouse"),
    "schema_ready": health.get("schema_ready"),
    "version": health.get("version"),
    "uptime_seconds": health.get("uptime_seconds"),
}
ing = sensor_raw.get("ingest") or {}
cap = sensor_raw.get("capture") or {}
sp = sensor_raw.get("spool") or {}
st = sensor_raw.get("storage") or {}
sensor = {
    "http": parse_int(scode),
    "latency_ms": round(float(stime or 0.0) * 1000.0, 3),
    "id": sensor_raw.get("id"),
    "clickhouse_database": sensor_raw.get("clickhouse_database"),
    "eve_connected": cap.get("eve_connected"),
    "clickhouse_healthy": ing.get("clickhouse_healthy"),
    "events_total": ing.get("events_total"),
    "alerts_total": ing.get("alerts_total"),
    "flows_total": ing.get("flows_total"),
    "stats_total": ing.get("stats_total"),
    "parse_errors": ing.get("parse_errors"),
    "truncated_lines": ing.get("truncated_lines"),
    "dropped_under_pressure": ing.get("dropped_under_pressure"),
    "spooled_batches": ing.get("spooled_batches"),
    "replayed_batches": ing.get("replayed_batches"),
    "queue_depth": ing.get("queue_depth"),
    "queue_capacity": ing.get("queue_capacity"),
    "rejected_peers": ing.get("rejected_peers"),
    "syslog_sent": ing.get("syslog_sent"),
    "syslog_dropped": ing.get("syslog_dropped"),
    "capture_eve_events": cap.get("eve_events"),
    "capture_kernel_packets": cap.get("kernel_packets"),
    "capture_kernel_drops": cap.get("kernel_drops"),
    "storage_clickhouse": st.get("clickhouse"),
    "storage_schema_ready": st.get("schema_ready"),
    "spool_bytes": sp.get("bytes"),
    "spool_files": sp.get("files"),
    "spool_corrupt_files": sp.get("corrupt_files"),
    "spool_dropped_non_alert": sp.get("dropped_non_alert"),
    "spool_backpressure_count": sp.get("backpressure_count"),
    "spool_write_failures": sp.get("write_failures"),
    "last_event_at": sensor_raw.get("last_event_at"),
    "eve_lag_ms": sensor_raw.get("eve_lag_ms"),
    "active_alert_codes": [a.get("code") for a in (sensor_raw.get("alerts") or []) if isinstance(a, dict)],
    "pcap_queued": (sensor_raw.get("pcap") or {}).get("queued") if isinstance(sensor_raw.get("pcap"), dict) else None,
}
spool_dir_obj = {"files": 0, "bytes": 0, "bad_files": 0, "path": spool_dir}
if spool_dir and os.path.isdir(spool_dir):
    for root, _dirs, files in os.walk(spool_dir):
        for name in files:
            path = os.path.join(root, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            spool_dir_obj["files"] += 1
            spool_dir_obj["bytes"] += size
            if name.endswith(".bad"):
                spool_dir_obj["bad_files"] += 1

counts = {}
if counts_file and os.path.exists(counts_file):
    try:
        with open(counts_file, encoding="utf-8") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 4:
                    counts[parts[0]] = {
                        "rows": parse_int(parts[1]),
                        "u1": parse_int(parts[2]),
                        "u2": parse_int(parts[3]),
                    }
    except OSError:
        counts = {}

extra = load_json(extra_file) if extra_file else None
now = time.time()
sample = {
    "tag": tag,
    "step": parse_int(step),
    "epoch": round(now, 3),
    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "wall_elapsed_seconds": round(max(0.0, now - float(start_epoch or now)), 3),
    "sender": progress,
    "health": health_obj,
    "sensor": sensor,
    "process": read_proc(pid),
    "spool_dir": spool_dir_obj,
    "ch_counts": counts or None,
}
if extra:
    sample["probe"] = extra
with open(samples_file, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sample, separators=(",", ":"), sort_keys=True) + "\n")
PY
}

soak_loader_counts() {
    local result_file="$1"
    python3 - "$result_file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        data = json.load(handle)
except Exception as exc:
    print(f"cannot read loader result: {exc}", file=sys.stderr)
    sys.exit(1)
by = data.get("sent_by_type") or {}
print(data.get("sent_total", 0),
      by.get("alert", 0), by.get("flow", 0), by.get("dns", 0),
      by.get("tls", 0), by.get("http", 0), by.get("stats", 0))
PY
}

soak_verify_counts() {
    local counts_file="$1" result_file="$2"
    python3 - "$counts_file" "$result_file" <<'PY'
import json, sys

counts_path, result_path = sys.argv[1], sys.argv[2]
try:
    with open(result_path, encoding="utf-8") as handle:
        result = json.load(handle)
except Exception as exc:
    print(f"missing loader result: {exc}")
    sys.exit(1)
sent = result.get("sent_by_type") or {}
expected = {
    "alerts": sent.get("alert", 0),
    "flows": sent.get("flow", 0),
    "dns": sent.get("dns", 0),
    "tls": sent.get("tls", 0),
    "http": sent.get("http", 0),
    "sensor_stats": sent.get("stats", 0),
}
counts = {}
try:
    with open(counts_path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 4:
                counts[parts[0]] = (int(parts[1]), int(parts[2]), int(parts[3]))
except OSError as exc:
    print(f"missing ClickHouse counts: {exc}")
    sys.exit(1)

problems = []
for table, exp in expected.items():
    if table not in counts:
        problems.append(f"{table}: missing row in counts")
        continue
    rows, u1, u2 = counts[table]
    if rows != exp:
        problems.append(f"{table}: rows={rows} expected={exp}")
    if table == "alerts":
        if u1 != exp or u2 != exp:
            problems.append(f"{table}: unique flow_id={u1} alert_id={u2} expected={exp}")
    elif table in ("flows", "dns", "tls", "http"):
        if u1 != exp:
            problems.append(f"{table}: unique flow_id={u1} expected={exp}")
        if table in ("dns", "tls", "http") and u2 != exp:
            problems.append(f"{table}: unique content={u2} expected={exp}")
    elif table == "sensor_stats":
        if u2 != exp:
            problems.append(f"{table}: unique ts={u2} expected={exp}")
if problems:
    print("; ".join(problems))
    sys.exit(1)
sys.exit(0)
PY
}

soak_sensor_at_target() {
    local sensor_file="$1" total="$2"
    python3 - "$sensor_file" "$total" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
total = int(sys.argv[2])
ing = d.get("ingest") or {}
sp = d.get("spool") or {}
ok = (
    int(ing.get("events_total") or 0) >= total
    and int(ing.get("queue_depth") or 0) == 0
    and int(sp.get("files") or 0) == 0
    and int(sp.get("bytes") or 0) == 0
    and ing.get("clickhouse_healthy") is True
)
sys.exit(0 if ok else 1)
PY
}

soak_sqlite_integrity() {
    python3 - "$1" <<'PY'
import sqlite3, sys
path = sys.argv[1]
try:
    con = sqlite3.connect(path, timeout=10)
    try:
        row = con.execute("PRAGMA integrity_check").fetchone()
        print(row[0] if row else "empty")
    finally:
        con.close()
except Exception as exc:
    print(f"error: {exc}")
PY
}

soak_spool_dir_json() {
    local spool_dir="$1"
    local out="$2"
    python3 - "$spool_dir" "$out" <<'PY'
import json, os, sys
spool_dir, out = sys.argv[1], sys.argv[2]
obj = {"path": spool_dir, "exists": os.path.isdir(spool_dir), "files": 0, "bytes": 0, "bad_files": 0, "names": []}
if obj["exists"]:
    for root, _dirs, files in os.walk(spool_dir):
        for name in sorted(files):
            path = os.path.join(root, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            obj["files"] += 1
            obj["bytes"] += size
            if name.endswith(".bad"):
                obj["bad_files"] += 1
            if len(obj["names"]) < 20:
                obj["names"].append(os.path.relpath(path, spool_dir))
with open(out, "w", encoding="utf-8") as handle:
    json.dump(obj, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
PY
}

# Write post.json for soak finalize. Args: post_file loader_rc stop_mode integrity drain_ok drain_seconds spool_json harness_error
soak_write_post() {
    local post_file="$1" loader_rc="$2" stop_mode="$3" integrity="$4" drain_ok="$5" \
        drain_seconds="$6" spool_json="$7" harness_error="$8"
    python3 - "$post_file" "$loader_rc" "$stop_mode" "$integrity" "$drain_ok" "$drain_seconds" \
        "$spool_json" "$harness_error" <<'PY'
import json, sys, time
(post_file, loader_rc, stop_mode, integrity, drain_ok, drain_seconds, spool_json, harness_error) = sys.argv[1:9]
try:
    spool = json.load(open(spool_json, encoding="utf-8"))
except Exception:
    spool = {}
obj = {
    "finished_at": time.time(),
    "loader_rc": int(loader_rc) if str(loader_rc).lstrip("-").isdigit() else None,
    "serve_stop_mode": stop_mode,
    "sqlite_integrity": integrity,
    "drain_ok": drain_ok == "1",
    "drain_seconds": float(drain_seconds) if drain_seconds else None,
    "spool_dir_after_stop": spool,
    "harness_error": harness_error,
}
with open(post_file, "w", encoding="utf-8") as handle:
    json.dump(obj, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
PY
}

soak_finalize_report() {
    local harness_error="${1:-}"
    local report_dir="$SOAK_REPORT_DIR"
    mkdir -p "$report_dir"
    python3 - "$SAMPLES_FILE" "$LOADER_RESULT_FILE" "$WORK_ROOT/.final-counts.tsv" \
        "$WORK_ROOT/post.json" "$META_FILE" "$report_dir/soak-report.json" \
        "$report_dir/soak-summary.txt" "$harness_error" <<'PY'
import datetime, json, math, os, sys, time

(samples_file, result_file, counts_file, post_file, meta_file, out_json, out_txt, harness_error) = sys.argv[1:9]

def load_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {}

def load_samples(path):
    items = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return items

meta = load_json(meta_file)
loader = load_json(result_file)
post = load_json(post_file)
samples = load_samples(samples_file)
counts = {}
if os.path.exists(counts_file):
    try:
        with open(counts_file, encoding="utf-8") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 4:
                    counts[parts[0]] = {"rows": int(parts[1]), "u1": int(parts[2]), "u2": int(parts[3])}
    except Exception:
        counts = {}

sent_by = loader.get("sent_by_type") or {}
sent = {
    "alert": int(sent_by.get("alert", 0)),
    "flow": int(sent_by.get("flow", 0)),
    "dns": int(sent_by.get("dns", 0)),
    "tls": int(sent_by.get("tls", 0)),
    "http": int(sent_by.get("http", 0)),
    "stats": int(sent_by.get("stats", 0)),
}
sent_total = int(loader.get("sent_total", sum(sent.values())))
final_sample = next((s for s in reversed(samples) if s.get("tag") == "final"), samples[-1] if samples else {})
final_sensor = final_sample.get("sensor") or {}
final_health = final_sample.get("health") or {}
configured_duration = float(meta.get("duration_seconds") or loader.get("target_duration_seconds") or 0)
warmup = float(meta.get("warmup_seconds") or 0)
slope_limit = float(meta.get("mem_slope_limit_mb_per_hour") or 32.0)
growth_limit = float(meta.get("mem_growth_limit_mb") or 16.0)
total_growth_limit = float(meta.get("mem_total_growth_limit_mb") or 64.0)
min_samples = 3
memory_samples_required = configured_duration >= 180.0
batch_interval = float(loader.get("batch_interval_seconds") or meta.get("batch_interval_seconds") or 0.2)
target_rate = float(loader.get("target_rate") or meta.get("rate") or 0.0)
loader_duration = float(loader.get("duration_seconds") or 0.0)
target_duration = float(loader.get("target_duration_seconds") or configured_duration or 0.0)
target_events = loader.get("target_events")
if target_events is None:
    target_events = int(math.floor(target_rate * target_duration + 1e-9))
min_expected_events = loader.get("min_expected_events")
if min_expected_events is None:
    min_expected_events = max(0, int(target_events) - int(math.ceil(target_rate * batch_interval)))
tolerance_events = loader.get("tolerance_events")
if tolerance_events is None:
    tolerance_events = int(target_events) - int(min_expected_events)
max_overrun_default = max(0.5, 2.0 * batch_interval)
max_overrun = float(loader.get("max_overrun_seconds") or max_overrun_default)
overrun_seconds = (
    round(max(0.0, loader_duration - target_duration), 3)
    if loader_duration > 0 and target_duration > 0
    else None
)
duration_ok = (
    loader_duration > 0
    and target_duration > 0
    and (target_duration - 0.05) <= loader_duration <= (target_duration + max_overrun)
)
achieved_rate = round(sent_total / loader_duration, 4) if loader_duration > 0 else None
min_achieved_rate = round(min_expected_events / loader_duration, 4) if loader_duration > 0 else None
shortfall_events = max(0, int(target_events) - sent_total)
achieved_rate_ok = (
    loader_duration > 0
    and int(min_expected_events) > 0
    and sent_total > 0
    and sent_total >= int(min_expected_events)
    and duration_ok
    and bool(loader.get("completed"))
)

def mb(kb):
    try:
        return round(float(kb) / 1024.0, 2)
    except (TypeError, ValueError):
        return None

def max_field(key, sub="sensor"):
    values = []
    for s in samples:
        value = (s.get(sub) or {}).get(key)
        if isinstance(value, (int, float)):
            values.append(value)
    return max(values) if values else None

def sampling_stats():
    rss_points = []
    for s in samples:
        proc = s.get("process") or {}
        if proc.get("alive") and isinstance(proc.get("vmrss_kb"), (int, float)) and proc.get("vmrss_kb", 0) > 0:
            rss_points.append((float(s.get("wall_elapsed_seconds") or 0.0), float(proc["vmrss_kb"]) / 1024.0, s))
    thresholds = {
        "slope_limit_mb_per_hour": slope_limit,
        "growth_limit_mb": growth_limit,
        "total_growth_limit_mb": total_growth_limit,
        "min_monotonic_fraction": 0.6,
        "min_samples": min_samples,
        "samples_required_for_duration": memory_samples_required,
    }
    if not rss_points:
        return {
            "samples": 0, "post_warmup_samples": 0, "warmup_seconds": warmup,
            "thresholds": thresholds, "insufficient_samples": True,
            "required_samples_missing": memory_samples_required, "leak_suspect": False,
        }
    post_warmup = [p for p in rss_points if p[0] >= warmup]
    all_y = [p[1] for p in rss_points]
    hwm = [mb((s.get("process") or {}).get("vmhwm_kb")) for s in samples if (s.get("process") or {}).get("vmhwm_kb")]
    result = {
        "samples": len(rss_points),
        "post_warmup_samples": len(post_warmup),
        "warmup_seconds": warmup,
        "start_mb": round(all_y[0], 2),
        "end_mb": round(all_y[-1], 2),
        "min_mb": round(min(all_y), 2),
        "max_mb": round(max(all_y), 2),
        "peak_vmhwm_mb": round(max(hwm), 2) if hwm else None,
        "slope_mb_per_hour": None,
        "growth_mb": None,
        "r2": None,
        "monotonic_fraction": None,
        "thresholds": thresholds,
        "insufficient_samples": len(post_warmup) < min_samples,
        "required_samples_missing": len(post_warmup) < min_samples and memory_samples_required,
        "leak_suspect": False,
    }
    if len(post_warmup) >= min_samples:
        t0 = post_warmup[0][0]
        xs = [(p[0] - t0) / 3600.0 for p in post_warmup]
        ys = [p[1] for p in post_warmup]
        n = len(xs)
        mean_x = sum(xs) / n
        mean_y = sum(ys) / n
        var_x = sum((x - mean_x) ** 2 for x in xs)
        cov = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
        slope = cov / var_x if var_x > 0 else 0.0
        intercept = mean_y - slope * mean_x
        ss_tot = sum((y - mean_y) ** 2 for y in ys)
        ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
        r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 1.0
        diffs = [ys[i + 1] - ys[i] for i in range(len(ys) - 1)]
        monotonic = sum(1 for d in diffs if d >= -0.25) / len(diffs) if diffs else 1.0
        growth = ys[-1] - ys[0]
        result.update({
            "post_warmup_start_mb": round(ys[0], 2),
            "post_warmup_end_mb": round(ys[-1], 2),
            "slope_mb_per_hour": round(slope, 4),
            "slope_mb_per_minute": round(slope / 60.0, 5),
            "growth_mb": round(growth, 3),
            "r2": round(r2, 4),
            "monotonic_fraction": round(monotonic, 3),
        })
        result["leak_suspect"] = bool(
            monotonic >= 0.6
            and (
                (slope > slope_limit and growth > growth_limit)
                or growth > total_growth_limit
            )
        )
    return result

memory = sampling_stats()

def cpu_stats():
    intervals = []
    for prev, cur in zip(samples, samples[1:]):
        p0 = prev.get("process") or {}
        p1 = cur.get("process") or {}
        if not p0.get("alive") or not p1.get("alive"):
            continue
        dt = float(cur.get("wall_elapsed_seconds") or 0) - float(prev.get("wall_elapsed_seconds") or 0)
        if dt <= 0:
            continue
        dcpu = float(p1.get("cpu_seconds") or 0) - float(p0.get("cpu_seconds") or 0)
        if dcpu < 0:
            continue
        intervals.append({"cpu_percent": round(dcpu / dt * 100.0, 2), "dt": round(dt, 3)})
    percents = [i["cpu_percent"] for i in intervals]
    cpu_first = (samples[0].get("process") or {}).get("cpu_seconds") if samples else None
    cpu_last = (samples[-1].get("process") or {}).get("cpu_seconds") if samples else None
    return {
        "sample_count": len(percents),
        "avg_percent": round(sum(percents) / len(percents), 2) if percents else None,
        "max_percent": round(max(percents), 2) if percents else None,
        "cpu_seconds_start": cpu_first,
        "cpu_seconds_end": cpu_last,
        "cpu_seconds_total": round((cpu_last or 0) - (cpu_first or 0), 3) if cpu_first is not None and cpu_last is not None else None,
        "intervals": intervals,
    }

cpu = cpu_stats()

threads_vals = [int((s.get("process") or {}).get("threads") or 0) for s in samples if (s.get("process") or {}).get("alive")]
threads = {
    "start": threads_vals[0] if threads_vals else None,
    "end": threads_vals[-1] if threads_vals else None,
    "min": min(threads_vals) if threads_vals else None,
    "max": max(threads_vals) if threads_vals else None,
}

checks = []
def check(name, ok, detail=""):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})

harness_ok = (
    not harness_error
    and post.get("loader_rc") == 0
    and bool(loader.get("completed"))
    and not loader.get("error")
    and not loader.get("interrupted")
    and sent_total > 0
    and int(min_expected_events) > 0
)
check("harness", harness_ok,
      harness_error or f"loader_rc={post.get('loader_rc')} completed={loader.get('completed')} error={loader.get('error')} sent={sent_total} min_expected_events={int(min_expected_events)}")
check("duration_bounds_ok", duration_ok,
      f"target_duration={target_duration}s sender_duration={loader_duration}s "
      f"overrun={overrun_seconds}s max_overrun={max_overrun}s")
check("achieved_rate_lower_bound", achieved_rate_ok,
      f"target={target_rate} ev/s target_events={int(target_events)} tolerance={int(tolerance_events)} "
      f"min_expected_events={int(min_expected_events)} sent={sent_total} achieved={achieved_rate} ev/s "
      f"min_achieved={min_achieved_rate} ev/s shortfall={shortfall_events} "
      f"duration_ok={duration_ok} overrun={overrun_seconds}s loader_completed={loader.get('completed')} "
      "(capacity/overrun/generation shortfall if false)")

check("samples_present", len(samples) >= 2, f"samples={len(samples)}")
periodic = [s for s in samples if s.get("tag") in ("periodic", "final")]
check("process_alive_during_run",
      bool(periodic) and all((s.get("process") or {}).get("alive") is True for s in periodic),
      f"dead_samples={sum(1 for s in periodic if (s.get('process') or {}).get('alive') is not True)}/{len(periodic)}")

health_bad = [s for s in periodic if (s.get("health") or {}).get("http") != 200 or (s.get("health") or {}).get("status") != "ok" or (s.get("health") or {}).get("schema_ready") is not True]

def sensor_data_healthy(sample):
    sen = sample.get("sensor") or {}
    return (
        sen.get("http") == 200
        and sen.get("clickhouse_healthy") is True
        and sen.get("storage_clickhouse") == "ok"
        and sen.get("storage_schema_ready") is True
    )

health_data_bad = [s for s in health_bad if not sensor_data_healthy(s)]
final_health_bad = (
    final_health.get("http") != 200
    or final_health.get("status") != "ok"
    or final_health.get("schema_ready") is not True
)
max_consecutive_bad = 0
consecutive_bad = 0
for s in periodic:
    h = s.get("health") or {}
    bad = h.get("http") != 200 or h.get("status") != "ok" or h.get("schema_ready") is not True
    consecutive_bad = consecutive_bad + 1 if bad else 0
    max_consecutive_bad = max(max_consecutive_bad, consecutive_bad)
allowed_bad = max(1, len(periodic) // 10)
health_ok = (
    bool(periodic)
    and not final_health_bad
    and not health_data_bad
    and max_consecutive_bad < 3
    and len(health_bad) <= allowed_bad
)
check("health_ok_during_run", health_ok,
      f"bad_samples={len(health_bad)}/{len(periodic)} allowed<={allowed_bad} max_consecutive={max_consecutive_bad} "
      f"final_bad={final_health_bad} data_path_unhealthy_samples={len(health_data_bad)}"
      + ("" if health_bad else " (all /api/v1/health ok)"))

ch_unhealthy = [s for s in periodic if not sensor_data_healthy(s)]
check("clickhouse_healthy_during_run", bool(periodic) and not ch_unhealthy,
      f"bad_samples={len(ch_unhealthy)}" if ch_unhealthy else "sensor clickhouse_healthy=true, storage ok/schema_ready in all samples")

def counter_zero(name, field):
    value = final_sensor.get(field)
    check(name, value == 0, f"{field}={value}")

counter_zero("parse_errors_zero", "parse_errors")
counter_zero("truncated_lines_zero", "truncated_lines")
counter_zero("dropped_under_pressure_zero", "dropped_under_pressure")
counter_zero("spool_dropped_non_alert_zero", "spool_dropped_non_alert")
counter_zero("spool_write_failures_zero", "spool_write_failures")
counter_zero("spool_corrupt_files_zero", "spool_corrupt_files")
counter_zero("rejected_peers_zero", "rejected_peers")

check("events_total_matches", final_sensor.get("events_total") == sent_total,
      f"events_total={final_sensor.get('events_total')} expected={sent_total}")
check("alerts_total_matches", final_sensor.get("alerts_total") == sent["alert"],
      f"alerts_total={final_sensor.get('alerts_total')} expected={sent['alert']}")
check("flows_total_matches", final_sensor.get("flows_total") == sent["flow"],
      f"flows_total={final_sensor.get('flows_total')} expected={sent['flow']}")
check("stats_total_matches", final_sensor.get("stats_total") == sent["stats"],
      f"stats_total={final_sensor.get('stats_total')} expected={sent['stats']}")

expected_tables = {
    "alerts": sent["alert"], "flows": sent["flow"], "dns": sent["dns"],
    "tls": sent["tls"], "http": sent["http"], "sensor_stats": sent["stats"],
}
mismatches = []
for table, exp in expected_tables.items():
    entry = counts.get(table)
    if not entry:
        mismatches.append(f"{table}: missing")
        continue
    if entry["rows"] != exp:
        mismatches.append(f"{table}: rows={entry['rows']} expected={exp}")
    if table == "alerts":
        if entry["u1"] != exp or entry["u2"] != exp:
            mismatches.append(f"alerts: uniq flow_id={entry['u1']} alert_id={entry['u2']} expected={exp}")
    elif table in ("flows", "dns", "tls", "http"):
        if entry["u1"] != exp:
            mismatches.append(f"{table}: uniq flow_id={entry['u1']} expected={exp}")
        if table in ("dns", "tls", "http") and entry["u2"] != exp:
            mismatches.append(f"{table}: uniq content={entry['u2']} expected={exp}")
    elif table == "sensor_stats":
        if entry["u2"] != exp:
            mismatches.append(f"sensor_stats: uniq ts={entry['u2']} expected={exp}")
check("clickhouse_counts_unique", not mismatches, "; ".join(mismatches))

lag_values = []
for s in periodic:
    value = (s.get("sensor") or {}).get("eve_lag_ms")
    if isinstance(value, (int, float)):
        lag_values.append(float(value))
eve_lag_stats = {
    "samples": len(lag_values),
    "min_ms": round(min(lag_values), 2) if lag_values else None,
    "avg_ms": round(sum(lag_values) / len(lag_values), 2) if lag_values else None,
    "max_ms": round(max(lag_values), 2) if lag_values else None,
    "last_ms": final_sensor.get("eve_lag_ms"),
}

spool_after = post.get("spool_dir_after_stop") or {}
spool_final = {
    "api_files": final_sensor.get("spool_files"),
    "api_bytes": final_sensor.get("spool_bytes"),
    "dir_after_stop": spool_after,
}
check("spool_empty_and_no_corrupt",
      final_sensor.get("spool_files") == 0
      and final_sensor.get("spool_bytes") == 0
      and final_sensor.get("spool_corrupt_files") == 0
      and spool_after.get("exists") is True
      and spool_after.get("files") == 0
      and spool_after.get("bytes") == 0
      and spool_after.get("bad_files") == 0,
      f"api_files={final_sensor.get('spool_files')} api_bytes={final_sensor.get('spool_bytes')} dir_after_stop={spool_after}")
check("queue_empty", final_sensor.get("queue_depth") == 0,
      f"queue_depth={final_sensor.get('queue_depth')}")
check("drain_completed", post.get("drain_ok") is True,
      f"drain_ok={post.get('drain_ok')} drain_seconds={post.get('drain_seconds')}")
check("sqlite_integrity_ok", post.get("sqlite_integrity") == "ok",
      f"integrity_check={post.get('sqlite_integrity')}")
check("serve_stopped_gracefully", post.get("serve_stop_mode") == "term",
      f"serve_stop_mode={post.get('serve_stop_mode')}")
memory_ok = (not memory.get("leak_suspect")) and not memory.get("required_samples_missing")
check("memory_trend_ok", memory_ok,
      f"slope_mb_per_hour={memory.get('slope_mb_per_hour')} growth_mb={memory.get('growth_mb')} "
      f"total_growth_limit_mb={total_growth_limit} monotonic={memory.get('monotonic_fraction')} "
      f"insufficient_samples={memory.get('insufficient_samples')} required_for_duration={memory_samples_required} "
      f"post_warmup_samples={memory.get('post_warmup_samples')}")

ok = all(c["ok"] for c in checks) and harness_ok
failures = [f"{c['name']}: {c['detail']}" for c in checks if not c["ok"]]

warnings = []
if health_bad and health_ok:
    warnings.append(
        f"transient /api/v1/health non-200 samples: {len(health_bad)}/{len(periodic)} "
        f"(max_consecutive={max_consecutive_bad}); /sensor stayed healthy (http=200, clickhouse_healthy=true, "
        "storage_clickhouse=ok, schema_ready=true) and data checks passed; this is normally the 2s ClickHouse "
        "health-probe budget expiring under shared-host latency spikes"
    )
if (final_sensor.get("spooled_batches") or 0) > 0 or (final_sensor.get("replayed_batches") or 0) > 0:
    warnings.append(f"ClickHouse spooling happened during the run: spooled_batches={final_sensor.get('spooled_batches')} replayed_batches={final_sensor.get('replayed_batches')}")
if memory.get("insufficient_samples") and not memory.get("required_samples_missing"):
    warnings.append("fewer than 3 post-warmup RSS samples on a short (<180s) run; memory trend is not conclusive")
if configured_duration and configured_duration < 86400:
    warnings.append(f"shortened run: configured duration {int(configured_duration)}s; PLAN 24h (86400s) target was not run")

limitations = [
    "synthetic EVE events injected directly into the EVE UNIX socket; no real Suricata decoding, no real SPAN/mirror traffic, not equivalent to 300 Mbps line-rate",
    "single host: Sentinel, ClickHouse (ch-dev container) and the Python loader share the same 4 vCPU / 8 GiB host",
    f"memory leak threshold is a heuristic: post-warmup monotonic>=0.6 and ((slope>{slope_limit:g} MB/h and growth>{growth_limit:g} MB) or growth>{total_growth_limit:g} MB); runs >=180s without 3 post-warmup samples fail; debug binaries and allocator caching may hide or mimic slow growth",
]
if "/target/debug/" in str(meta.get("binary")):
    limitations.append("debug binary (target/debug/sentinel): performance numbers are not release-build capacity claims")
if configured_duration and configured_duration < 86400:
    limitations.append(f"stability duration is {int(configured_duration)}s, not the PLAN 24h target; slow leaks or long-run degradation beyond this window remain unverified")

report = {
    "schema": "sentinel-soak-report/v1",
    "tool": "soak",
    "ok": ok,
    "result": "PASS" if ok else "FAIL",
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "harness_error": harness_error,
    "failures": failures,
    "warnings": warnings,
    "checks": checks,
    "meta": meta,
    "duration": {
        "configured_seconds": configured_duration,
        "sender_duration_seconds": loader.get("duration_seconds"),
        "wall_seconds": round((samples[-1].get("wall_elapsed_seconds") or 0) if samples else 0, 2),
        "plan_target_seconds": 86400,
        "plan_target_met": configured_duration >= 86400 and loader.get("duration_seconds", 0) >= 86300,
    },
    "traffic": {
        "target_rate_events_per_s": target_rate,
        "achieved_rate_events_per_s": round(achieved_rate, 2) if achieved_rate is not None else None,
        "min_achieved_rate_events_per_s": round(min_achieved_rate, 2) if min_achieved_rate is not None else None,
        "achieved_rate_ok": achieved_rate_ok,
        "target_events": int(target_events),
        "min_expected_events": int(min_expected_events),
        "tolerance_events": int(tolerance_events),
        "shortfall_events": shortfall_events,
        "duration_ok": duration_ok,
        "overrun_seconds": overrun_seconds,
        "max_overrun_seconds": max_overrun,
        "loader_completed": loader.get("completed"),
        "batch_interval_seconds": batch_interval,
        "sent_total": sent_total,
        "sent_by_type": sent,
        "bytes_sent": loader.get("bytes_sent"),
        "batches": loader.get("batches"),
        "send_block_max_ms": loader.get("send_block_max_ms"),
        "timestamp_mode": loader.get("timestamp_mode"),
        "loader_error": loader.get("error") or None,
        "loader_rc": post.get("loader_rc"),
    },
    "clickhouse": {
        "database": meta.get("database"),
        "counts": counts,
        "expected_by_table": expected_tables,
        "rows_total": sum(v.get("rows", 0) for v in counts.values()),
        "mismatches": mismatches,
    },
    "api": {
        "final_health": final_health,
        "final_sensor": final_sensor,
        "health_bad_samples": len(health_bad),
        "health_bad_samples_allowed": allowed_bad,
        "health_max_consecutive_bad": max_consecutive_bad,
        "health_data_path_unhealthy_samples": len(health_data_bad),
        "clickhouse_unhealthy_samples": len(ch_unhealthy),
        "eve_lag_ms": eve_lag_stats,
    },
    "resources": {
        "memory": memory,
        "cpu": cpu,
        "threads": threads,
        "queue_peak": max_field("queue_depth"),
        "queue_capacity": final_sensor.get("queue_capacity"),
        "spool_api_peak_bytes": max_field("spool_bytes"),
        "spool_api_peak_files": max_field("spool_files"),
        "spool_dir_peak_bytes": max((s.get("spool_dir") or {}).get("bytes", 0) for s in samples) if samples else 0,
        "spool_dir_peak_files": max((s.get("spool_dir") or {}).get("files", 0) for s in samples) if samples else 0,
        "spool_dir_final": spool_after,
        "sqlite_integrity": post.get("sqlite_integrity"),
        "serve_stop_mode": post.get("serve_stop_mode"),
        "drain_ok": post.get("drain_ok"),
        "drain_seconds": post.get("drain_seconds"),
        "spooled_batches": final_sensor.get("spooled_batches"),
        "replayed_batches": final_sensor.get("replayed_batches"),
        "spooled_backpressure_count": final_sensor.get("spool_backpressure_count"),
    },
    "cleanup": {"status": "pending_at_report_write", "recorded_after_exit": True},
    "limitations": limitations,
    "samples": samples,
}

tmp_json = out_json + ".tmp"
with open(tmp_json, "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.replace(tmp_json, out_json)
os.chmod(out_json, 0o600)

memory_line = (
    f"memory: start={memory.get('start_mb')} end={memory.get('end_mb')} min={memory.get('min_mb')} "
    f"max={memory.get('max_mb')} peak_VmHWM={memory.get('peak_vmhwm_mb')} MB; "
    f"post_warmup_start={memory.get('post_warmup_start_mb')} post_warmup_end={memory.get('post_warmup_end_mb')} "
    f"slope={memory.get('slope_mb_per_hour')} MB/h ({memory.get('slope_mb_per_minute')} MB/min) "
    f"growth={memory.get('growth_mb')} MB monotonic={memory.get('monotonic_fraction')} R2={memory.get('r2')} "
    f"(warmup={warmup}s, post_samples={memory.get('post_warmup_samples')})"
)
lines = [
    "Sentinel stability soak report",
    f"result: {report['result']}",
]
if failures:
    lines.append("failures:")
    lines.extend(f"  - {f}" for f in failures)
if warnings:
    lines.append("warnings:")
    lines.extend(f"  - {w}" for w in warnings)
lines.extend([
    f"binary: {meta.get('binary')} version={meta.get('binary_version')} profile={meta.get('binary_profile')} sha256={meta.get('binary_sha256')}",
    f"host: {json.dumps(meta.get('host') or {}, sort_keys=True)}",
    f"database: {meta.get('database')} url={meta.get('clickhouse_url')} (cleanup result is recorded in report.cleanup and the cleanup line appended on exit)",
    f"duration: configured={configured_duration}s sender={loader.get('duration_seconds')}s overrun={overrun_seconds}s max_overrun={max_overrun}s duration_ok={duration_ok} wall={report['duration']['wall_seconds']}s plan_24h_met={report['duration']['plan_target_met']}",
    f"traffic: target={target_rate} ev/s achieved={report['traffic']['achieved_rate_events_per_s']} ev/s min_achieved={report['traffic']['min_achieved_rate_events_per_s']} ev/s sent={sent_total} target_events={int(target_events)} min_expected={int(min_expected_events)} tolerance={int(tolerance_events)} shortfall={shortfall_events} by_type={json.dumps(sent, sort_keys=True)} bytes={loader.get('bytes_sent')} send_block_max_ms={loader.get('send_block_max_ms')} timestamp_mode={loader.get('timestamp_mode')}",
    f"eve_lag_ms: {json.dumps(eve_lag_stats, sort_keys=True)}",
    f"clickhouse: rows_total={report['clickhouse']['rows_total']} counts={json.dumps(counts, sort_keys=True)}",
    f"api_final: events_total={final_sensor.get('events_total')} alerts_total={final_sensor.get('alerts_total')} flows_total={final_sensor.get('flows_total')} stats_total={final_sensor.get('stats_total')} parse_errors={final_sensor.get('parse_errors')} dropped_under_pressure={final_sensor.get('dropped_under_pressure')} spooled_batches={final_sensor.get('spooled_batches')} queue_depth={final_sensor.get('queue_depth')}",
    f"spool: api_files={final_sensor.get('spool_files')} api_bytes={final_sensor.get('spool_bytes')} dir_after_stop={spool_after}",
    memory_line,
    f"cpu: avg={cpu.get('avg_percent')}% max={cpu.get('max_percent')}% total_cpu_seconds={cpu.get('cpu_seconds_total')}",
    f"threads: start={threads.get('start')} end={threads.get('end')} max={threads.get('max')}",
    f"drain: ok={post.get('drain_ok')} seconds={post.get('drain_seconds')} serve_stop_mode={post.get('serve_stop_mode')} sqlite_integrity={post.get('sqlite_integrity')}",
    "checks:",
])
for c in checks:
    lines.append(f"  [{' OK ' if c['ok'] else 'FAIL'}] {c['name']}: {c['detail']}")
lines.append("limitations:")
lines.extend(f"  - {x}" for x in limitations)
summary = "\n".join(lines) + "\n"
tmp_txt = out_txt + ".tmp"
with open(tmp_txt, "w", encoding="utf-8") as handle:
    handle.write(summary)
os.replace(tmp_txt, out_txt)
os.chmod(out_txt, 0o600)
print(summary, end="")
sys.exit(0 if ok else 1)
PY
}

soak_self_test() {
    local failures=0
    local out rc

    _test_ok() {
        local desc="$1"
        shift
        if "$@"; then
            return 0
        fi
        printf '[%s] self-test FAIL: %s\n' "$LOG_PREFIX" "$desc" >&2
        failures=$((failures + 1))
    }

    _test_fail() {
        local desc="$1"
        shift
        if "$@"; then
            printf '[%s] self-test FAIL: %s (expected rejection)\n' "$LOG_PREFIX" "$desc" >&2
            failures=$((failures + 1))
        fi
    }

    _test_ok "valid DB prefix" soak_valid_db_prefix sentinel_p4_soak
    local bad_prefix
    for bad_prefix in sentinel system default INFORMATION_SCHEMA information_schema \
        sentinel_p4_soak_x "sentinel; DROP DATABASE sentinel" ""; do
        _test_fail "reject DB prefix '${bad_prefix}'" soak_valid_db_prefix "$bad_prefix"
    done

    _test_ok "valid DB name" soak_valid_db_name sentinel_p4_soak_abc123
    local bad_name
    for bad_name in sentinel system default INFORMATION_SCHEMA information_schema \
        sentinel_p4_soak_ sentinel_p4_soak_abcg sentinel_p4_soak_ABC123 \
        "sentinel_p4_soak_abc;DROP DATABASE sentinel" '`sentinel_p4_soak_abc`' \
        sentinel_p4_soak_abc-def ""; do
        _test_fail "reject DB name '${bad_name}'" soak_valid_db_name "$bad_name"
    done

    _test_ok "positive int 1" soak_valid_positive_int 1
    _test_ok "positive int 120" soak_valid_positive_int 120
    local bad_int
    for bad_int in 0 -1 1.5 abc ""; do
        _test_fail "reject positive int '${bad_int}'" soak_valid_positive_int "$bad_int"
    done

    _test_ok "positive number 0.5" soak_valid_positive_number 0.5
    _test_ok "positive number 50" soak_valid_positive_number 50
    local bad_num
    for bad_num in 0 -1 NaN inf abc ""; do
        _test_fail "reject positive number '${bad_num}'" soak_valid_positive_number "$bad_num"
    done
    _test_ok "non-negative number 0" soak_valid_nonneg_number 0
    _test_fail "reject negative warmup" soak_valid_nonneg_number -1

    _test_ok "valid CH URL http" soak_valid_ch_url "http://127.0.0.1:8123"
    _test_ok "valid CH URL https" soak_valid_ch_url "https://ch.example.test:8443/"
    local bad_url
    for bad_url in "http://user:pass@127.0.0.1:8123" "http://user@host:8123" \
        "ftp://127.0.0.1:8123" "http://127.0.0.1:8123/a b" ""; do
        _test_fail "reject CH URL '${bad_url}'" soak_valid_ch_url "$bad_url"
    done
    _test_fail "reject CH URL with newline" soak_valid_ch_url $'http://127.0.0.1:8123\nx'

    _test_ok "safe credential" soak_credential_safe "user:pass-123_!@#"
    _test_fail "reject newline credential" soak_credential_safe $'user:pass\nword'
    _test_fail "reject CR credential" soak_credential_safe $'user:pass\rword'

    if out="$(SOAK_DB_PREFIX=system SOAK_DURATION_SECONDS=1 SOAK_RATE=1 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"SOAK_DB_PREFIX must be exactly sentinel_p4_soak"* || "$out" == *"cleanup:"* ]]; then
        printf '[%s] self-test FAIL: malicious prefix CLI rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(SOAK_CH_URL='http://user:supersecret@127.0.0.1:8123' SOAK_DURATION_SECONDS=1 SOAK_RATE=1 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"SOAK_CH_URL must be an http(s) URL without userinfo"* || "$out" == *"supersecret"* ]]; then
        printf '[%s] self-test FAIL: userinfo URL rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(SOAK_DURATION_SECONDS=0.1 SOAK_RATE=50 SOAK_BATCH_INTERVAL_SECONDS=0.2 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"invalid event target configuration"* ]]; then
        printf '[%s] self-test FAIL: zero-event soak config rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(PERF_RATES=1 PERF_STEP_SECONDS=0.1 PERF_BATCH_INTERVAL_SECONDS=0.2 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/perf-smoke.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"invalid event target configuration"* ]]; then
        printf '[%s] self-test FAIL: zero-event perf config rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(SOAK_DRAIN_TIMEOUT_SECONDS=1.5 SOAK_DURATION_SECONDS=1 SOAK_RATE=1 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"SOAK_DRAIN_TIMEOUT_SECONDS must be a positive integer"* ]]; then
        printf '[%s] self-test FAIL: fractional drain timeout rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(SOAK_DRAIN_TIMEOUT_SECONDS=0 SOAK_DURATION_SECONDS=1 SOAK_RATE=1 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"SOAK_DRAIN_TIMEOUT_SECONDS must be a positive integer"* ]]; then
        printf '[%s] self-test FAIL: zero drain timeout rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if out="$(SOAK_WARMUP_SECONDS=-1 SOAK_DURATION_SECONDS=10 SOAK_RATE=1 SOAK_BIN=/nonexistent \
        bash "$REPO_ROOT/scripts/soak.sh" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    if [[ "$rc" -ne 2 || "$out" != *"SOAK_WARMUP_SECONDS must be a finite number >= 0"* ]]; then
        printf '[%s] self-test FAIL: negative warmup rejection rc=%s out=%s\n' "$LOG_PREFIX" "$rc" "$out" >&2
        failures=$((failures + 1))
    fi

    if ! python3 "$REPO_ROOT/scripts/lib/soak_load.py" --self-test; then
        printf '[%s] self-test FAIL: soak_load.py --self-test\n' "$LOG_PREFIX" >&2
        failures=$((failures + 1))
    fi

    if (( failures > 0 )); then
        printf '[%s] self-test: FAILED (%d)\n' "$LOG_PREFIX" "$failures" >&2
        return 1
    fi
    printf '[%s] self-test: OK\n' "$LOG_PREFIX"
    return 0
}

soak_main() {
    while (($#)); do
        case "$1" in
            --self-test)
                soak_self_test
                exit $?
                ;;
            -h|--help)
                soak_usage
                exit 0
                ;;
            *)
                printf '[%s] FAIL unknown argument: %s (this script is configured by environment variables; see --help)\n' "$LOG_PREFIX" "$1" >&2
                exit 2
                ;;
        esac
    done

    # Validate identity, URL and numeric/precondition inputs before creating a
    # temp dir, installing traps or contacting ClickHouse.
    soak_validate_db_prefix_or_exit
    soak_validate_ch_url_or_exit

    local duration="${SOAK_DURATION_SECONDS:-86400}"
    local rate="${SOAK_RATE:-50}"
    local mix="${SOAK_MIX:-alert:10,flow:40,dns:20,tls:12,http:12,stats:6}"
    local sample_interval="${SOAK_SAMPLE_INTERVAL_SECONDS:-30}"
    local ch_count_interval="${SOAK_CH_COUNT_INTERVAL_SECONDS:-60}"
    local drain_timeout="${SOAK_DRAIN_TIMEOUT_SECONDS:-120}"
    local slope_limit="${SOAK_MEM_SLOPE_LIMIT_MB_PER_HOUR:-32}"
    local growth_limit="${SOAK_MEM_GROWTH_LIMIT_MB:-16}"
    local total_growth_limit="$SOAK_MEM_TOTAL_GROWTH_LIMIT_MB"
    local send_timeout="$SOAK_SEND_TIMEOUT_SECONDS"
    local batch_interval="$SOAK_BATCH_INTERVAL_SECONDS"
    local warmup="${SOAK_WARMUP_SECONDS:-}"

    soak_require_positive_number SOAK_DURATION_SECONDS "$duration"
    soak_require_positive_number SOAK_RATE "$rate"
    soak_require_positive_number SOAK_SAMPLE_INTERVAL_SECONDS "$sample_interval"
    soak_require_positive_number SOAK_CH_COUNT_INTERVAL_SECONDS "$ch_count_interval"
    soak_require_positive_int SOAK_DRAIN_TIMEOUT_SECONDS "$drain_timeout"
    soak_require_positive_number SOAK_MEM_SLOPE_LIMIT_MB_PER_HOUR "$slope_limit"
    soak_require_positive_number SOAK_MEM_GROWTH_LIMIT_MB "$growth_limit"
    soak_require_positive_number SOAK_MEM_TOTAL_GROWTH_LIMIT_MB "$total_growth_limit"
    soak_require_positive_number SOAK_SEND_TIMEOUT_SECONDS "$send_timeout"
    soak_require_positive_number SOAK_BATCH_INTERVAL_SECONDS "$batch_interval"
    if ! soak_valid_event_target "$duration" "$rate" "$batch_interval"; then
        printf '[%s] FAIL invalid SOAK event target configuration (see above); refusing zero-event/zero-lower-bound run\n' "$LOG_PREFIX" >&2
        exit 2
    fi

    if [[ -z "$warmup" ]]; then
        warmup="$(python3 - "$duration" <<'PY'
import sys
duration = float(sys.argv[1])
print(int(min(max(duration * 0.1, 30.0), 300.0)))
PY
)"
    fi
    if ! soak_valid_nonneg_number "$warmup"; then
        printf '[%s] FAIL SOAK_WARMUP_SECONDS must be a finite number >= 0, got %q\n' "$LOG_PREFIX" "$warmup" >&2
        exit 2
    fi
    if ! [[ "$SOAK_FLUSH_INTERVAL_MS" =~ ^[1-9][0-9]*$ && "$SOAK_FLUSH_MAX_ROWS" =~ ^[1-9][0-9]*$ && "$SOAK_QUEUE_CAPACITY" =~ ^[1-9][0-9]*$ ]]; then
        printf '[%s] FAIL SOAK_FLUSH_INTERVAL_MS/SOAK_FLUSH_MAX_ROWS/SOAK_QUEUE_CAPACITY must be positive integers\n' "$LOG_PREFIX" >&2
        exit 2
    fi

    ABORT_REPORT_FN="soak_finalize_report"
    REPORT_WRITTEN=0
    CURRENT_STEP="0"
    soak_init soak

    local started_epoch
    started_epoch="$(python3 -c 'import time; print(time.time())')"

    python3 - "$META_FILE" "$duration" "$rate" "$mix" "$sample_interval" "$ch_count_interval" \
        "$drain_timeout" "$warmup" "$slope_limit" "$growth_limit" "$total_growth_limit" \
        "$send_timeout" "$batch_interval" "$SOAK_FLUSH_INTERVAL_MS" \
        "$SOAK_QUEUE_CAPACITY" "$started_epoch" <<'PY'
import json, sys
(meta_path, duration, rate, mix, sample_interval, ch_interval, drain_timeout, warmup,
 slope_limit, growth_limit, total_growth_limit, send_timeout, batch_interval,
 flush_interval, queue_capacity, epoch) = sys.argv[1:17]
with open(meta_path, encoding="utf-8") as handle:
    meta = json.load(handle)
meta.update({
    "duration_seconds": float(duration),
    "rate": float(rate),
    "mix": mix,
    "sample_interval_seconds": float(sample_interval),
    "ch_count_interval_seconds": float(ch_interval),
    "drain_timeout_seconds": int(drain_timeout),
    "warmup_seconds": float(warmup),
    "mem_slope_limit_mb_per_hour": float(slope_limit),
    "mem_growth_limit_mb": float(growth_limit),
    "mem_total_growth_limit_mb": float(total_growth_limit),
    "send_timeout_seconds": float(send_timeout),
    "batch_interval_seconds": float(batch_interval),
    "flush_interval_ms": int(flush_interval),
    "queue_capacity": int(queue_capacity),
    "started_at": float(epoch),
})
with open(meta_path, "w", encoding="utf-8") as handle:
    json.dump(meta, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
PY

    soak_log "starting synthetic EVE load: duration=${duration}s rate=${rate} ev/s mix=${mix} batch_interval=${batch_interval}s sample_interval=${sample_interval}s warmup=${warmup}s send_timeout=${send_timeout}s"

    LOADER_RESULT_FILE="$WORK_ROOT/loader-result.json"
    PROGRESS_FILE="$WORK_ROOT/progress.json"
    SAMPLES_FILE="$WORK_ROOT/samples.ndjson"
    : > "$SAMPLES_FILE"

    python3 "$REPO_ROOT/scripts/lib/soak_load.py" \
        --socket "$EVE_SOCK" \
        --fixtures-dir "$REPO_ROOT/fixtures/eve" \
        --duration "$duration" \
        --rate "$rate" \
        --mix "$mix" \
        --batch-interval "$batch_interval" \
        --progress-file "$PROGRESS_FILE" \
        --result-file "$LOADER_RESULT_FILE" \
        --connect-timeout 30 \
        --send-timeout "$send_timeout" \
        >"$WORK_ROOT/loader.log" 2>&1 &
    LOADER_PID=$!

    local harness_error=""
    local last_count_epoch=0
    local now_epoch
    while soak_pid_alive "$LOADER_PID"; do
        if ! soak_pid_alive "$SENTINEL_PID"; then
            harness_error="sentinel process exited during the run"
            break
        fi
        now_epoch="$(python3 -c 'import time; print(time.time())')"
        local counts_arg=""
        if python3 - "$now_epoch" "$last_count_epoch" "$ch_count_interval" <<'PY'
import sys
sys.exit(0 if float(sys.argv[1]) - float(sys.argv[2]) >= float(sys.argv[3]) else 1)
PY
        then
            if soak_ch_counts_file "$WORK_ROOT/periodic-counts.tsv"; then
                counts_arg="$WORK_ROOT/periodic-counts.tsv"
                last_count_epoch="$now_epoch"
            fi
        fi
        soak_sample_once periodic "$SAMPLES_FILE" "" "$counts_arg" "$started_epoch"
        if ! soak_pid_alive "$LOADER_PID"; then
            break
        fi
        sleep "$sample_interval"
    done

    local loader_rc=0
    if soak_pid_alive "$LOADER_PID"; then
        soak_stop_pid "$LOADER_PID" 5
        loader_rc=1
        MAIN_LOADER_STOP_MODE="$SOAK_STOP_RESULT"
        harness_error="${harness_error:-loader still running after loop}"
    else
        wait "$LOADER_PID" 2>/dev/null || loader_rc=$?
    fi
    LOADER_PID=""
    local loader_log_line
    loader_log_line="$(tail -n 1 "$WORK_ROOT/loader.log" 2>/dev/null || true)"
    soak_log "sender finished rc=${loader_rc}: ${loader_log_line}"
    if (( loader_rc != 0 )) && [[ -z "$harness_error" ]]; then
        harness_error="synthetic loader exited ${loader_rc}: ${loader_log_line}"
    fi
    local sent_total=0 sent_alert=0 sent_flow=0 sent_dns=0 sent_tls=0 sent_http=0 sent_stats=0
    if [[ -f "$LOADER_RESULT_FILE" ]]; then
        read -r sent_total sent_alert sent_flow sent_dns sent_tls sent_http sent_stats < <(soak_loader_counts "$LOADER_RESULT_FILE") || true
    fi
    soak_log "sent total=${sent_total} alert=${sent_alert} flow=${sent_flow} dns=${sent_dns} tls=${sent_tls} http=${sent_http} stats=${sent_stats}"

    # Wait for queue/spool/ClickHouse drain.
    local drain_ok=0 drain_started drain_seconds=""
    drain_started="$(python3 -c 'import time; print(time.time())')"
    if [[ -z "$harness_error" && -f "$LOADER_RESULT_FILE" ]]; then
        local drain_deadline=$((SECONDS + drain_timeout))
        while (( SECONDS < drain_deadline )); do
            local drain_sensor="$WORK_ROOT/drain-sensor.json"
            local smeta scode
            smeta="$(soak_api_meta /api/v1/sensor "$drain_sensor")"
            read -r scode _ <<< "$smeta"
            if [[ "$scode" == "200" ]] && soak_sensor_at_target "$drain_sensor" "$sent_total"; then
                if soak_ch_counts_file "$WORK_ROOT/.final-counts.tsv.tmp" 2>/dev/null && \
                    soak_verify_counts "$WORK_ROOT/.final-counts.tsv.tmp" "$LOADER_RESULT_FILE" >"$WORK_ROOT/drain-check.txt" 2>&1; then
                    mv -f "$WORK_ROOT/.final-counts.tsv.tmp" "$WORK_ROOT/.final-counts.tsv"
                    drain_ok=1
                    break
                fi
            fi
            sleep 1
        done
    fi
    drain_seconds="$(python3 -c 'import sys,time; print(round(time.time()-float(sys.argv[1]),3))' "$drain_started")"
    if (( drain_ok == 0 )) && [[ -z "$harness_error" ]]; then
        harness_error="drain timeout after ${drain_timeout}s (queue/spool/ClickHouse counts did not converge): $(cat "$WORK_ROOT/drain-check.txt" 2>/dev/null || true)"
    fi
    soak_log "drain: ok=${drain_ok} seconds=${drain_seconds}"

    if [[ ! -f "$WORK_ROOT/.final-counts.tsv" ]]; then
        soak_ch_counts_file "$WORK_ROOT/.final-counts.tsv" 2>/dev/null || : > "$WORK_ROOT/.final-counts.tsv"
    fi

    # Final API sample before stopping serve.
    soak_sample_once final "$SAMPLES_FILE" "" "$WORK_ROOT/.final-counts.tsv" "$started_epoch"

    # Stop serve gracefully and check local state.
    local stop_mode="none"
    if [[ -n "${SENTINEL_PID:-}" ]]; then
        soak_stop_pid "$SENTINEL_PID" 20
        stop_mode="$SOAK_STOP_RESULT"
        SENTINEL_PID=""
        if [[ "$stop_mode" != "none" ]]; then
            MAIN_SENTINEL_STOP_MODE="$stop_mode"
        fi
    fi
    soak_log "sentinel stopped: ${stop_mode}"

    local sqlite_integrity="missing"
    if [[ -f "$WORK_ROOT/data/sentinel.db" ]]; then
        sqlite_integrity="$(soak_sqlite_integrity "$WORK_ROOT/data/sentinel.db")"
    fi
    soak_log "SQLite integrity_check: ${sqlite_integrity}"

    soak_spool_dir_json "$SPOOL_DIR" "$WORK_ROOT/spool-after.json"
    soak_write_post "$WORK_ROOT/post.json" "$loader_rc" "$stop_mode" "$sqlite_integrity" \
        "$drain_ok" "$drain_seconds" "$WORK_ROOT/spool-after.json" "$harness_error" || true

    local result_rc=0
    soak_finalize_report "" || result_rc=$?
    REPORT_WRITTEN=1
    soak_log "report: ${SOAK_REPORT_DIR}/soak-report.json ; summary: ${SOAK_REPORT_DIR}/soak-summary.txt"
    exit "$result_rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    soak_main "$@"
fi
