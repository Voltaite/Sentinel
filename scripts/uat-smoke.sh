#!/usr/bin/env bash
# Sentinel UAT automated smoke test (docs/UAT.md steps a-k).
#
# Runs the automatable part of the v1.0.0 UAT against a release tarball:
#   a. verify the release package (scripts/verify-package.sh)
#   b. staging-install it with the packaged install.sh (--destdir)
#   c. config check + doctor with a temporary configuration
#   d. migrate + schema status against a throwaway ClickHouse database
#   e. start `sentinel serve` (127.0.0.1, temporary sqlite/config/log dirs,
#      auth on, random admin/analyst/viewer passwords via CLI `user add`)
#   f. inject synthetic EVE fixtures through the EVE unix socket and verify
#      the ClickHouse row counts
#   g. API: login/CSRF/RBAC, alert list/detail/related/timeline, triage write,
#      dashboard, assets, rule status (four sources), settings apply/rollback
#   h. PCAP: alert-triggered extraction from a synthetic ring PCAP, download
#      + sha256/mode/audit, retention cleanup after a tiny budget + restart;
#      the same restart re-checks triage persistence and asset-enriched alerts
#   i. syslog: local TCP RFC 6587 receiver, live alert frame + test message
#   j. backup/restore: scripts/backup-drill.sh with the packaged binary
#   k. cleanup (stop processes, drop and verify the temporary database, remove
#      the work directory) and write a summary
#
# Usage:
#   SENTINEL_UAT_CLICKHOUSE_PASSWORD='...' bash scripts/uat-smoke.sh
#   SENTINEL_UAT_TARBALL=target/dist/sentinel-1.0.0-linux-x86_64.tar.gz \
#     bash scripts/uat-smoke.sh
#
# Environment (all optional unless noted):
#   SENTINEL_UAT_TARBALL              release tarball
#                                     (default target/dist/sentinel-1.0.0-linux-x86_64.tar.gz)
#   SENTINEL_UAT_BIN                  fallback binary when no tarball exists;
#                                     the run is marked as fallback (step a/b SKIP)
#   SENTINEL_UAT_EVIDENCE_DIR         evidence output directory; must be a new,
#                                     non-symlink path (reuse is refused)
#                                     (default target/uat/evidence/<UTC timestamp>-<hex>)
#   SENTINEL_UAT_TMP_BASE             temporary work root (default /tmp/opencode);
#                                     must be empty/nonexistent and not / or repo root
#   SENTINEL_UAT_EXPECT_VERSION       required binary/package version (default 1.0.0)
#   SENTINEL_UAT_ALLOW_SKIPS=1        treat SKIP-only runs as exit 0 (default exit 3)
#   SENTINEL_UAT_CLICKHOUSE_URL       default SOAK_CH_URL / SENTINEL_TEST_CLICKHOUSE_URL
#                                     / http://127.0.0.1:8123
#   SENTINEL_UAT_CLICKHOUSE_USER      default SOAK_CH_USER / SENTINEL_TEST_CLICKHOUSE_USER / default
#   SENTINEL_UAT_CLICKHOUSE_PASSWORD  default SOAK_CH_PASSWORD / SENTINEL_TEST_CLICKHOUSE_PASSWORD
#                                     (read once from the environment, never printed or passed in argv;
#                                      the temporary password files and config are 0600)
#   SENTINEL_UAT_BACKUP_DRILL=0       skip step j (also SKIP when docker or the
#                                     local clickhouse-server:26.8 image is absent)
#
# Safety: the ClickHouse database name is always sentinel_uat_<hex>; the main
# sentinel database and system services are never touched. The database,
# processes and temporary directory are cleaned up on exit (success, failure or
# signal) and the drop is verified before the script exits. Exit status:
#   0  all 11 steps (a-k) PASS, no interruption, cleanup verification passed
#   1  any FAIL, incomplete/interrupted run, or cleanup verification failed
#   2  usage/precondition error before a run starts
#   3  one or more steps SKIP (not counted as passed; set
#      SENTINEL_UAT_ALLOW_SKIPS=1 to accept SKIP-only runs as exit 0)
#
# This script is a repository/acceptance tool; it is not shipped in the release
# package and is not part of scripts/ci.sh (run it explicitly for UAT).
set -euo pipefail
umask 077

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

tool="$repo_root/scripts/lib/uat_tool.py"
fault_eve="$repo_root/scripts/lib/fault_eve.py"
backup_drill="$repo_root/scripts/backup-drill.sh"
verify_pkg="$repo_root/scripts/verify-package.sh"

# --- argument / environment validation (before creating anything) ---------

case "${1:-}" in
    "") ;;
    -h|--help)
        usage
        exit 0
        ;;
    *)
        printf '[uat] FAIL unknown argument: %s (this script is configured by environment variables; see --help)\n' "$1" >&2
        exit 2
        ;;
esac
if (($# > 1)); then
    printf '[uat] FAIL unexpected arguments (usage: %s [--help])\n' "$0" >&2
    exit 2
fi

# Capture the ClickHouse secret into a non-exported variable and remove the
# exported names before any child process runs.
unset -v UAT_CH_SECRET 2>/dev/null || true
UAT_CH_SECRET="${SENTINEL_UAT_CLICKHOUSE_PASSWORD:-${SOAK_CH_PASSWORD:-${SENTINEL_TEST_CLICKHOUSE_PASSWORD:-}}}"
export -n UAT_CH_SECRET 2>/dev/null || true
unset SENTINEL_UAT_CLICKHOUSE_PASSWORD SOAK_CH_PASSWORD SENTINEL_TEST_CLICKHOUSE_PASSWORD 2>/dev/null || true

ch_url="${SENTINEL_UAT_CLICKHOUSE_URL:-${SOAK_CH_URL:-${SENTINEL_TEST_CLICKHOUSE_URL:-http://127.0.0.1:8123}}}"
ch_user="${SENTINEL_UAT_CLICKHOUSE_USER:-${SOAK_CH_USER:-${SENTINEL_TEST_CLICKHOUSE_USER:-default}}}"
unset SOAK_CH_URL SOAK_CH_USER SENTINEL_TEST_CLICKHOUSE_URL SENTINEL_TEST_CLICKHOUSE_USER 2>/dev/null || true
unset SENTINEL_UAT_CLICKHOUSE_URL SENTINEL_UAT_CLICKHOUSE_USER 2>/dev/null || true

log() { printf '[uat] %s\n' "$*" >&2; }
die_usage() { printf '[uat] FAIL %s\n' "$*" >&2; exit 2; }

# Reject URLs with userinfo, whitespace or control characters so credentials
# cannot leak through argv/config/log output or be confused with the user vars.
if [[ ! "$ch_url" =~ ^https?:// ]] \
    || [[ "$ch_url" =~ [[:space:][:cntrl:]] ]] \
    || [[ "$ch_url" == *\?* || "$ch_url" == *"#"* ]] \
    || [[ "$ch_url" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@ ]]; then
    die_usage "SENTINEL_UAT_CLICKHOUSE_URL must be an http(s) URL without userinfo/credentials, query/fragment or whitespace"
fi
if [[ "$ch_user" == *$'\n'* || "$ch_user" == *$'\r'* || "$UAT_CH_SECRET" == *$'\n'* || "$UAT_CH_SECRET" == *$'\r'* ]]; then
    die_usage "ClickHouse user/password must not contain newline or CR"
fi

for cmd in python3 curl sha256sum tar awk mktemp install; do
    command -v "$cmd" >/dev/null 2>&1 || die_usage "required command not found: $cmd"
done
for file in "$tool" "$fault_eve" "$backup_drill" "$verify_pkg"; do
    [[ -f "$file" ]] || die_usage "required repository file missing: $file"
done

# --- resolve paths and guard environment directories (before creating) ----

random_hex() {
    python3 -c 'import secrets, sys; print(secrets.token_hex(int(sys.argv[1])))' "$1"
}
free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}
pid_alive() {
    local pid="$1"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    local stat
    stat="$(cat "/proc/${pid}/stat" 2>/dev/null)" || return 1
    local rest="${stat##*) }"
    local state="${rest%% *}"
    [[ "$state" != "Z" && "$state" != "X" ]]
}
check_no_symlink_components() {
    local path="$1" cur="" part
    local -a parts
    IFS='/' read -r -a parts <<< "${path#/}"
    for part in "${parts[@]}"; do
        [[ -n "$part" ]] || continue
        cur="${cur}/${part}"
        [[ -L "$cur" ]] && return 1
        [[ -e "$cur" ]] || break
    done
    return 0
}

tarball="${SENTINEL_UAT_TARBALL:-target/dist/sentinel-1.0.0-linux-x86_64.tar.gz}"
case "$tarball" in
    /*) ;;
    *) tarball="${repo_root}/${tarball}" ;;
esac
fallback_bin="${SENTINEL_UAT_BIN:-}"
if [[ -n "$fallback_bin" && ! "$fallback_bin" = /* ]]; then
    fallback_bin="${repo_root}/${fallback_bin}"
fi
expect_version="${SENTINEL_UAT_EXPECT_VERSION:-1.0.0}"
[[ "$expect_version" =~ ^[A-Za-z0-9._+-]+$ ]] \
    || die_usage "SENTINEL_UAT_EXPECT_VERSION contains unsupported characters: $expect_version"

# Evidence directory: must be a new, non-symlink directory; reuse is refused.
if [[ -n "${SENTINEL_UAT_EVIDENCE_DIR:-}" ]]; then
    evid_input="${SENTINEL_UAT_EVIDENCE_DIR}"
    case "$evid_input" in
        /*) ;;
        *) evid_input="${repo_root}/${evid_input}" ;;
    esac
else
    evid_input="${repo_root}/target/uat/evidence/$(date -u +%Y%m%dT%H%M%SZ)-$(random_hex 2)"
fi
check_no_symlink_components "$evid_input" \
    || die_usage "SENTINEL_UAT_EVIDENCE_DIR path contains a symlink component: $evid_input"
evid="$(realpath -m -- "$evid_input")" || die_usage "cannot resolve SENTINEL_UAT_EVIDENCE_DIR: $evid_input"
if [[ "$evid" == "/" || "$evid" == "$repo_root" ]]; then
    die_usage "SENTINEL_UAT_EVIDENCE_DIR must not be / or the repository root: $evid"
fi
if [[ -e "$evid" || -L "$evid" ]]; then
    die_usage "SENTINEL_UAT_EVIDENCE_DIR must not already exist (reuse/overwrite refused): $evid"
fi

# Temporary base: reject /, repo root, symlink, file, or non-empty directory;
# only a directory created by this run is chmod'ed.
tmp_base_input="${SENTINEL_UAT_TMP_BASE:-/tmp/opencode}"
case "$tmp_base_input" in
    /*) ;;
    *) tmp_base_input="${repo_root}/${tmp_base_input}" ;;
esac
check_no_symlink_components "$tmp_base_input" \
    || die_usage "SENTINEL_UAT_TMP_BASE path contains a symlink component: $tmp_base_input"
tmp_base="$(realpath -m -- "$tmp_base_input")" || die_usage "cannot resolve SENTINEL_UAT_TMP_BASE: $tmp_base_input"
if [[ "$tmp_base" == "/" || "$tmp_base" == "$repo_root" ]]; then
    die_usage "SENTINEL_UAT_TMP_BASE must not be / or the repository root: $tmp_base"
fi
if [[ -e "$tmp_base" && ! -d "$tmp_base" ]]; then
    die_usage "SENTINEL_UAT_TMP_BASE is not a directory: $tmp_base"
fi
if [[ -d "$tmp_base" ]]; then
    entries="$(find "$tmp_base" -mindepth 1 -maxdepth 1 -print -quit)" \
        || die_usage "cannot inspect SENTINEL_UAT_TMP_BASE: $tmp_base"
    [[ -z "$entries" ]] \
        || die_usage "SENTINEL_UAT_TMP_BASE must be empty or nonexistent (found $entries): $tmp_base"
fi
sensor_id="uat-$(random_hex 4)"
ch_db="sentinel_uat_$(random_hex 5)"
if [[ ! "$ch_db" =~ ^sentinel_uat_[0-9a-f]+$ ]]; then
    die_usage "generated database name $ch_db is not an allowed sentinel_uat_<hex> identifier"
fi
api_port="$(free_port)"
syslog_port="$(free_port)"
while [[ "$syslog_port" == "$api_port" ]]; do
    syslog_port="$(free_port)"
done

tmp_base_created=0
if [[ ! -e "$tmp_base" ]]; then
    mkdir -p -- "$tmp_base" || die_usage "cannot create SENTINEL_UAT_TMP_BASE: $tmp_base"
    chmod 0700 "$tmp_base"
    tmp_base_created=1
fi
# Minimal trap before mktemp: if work creation/chmod or any step before the
# full cleanup trap fails, remove the empty work directory (and a TMP_BASE this
# run created) with no credentials or processes in existence yet.
work=""
early_cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n "${work:-}" && -d "$work" ]]; then
        rm -rf -- "$work" 2>/dev/null || true
    fi
    if (( ${tmp_base_created:-0} == 1 )) && [[ -n "${tmp_base:-}" && -d "$tmp_base" ]]; then
        rmdir -- "$tmp_base" 2>/dev/null || true
    fi
    exit "$rc"
}
if ! work="$(mktemp -d "${tmp_base}/sentinel-uat.XXXXXX")"; then
    if (( tmp_base_created == 1 )); then rmdir -- "$tmp_base" 2>/dev/null || true; fi
    die_usage "cannot create a temporary work directory under $tmp_base"
fi
trap 'early_cleanup' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0700 "$work"

cfg="$work/sentinel.toml"
ch_curl_cfg="$work/ch-curl.cfg"
eve_sock="$work/run/eve.sock"
cleanup_ok_marker="$evid/.cleanup-ok"
results_file="$evid/.steps.tsv"
incomplete_marker="$evid/.run-incomplete"
evid_ready=0

# --- cleanup, identity checks and summary (trap installed before creds) -----

ch_sql() {
    curl -sS -f -m "${UAT_CH_TIMEOUT:-60}" -K "$ch_curl_cfg" "$ch_url/" --data-binary "$1"
}

pid_cmdline() {
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null || true
}

pid_matches() {
    local pid="$1"; shift
    local cmd
    cmd="$(pid_cmdline "$pid")"
    [[ -n "$cmd" ]] || return 1
    local needle
    for needle in "$@"; do
        [[ "$cmd" == *"$needle"* ]] || return 1
    done
    return 0
}

stop_pid() {
    local pid="$1" timeout="$2" label="$3"; shift 3
    if ! pid_alive "$pid"; then
        return 0
    fi
    if ! pid_matches "$pid" "$@"; then
        echo "refusing to signal pid $pid ($label): cmdline identity mismatch: $(pid_cmdline "$pid" | cut -c1-160)" >&2
        return 1
    fi
    if ! kill -TERM "$pid" 2>/dev/null; then
        if pid_alive "$pid"; then
            echo "cannot send TERM to pid $pid ($label)" >&2
            return 1
        fi
        return 0
    fi
    local deadline=$((SECONDS + timeout))
    while (( SECONDS < deadline )) && pid_alive "$pid"; do
        sleep 0.1
    done
    if pid_alive "$pid"; then
        if ! kill -KILL "$pid" 2>/dev/null; then
            if pid_alive "$pid"; then
                echo "cannot send KILL to pid $pid ($label)" >&2
                return 1
            fi
            return 0
        fi
        local deadline2=$((SECONDS + 5))
        while (( SECONDS < deadline2 )) && pid_alive "$pid"; do
            sleep 0.1
        done
    fi
    if pid_alive "$pid"; then
        echo "pid $pid ($label) is still alive after TERM/KILL" >&2
        return 1
    fi
    echo "stopped $label pid=$pid"
    return 0
}

stop_recorded_processes() {
    local failures=0 name pidfile pid
    for name in serve syslog; do
        pidfile="$work/state/${name}.pid"
        [[ -f "$pidfile" ]] || continue
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
            echo "invalid pid file for $name: $pidfile" >&2
            failures=1
            rm -f "$pidfile"
            continue
        fi
        if pid_alive "$pid"; then
            if [[ "$name" == "serve" ]]; then
                stop_pid "$pid" 20 "serve" "serve" "$cfg" || failures=1
            else
                stop_pid "$pid" 20 "syslog" "$tool" "syslog-collect" || failures=1
            fi
        fi
        rm -f "$pidfile"
    done
    (( failures == 0 ))
}

cleanup_resources() {
    local cleanup_failed=0 db_dropped=0 db_verified=0 work_removed=0
    local db_state="not_created" db_error="" proc_failed=0
    local drill_temps_checked="" drill_temp_error="" drill_temp_leftovers="" drill_dirs=""
    local drill_started=0
    local container_check="not_attempted" container_error="" drill_containers_leftovers=""

    if ! stop_recorded_processes; then
        cleanup_failed=1
        proc_failed=1
    fi

    if [[ -f "$work/state/ch-db-touched" ]]; then
        db_state="touched"
        if [[ "$ch_db" =~ ^sentinel_uat_[0-9a-f]+$ ]]; then
            local attempt count
            for attempt in 1 2 3 4 5 6; do
                if ch_sql "DROP DATABASE IF EXISTS \`${ch_db}\`" >/dev/null 2>"$work/drop.err"; then
                    db_dropped=1
                else
                    db_error="$(tail -c 300 "$work/drop.err" 2>/dev/null || true)"
                fi
                count="$(ch_sql "SELECT count() FROM system.databases WHERE name = '${ch_db}'" 2>/dev/null | tr -d '[:space:]' || true)"
                if [[ "$count" == "0" ]]; then
                    db_verified=1
                    break
                fi
                sleep 0.5
            done
            if (( db_verified == 0 )); then
                cleanup_failed=1
                [[ -n "$db_error" ]] || db_error="database still listed in system.databases after DROP attempts"
            fi
        else
            cleanup_failed=1
            db_error="refusing to DROP invalid database name: $ch_db"
        fi
    else
        db_dropped=1
        db_verified=1
    fi

    # Temporary backup-drill directories (this run's TMP_BASE and the default).
    local base checked found
    local -a drill_bases=("$tmp_base")
    if [[ "$tmp_base" != "/tmp/opencode" ]]; then
        drill_bases+=("/tmp/opencode")
    fi
    for base in "${drill_bases[@]}"; do
        drill_temps_checked="${drill_temps_checked}${drill_temps_checked:+, }${base}"
        [[ -d "$base" ]] || continue
        if ! found="$(find "$base" -mindepth 1 -maxdepth 1 -name 'sentinel-p4-drill.*' -print 2>&1)"; then
            cleanup_failed=1
            drill_temp_error="${drill_temp_error}${drill_temp_error:+; }${base}: ${found}"
            continue
        fi
        while IFS= read -r checked; do
            [[ -z "$checked" ]] && continue
            drill_dirs="${drill_dirs}${drill_dirs:+, }${checked}"
            drill_temp_leftovers="${drill_temp_leftovers}${drill_temp_leftovers:+, }${checked}"
        done <<< "$found"
    done
    if [[ -n "$drill_temp_leftovers" ]]; then
        cleanup_failed=1
    fi

    # Temporary backup-drill containers named sentinel-p4-drill-*: only check
    # when step j actually attempted the drill; docker CLI/daemon unavailable
    # is recorded as docker_unavailable and never fails cleanup.
    if [[ -f "$work/state/drill-started" ]]; then
        drill_started=1
    fi
    if (( drill_started == 1 )); then
        if command -v docker >/dev/null 2>&1; then
            local names
            if names="$(docker ps -a --format '{{.Names}}' 2>"$work/docker-ps.err")"; then
                container_check="checked"
                while IFS= read -r checked; do
                    [[ -z "$checked" ]] && continue
                    case "$checked" in
                        sentinel-p4-drill-*)
                            drill_containers_leftovers="${drill_containers_leftovers}${drill_containers_leftovers:+, }${checked}"
                            ;;
                    esac
                done <<< "$names"
                if [[ -n "$drill_containers_leftovers" ]]; then
                    cleanup_failed=1
                fi
            else
                container_check="docker_unavailable"
                container_error="$(tail -c 240 "$work/docker-ps.err" 2>/dev/null || true)"
            fi
        else
            container_check="docker_unavailable"
        fi
    fi

    if [[ -d "$work" ]]; then
        if ! rm -rf -- "$work"; then
            cleanup_failed=1
        fi
    fi
    if [[ ! -e "$work" ]]; then
        work_removed=1
    else
        cleanup_failed=1
    fi

    if (( evid_ready == 1 )); then
        if ! python3 - "$evid/cleanup.json" "$db_state" "$ch_db" "$db_dropped" "$db_verified" \
            "$work_removed" "$cleanup_failed" "$db_error" "$proc_failed" \
            "$drill_temps_checked" "$drill_temp_error" "$drill_dirs" \
            "$container_check" "$drill_containers_leftovers" "$container_error" \
            "$drill_started" <<'PY'
import datetime, json, sys
(
    out, db_state, db, dropped, verified, work_removed, failed, error,
    proc_failed, temps_checked, temp_error, temp_leftovers, container_check,
    container_leftovers, container_error, drill_started,
) = sys.argv[1:17]

def split_list(value):
    return [item for item in value.split(", ") if item]

payload = {
    "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "database": db,
    "db_state": db_state,
    "db_dropped": dropped == "1",
    "db_drop_verified": verified == "1",
    "work_removed": work_removed == "1",
    "processes_ok": proc_failed == "0",
    "drill_started": drill_started == "1",
    "drill_temp_dirs_checked": split_list(temps_checked),
    "drill_temp_dirs_leftovers": split_list(temp_leftovers),
    "drill_temp_dirs_error": temp_error or None,
    "drill_containers_checked": container_check,
    "drill_containers_leftovers": split_list(container_leftovers),
    "drill_containers_error": container_error or None,
    "cleanup_failed": failed == "1",
    "error": error or temp_error or container_error or None,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
        then
            echo "cannot write cleanup.json" >&2
            return 1
        fi
    fi
    if (( cleanup_failed == 0 )); then
        if (( evid_ready == 1 )); then
            printf 'ok\n' > "$cleanup_ok_marker"
        fi
        return 0
    fi
    return 1
}

write_summary() {
    python3 - "$evid" <<'PY'
import datetime, json, os, sys
evid = sys.argv[1]
expected_ids = list("abcdefghijk")

def read_json(name):
    path = os.path.join(evid, name)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return None

steps = []
steps_path = os.path.join(evid, ".steps.tsv")
if os.path.isfile(steps_path):
    with open(steps_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            while len(parts) < 6:
                parts.append("")
            steps.append({
                "id": parts[0],
                "name": parts[1],
                "status": parts[2],
                "reason": parts[3],
                "seconds": parts[4],
                "log": parts[5],
            })
ids = [s["id"] for s in steps]
missing = [step_id for step_id in expected_ids if step_id not in ids]
extra = [step_id for step_id in ids if step_id not in expected_ids]
duplicates = sorted({step_id for step_id in ids if ids.count(step_id) > 1})
invalid_statuses = [s["id"] for s in steps if s["status"] not in ("PASS", "FAIL", "SKIP")]
interrupted = os.path.exists(os.path.join(evid, ".run-incomplete"))
cleanup = read_json("cleanup.json")
if cleanup is None:
    cleanup = {}
cleanup_failed = bool(cleanup.get("cleanup_failed")) or cleanup == {}
incomplete = bool(interrupted or missing or extra or duplicates or invalid_statuses or cleanup == {})
passes = sum(1 for s in steps if s["status"] == "PASS")
fails = sum(1 for s in steps if s["status"] == "FAIL")
skips = sum(1 for s in steps if s["status"] == "SKIP")
if incomplete:
    overall = "INCOMPLETE"
elif fails > 0 or cleanup_failed:
    overall = "FAIL"
elif skips > 0:
    overall = "PASS_WITH_SKIPS"
else:
    overall = "PASS"
meta = read_json("package-metadata.json") or {}
env = read_json("environment.json") or {}
summary = {
    "schema": "sentinel-uat-summary/v1",
    "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "overall": overall,
    "incomplete": incomplete,
    "interrupted": interrupted,
    "missing_steps": missing,
    "extra_steps": extra,
    "duplicate_steps": duplicates,
    "invalid_statuses": invalid_statuses,
    "counts": {"pass": passes, "fail": fails, "skip": skips},
    "steps": steps,
    "package": meta,
    "environment": env,
    "cleanup": cleanup,
    "evidence_dir": evid,
}
with open(os.path.join(evid, "summary.json"), "w", encoding="utf-8") as handle:
    json.dump(summary, handle, indent=2, sort_keys=True)
    handle.write("\n")

lines = []
lines.append("Sentinel UAT smoke summary")
lines.append(f"recorded_at: {summary['recorded_at']}")
lines.append(f"overall: {overall} (pass={passes} fail={fails} skip={skips})")
if incomplete:
    lines.append(
        f"incomplete: interrupted={interrupted} missing={missing} extra={extra} "
        f"duplicates={duplicates} invalid_statuses={invalid_statuses} cleanup_present={cleanup != {}}"
    )
mode = meta.get("mode", "unknown")
lines.append(f"package_mode: {mode}")
if meta.get("tarball"):
    lines.append(f"tarball: {meta.get('tarball')}")
    lines.append(f"tarball_sha256: {meta.get('tarball_sha256')}")
if meta.get("binary_path"):
    lines.append(f"binary: {meta.get('binary_path')}")
lines.append(f"binary_sha256: {meta.get('binary_sha256')}")
lines.append(f"version: {meta.get('version_string')}")
if meta.get("expected_version"):
    lines.append(f"expected_version: {meta.get('expected_version')} (match={meta.get('version_matches')})")
lines.append("")
lines.append("steps:")
for step in steps:
    extra_text = ""
    if step["status"] != "PASS" and step["reason"]:
        extra_text = f" | reason: {step['reason']}"
    lines.append(
        f"  {step['id']}  {step['status']:<4}  {step['seconds']:>3}s  {step['name']}  [{step['log']}]{extra_text}"
    )
lines.append("")
lines.append(
    "cleanup: "
    f"db_dropped={cleanup.get('db_dropped')} "
    f"db_drop_verified={cleanup.get('db_drop_verified')} "
    f"work_removed={cleanup.get('work_removed')} "
    f"processes_ok={cleanup.get('processes_ok')} "
    f"drill_temp_leftovers={cleanup.get('drill_temp_dirs_leftovers')} "
    f"drill_container_leftovers={cleanup.get('drill_containers_leftovers')} "
    f"cleanup_failed={cleanup.get('cleanup_failed')}"
)
lines.append(f"evidence_dir: {evid}")
lines.append(f"summary_json: {os.path.join(evid, 'summary.json')}")
text = "\n".join(lines) + "\n"
with open(os.path.join(evid, "summary.txt"), "w", encoding="utf-8") as handle:
    handle.write(text)
sys.stdout.write(text)
PY
}

on_exit() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ ! -f "$cleanup_ok_marker" ]]; then
        if ! ( cleanup_resources ); then
            rc=1
        fi
    fi
    if (( evid_ready == 1 )) && [[ ! -f "$evid/summary.json" ]]; then
        if ! write_summary >/dev/null 2>&1; then
            rc=1
        fi
    fi
    if [[ -f "$incomplete_marker" ]]; then
        (( rc == 0 )) && rc=1
    fi
    if [[ ! -f "$cleanup_ok_marker" ]]; then
        (( rc == 0 )) && rc=1
    fi
    exit "$rc"
}

# Replace the minimal early trap with the full cleanup handler before creating
# the evidence directory or writing any credential file.
trap 'on_exit' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- evidence directory, temporary work tree, credentials and config --------

mkdir -p -- "$(dirname -- "$evid")" || die_usage "cannot create evidence parent directory for $evid"
mkdir -- "$evid" || die_usage "cannot create evidence directory (must be new): $evid"
[[ -d "$evid" && ! -L "$evid" ]] || die_usage "evidence directory is not a directory or is a symlink: $evid"
chmod 0700 "$evid"
evid_ready=1
: > "$incomplete_marker"

mkdir -p "$work/state" "$work/passwords" "$work/data/spool" "$work/log" "$work/run" \
    "$work/pcap/ring" "$work/pcap/flows" "$work/rules/sources" \
    "$work/rules/staging" "$work/rules/overrides" "$work/geoip"
chmod 0700 "$work/passwords" "$work/data" "$work/data/spool" "$work/log" \
    "$work/run" "$work/pcap" "$work/pcap/ring" "$work/pcap/flows" "$work/rules" \
    "$work/geoip"
for override in disable.conf enable.conf modify.conf; do
    if [[ -f "$repo_root/deploy/rules/overrides/$override" ]]; then
        cp "$repo_root/deploy/rules/overrides/$override" "$work/rules/overrides/$override"
        chmod 0600 "$work/rules/overrides/$override"
    fi
done

# ClickHouse curl credentials file (0600, shell builtins only; secret never in argv).
_ch_value="${ch_user}:${UAT_CH_SECRET}"
_ch_value="${_ch_value//\\/\\\\}"
_ch_value="${_ch_value//\"/\\\"}"
printf 'user = "%s"\n' "$_ch_value" > "$ch_curl_cfg"
chmod 0600 "$ch_curl_cfg"
unset _ch_value

write_config() {
    local py
    py="$(cat <<'PY'
import json, os, sys

(cfg, url, user, database, work, port, sensor_id, syslog_port) = sys.argv[1:9]
password = sys.stdin.buffer.read().decode("utf-8")

def q(value):
    return json.dumps(str(value))

suricata = "/usr/bin/suricata"
if not os.path.exists(suricata):
    suricata = "suricata"

text = f"""[sensor]
id = {q(sensor_id)}
interface = "lo"
home_net = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]

[capture]
mode = "af-packet"
threads = 1
promisc = false
ring_dir = {q(work + "/pcap/ring")}

[ingest]
queue_capacity = 8192
eve_max_line_bytes = 1048576

[syslog]
enabled = true
host = "127.0.0.1"
port = {int(syslog_port)}
protocol = "tcp"
facility = "local0"
timeout_ms = 2000
send_test_on_start = false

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
flush_interval_ms = 500
flush_max_rows = 1000
operation_timeout_ms = 10000
spool_max_bytes = 2147483648
spool_max_files = 20000

[pcap]
enabled = true
flows_dir = {q(work + "/pcap/flows")}
retention_days = 90
max_bytes = 1073741824
disk_high_watermark = 0.80
per_flow_max_bytes = 52428800
extract_before_sec = 60
extract_after_sec = 60
full_capture_ring = false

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

[doctor]
min_free_bytes = 536870912
"""
with open(cfg, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
)"
    printf '%s' "$UAT_CH_SECRET" | python3 -c "$py" "$cfg" "$ch_url" "$ch_user" \
        "$ch_db" "$work" "$api_port" "$sensor_id" "$syslog_port"
    chmod 0600 "$cfg"
}

write_config
unset UAT_CH_SECRET

# State file read by scripts/lib/uat_tool.py (paths and ids only, no secrets).
python3 - "$work" "$evid" "$api_port" "$syslog_port" "$sensor_id" "$ch_db" <<'PY'
import json, os, sys
work, evid, port, syslog_port, sensor_id, db = sys.argv[1:7]
state = {
    "work": work,
    "evidence": evid,
    "base_url": f"http://127.0.0.1:{port}",
    "sensor_id": sensor_id,
    "clickhouse_database": db,
    "syslog_port": int(syslog_port),
    "pcap_flow_id": 424242,
    "second_alert_flow_id": 424244,
    "asset_name": "uat-web",
    "asset_group": "uat-dmz",
    "asset_cidr": "198.51.100.0/24",
    "version": "",
}
with open(os.path.join(work, "uat-state.json"), "w", encoding="utf-8") as handle:
    json.dump(state, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

# --- environment evidence (no secrets) -------------------------------------

ch_version=""
if ch_version="$(ch_sql "SELECT version()" 2>/dev/null)"; then
    ch_version="$(printf '%s' "$ch_version" | tr -d '\r\n')"
else
    ch_version=""
fi
python3 - "$evid/environment.json" "$api_port" "$syslog_port" "$ch_db" "$ch_url" "$ch_version" <<'PY'
import datetime, json, os, platform, shutil, sys
out, api_port, syslog_port, db, ch_url, ch_version = sys.argv[1:7]
mem_kb = 0
try:
    with open("/proc/meminfo", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
except OSError:
    pass
disk = shutil.disk_usage("/")
payload = {
    "schema": "sentinel-uat-environment/v1",
    "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "hostname": platform.node(),
    "kernel": platform.release(),
    "machine": platform.machine(),
    "cpus": os.cpu_count(),
    "mem_total_kb": mem_kb,
    "root_disk": {"total": disk.total, "used": disk.used, "free": disk.free},
    "python": platform.python_version(),
    "clickhouse_url": ch_url,
    "clickhouse_version": ch_version or None,
    "api_port": int(api_port),
    "syslog_port": int(syslog_port),
    "database": db,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

# --- step helpers ----------------------------------------------------------

uat_bin() {
    cat "$work/state/bin" 2>/dev/null || true
}
state_set_version() {
    python3 - "$work/uat-state.json" "$1" <<'PY'
import json, os, sys
path, version = sys.argv[1:3]
with open(path, encoding="utf-8") as handle:
    state = json.load(handle)
state["version"] = version
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(state, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.replace(tmp, path)
PY
}

start_serve() {
    local label="$1" bin version
    bin="$(uat_bin)"
    [[ -n "$bin" && -x "$bin" ]] || { echo "FAIL: binary missing"; return 1; }
    version="$(cat "$work/state/version" 2>/dev/null || true)"
    nohup "$bin" serve --config "$cfg" >"$work/serve-${label}.log" 2>&1 </dev/null &
    local pid=$!
    echo "$pid" > "$work/state/serve.pid"
    local deadline=$((SECONDS + 60))
    local health="$evid/health-${label}.json"
    while (( SECONDS < deadline )); do
        if ! pid_alive "$pid"; then
            echo "serve exited during startup ($label):"
            tail -n 40 "$work/serve-${label}.log" || true
            return 1
        fi
        if curl -sS -m 3 -o "$health" "http://127.0.0.1:${api_port}/api/v1/health" 2>/dev/null; then
            if python3 - "$health" "$version" <<'PY' >/dev/null 2>&1
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        data = json.load(handle)
except Exception:
    sys.exit(1)
expected = sys.argv[2]
ok = data.get("status") == "ok" and data.get("schema_ready") is True and (not expected or data.get("version") == expected)
sys.exit(0 if ok else 1)
PY
            then
                if [[ -S "$eve_sock" ]]; then
                    echo "serve $label ready pid=$pid port=$api_port health=$health"
                    return 0
                fi
            fi
        fi
        sleep 0.2
    done
    echo "timed out waiting for serve health ($label):"
    tail -n 40 "$work/serve-${label}.log" || true
    return 1
}

stop_serve() {
    local pidfile="$work/state/serve.pid" pid
    [[ -f "$pidfile" ]] || return 0
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]] && pid_alive "$pid"; then
        stop_pid "$pid" 20 "serve" "serve" "$cfg"
    fi
    rm -f "$pidfile"
}

start_syslog_collector() {
    local pidfile="$work/state/syslog.pid" ready="$work/state/syslog.ready"
    local out="$work/syslog-received.log"
    rm -f "$ready"
    nohup python3 "$tool" syslog-collect --port "$syslog_port" --out "$out" \
        --ready-file "$ready" >"$work/syslog-collector.log" 2>&1 </dev/null &
    local pid=$!
    echo "$pid" > "$pidfile"
    local deadline=$((SECONDS + 10))
    while (( SECONDS < deadline )); do
        [[ -f "$ready" ]] && return 0
        if ! pid_alive "$pid"; then break; fi
        sleep 0.1
    done
    echo "syslog collector failed to start:"
    cat "$work/syslog-collector.log" 2>/dev/null || true
    return 1
}

# --- steps -----------------------------------------------------------------

step_a() {
    echo "step a: package verification"
    if [[ -f "$tarball" ]]; then
        tarball_abs="$(cd "$(dirname "$tarball")" && pwd)/$(basename "$tarball")"
        [[ -f "${tarball_abs}.sha256" ]] || { echo "FAIL: sidecar missing: ${tarball_abs}.sha256"; exit 1; }
        bash "$verify_pkg" "$tarball_abs"
        echo "verify-package: OK"
        tarball_sha="$(sha256sum "$tarball_abs" | awk '{print $1}')"
        sidecar_sha="$(sha256sum "${tarball_abs}.sha256" | awk '{print $1}')"
        cp "${tarball_abs}.sha256" "$evid/package.sha256"
        mkdir -p "$work/pkg"
        tar -tzf "$tarball_abs" > "$work/tar-list.txt"
        pkg_name="$(head -n 1 "$work/tar-list.txt" | cut -d/ -f1)"
        [[ "$pkg_name" == sentinel-* ]] || { echo "FAIL: unexpected tarball top-level directory: $pkg_name"; exit 1; }
        tar -xzf "$tarball_abs" --no-same-owner -C "$work/pkg"
        pkgroot="$work/pkg/$pkg_name"
        bin="$pkgroot/bin/sentinel"
        [[ -x "$bin" ]] || { echo "FAIL: packaged binary missing/not executable: $bin"; exit 1; }
        bin_sha="$(sha256sum "$bin" | awk '{print $1}')"
        version_line="$("$bin" --version | head -n 1)"
        version="${version_line#sentinel }"
        [[ "$version_line" == sentinel\ * ]] || { echo "FAIL: unexpected --version output: $version_line"; exit 1; }
        if [[ "$version" != "$expect_version" ]]; then
            echo "FAIL: package version '$version' does not match expected '$expect_version' (override with SENTINEL_UAT_EXPECT_VERSION)"
            exit 1
        fi
        echo "version check: '$version' matches expected '$expect_version'"
        echo "$bin" > "$work/state/bin"
        echo "$pkgroot" > "$work/state/pkgroot"
        echo "$tarball_abs" > "$work/state/tarball"
        echo "$version" > "$work/state/version"
        state_set_version "$version"
        python3 - "$evid/package-metadata.json" "package" "$tarball_abs" "$tarball_sha" \
            "${tarball_abs}.sha256" "$sidecar_sha" "$version_line" "$version" "$bin" "$bin_sha" \
            "$pkgroot/manifest.json" "$expect_version" <<'PY'
import json, sys
(out, mode, tarball, tar_sha, sidecar, sidecar_sha, version_line, version,
 binary, bin_sha, manifest_path, expected_version) = sys.argv[1:13]
manifest = None
try:
    with open(manifest_path, encoding="utf-8") as handle:
        raw = json.load(handle)
    manifest = {
        "schema_version": raw.get("schema_version"),
        "package": raw.get("package"),
        "sentinel": raw.get("sentinel"),
        "web": {
            "version": raw.get("web", {}).get("version"),
            "asset_token": raw.get("web", {}).get("asset_token"),
            "file_count": raw.get("web", {}).get("file_count"),
        },
    }
except Exception:
    manifest = None
payload = {
    "schema": "sentinel-uat-package/v1",
    "mode": mode,
    "tarball": tarball,
    "tarball_sha256": tar_sha,
    "sidecar": sidecar,
    "sidecar_sha256": sidecar_sha,
    "version_string": version_line,
    "version": version,
    "expected_version": expected_version,
    "version_matches": version == expected_version,
    "binary_path": binary,
    "binary_sha256": bin_sha,
    "manifest": manifest,
    "fallback_bin": False,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
        echo "tarball: $tarball_abs"
        echo "tarball sha256: $tarball_sha"
        echo "binary sha256: $bin_sha"
        echo "version: $version_line"
    elif [[ -n "$fallback_bin" && -x "$fallback_bin" ]]; then
        bin="$(cd "$(dirname "$fallback_bin")" && pwd)/$(basename "$fallback_bin")"
        bin_sha="$(sha256sum "$bin" | awk '{print $1}')"
        version_line="$("$bin" --version | head -n 1)"
        version="${version_line#sentinel }"
        if [[ "$version_line" != sentinel\ * ]]; then
            echo "FAIL: unexpected --version output: $version_line"
            exit 1
        fi
        if [[ "$version" != "$expect_version" ]]; then
            echo "FAIL: fallback binary version '$version' does not match expected '$expect_version' (override with SENTINEL_UAT_EXPECT_VERSION)"
            exit 1
        fi
        echo "version check: '$version' matches expected '$expect_version'"
        echo "$bin" > "$work/state/bin"
        echo "$version" > "$work/state/version"
        state_set_version "$version"
        python3 - "$evid/package-metadata.json" "fallback_bin" "$bin" "$bin_sha" \
            "$version_line" "$version" "$expect_version" <<'PY'
import json, sys
(out, mode, binary, bin_sha, version_line, version, expected_version) = sys.argv[1:8]
payload = {
    "schema": "sentinel-uat-package/v1",
    "mode": mode,
    "tarball": None,
    "tarball_sha256": None,
    "sidecar": None,
    "sidecar_sha256": None,
    "version_string": version_line,
    "version": version,
    "expected_version": expected_version,
    "version_matches": version == expected_version,
    "binary_path": binary,
    "binary_sha256": bin_sha,
    "manifest": None,
    "fallback_bin": True,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
        echo "fallback binary in use (NOT a release package): $bin"
        echo "binary sha256: $bin_sha"
        echo "version: $version_line"
        echo "SKIP: no release tarball at $tarball; using SENTINEL_UAT_BIN fallback"
        exit 2
    else
        echo "FAIL: release tarball not found: $tarball (set SENTINEL_UAT_TARBALL) and SENTINEL_UAT_BIN is not set"
        exit 1
    fi
}

step_b() {
    if [[ ! -f "$work/state/pkgroot" ]]; then
        if [[ -f "$work/state/bin" ]]; then
            echo "SKIP: no package tree (SENTINEL_UAT_BIN fallback mode)"
            exit 2
        fi
        echo "FAIL: package tree missing (step a failed)"
        exit 1
    fi
    local pkgroot tarball_abs stage doc
    pkgroot="$(cat "$work/state/pkgroot")"
    tarball_abs="$(cat "$work/state/tarball")"
    stage="$work/stage"
    bash "$pkgroot/share/sentinel/scripts/install.sh" \
        --from "$tarball_abs" --destdir "$stage" --systemd --no-admin
    [[ -x "$stage/usr/bin/sentinel" ]] || { echo "FAIL: staged binary missing"; exit 1; }
    local package_bin staged_bin
    package_bin="$(uat_bin)"
    staged_bin="$stage/usr/bin/sentinel"
    [[ "$(sha256sum "$package_bin" | awk '{print $1}')" == "$(sha256sum "$staged_bin" | awk '{print $1}')" ]] \
        || { echo "FAIL: staged binary differs from the packaged binary"; exit 1; }
    local docs=(
        LICENSE THIRD_PARTY.md SUPPLY_CHAIN.md INSTALL.md PACKAGING.md UPGRADE.md
        ADMIN.md USER.md RUNBOOK.md KNOWN_ISSUES.md CHANGELOG.md
    )
    for doc in "${docs[@]}"; do
        local path="$stage/usr/share/doc/sentinel/$doc"
        [[ -f "$path" && ! -L "$path" ]] || { echo "FAIL: staged doc missing: $path"; exit 1; }
        [[ "$(stat -c %a "$path")" == "644" ]] || { echo "FAIL: staged doc mode is $(stat -c %a "$path"): $path"; exit 1; }
    done
    [[ -f "$stage/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json" ]] \
        || { echo "FAIL: staged SBOM missing"; exit 1; }
    local script
    for script in backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh; do
        [[ -x "$stage/usr/lib/sentinel/scripts/$script" ]] \
            || { echo "FAIL: staged script missing/not executable: $script"; exit 1; }
    done
    for script in archive.sh archive_check.py paths.sh; do
        [[ -f "$stage/usr/lib/sentinel/scripts/lib/$script" ]] \
            || { echo "FAIL: staged script library missing: $script"; exit 1; }
    done
    [[ -f "$stage/etc/sentinel/sentinel.toml" && "$(stat -c %a "$stage/etc/sentinel/sentinel.toml")" == "640" ]] \
        || { echo "FAIL: staged config missing or mode is not 640"; exit 1; }
    for script in disable.conf enable.conf modify.conf; do
        [[ -f "$stage/etc/sentinel/rules/overrides/$script" ]] \
            || { echo "FAIL: staged rule override missing: $script"; exit 1; }
    done
    [[ -f "$stage/usr/share/sentinel/suricata/suricata-af-packet.yaml.tmpl" \
        && -f "$stage/usr/share/sentinel/suricata/suricata-af-xdp.yaml.tmpl" ]] \
        || { echo "FAIL: staged Suricata templates missing"; exit 1; }
    [[ -f "$stage/etc/systemd/system/sentinel.service" \
        && -f "$stage/etc/systemd/system/suricata.service.d/sentinel.conf" \
        && -f "$stage/etc/systemd/system/clickhouse-server.service.d/sentinel.conf" ]] \
        || { echo "FAIL: staged systemd units/drop-ins missing"; exit 1; }
    grep -Fxq 'ExecStart=/usr/bin/sentinel serve --config /etc/sentinel/sentinel.toml' \
        "$stage/etc/systemd/system/sentinel.service" \
        || { echo "FAIL: staged unit ExecStart unexpected"; exit 1; }
    local staged_version expected_version
    staged_version="$("$staged_bin" --version | head -n 1)"
    expected_version="sentinel $(cat "$work/state/version")"
    [[ "$staged_version" == "$expected_version" ]] \
        || { echo "FAIL: staged binary version $staged_version does not match $expected_version"; exit 1; }
    echo "staging install layout OK: docs=${#docs[@]}+sbom scripts=6 config+3 overrides templates=2 units=3"
    echo "staged binary: $staged_bin ($staged_version)"
}

step_c() {
    local bin
    bin="$(uat_bin)"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        if [[ -f "$evid/step-a.log" ]]; then
            echo "SKIP: no usable binary (step a did not produce one)"
            exit 2
        fi
        echo "FAIL: no binary available"
        exit 1
    fi
    if ! "$bin" --config "$cfg" config check >"$evid/config-check.log" 2>&1; then
        echo "FAIL: config check failed:"
        cat "$evid/config-check.log"
        exit 1
    fi
    grep -q "is valid" "$evid/config-check.log" || { echo "FAIL: config check output lacks 'is valid'"; cat "$evid/config-check.log"; exit 1; }
    echo "config check: $(cat "$evid/config-check.log")"
    local doctor_rc=0
    if "$bin" --config "$cfg" doctor --json >"$evid/doctor.json" 2>"$evid/doctor.stderr"; then
        doctor_rc=0
    else
        doctor_rc=$?
        echo "FAIL: doctor exited $doctor_rc (failing checks):"
        python3 - "$evid/doctor.json" <<'PY' || cat "$evid/doctor.json"
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
for check in data.get("checks", []):
    if check.get("status") == "fail":
        print(f"  FAIL {check.get('name')}: {check.get('detail')}")
PY
        cat "$evid/doctor.stderr" 2>/dev/null || true
        exit 1
    fi
    python3 - "$evid/doctor.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
summary = data.get("summary", {})
if summary.get("fail", 1) != 0 or summary.get("total", 0) <= 0:
    print(f"FAIL: doctor summary fail={summary.get('fail')} total={summary.get('total')}")
    sys.exit(1)
warns = [f"{c['name']}: {c['detail']}" for c in data.get("checks", []) if c.get("status") == "warn"]
print(f"doctor: {summary.get('total')} checks, {summary.get('ok')} ok, {summary.get('warn')} warn, {summary.get('fail')} fail (0 fail required; warns recorded)")
for item in warns:
    print(f"  WARN {item}")
PY
}

step_d() {
    local bin
    bin="$(uat_bin)"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "SKIP: no usable binary (step a failed)"
        exit 2
    fi
    : > "$work/state/ch-db-touched"
    local rc=0
    if "$bin" --config "$cfg" migrate --json >"$evid/migrate.json" 2>"$evid/migrate.stderr"; then
        rc=0
    else
        rc=$?
        echo "FAIL: migrate exited $rc:"
        cat "$evid/migrate.json" 2>/dev/null || true
        cat "$evid/migrate.stderr" 2>/dev/null || true
        exit 1
    fi
    python3 - "$evid/migrate.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sqlite = data.get("sqlite") or {}
clickhouse = data.get("clickhouse") or {}
if not sqlite.get("newly_applied"):
    print("FAIL: migrate applied no SQLite migrations")
    sys.exit(1)
if len(clickhouse.get("applied_after", [])) < 3 or not clickhouse.get("newly_applied"):
    print(f"FAIL: ClickHouse migrations not applied: {clickhouse}")
    sys.exit(1)
print(
    f"migrate: sqlite applied={sqlite.get('applied_after')} new={sqlite.get('newly_applied')}; "
    f"clickhouse applied={clickhouse.get('applied_after')} new={clickhouse.get('newly_applied')}"
)
PY
    rc=0
    if "$bin" --config "$cfg" schema status --json >"$evid/schema-status.json" 2>"$evid/schema-status.stderr"; then
        rc=0
    else
        rc=$?
        echo "FAIL: schema status exited $rc:"
        cat "$evid/schema-status.json" 2>/dev/null || true
        cat "$evid/schema-status.stderr" 2>/dev/null || true
        exit 1
    fi
    python3 - "$evid/schema-status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sqlite = data.get("sqlite") or {}
clickhouse = data.get("clickhouse") or {}
required = ["alerts", "dns", "flows", "flows_1m", "http", "pcap", "rule_sources", "rule_updates", "sensor_stats", "tls"]
if len(sqlite.get("migrations", [])) < 4:
    print(f"FAIL: SQLite schema status has {len(sqlite.get('migrations', []))} migrations")
    sys.exit(1)
if not clickhouse.get("reachable") or len(clickhouse.get("schema_versions", [])) < 3:
    print(f"FAIL: ClickHouse schema status invalid: {clickhouse}")
    sys.exit(1)
missing = [name for name in required if name not in clickhouse.get("tables", {})]
if missing:
    print(f"FAIL: ClickHouse tables missing: {missing}")
    sys.exit(1)
print(
    f"schema status: sqlite migrations={len(sqlite.get('migrations', []))} tables={len(sqlite.get('tables', {}))}; "
    f"clickhouse versions={clickhouse.get('schema_versions')} tables={len(clickhouse.get('tables', {}))}"
)
PY
}

step_e() {
    local bin
    bin="$(uat_bin)"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "SKIP: no usable binary (step a failed)"
        exit 2
    fi
    if [[ ! -f "$evid/migrate.json" || ! -f "$work/state/ch-db-touched" ]]; then
        echo "SKIP: migrate/schema step did not complete (step d failed)"
        exit 2
    fi
    local user role pwfile
    for pair in admin:admin analyst:analyst viewer:viewer; do
        user="${pair%%:*}"
        role="${pair##*:}"
        pwfile="$work/passwords/${user}.pw"
        python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$pwfile"
        chmod 0600 "$pwfile"
        if ! "$bin" --config "$cfg" user add "$user" --role "$role" --password-stdin \
            < "$pwfile" > "$work/user-add-${user}.log" 2>&1; then
            echo "FAIL: user add $user failed:"
            cat "$work/user-add-${user}.log"
            exit 1
        fi
    done
    echo "created CLI users: admin, analyst, viewer (random passwords in 0600 files, never printed)"
    start_serve serve1
    echo "health: $(cat "$evid/health-serve1.json")"
}

step_f() {
    if [[ ! -f "$work/state/serve.pid" ]] || ! pid_alive "$(cat "$work/state/serve.pid" 2>/dev/null || echo 0)"; then
        if [[ -f "$evid/step-a.log" ]] && [[ ! -f "$work/state/serve.pid" ]]; then
            echo "SKIP: serve is not running (step e failed)"
            exit 2
        fi
        echo "FAIL: serve is not running"
        exit 1
    fi
    [[ -S "$eve_sock" ]] || { echo "FAIL: EVE socket missing: $eve_sock"; exit 1; }
    local ring="$work/pcap/ring/sentinel-alert-1-$(date +%s).pcap"
    python3 "$tool" ring-pcap --out "$ring"
    echo "ring pcap prepared for alert five-tuple 192.0.2.10:54321 -> 198.51.100.20:80"
    local spec file count base
    for spec in \
        "alert.jsonl:1:424242" \
        "flow.jsonl:2:424242" \
        "dns.jsonl:2:440000" \
        "tls.jsonl:2:450000" \
        "http.jsonl:2:460000" \
        "stats.jsonl:1:470000"; do
        file="${spec%%:*}"
        count="$(echo "$spec" | cut -d: -f2)"
        base="$(echo "$spec" | cut -d: -f3)"
        python3 "$fault_eve" send --socket "$eve_sock" \
            --fixture "$repo_root/fixtures/eve/$file" --count "$count" --base-flow-id "$base"
    done
    local deadline=$((SECONDS + 30))
    local counts_file="$evid/db-counts-phase1.txt"
    local ok=0
    while (( SECONDS < deadline )); do
        local alerts flows dns tls http stats
        alerts="$(ch_sql "SELECT count() FROM \`${ch_db}\`.alerts" 2>/dev/null | tr -d '[:space:]' || true)"
        flows="$(ch_sql "SELECT count() FROM \`${ch_db}\`.flows" 2>/dev/null | tr -d '[:space:]' || true)"
        dns="$(ch_sql "SELECT count() FROM \`${ch_db}\`.dns" 2>/dev/null | tr -d '[:space:]' || true)"
        tls="$(ch_sql "SELECT count() FROM \`${ch_db}\`.tls" 2>/dev/null | tr -d '[:space:]' || true)"
        http="$(ch_sql "SELECT count() FROM \`${ch_db}\`.http" 2>/dev/null | tr -d '[:space:]' || true)"
        stats="$(ch_sql "SELECT count() FROM \`${ch_db}\`.sensor_stats" 2>/dev/null | tr -d '[:space:]' || true)"
        printf 'alerts\t%s\nflows\t%s\ndns\t%s\ntls\t%s\nhttp\t%s\nsensor_stats\t%s\n' \
            "$alerts" "$flows" "$dns" "$tls" "$http" "$stats" > "$counts_file"
        if [[ "$alerts" == "1" && "$flows" == "2" && "$dns" == "2" && "$tls" == "2" && "$http" == "2" && "$stats" == "1" ]]; then
            ok=1
            break
        fi
        sleep 0.5
    done
    cat "$counts_file"
    if (( ok == 0 )); then
        echo "FAIL: ClickHouse row counts did not reach the expected values within 30s"
        exit 1
    fi
    echo "OK ingested counts: alerts=1 flows=2 dns=2 tls=2 http=2 sensor_stats=1"
}

step_g() {
    if [[ ! -f "$work/state/serve.pid" ]] || ! pid_alive "$(cat "$work/state/serve.pid" 2>/dev/null || echo 0)"; then
        if [[ ! -f "$work/state/serve.pid" ]]; then
            echo "SKIP: serve is not running (step e failed)"
            exit 2
        fi
        echo "FAIL: serve is not running"
        exit 1
    fi
    local bin
    bin="$(uat_bin)"
    python3 "$tool" api auth --work "$work"
    python3 "$tool" api alerts --work "$work"
    python3 "$tool" api triage --work "$work"
    python3 "$tool" api dashboard --work "$work"
    python3 "$tool" api assets --work "$work"
    python3 "$tool" api rules --work "$work"
    if ! "$bin" --config "$cfg" rules status --json >"$evid/rules-status-cli.json" 2>"$evid/rules-status-cli.stderr"; then
        echo "FAIL: CLI rules status failed:"
        cat "$evid/rules-status-cli.json" 2>/dev/null || true
        cat "$evid/rules-status-cli.stderr" 2>/dev/null || true
        exit 1
    fi
    if ! "$bin" --config "$cfg" rules list-sources --json >"$evid/rules-sources-cli.json" 2>"$evid/rules-sources-cli.stderr"; then
        echo "FAIL: CLI rules list-sources failed:"
        cat "$evid/rules-sources-cli.json" 2>/dev/null || true
        cat "$evid/rules-sources-cli.stderr" 2>/dev/null || true
        exit 1
    fi
    python3 - "$evid/rules-status-cli.json" "$evid/rules-sources-cli.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
sources = json.load(open(sys.argv[2], encoding="utf-8"))
expected = {"et/open", "abuse.ch/feodotracker", "abuse.ch/urlhaus", "abuse.ch/sslbl-ja3"}
if "current_version" not in status:
    print("FAIL: CLI rules status JSON has no current_version key")
    sys.exit(1)
names = {item.get("name") for item in sources}
if names != expected:
    print(f"FAIL: CLI rules list-sources names={sorted(names)}, expected {sorted(expected)}")
    sys.exit(1)
print(f"CLI rules status: current={status.get('current_version')}; four sources={sorted(names)}")
PY
    python3 "$tool" api settings --work "$work"
    echo "OK API suite complete (restart-phase persistence/asset checks are in step h)"
}

step_h() {
    if [[ ! -f "$work/state/serve.pid" ]] || ! pid_alive "$(cat "$work/state/serve.pid" 2>/dev/null || echo 0)"; then
        if [[ ! -f "$work/state/serve.pid" ]]; then
            echo "SKIP: serve is not running (step e failed)"
            exit 2
        fi
        echo "FAIL: serve is not running"
        exit 1
    fi
    python3 "$tool" api pcap-download --work "$work"
    python3 "$tool" api sensor --work "$work"
    python3 "$tool" api settings-cleanup --work "$work"
    stop_serve
    start_serve serve2
    python3 "$tool" api pcap-cleanup --work "$work"
    python3 "$tool" api triage-persist --work "$work"
    python3 "$fault_eve" send --socket "$eve_sock" \
        --fixture "$repo_root/fixtures/eve/alert.jsonl" --count 1 --base-flow-id 424244
    python3 "$tool" api alert-asset --work "$work"
    echo "OK PCAP extract/download/cleanup + triage persistence + asset-enriched alert verified"
}

step_i() {
    if [[ ! -f "$work/state/serve.pid" ]] || ! pid_alive "$(cat "$work/state/serve.pid" 2>/dev/null || echo 0)"; then
        if [[ ! -f "$work/state/serve.pid" ]]; then
            echo "SKIP: serve is not running (step e/h failed)"
            exit 2
        fi
        echo "FAIL: serve is not running"
        exit 1
    fi
    if [[ ! -f "$work/state/syslog.pid" ]] || ! pid_alive "$(cat "$work/state/syslog.pid" 2>/dev/null || echo 0)"; then
        echo "FAIL: local syslog receiver is not running"
        exit 1
    fi
    python3 "$tool" api syslog-verify --work "$work"
    echo "OK syslog verification complete"
}

step_j() {
    if [[ "${SENTINEL_UAT_BACKUP_DRILL:-1}" == "0" ]]; then
        echo "SKIP: SENTINEL_UAT_BACKUP_DRILL=0"
        exit 2
    fi
    if ! command -v docker >/dev/null 2>&1; then
        echo "SKIP: docker not available; run the manual backup/restore step (docs/UAT.md step j)"
        exit 2
    fi
    if ! docker info >/dev/null 2>&1; then
        echo "SKIP: docker CLI available but daemon/permission unavailable; run the manual backup/restore step (docs/UAT.md step j)"
        exit 2
    fi
    if ! docker image inspect clickhouse/clickhouse-server:26.8 >/dev/null 2>&1; then
        echo "SKIP: local clickhouse/clickhouse-server:26.8 image not present; run the manual backup/restore step (docs/UAT.md step j)"
        exit 2
    fi
    local bin
    bin="$(uat_bin)"
    [[ -n "$bin" && -x "$bin" ]] || { echo "FAIL: no packaged binary for backup-drill"; exit 1; }
    # Record that step j actually attempted the drill so cleanup only checks
    # for sentinel-p4-drill-* container leftovers in this case.
    : > "$work/state/drill-started"
    local out rc=0
    if out="$(SENTINEL_BIN="$bin" SENTINEL_DRILL_TMP="$tmp_base" bash "$backup_drill" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    : > "$evid/backup-drill.log"
    chmod 0600 "$evid/backup-drill.log"
    printf '%s\n' "$out" | tee "$evid/backup-drill.log"
    chmod 0600 "$evid/backup-drill.log"
    if (( rc != 0 )); then
        echo "FAIL: backup-drill exited $rc"
        exit 1
    fi
    if [[ "$out" != *"drill OK"* ]]; then
        echo "FAIL: backup-drill output lacks 'drill OK'"
        exit 1
    fi
    echo "OK backup-drill: create/verify/restore OK with the packaged binary"
}

step_k() {
    echo "step k: cleanup and summary"
    if ! cleanup_resources; then
        echo "FAIL: cleanup verification failed:"
        cat "$evid/cleanup.json" 2>/dev/null || true
        exit 1
    fi
    cat "$evid/cleanup.json"
    echo "OK cleanup: temporary database dropped+verified, processes stopped, work directory removed"
}

# --- runner ----------------------------------------------------------------

invoke_step() {
    local id="$1" name="$2" fn="$3"
    local log="$evid/step-${id}.log"
    local start=$SECONDS
    local rc=0
    set +e
    ( set -euo pipefail; "$fn" ) >"$log" 2>&1
    rc=$?
    set -e
    local elapsed=$((SECONDS - start))
    local status reason=""
    if (( rc == 0 )); then
        status="PASS"
    elif (( rc == 2 )) && grep -q '^SKIP:' "$log" 2>/dev/null; then
        status="SKIP"
        reason="$(grep -m1 '^SKIP:' "$log" 2>/dev/null | sed 's/^SKIP:[[:space:]]*//' || true)"
    else
        status="FAIL"
        reason="exit ${rc}: $(tail -n 3 "$log" 2>/dev/null | tr '\n' ' ' | cut -c1-220 || true)"
    fi
    printf '[uat] %-4s %-2s %s (%ss)%s\n' "$status" "$id" "$name" "$elapsed" "${reason:+ — $reason}" >&2
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$name" "$status" "$reason" "$elapsed" "step-${id}.log" >> "$results_file"
}

: > "$results_file"
invoke_step "a" "发布包校验 (verify-package.sh)" step_a
invoke_step "b" "staging 安装与落位检查" step_b
invoke_step "c" "config check + doctor" step_c
invoke_step "d" "临时库 migrate + schema status" step_d
invoke_step "e" "启动 serve + CLI 用户 + 健康检查" step_e
if [[ -f "$work/state/serve.pid" ]] && pid_alive "$(cat "$work/state/serve.pid" 2>/dev/null || echo 0)"; then
    if ! start_syslog_collector; then
        printf '[uat] WARN syslog collector failed to start (see step i)\n' >&2
    fi
fi
invoke_step "f" "注入合成 EVE 并校验入库计数" step_f
invoke_step "g" "API：认证/RBAC、告警、triage、驾驶舱、资产、规则、配置" step_g
invoke_step "h" "PCAP 提取/下载/清理 + 重启后持久化与资产复核" step_h
invoke_step "i" "syslog 本地接收与 test 消息" step_i
invoke_step "j" "备份/恢复演练 (backup-drill.sh)" step_j
invoke_step "k" "清理与汇总" step_k

rm -f "$incomplete_marker"
write_summary
summary_rc="$(python3 - "$evid/summary.json" "${SENTINEL_UAT_ALLOW_SKIPS:-0}" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1], encoding="utf-8"))
allow_skips = sys.argv[2] == "1"
cleanup = summary.get("cleanup") or {}
overall = summary.get("overall")
cleanup_failed = cleanup.get("cleanup_failed") is not False
incomplete = bool(summary.get("incomplete"))
if cleanup_failed or incomplete:
    print(1)
elif overall == "PASS":
    print(0)
elif overall == "PASS_WITH_SKIPS":
    print(0 if allow_skips else 3)
else:
    print(1)
PY
)"
exit "$summary_rc"
