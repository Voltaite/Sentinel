#!/usr/bin/env bash
# Isolated behavioural tests for scripts/service-control-helper.py.
#
# Uses a temporary fake systemctl and temporary upgrade state directory only:
# never touches /var/lib/sentinel, real systemd units or real services.
set -euo pipefail
export LC_ALL=C
umask 022

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
helper="${repo_root}/scripts/service-control-helper.py"

log() { printf '[helper-test] %s\n' "$*"; }
ok() { printf '[helper-test] OK %s\n' "$*"; }
fail() { printf '[helper-test] FAIL %s\n' "$*" >&2; exit 1; }

[[ -f "${helper}" ]] || fail "helper missing: ${helper}"

work="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-control-test.XXXXXX")"
chmod 0700 "${work}"
cleanup() {
    if [[ -n "${work:-}" && -d "${work}" ]]; then
        rm -rf "${work}"
    fi
}
trap cleanup EXIT

python3 -c 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' \
    "${helper}" "${work}/service-control-helper.pyc" \
    || fail "python syntax check failed for helper"
ok "helper syntax (python3 py_compile)"

assert_clean_output() {
    local label="$1" text="$2"
    if [[ "${text}" == *$'\n'* ]]; then
        fail "${label} is multi-line: $(printf '%q' "${text}")"
    fi
    if printf '%s' "${text}" | grep -q $'[\x01-\x1f\x7f]'; then
        fail "${label} contains control characters: $(printf '%q' "${text}")"
    fi
}

fakebin="${work}/fakebin"
mkdir -p "${fakebin}"
calls="${work}/systemctl.log"
: > "${calls}"
cat > "${fakebin}/systemctl" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(date +%s%N)" "$*" >> "$FAKE_SYSTEMCTL_LOG"
if [ "${FAKE_SYSTEMCTL_FAIL:-0}" = "1" ]; then
    printf '\033[31mfake systemctl error:\033[0m first line\nsecond\tline\a\n' >&2
    exit 1
fi
if [ -n "${FAKE_SYSTEMCTL_FAIL_MATCH:-}" ]; then
    case "$*" in
        *"${FAKE_SYSTEMCTL_FAIL_MATCH}"*)
            printf '\033[31mfake systemctl error:\033[0m first line\nsecond\tline\a\n' >&2
            exit 1
            ;;
    esac
fi
if [ -n "${FAKE_SYSTEMCTL_STATE_DIR:-}" ]; then
    case "$1" in
        show)
            for last in "$@"; do :; done
            key="$(printf '%s' "$last" | tr '.-' '__')"
            base="${FAKE_SYSTEMCTL_STATE_DIR}/${key}"
            if [ -f "${base}.load" ]; then load="$(cat "${base}.load")"; else load="loaded"; fi
            if [ -f "${base}.unitfile" ]; then uf="$(cat "${base}.unitfile")"; else uf=""; fi
            if [ -f "${base}.active" ]; then act="$(cat "${base}.active")"; else act="inactive"; fi
            printf 'LoadState=%s\nUnitFileState=%s\nActiveState=%s\n' "$load" "$uf" "$act"
            exit 0
            ;;
        enable|disable|start|stop|restart|reload-or-restart)
            action="$1"
            shift
            now=0
            if [ "${1:-}" = "--now" ]; then now=1; fi
            for last in "$@"; do unit="$last"; done
            key="$(printf '%s' "$unit" | tr '.-' '__')"
            base="${FAKE_SYSTEMCTL_STATE_DIR}/${key}"
            case "$action" in
                enable)
                    printf 'enabled\n' > "${base}.unitfile"
                    if [ "$now" = "1" ]; then printf 'active\n' > "${base}.active"; fi
                    ;;
                disable)
                    printf 'disabled\n' > "${base}.unitfile"
                    if [ "$now" = "1" ]; then printf 'inactive\n' > "${base}.active"; fi
                    ;;
                start)
                    printf 'active\n' > "${base}.active"
                    ;;
                stop)
                    printf 'inactive\n' > "${base}.active"
                    ;;
                restart|reload-or-restart)
                    printf 'active\n' > "${base}.active"
                    ;;
            esac
            exit 0
            ;;
    esac
fi
case "$1" in
    show)
        for last in "$@"; do :; done
        unit="$last"
        scenario="${FAKE_SYSTEMCTL_NTP_SCENARIO:-timesyncd-active}"
        case "$unit" in
            systemd-timesyncd.service)
                case "$scenario" in
                    timesyncd-active|both-active)
                        printf 'LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n' ;;
                    timesyncd-inactive)
                        printf 'LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n' ;;
                    chrony-active)
                        printf 'LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n' ;;
                    both-inactive)
                        printf 'LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n' ;;
                    none)
                        printf 'LoadState=not-found\nUnitFileState=\nActiveState=inactive\n' ;;
                    *)
                        printf 'LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n' ;;
                esac
                ;;
            chrony.service)
                case "$scenario" in
                    chrony-active|both-active)
                        printf 'LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n' ;;
                    both-inactive)
                        printf 'LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n' ;;
                    timesyncd-active|timesyncd-inactive|none)
                        printf 'LoadState=not-found\nUnitFileState=\nActiveState=inactive\n' ;;
                    *)
                        printf 'LoadState=not-found\nUnitFileState=\nActiveState=inactive\n' ;;
                esac
                ;;
        esac
        exit 0
        ;;
    is-active)
        for last in "$@"; do :; done
        scenario="${FAKE_SYSTEMCTL_NTP_SCENARIO:-timesyncd-active}"
        case "${scenario}:$last" in
            *both-active:*|timesyncd-active:systemd-timesyncd.service|chrony-active:chrony.service)
                printf 'active\n'
                exit 0
                ;;
            *)
                printf 'inactive\n'
                exit 3
                ;;
        esac
        ;;
esac
exit 0
EOF
chmod 0755 "${fakebin}/systemctl"

cat > "${fakebin}/timedatectl" <<'EOF'
#!/bin/sh
if [ "${FAKE_TIMEDATECTL_FAIL:-0}" = "1" ]; then
    printf 'fake timedatectl error\n' >&2
    exit 1
fi
case "$*" in
    "show -p NTPSynchronized")
        printf 'NTPSynchronized=%s\n' "${FAKE_NTPSYNCHRONIZED:-yes}"
        ;;
    "timesync-status --no-pager")
        if [ "${FAKE_TIMESYNC_STATUS_FAIL:-0}" = "1" ]; then
            printf 'fake timesync-status failure\n' >&2
            exit 1
        fi
        printf '       Server: %s (%s)\n' \
            "${FAKE_TIMESYNC_ADDR:-216.229.0.50}" \
            "${FAKE_TIMESYNC_SERVER:-3.debian.pool.ntp.org}"
        printf 'Poll interval: 34min 8s (min: 32s; max 34min 8s)\n'
        printf '         Leap: normal\n'
        printf '      Version: 4\n'
        printf '      Stratum: 2\n'
        printf '    Reference: 6F0A1B7C\n'
        printf '    Precision: 1us (-25)\n'
        printf 'Root distance: 26.406ms (max: 5s)\n'
        printf '       Offset: %s\n' "${FAKE_TIMESYNC_OFFSET:-+52.094ms}"
        printf '        Delay: 149.222ms\n'
        printf '       Jitter: 9.203ms\n'
        ;;
    "show-timesync --all")
        printf 'SystemNTPServers=3.debian.pool.ntp.org 2.debian.pool.ntp.org\n'
        printf 'ServerName=%s\n' "${FAKE_TIMESYNC_SERVER:-3.debian.pool.ntp.org}"
        printf 'ServerAddress=%s\n' "${FAKE_TIMESYNC_ADDR:-216.229.0.50}"
        printf 'NTPMessage={ Leap=0, Version=4, Mode=4, Stratum=2, Poll=10, Precision=0, RootDelay=0.000000s, RootDispersion=0.000000s, ReferenceID=6F0A1B7C, Offset=+0.000052s, Delay=0.000000s, Jitter=0.000000s, OriginTimestamp=Sun 2026-12-20 04:01:56 UTC, ReceiveTimestamp=%s, TransmitTimestamp=Sun 2026-12-20 04:02:11 UTC, DestinationTimestamp=Sun 2026-12-20 04:02:11 UTC }\n' \
            "${FAKE_RECEIVE_TS:-Sun 2026-12-20 04:02:11 UTC}"
        ;;
    *)
        exit 0
        ;;
esac
EOF
chmod 0755 "${fakebin}/timedatectl"

cat > "${fakebin}/chronyc" <<'EOF'
#!/bin/sh
if [ "${FAKE_CHRONYC_FAIL:-0}" = "1" ]; then
    printf '506 Cannot talk to daemon\n' >&2
    exit 1
fi
case "$*" in
    tracking)
        printf 'Reference ID    : %s (%s)\n' \
            "${FAKE_CHRONY_REF_ID:-1A2B3C4D}" \
            "${FAKE_CHRONY_REF_NAME:-3.debian.pool.ntp.org}"
        printf 'Stratum         : 2\n'
        printf 'Ref time (UTC)  : %s\n' "${FAKE_CHRONY_REFTIME:-Sun Dec 20 04:00:00 2026}"
        if [ "${FAKE_CHRONY_OFFSET_MODE:-fast}" = "slow" ]; then
            printf 'System time     : 0.000012345 seconds slow of NTP time\n'
        else
            printf 'System time     : 0.000012345 seconds fast of NTP time\n'
        fi
        printf 'Last offset     : +0.000012345 seconds\n'
        printf 'RMS offset      : 0.000020000 seconds\n'
        printf 'Frequency       : 12.345 ppm slow\n'
        printf 'Leap status     : %s\n' "${FAKE_CHRONY_LEAP:-Normal}"
        ;;
    *)
        exit 0
        ;;
esac
EOF
chmod 0755 "${fakebin}/chronyc"

OUT=""
RC=0
ERR=""
run_req() {
    local lock_path="$1" request="$2"
    local fail_flag="${FAKE_SYSTEMCTL_FAIL:-0}"
    set +e
    OUT="$(printf '%s\n' "${request}" | env \
        SENTINEL_CONTROL_TESTING=1 \
        SENTINEL_CONTROL_UPGRADE_LOCK="${lock_path}" \
        SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
        FAKE_SYSTEMCTL_LOG="${calls}" \
        FAKE_SYSTEMCTL_FAIL="${fail_flag}" \
        python3 "${helper}" 2>"${work}/stderr")"
    RC=$?
    set -e
    ERR="$(cat "${work}/stderr")"
}

call_args() {
    awk '{ $1 = ""; sub(/^ /, ""); print }' "${calls}"
}

# --- test-only environment overrides require the explicit switch ----------

python3 - "${helper}" "${fakebin}" "${work}/unused-lock" <<'PY'
import importlib.util
import inspect
import os
import sys

helper, fakebin, override = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("service_control_helper", helper)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

assert inspect.signature(module.run_program).parameters["timeout"].default is None
assert module.SYSTEMCTL_SHOW_TIMEOUT == 3.0
assert module.STATUS_PROGRAM_TIMEOUT == 3.0
assert module.SYSTEMCTL_NTP_TIMEOUT == 15.0

os.environ.pop("SENTINEL_CONTROL_TESTING", None)
os.environ["SENTINEL_CONTROL_UPGRADE_LOCK"] = override + "/.upgrade-rollback.lock"
os.environ["SENTINEL_CONTROL_NTP_LOCK"] = override + "/.ntp-control.lock"
os.environ["SENTINEL_CONTROL_TEST_PATH"] = fakebin
os.environ["SENTINEL_CONTROL_NTP_ETC"] = override + "/etc"
directory, name = module.resolve_lock_path()
assert directory + "/" + name == module.DEFAULT_LOCK_PATH, (directory, name)
directory, name = module.resolve_ntp_lock_path()
assert directory + "/" + name == module.DEFAULT_NTP_LOCK_PATH, (directory, name)
root, parts = module.resolve_ntp_etc_root()
assert root == module.DEFAULT_NTP_ETC_ROOT and parts == ["etc"], (root, parts)
systemctl = module.find_systemctl()
assert systemctl is None or not systemctl.startswith(fakebin + os.sep), systemctl

os.environ["SENTINEL_CONTROL_TESTING"] = "0"
directory, name = module.resolve_lock_path()
assert directory + "/" + name == module.DEFAULT_LOCK_PATH, (directory, name)
directory, name = module.resolve_ntp_lock_path()
assert directory + "/" + name == module.DEFAULT_NTP_LOCK_PATH, (directory, name)
root, parts = module.resolve_ntp_etc_root()
assert root == module.DEFAULT_NTP_ETC_ROOT, root

os.environ["SENTINEL_CONTROL_TESTING"] = "1"
directory, name = module.resolve_lock_path()
assert directory + "/" + name == override + "/.upgrade-rollback.lock", (directory, name)
directory, name = module.resolve_ntp_lock_path()
assert directory + "/" + name == override + "/.ntp-control.lock", (directory, name)
assert module.find_systemctl() == os.path.join(fakebin, "systemctl")
root, parts = module.resolve_ntp_etc_root()
assert root == override + "/etc", root
candidate = module.find_systemctl()
assert candidate == os.path.join(fakebin, "systemctl")
for bad in ("relative/etc", override + "/etc/", override + "/etc/../other", "/"):
    os.environ["SENTINEL_CONTROL_NTP_ETC"] = bad
    try:
        module.resolve_ntp_etc_root()
    except module.NtpError as exc:
        assert exc.code == "ntp_invalid_request", (bad, exc.code)
    else:
        raise AssertionError("accepted invalid NTP root: " + bad)
os.environ.pop("SENTINEL_CONTROL_NTP_ETC", None)
root, parts = module.resolve_ntp_etc_root()
assert root == module.DEFAULT_NTP_ETC_ROOT, root
for bad in ("relative.lock", override + "/x/", override + "/x/../lock", "/"):
    os.environ["SENTINEL_CONTROL_NTP_LOCK"] = bad
    try:
        module.resolve_ntp_lock_path()
    except module.ControlError:
        pass
    else:
        raise AssertionError("accepted invalid NTP lock path: " + bad)
os.environ.pop("SENTINEL_CONTROL_NTP_LOCK", None)
directory, name = module.resolve_ntp_lock_path()
assert directory + "/" + name == module.DEFAULT_NTP_LOCK_PATH, (directory, name)
PY
ok "test-only env overrides require SENTINEL_CONTROL_TESTING=1"

state="${work}/state"
lock="${state}/.upgrade-rollback.lock"

# --- unknown request / unexpected arguments -------------------------------

: > "${calls}"
run_req "${lock}" "bogus"
[[ "${RC}" -ne 0 ]] || fail "unknown request exited 0"
[[ "${OUT}" == "error unknown request" ]] \
    || fail "unknown request output was: ${OUT}"
assert_clean_output "unknown request output" "${OUT}"
[[ ! -s "${calls}" ]] || fail "unknown request invoked systemctl"
[[ ! -e "${state}" ]] || fail "unknown request created state dir"
ok "unknown request is rejected without systemctl"

set +e
OUT="$(printf 'guard-upgrade\n' | env \
    SENTINEL_CONTROL_TESTING=1 \
    SENTINEL_CONTROL_UPGRADE_LOCK="${lock}" \
    SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    python3 "${helper}" extra-arg 2>"${work}/stderr")"
RC=$?
set -e
ERR="$(cat "${work}/stderr")"
[[ "${RC}" -ne 0 ]] || fail "helper accepted an argument"
[[ "${OUT}" == "error unexpected arguments" ]] \
    || fail "argument rejection output was: ${OUT}"
assert_clean_output "argument rejection output" "${OUT}"
[[ ! -e "${state}" ]] || fail "argument rejection created state dir"
ok "helper rejects command-line arguments"

# --- guard-upgrade creates state/lock safely ------------------------------

run_req "${lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "guard-upgrade (EOF) failed: rc=${RC} out=${OUT} err=${ERR}"
[[ -d "${state}" && ! -L "${state}" ]] || fail "guard-upgrade did not create state dir"
[[ "$(stat -c '%a' "${state}")" == "700" ]] \
    || fail "state dir mode is $(stat -c '%a' "${state}"), expected 700"
[[ -f "${lock}" && ! -L "${lock}" ]] || fail "guard-upgrade did not create regular lock file"
[[ "$(stat -c '%a' "${lock}")" == "600" ]] \
    || fail "lock file mode is $(stat -c '%a' "${lock}"), expected 600"
ok "guard-upgrade creates 0700 state dir and 0600 lock and replies ok"

# existing lock with broad mode is tightened via fchmod
tighten_state="${work}/tighten"
mkdir -p "${tighten_state}"
chmod 0700 "${tighten_state}"
tighten_lock="${tighten_state}/.upgrade-rollback.lock"
: > "${tighten_lock}"
chmod 0644 "${tighten_lock}"
run_req "${tighten_lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "guard-upgrade over broad lock failed: rc=${RC} out=${OUT} err=${ERR}"
[[ "$(stat -c '%a' "${tighten_lock}")" == "600" ]] \
    || fail "existing lock mode was not tightened via fd: $(stat -c '%a' "${tighten_lock}")"
ok "existing lock file mode is tightened to 0600 through the opened fd"

# --- guard-upgrade holds lock; busy paths; release ack ---------------------

fifo="${work}/guard.fifo"
mkfifo "${fifo}"
guard_out="${work}/guard.out"
guard_err="${work}/guard.err"
env SENTINEL_CONTROL_TESTING=1 SENTINEL_CONTROL_UPGRADE_LOCK="${lock}" SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    python3 "${helper}" <"${fifo}" >"${guard_out}" 2>"${guard_err}" &
guard_pid=$!
exec 3>"${fifo}"
printf 'guard-upgrade\n' >&3
held=0
for _ in $(seq 1 50); do
    if grep -qx 'ok' "${guard_out}" 2>/dev/null; then
        held=1
        break
    fi
    sleep 0.1
done
if ((held == 0)); then
    exec 3>&- || true
    wait "${guard_pid}" 2>/dev/null || true
    fail "guard-upgrade did not reply ok while holding connection"
fi
ok "guard-upgrade replies ok and keeps the lock"

run_req "${lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "second guard-upgrade should be busy: rc=${RC} out=${OUT} err=${ERR}"
assert_clean_output "busy guard output" "${OUT}"

: > "${calls}"
run_req "${lock}" "restart-sentinel"
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "restart-sentinel should be busy while guarded: rc=${RC} out=${OUT}"
[[ ! -s "${calls}" ]] || fail "busy restart-sentinel invoked systemctl"

run_req "${lock}" "reload-suricata"
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "reload-suricata should be busy while guarded: rc=${RC} out=${OUT}"
[[ ! -s "${calls}" ]] || fail "busy reload-suricata invoked systemctl"
ok "busy guard/restart/reload paths reply busy without touching systemctl"

# release: helper closes the lock fd before writing the second ok
printf 'release\n' >&3
released=0
for _ in $(seq 1 50); do
    if [[ "$(grep -c '^ok$' "${guard_out}" 2>/dev/null || true)" -ge 2 ]]; then
        released=1
        break
    fi
    sleep 0.1
done
if ((released == 0)); then
    exec 3>&- || true
    wait "${guard_pid}" 2>/dev/null || true
    fail "guard-upgrade did not acknowledge release"
fi
# Reacquire immediately after the release ack, without waiting for the old
# process to be reaped.
run_req "${lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "lock was not released before release ack: rc=${RC} out=${OUT} err=${ERR}"
exec 3>&-
set +e
wait "${guard_pid}"
guard_rc=$?
set -e
[[ "${guard_rc}" -eq 0 ]] || fail "guard-upgrade release holder exited ${guard_rc}"
[[ "$(cat "${guard_out}")" == $'ok\nok' ]] \
    || fail "guard-upgrade release output was: $(cat "${guard_out}" | tr '\n' ' ')"
[[ ! -s "${guard_err}" ]] || fail "guard-upgrade holder wrote stderr: $(cat "${guard_err}")"
ok "guard-upgrade release ack is ok and the lock is immediately acquirable"

# EOF also releases the lock
fifo_eof="${work}/guard-eof.fifo"
mkfifo "${fifo_eof}"
guard_eof_out="${work}/guard-eof.out"
guard_eof_err="${work}/guard-eof.err"
env SENTINEL_CONTROL_TESTING=1 SENTINEL_CONTROL_UPGRADE_LOCK="${lock}" SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    python3 "${helper}" <"${fifo_eof}" >"${guard_eof_out}" 2>"${guard_eof_err}" &
guard_eof_pid=$!
exec 4>"${fifo_eof}"
printf 'guard-upgrade\n' >&4
eof_held=0
for _ in $(seq 1 50); do
    if grep -qx 'ok' "${guard_eof_out}" 2>/dev/null; then
        eof_held=1
        break
    fi
    sleep 0.1
done
if ((eof_held == 0)); then
    exec 4>&- || true
    wait "${guard_eof_pid}" 2>/dev/null || true
    fail "guard-upgrade EOF holder did not reply ok"
fi
run_req "${lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "guard-upgrade EOF holder did not hold lock: rc=${RC} out=${OUT}"
exec 4>&-
set +e
wait "${guard_eof_pid}"
guard_eof_rc=$?
set -e
[[ "${guard_eof_rc}" -eq 0 ]] || fail "guard-upgrade EOF holder exited ${guard_eof_rc}"
[[ "$(cat "${guard_eof_out}")" == "ok" ]] \
    || fail "guard-upgrade EOF output was: $(cat "${guard_eof_out}")"
[[ ! -s "${guard_eof_err}" ]] || fail "guard-upgrade EOF holder wrote stderr"
run_req "${lock}" "guard-upgrade"
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "lock was not released on EOF: rc=${RC} out=${OUT} err=${ERR}"
ok "guard-upgrade EOF releases the lock"

# --- restart-sentinel: commit gating and 2s delay --------------------------

restart_fifo="${work}/restart.fifo"
mkfifo "${restart_fifo}"
restart_out="${work}/restart.out"
restart_err="${work}/restart.err"
: > "${calls}"
env SENTINEL_CONTROL_TESTING=1 SENTINEL_CONTROL_UPGRADE_LOCK="${lock}" SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    FAKE_SYSTEMCTL_LOG="${calls}" FAKE_SYSTEMCTL_FAIL=0 \
    python3 "${helper}" <"${restart_fifo}" >"${restart_out}" 2>"${restart_err}" &
restart_pid=$!
exec 5>"${restart_fifo}"
printf 'restart-sentinel\n' >&5
restart_ok=0
for _ in $(seq 1 50); do
    if grep -qx 'ok' "${restart_out}" 2>/dev/null; then
        restart_ok=1
        break
    fi
    sleep 0.1
done
if ((restart_ok == 0)); then
    exec 5>&- || true
    wait "${restart_pid}" 2>/dev/null || true
    fail "restart-sentinel did not reply ok"
fi
# Hold past the 2s restart delay without sending commit: systemctl must not run.
sleep 2.2
[[ ! -s "${calls}" ]] \
    || fail "restart-sentinel ran systemctl before commit: $(cat "${calls}")"
kill -0 "${restart_pid}" 2>/dev/null \
    || fail "restart-sentinel exited before commit"
commit_ns="$(date +%s%N)"
printf 'commit\n' >&5
commit_ack=0
for _ in $(seq 1 30); do
    if [[ "$(grep -c '^ok$' "${restart_out}" 2>/dev/null || true)" -ge 2 ]]; then
        commit_ack=1
        break
    fi
    sleep 0.05
done
if ((commit_ack == 0)); then
    exec 5>&- || true
    wait "${restart_pid}" 2>/dev/null || true
    fail "restart-sentinel did not reply a second ok after commit"
fi
ack_ns="$(date +%s%N)"
ack_ms=$(( (ack_ns - commit_ns) / 1000000 ))
[[ "${ack_ms}" -lt 1500 ]] \
    || fail "restart-sentinel acknowledged commit too slowly (${ack_ms}ms)"
[[ ! -s "${calls}" ]] \
    || fail "restart-sentinel ran systemctl before second commit ack: $(cat "${calls}")"
kill -0 "${restart_pid}" 2>/dev/null \
    || fail "restart-sentinel exited before the 2s delay"
exec 5>&-
set +e
wait "${restart_pid}"
restart_rc=$?
set -e
[[ "${restart_rc}" -eq 0 ]] || fail "restart-sentinel failed: rc=${restart_rc}"
[[ "$(cat "${restart_out}")" == $'ok\nok' ]] \
    || fail "restart-sentinel stdout was: $(cat "${restart_out}")"
[[ "$(call_args)" == "restart sentinel.service" ]] \
    || fail "restart-sentinel call log: $(cat "${calls}")"
call_ns="$(awk 'END { print $1 }' "${calls}")"
elapsed_ms=$(( (call_ns - commit_ns) / 1000000 ))
[[ "${elapsed_ms}" -ge 1800 ]] \
    || fail "restart-sentinel restarted too soon after commit (${elapsed_ms}ms)"
ack_to_call_ms=$(( (call_ns - ack_ns) / 1000000 ))
[[ "${ack_to_call_ms}" -ge 1500 ]] \
    || fail "restart-sentinel did not sleep 2s after commit ack (${ack_to_call_ms}ms)"
restart_err_text="$(cat "${restart_err}")"
assert_clean_output "restart-sentinel stderr" "${restart_err_text}"
[[ "${restart_err_text}" == *"restart-sentinel: sentinel.service restarted"* ]] \
    || fail "restart-sentinel did not log success to stderr: ${restart_err_text}"
ok "restart-sentinel sends second ok immediately after commit, then sleeps 2s"

# Broken commit-ack pipe falls back to restarting after the 2s delay
ack_in_fifo="${work}/restart-ack-in.fifo"
ack_out_fifo="${work}/restart-ack-out.fifo"
mkfifo "${ack_in_fifo}" "${ack_out_fifo}"
ack_err="${work}/restart-ack.err"
: > "${calls}"
exec 6<>"${ack_out_fifo}"
env SENTINEL_CONTROL_TESTING=1 SENTINEL_CONTROL_UPGRADE_LOCK="${lock}" SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    FAKE_SYSTEMCTL_LOG="${calls}" FAKE_SYSTEMCTL_FAIL=0 \
    python3 "${helper}" <"${ack_in_fifo}" >"${ack_out_fifo}" 2>"${ack_err}" 6>&- &
ack_pid=$!
exec 7>"${ack_in_fifo}"
printf 'restart-sentinel\n' >&7
ack_line=""
IFS= read -r -t 5 ack_line <&6 || true
if [[ "${ack_line}" != "ok" ]]; then
    exec 6>&- || true
    exec 7>&- || true
    wait "${ack_pid}" 2>/dev/null || true
    fail "restart-sentinel ack-failure setup did not get first ok: ${ack_line}"
fi
# Close the only reader; the helper's second ok write must hit EPIPE/SIGPIPE.
exec 6>&-
ack_commit_ns="$(date +%s%N)"
printf 'commit\n' >&7
exec 7>&-
set +e
wait "${ack_pid}"
ack_rc=$?
set -e
[[ "${ack_rc}" -eq 0 ]] || fail "restart-sentinel ack-failure exited ${ack_rc}"
[[ "$(call_args)" == "restart sentinel.service" ]] \
    || fail "restart-sentinel ack-failure call log: $(cat "${calls}")"
ack_call_ns="$(awk 'END { print $1 }' "${calls}")"
ack_elapsed_ms=$(( (ack_call_ns - ack_commit_ns) / 1000000 ))
[[ "${ack_elapsed_ms}" -ge 1800 ]] \
    || fail "restart-sentinel ack-failure restarted too soon (${ack_elapsed_ms}ms)"
ack_err_text="$(cat "${ack_err}")"
while IFS= read -r err_line; do
    assert_clean_output "restart ack-failure stderr line" "${err_line}"
done <<< "${ack_err_text}"
[[ "${ack_err_text}" == *"could not send commit ack"* ]] \
    || fail "restart ack failure was not logged: ${ack_err_text}"
[[ "${ack_err_text}" == *"restart-sentinel: sentinel.service restarted"* ]] \
    || fail "restart ack-failure did not log success: ${ack_err_text}"
ok "restart-sentinel still restarts when the commit ack write fails"

# EOF fallback after ok still restarts after 2 seconds
: > "${calls}"
start_sec="$(date +%s)"
run_req "${lock}" "restart-sentinel"
elapsed=$(( $(date +%s) - start_sec ))
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "restart-sentinel EOF fallback failed: rc=${RC} out=${OUT} err=${ERR}"
[[ "${elapsed}" -ge 2 ]] \
    || fail "restart-sentinel EOF fallback did not wait 2s (elapsed=${elapsed}s)"
[[ "$(call_args)" == "restart sentinel.service" ]] \
    || fail "restart-sentinel EOF call log: $(cat "${calls}")"
assert_clean_output "restart EOF stderr" "${ERR}"
[[ "${ERR}" == *"restart-sentinel: sentinel.service restarted"* ]] \
    || fail "restart EOF did not log success to stderr: ${ERR}"
ok "restart-sentinel EOF fallback waits 2s and runs systemctl restart"

: > "${calls}"
FAKE_SYSTEMCTL_FAIL=1 run_req "${lock}" "restart-sentinel"
[[ "${RC}" -ne 0 ]] || fail "failing restart-sentinel exited 0"
[[ "${OUT}" == "ok" ]] || fail "failing restart-sentinel stdout was: ${OUT}"
[[ "$(call_args)" == "restart sentinel.service" ]] \
    || fail "failing restart-sentinel call log: $(cat "${calls}")"
assert_clean_output "restart failure output" "${OUT}"
assert_clean_output "restart failure stderr" "${ERR}"
[[ "${ERR}" == *"restart-sentinel: systemctl restart sentinel.service failed (rc=1)"* ]] \
    || fail "restart failure not logged to stderr: ${ERR}"
[[ "${ERR}" == *"first line second line"* ]] \
    || fail "restart failure detail was not flattened/sanitised: ${ERR}"
ok "restart-sentinel logs sanitised failures to stderr and exits with systemctl status"

# --- reload-suricata success and failure ----------------------------------

: > "${calls}"
FAKE_SYSTEMCTL_FAIL=0 run_req "${lock}" "reload-suricata"
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "reload-suricata success failed: rc=${RC} out=${OUT} err=${ERR}"
[[ "$(call_args)" == "reload suricata.service" ]] \
    || fail "reload-suricata call log: $(cat "${calls}")"
assert_clean_output "reload success output" "${OUT}"
assert_clean_output "reload success stderr" "${ERR}"
ok "reload-suricata calls systemctl reload suricata.service and replies ok"

: > "${calls}"
FAKE_SYSTEMCTL_FAIL=1 run_req "${lock}" "reload-suricata"
[[ "${RC}" -ne 0 ]] || fail "failing reload-suricata exited 0"
[[ "${OUT}" == error\ reload-suricata* ]] \
    || fail "failing reload-suricata output was: ${OUT}"
assert_clean_output "reload failure output" "${OUT}"
[[ "${OUT}" == *"first line second line"* ]] \
    || fail "reload failure detail was not flattened/sanitised: ${OUT}"
[[ "$(call_args)" == "reload suricata.service" ]] \
    || fail "failing reload-suricata call log: $(cat "${calls}")"
ok "reload-suricata failures reply a sanitised one-line error and exit non-zero"

# --- unsafe state-dir / lock shapes are rejected ---------------------------

outside="${work}/outside"
mkdir -p "${outside}"
ln -s "${outside}" "${work}/link-state"
run_req "${work}/link-state/.upgrade-rollback.lock" "guard-upgrade"
[[ "${RC}" -ne 0 ]] || fail "symlink state dir was accepted"
[[ "${OUT}" == error\ * ]] || fail "symlink state dir reply was: ${OUT}"
assert_clean_output "symlink state output" "${OUT}"
[[ ! -e "${outside}/.upgrade-rollback.lock" ]] \
    || fail "symlink state dir created a lock outside"
ok "symlink state directory is rejected"

badstate="${work}/badlock"
mkdir -p "${badstate}"
chmod 0700 "${badstate}"
ln -s "${work}/target-lock" "${badstate}/.upgrade-rollback.lock"
run_req "${badstate}/.upgrade-rollback.lock" "guard-upgrade"
[[ "${RC}" -ne 0 ]] || fail "symlink lock file was accepted"
[[ "${OUT}" == error\ * ]] || fail "symlink lock reply was: ${OUT}"
assert_clean_output "symlink lock output" "${OUT}"
[[ ! -e "${work}/target-lock" ]] || fail "symlink lock target was created"
ok "symlink lock file is rejected"

notdir="${work}/not-a-dir"
printf 'x\n' > "${notdir}"
run_req "${notdir}/.upgrade-rollback.lock" "guard-upgrade"
[[ "${RC}" -ne 0 ]] || fail "non-directory state path was accepted"
[[ "${OUT}" == error\ * ]] || fail "non-directory state reply was: ${OUT}"
assert_clean_output "non-directory state output" "${OUT}"
ok "non-directory state path is rejected"

wide_state="${work}/wide-writable-state"
mkdir -p "${wide_state}"
chmod 0770 "${wide_state}"
run_req "${wide_state}/.upgrade-rollback.lock" "guard-upgrade"
[[ "${RC}" -ne 0 ]] || fail "group-writable state directory was accepted"
[[ "${OUT}" == error\ * ]] || fail "wide state dir reply was: ${OUT}"
assert_clean_output "wide state output" "${OUT}"
[[ ! -e "${wide_state}/.upgrade-rollback.lock" ]] \
    || fail "group-writable state dir created a lock file"
[[ "$(stat -c '%a' "${wide_state}")" == "770" ]] \
    || fail "helper changed existing state directory mode"
ok "existing group-writable state directory is rejected without chmod"

# --- NTP protocol tests ----------------------------------------------------

ntp_calls="${work}/ntp-systemctl.log"
: > "${ntp_calls}"
ntp_etc=""
ntp_lock="${work}/ntp-lock/.ntp-control.lock"
ntp_scenario="timesyncd-active"
run_ntp() {
    local input="$1"
    set +e
    OUT="$(printf '%s' "${input}" | env \
        SENTINEL_CONTROL_TESTING=1 \
        SENTINEL_CONTROL_UPGRADE_LOCK="${work}/ntp-state/.upgrade-rollback.lock" \
        SENTINEL_CONTROL_NTP_LOCK="${ntp_lock}" \
        SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
        SENTINEL_CONTROL_NTP_ETC="${ntp_etc}" \
        FAKE_SYSTEMCTL_LOG="${ntp_calls}" \
        FAKE_SYSTEMCTL_FAIL="${FAKE_SYSTEMCTL_FAIL:-0}" \
        FAKE_SYSTEMCTL_FAIL_MATCH="${FAKE_SYSTEMCTL_FAIL_MATCH:-}" \
        FAKE_SYSTEMCTL_NTP_SCENARIO="${ntp_scenario}" \
        FAKE_SYSTEMCTL_STATE_DIR="${FAKE_SYSTEMCTL_STATE_DIR:-}" \
        FAKE_TIMEDATECTL_FAIL="${FAKE_TIMEDATECTL_FAIL:-0}" \
        FAKE_TIMESYNC_STATUS_FAIL="${FAKE_TIMESYNC_STATUS_FAIL:-0}" \
        FAKE_CHRONYC_FAIL="${FAKE_CHRONYC_FAIL:-0}" \
        FAKE_CHRONY_OFFSET_MODE="${FAKE_CHRONY_OFFSET_MODE:-fast}" \
        FAKE_CHRONY_LEAP="${FAKE_CHRONY_LEAP:-Normal}" \
        FAKE_CHRONY_REF_ID="${FAKE_CHRONY_REF_ID:-1A2B3C4D}" \
        FAKE_CHRONY_REF_NAME="${FAKE_CHRONY_REF_NAME:-3.debian.pool.ntp.org}" \
        FAKE_CHRONY_REFTIME="${FAKE_CHRONY_REFTIME:-Sun Dec 20 04:00:00 2026}" \
        FAKE_NTPSYNCHRONIZED="${FAKE_NTPSYNCHRONIZED:-yes}" \
        FAKE_TIMESYNC_OFFSET="${FAKE_TIMESYNC_OFFSET:-+52.094ms}" \
        FAKE_TIMESYNC_ADDR="${FAKE_TIMESYNC_ADDR:-216.229.0.50}" \
        FAKE_TIMESYNC_SERVER="${FAKE_TIMESYNC_SERVER:-3.debian.pool.ntp.org}" \
        FAKE_RECEIVE_TS="${FAKE_RECEIVE_TS:-Sun 2026-12-20 04:02:11 UTC}" \
        python3 "${helper}" 2>"${work}/ntp-stderr")"
    RC=$?
    set -e
    ERR="$(cat "${work}/ntp-stderr")"
}

status_check() {
    local desc="$1" expr="$2"
    python3 - "${OUT}" "${expr}" <<'PY' || fail "${desc}: status check failed (${OUT})"
import json
import sys

out, expr = sys.argv[1], sys.argv[2]
assert out.startswith("ok "), repr(out)
assert "\n" not in out and "\r" not in out, repr(out)
body = out[3:]
assert len(body.encode("utf-8")) <= 4096, len(body.encode("utf-8"))
o = json.loads(body)
keys = [
    "service", "available", "active", "synchronized", "server",
    "server_address", "offset_ms", "last_sync", "managed", "message",
]
assert list(o.keys()) == keys, list(o.keys())


def near(a, b, eps=1e-6):
    return (
        isinstance(a, (int, float))
        and not isinstance(a, bool)
        and abs(a - b) < eps
    )


assert eval(expr, {"near": near}, {"o": o}), expr
PY
    ok "${desc}"
}

assert_ntp_error() {
    local desc="$1" code="$2"
    [[ "${RC}" -ne 0 ]] || fail "${desc}: expected non-zero exit, got 0 (${OUT})"
    [[ "${OUT}" == "error ${code}: "* ]] \
        || fail "${desc}: unexpected error output: ${OUT}"
    assert_clean_output "${desc}" "${OUT}"
    (( ${#OUT} <= 300 )) || fail "${desc}: error reply exceeds 300 chars (${#OUT})"
}

ntp_call_args() {
    awk '{ $1 = ""; sub(/^ /, ""); print }' "${ntp_calls}"
}

ntp_etc="${work}/etc"
mkdir -p "${ntp_etc}/systemd/timesyncd.conf.d" "${ntp_etc}/chrony/sources.d"
chmod 0755 "${ntp_etc}" "${ntp_etc}/systemd" \
    "${ntp_etc}/systemd/timesyncd.conf.d" "${ntp_etc}/chrony" \
    "${ntp_etc}/chrony/sources.d"
cat > "${ntp_etc}/chrony/chrony.conf" <<'EOF'
# test chrony configuration
confdir /etc/chrony/conf.d
    sourcedir     /etc/chrony/sources.d   # managed drop-in directory
pool 2.debian.pool.ntp.org iburst
EOF
chmod 0644 "${ntp_etc}/chrony/chrony.conf"

# ntp-status: systemd-timesyncd
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status timesyncd failed: rc=${RC} out=${OUT} err=${ERR}"
status_check "ntp-status reports timesyncd state" \
    'o["service"] == "systemd-timesyncd" and o["available"] is True and o["active"] is True and o["synchronized"] is True and o["server"] == "3.debian.pool.ntp.org" and o["server_address"] == "216.229.0.50" and near(o["offset_ms"], 52.094) and o["last_sync"] == "2026-12-20T04:02:11Z" and o["managed"] is False and o["message"] is None'

# ntp-status: chrony (fast offset, synchronised)
ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status chrony failed: rc=${RC} out=${OUT} err=${ERR}"
status_check "ntp-status reports chrony state" \
    'o["service"] == "chrony" and o["available"] is True and o["active"] is True and o["synchronized"] is True and o["server"] == "3.debian.pool.ntp.org" and o["server_address"] == "1A2B3C4D" and near(o["offset_ms"], 0.012345) and o["last_sync"] == "2026-12-20T04:00:00Z" and o["managed"] is False and o["message"] is None'

# ntp-status: chrony slow offset and non-Normal leap status
ntp_scenario="chrony-active"
: > "${ntp_calls}"
FAKE_CHRONY_OFFSET_MODE=slow FAKE_CHRONY_LEAP="Not synchronised" run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status chrony slow failed: rc=${RC} out=${OUT} err=${ERR}"
status_check "ntp-status parses slow offset and non-normal leap status" \
    'o["service"] == "chrony" and o["synchronized"] is False and near(o["offset_ms"], -0.012345) and o["message"] is None'

# ntp-status: no supported service degrades to ok JSON
ntp_scenario="none"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status none failed: rc=${RC} out=${OUT} err=${ERR}"
expected_none_status='ok {"service":null,"available":false,"active":false,"synchronized":null,"server":null,"server_address":null,"offset_ms":null,"last_sync":null,"managed":false,"message":"no supported NTP service found"}'
[[ "${OUT}" == "${expected_none_status}" ]] \
    || fail "no-service status mismatch: ${OUT}"
assert_clean_output "no-service status" "${OUT}"
ok "ntp-status with no service returns the fixed degraded JSON"

# ntp-status: priority (chrony active wins; inactive prefers chrony loaded)
ntp_scenario="both-active"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status both-active failed: ${OUT}"
status_check "ntp-status prefers active chrony over active timesyncd" \
    'o["service"] == "chrony" and o["active"] is True'
ntp_scenario="both-inactive"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status both-inactive failed: ${OUT}"
status_check "ntp-status prefers loaded chrony when neither is active" \
    'o["service"] == "chrony" and o["available"] is True and o["active"] is False'

# ntp-status: partial timedatectl failures keep available fields + message
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
FAKE_TIMEDATECTL_FAIL=1 run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status degraded failed: ${OUT}"
status_check "ntp-status degrades when all timedatectl calls fail" \
    'o["service"] == "systemd-timesyncd" and o["available"] is True and o["synchronized"] is None and o["server"] is None and o["offset_ms"] is None and o["last_sync"] is None and isinstance(o["message"], str) and o["message"] != ""'
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
FAKE_TIMESYNC_STATUS_FAIL=1 run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status fallback failed: ${OUT}"
status_check "ntp-status falls back to show-timesync when timesync-status fails" \
    'o["service"] == "systemd-timesyncd" and o["synchronized"] is True and o["server"] == "3.debian.pool.ntp.org" and o["server_address"] == "216.229.0.50" and o["offset_ms"] is None and o["last_sync"] == "2026-12-20T04:02:11Z" and isinstance(o["message"], str) and o["message"] != ""'

# apply-ntp: timesyncd write, content/mode and systemctl order
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["3.debian.pool.ntp.org","192.0.2.10","::1","2001:db8::1","::ffff:192.0.2.1","::"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp timesyncd failed: rc=${RC} out=${OUT} err=${ERR}"
sentinel_ts="${ntp_etc}/systemd/timesyncd.conf.d/sentinel.conf"
cat > "${work}/expected-timesyncd.conf" <<'EOF'
# Managed by Sentinel (sentinel-control). Do not edit; changes are overwritten.
[Time]
NTP=3.debian.pool.ntp.org 192.0.2.10 ::1 2001:db8::1 ::ffff:192.0.2.1 ::
EOF
cmp -s "${work}/expected-timesyncd.conf" "${sentinel_ts}" \
    || fail "timesyncd sentinel.conf content mismatch: $(cat "${sentinel_ts}")"
[[ "$(stat -c '%a' "${sentinel_ts}")" == "644" ]] \
    || fail "timesyncd sentinel.conf mode is $(stat -c '%a' "${sentinel_ts}")"
[[ "$(find "${ntp_etc}/systemd/timesyncd.conf.d" -mindepth 1 -maxdepth 1 | wc -l)" == "1" ]] \
    || fail "timesyncd directory has leftover temporary files"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 4 ]] \
    || fail "unexpected timesyncd apply call count: ${ntp_lines[*]}"
[[ "${ntp_lines[0]}" == "show -p LoadState -p UnitFileState -p ActiveState systemd-timesyncd.service" ]] \
    || fail "call 0: ${ntp_lines[0]}"
[[ "${ntp_lines[1]}" == "show -p LoadState -p UnitFileState -p ActiveState chrony.service" ]] \
    || fail "call 1: ${ntp_lines[1]}"
[[ "${ntp_lines[2]}" == "enable --now systemd-timesyncd.service" ]] \
    || fail "call 2: ${ntp_lines[2]}"
[[ "${ntp_lines[3]}" == "restart systemd-timesyncd.service" ]] \
    || fail "call 3: ${ntp_lines[3]}"
ok "apply-ntp writes timesyncd drop-in 0644 and enables then restarts the unit"

ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 ]] || fail "ntp-status managed failed: ${OUT}"
status_check "ntp-status reports managed=true for the sentinel drop-in" \
    'o["service"] == "systemd-timesyncd" and o["managed"] is True'

# apply-ntp enabled=false: remove drop-in and disable unit
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":false,"servers":[]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp disable failed: rc=${RC} out=${OUT} err=${ERR}"
[[ ! -e "${sentinel_ts}" ]] || fail "apply-ntp enabled=false left sentinel.conf behind"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 3 && "${ntp_lines[2]}" == "disable --now systemd-timesyncd.service" ]] \
    || fail "unexpected disable calls: ${ntp_lines[*]}"
ok "apply-ntp enabled=false removes the drop-in and disables the unit"

# enabled=false with non-empty valid servers is accepted and validates servers
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":false,"servers":["ntp.example.com"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp disabled non-empty servers failed: rc=${RC} out=${OUT} err=${ERR}"
[[ ! -e "${sentinel_ts}" ]] || fail "disabled non-empty apply wrote sentinel.conf"

# apply-ntp: chrony write and disable
ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com","::1","2001:db8::1","::ffff:192.0.2.1"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp chrony failed: rc=${RC} out=${OUT} err=${ERR}"
sentinel_chrony="${ntp_etc}/chrony/sources.d/sentinel.sources"
cat > "${work}/expected-chrony.sources" <<'EOF'
# Managed by Sentinel (sentinel-control). Do not edit; changes are overwritten.
server ntp.example.com iburst
server ::1 iburst
server 2001:db8::1 iburst
server ::ffff:192.0.2.1 iburst
EOF
cmp -s "${work}/expected-chrony.sources" "${sentinel_chrony}" \
    || fail "chrony sentinel.sources content mismatch: $(cat "${sentinel_chrony}")"
[[ "$(stat -c '%a' "${sentinel_chrony}")" == "644" ]] \
    || fail "chrony sentinel.sources mode is $(stat -c '%a' "${sentinel_chrony}")"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 4 \
    && "${ntp_lines[2]}" == "enable --now chrony.service" \
    && "${ntp_lines[3]}" == "reload-or-restart chrony.service" ]] \
    || fail "unexpected chrony apply calls: ${ntp_lines[*]}"
ok "apply-ntp writes chrony sources and reloads chrony.service"

ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":false,"servers":[]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp chrony disable failed: rc=${RC} out=${OUT} err=${ERR}"
[[ ! -e "${sentinel_chrony}" ]] || fail "chrony disable left sentinel.sources behind"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 3 && "${ntp_lines[2]}" == "disable --now chrony.service" ]] \
    || fail "unexpected chrony disable calls: ${ntp_lines[*]}"
ok "apply-ntp enabled=false removes the chrony sources file and disables chrony"

# apply-ntp still enables a loaded-but-inactive service
ntp_etc="${work}/etc"
ntp_scenario="timesyncd-inactive"
sentinel_ts="${ntp_etc}/systemd/timesyncd.conf.d/sentinel.conf"
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp on loaded inactive service failed: rc=${RC} out=${OUT} err=${ERR}"
[[ -f "${sentinel_ts}" ]] || fail "apply-ntp loaded inactive did not write sentinel.conf"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 4 \
    && "${ntp_lines[2]}" == "enable --now systemd-timesyncd.service" \
    && "${ntp_lines[3]}" == "restart systemd-timesyncd.service" ]] \
    || fail "unexpected loaded-inactive apply calls: ${ntp_lines[*]}"
ntp_scenario="timesyncd-inactive"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":false,"servers":[]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "apply-ntp disable on loaded inactive service failed: rc=${RC} out=${OUT} err=${ERR}"
[[ ! -e "${sentinel_ts}" ]] || fail "loaded-inactive disable left sentinel.conf"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 3 \
    && "${ntp_lines[2]}" == "disable --now systemd-timesyncd.service" ]] \
    || fail "unexpected loaded-inactive disable calls: ${ntp_lines[*]}"
ok "apply-ntp still enables/disables a loaded-but-inactive service"

# chrony.conf missing sourcedir
etc_noinc="${work}/etc-noinc"
mkdir -p "${etc_noinc}/chrony/sources.d" "${etc_noinc}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_noinc}" "${etc_noinc}/chrony" \
    "${etc_noinc}/chrony/sources.d" "${etc_noinc}/systemd" \
    "${etc_noinc}/systemd/timesyncd.conf.d"
printf '# no include here\nconfdir /etc/chrony/conf.d\n' > "${etc_noinc}/chrony/chrony.conf"
chmod 0644 "${etc_noinc}/chrony/chrony.conf"
ntp_etc="${etc_noinc}"
ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "chrony.conf missing sourcedir" "ntp_chrony_include_missing"
[[ "${OUT}" == "error ntp_chrony_include_missing: chrony.conf does not include /etc/chrony/sources.d" ]] \
    || fail "unexpected include error detail: ${OUT}"
[[ ! -e "${etc_noinc}/chrony/sources.d/sentinel.sources" ]] \
    || fail "chrony include failure wrote sentinel.sources"
[[ "$(ntp_call_args | wc -l)" -eq 2 ]] \
    || fail "chrony include failure called beyond detection: $(ntp_call_args)"
ok "chrony.conf without sourcedir is rejected with ntp_chrony_include_missing"

# chrony.conf with a commented-out sourcedir line is also rejected
etc_commented="${work}/etc-commented"
mkdir -p "${etc_commented}/chrony/sources.d" "${etc_commented}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_commented}" "${etc_commented}/chrony" \
    "${etc_commented}/chrony/sources.d" "${etc_commented}/systemd" \
    "${etc_commented}/systemd/timesyncd.conf.d"
printf '# sourcedir /etc/chrony/sources.d\nconfdir /etc/chrony/conf.d\n' \
    > "${etc_commented}/chrony/chrony.conf"
chmod 0644 "${etc_commented}/chrony/chrony.conf"
ntp_etc="${etc_commented}"
ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "commented sourcedir" "ntp_chrony_include_missing"
ok "commented-out sourcedir is not accepted as an include"

# missing drop-in directory -> ntp_dir_missing (never created)
etc_missing="${work}/etc-missing"
mkdir -p "${etc_missing}/systemd" "${etc_missing}/chrony/sources.d"
chmod 0755 "${etc_missing}" "${etc_missing}/systemd" \
    "${etc_missing}/chrony" "${etc_missing}/chrony/sources.d"
printf 'sourcedir /etc/chrony/sources.d\n' > "${etc_missing}/chrony/chrony.conf"
chmod 0644 "${etc_missing}/chrony/chrony.conf"
ntp_etc="${etc_missing}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "missing timesyncd.conf.d" "ntp_dir_missing"
[[ ! -e "${etc_missing}/systemd/timesyncd.conf.d" ]] \
    || fail "helper created missing timesyncd.conf.d"
[[ "$(ntp_call_args | wc -l)" -eq 2 ]] \
    || fail "missing directory failure ran beyond detection: $(ntp_call_args)"
ok "missing NTP drop-in directory is rejected without creating it"

# unsafe directory/file shapes
etc_symdir="${work}/etc-symdir"
mkdir -p "${etc_symdir}/systemd" "${work}/symdir-target"
ln -s "${work}/symdir-target" "${etc_symdir}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_symdir}" "${etc_symdir}/systemd" "${work}/symdir-target"
ntp_etc="${etc_symdir}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "symlink config directory" "ntp_write_failed"
[[ -z "$(ls -A "${work}/symdir-target")" ]] \
    || fail "symlink config directory target was written"
[[ "$(ntp_call_args | wc -l)" -eq 2 ]] \
    || fail "symlink directory failure ran beyond detection"
ok "symlink NTP configuration directory is rejected"

etc_filelink="${work}/etc-filelink"
mkdir -p "${etc_filelink}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_filelink}" "${etc_filelink}/systemd" \
    "${etc_filelink}/systemd/timesyncd.conf.d"
printf 'outside\n' > "${work}/outside-ntp-target"
ln -s "${work}/outside-ntp-target" \
    "${etc_filelink}/systemd/timesyncd.conf.d/sentinel.conf"
ntp_etc="${etc_filelink}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "symlink target file" "ntp_write_failed"
[[ "$(cat "${work}/outside-ntp-target")" == "outside" ]] \
    || fail "symlink target file was modified"
[[ -L "${etc_filelink}/systemd/timesyncd.conf.d/sentinel.conf" ]] \
    || fail "symlink target file was replaced"
ok "symlink sentinel drop-in file target is rejected"

etc_wide="${work}/etc-wide"
mkdir -p "${etc_wide}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_wide}" "${etc_wide}/systemd"
chmod 0775 "${etc_wide}/systemd/timesyncd.conf.d"
ntp_etc="${etc_wide}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
assert_ntp_error "group-writable directory" "ntp_write_failed"
[[ ! -e "${etc_wide}/systemd/timesyncd.conf.d/sentinel.conf" ]] \
    || fail "group-writable directory was written"
[[ "$(stat -c '%a' "${etc_wide}/systemd/timesyncd.conf.d")" == "775" ]] \
    || fail "helper changed group-writable directory mode"
ok "group-writable NTP configuration directory is rejected"

# unwritable (0555) directory yields a single-line ntp_write_failed, not a traceback
etc_ro="${work}/etc-readonly"
mkdir -p "${etc_ro}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_ro}" "${etc_ro}/systemd"
chmod 0555 "${etc_ro}/systemd/timesyncd.conf.d"
ntp_etc="${etc_ro}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
if [[ "$(id -u)" -ne 0 ]]; then
    run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
    assert_ntp_error "read-only NTP directory" "ntp_write_failed"
    [[ "${OUT}" != *"Traceback"* && "${ERR}" != *"Traceback"* ]] \
        || fail "read-only directory produced a traceback: out=${OUT} err=${ERR}"
    [[ ! -e "${etc_ro}/systemd/timesyncd.conf.d/sentinel.conf" ]] \
        || fail "read-only directory wrote sentinel.conf"
    [[ -z "$(find "${etc_ro}/systemd/timesyncd.conf.d" -name '.sentinel.conf.tmp.*')" ]] \
        || fail "read-only directory left temp files"
    ok "unwritable NTP directory returns a one-line ntp_write_failed error"
else
    log "SKIP read-only directory EACCES test (running as root)"
fi
chmod 0755 "${etc_ro}/systemd/timesyncd.conf.d"

# systemctl failure restores previous content
ntp_etc="${work}/etc"
ntp_scenario="timesyncd-active"
sentinel_ts="${ntp_etc}/systemd/timesyncd.conf.d/sentinel.conf"
printf 'old config line\n' > "${sentinel_ts}"
chmod 0644 "${sentinel_ts}"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_FAIL_MATCH="enable --now" \
    run_ntp $'apply-ntp\n{"enabled":true,"servers":["new.example.com"]}\n'
assert_ntp_error "systemctl enable failure" "ntp_service_failed"
[[ "${OUT}" == *"first line second line"* ]] \
    || fail "systemctl failure detail was not sanitised: ${OUT}"
[[ "$(cat "${sentinel_ts}")" == "old config line" ]] \
    || fail "rollback did not restore old sentinel.conf: $(cat "${sentinel_ts}")"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 5 \
    && "${ntp_lines[2]}" == "enable --now systemd-timesyncd.service" \
    && "${ntp_lines[3]}" == "show -p LoadState -p UnitFileState -p ActiveState systemd-timesyncd.service" \
    && "${ntp_lines[4]}" == "restart systemd-timesyncd.service" ]] \
    || fail "unexpected rollback calls: ${ntp_lines[*]}"
[[ "$(find "${ntp_etc}/systemd/timesyncd.conf.d" -name '.sentinel.conf.tmp.*' | wc -l)" == "0" ]] \
    || fail "rollback left temporary files"
ok "systemctl failure restores the previous drop-in and returns ntp_service_failed"

# systemctl failure with no previous file removes the new file
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_FAIL_MATCH="enable --now" \
    run_ntp $'apply-ntp\n{"enabled":true,"servers":["new.example.com"]}\n'
assert_ntp_error "systemctl failure without old file" "ntp_service_failed"
[[ ! -e "${sentinel_ts}" ]] \
    || fail "rollback did not remove newly created drop-in"
ok "rollback removes the drop-in when it did not exist before"

# systemctl failure during disable restores the old file
printf 'old disabled config\n' > "${sentinel_ts}"
chmod 0644 "${sentinel_ts}"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_FAIL_MATCH="disable --now" \
    run_ntp $'apply-ntp\n{"enabled":false,"servers":[]}\n'
assert_ntp_error "systemctl disable failure" "ntp_service_failed"
[[ "$(cat "${sentinel_ts}")" == "old disabled config" ]] \
    || fail "disable failure did not restore sentinel.conf"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 5 \
    && "${ntp_lines[2]}" == "disable --now systemd-timesyncd.service" \
    && "${ntp_lines[3]}" == "show -p LoadState -p UnitFileState -p ActiveState systemd-timesyncd.service" \
    && "${ntp_lines[4]}" == "restart systemd-timesyncd.service" ]] \
    || fail "unexpected disable rollback calls: ${ntp_lines[*]}"
rm -f "${sentinel_ts}"
ok "systemctl disable failure restores the previous drop-in and returns ntp_service_failed"

# enable --now succeeds, later reload/restart fails: state rollback stops/disables
stateful_dir="${work}/systemctl-state"
mkdir -p "${stateful_dir}"
chmod 0700 "${stateful_dir}"
ts_key="systemd_timesyncd_service"
chrony_key="chrony_service"
printf 'loaded\n' > "${stateful_dir}/${ts_key}.load"
printf 'disabled\n' > "${stateful_dir}/${ts_key}.unitfile"
printf 'inactive\n' > "${stateful_dir}/${ts_key}.active"
printf 'not-found\n' > "${stateful_dir}/${chrony_key}.load"
printf '\n' > "${stateful_dir}/${chrony_key}.unitfile"
printf 'inactive\n' > "${stateful_dir}/${chrony_key}.active"
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_STATE_DIR="${stateful_dir}" \
    FAKE_SYSTEMCTL_FAIL_MATCH="restart systemd-timesyncd.service" \
    run_ntp $'apply-ntp\n{"enabled":true,"servers":["new.example.com"]}\n'
assert_ntp_error "stateful apply rollback" "ntp_service_failed"
[[ ! -e "${sentinel_ts}" ]] || fail "stateful rollback left sentinel.conf"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 7 ]] \
    || fail "unexpected stateful rollback call count: ${ntp_lines[*]}"
[[ "${ntp_lines[2]}" == "enable --now systemd-timesyncd.service" ]] \
    || fail "stateful call 2: ${ntp_lines[2]}"
[[ "${ntp_lines[3]}" == "restart systemd-timesyncd.service" ]] \
    || fail "stateful call 3: ${ntp_lines[3]}"
[[ "${ntp_lines[4]}" == "show -p LoadState -p UnitFileState -p ActiveState systemd-timesyncd.service" ]] \
    || fail "stateful call 4: ${ntp_lines[4]}"
[[ "${ntp_lines[5]}" == "stop systemd-timesyncd.service" ]] \
    || fail "stateful call 5: ${ntp_lines[5]}"
[[ "${ntp_lines[6]}" == "disable systemd-timesyncd.service" ]] \
    || fail "stateful call 6: ${ntp_lines[6]}"
[[ "$(cat "${stateful_dir}/${ts_key}.unitfile")" == "disabled" ]] \
    || fail "unitfile state was not restored to disabled"
[[ "$(cat "${stateful_dir}/${ts_key}.active")" == "inactive" ]] \
    || fail "active state was not restored to inactive"
ok "failed restart rollback restores UnitFileState/ActiveState via stop/disable"

# previous ActiveState=failed (not active) and now active: rollback stops it
stateful_failed_dir="${work}/systemctl-state-failed"
mkdir -p "${stateful_failed_dir}"
chmod 0700 "${stateful_failed_dir}"
printf 'loaded\n' > "${stateful_failed_dir}/${ts_key}.load"
printf 'enabled\n' > "${stateful_failed_dir}/${ts_key}.unitfile"
printf 'failed\n' > "${stateful_failed_dir}/${ts_key}.active"
printf 'not-found\n' > "${stateful_failed_dir}/${chrony_key}.load"
printf '\n' > "${stateful_failed_dir}/${chrony_key}.unitfile"
printf 'inactive\n' > "${stateful_failed_dir}/${chrony_key}.active"
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_STATE_DIR="${stateful_failed_dir}" \
    FAKE_SYSTEMCTL_FAIL_MATCH="restart systemd-timesyncd.service" \
    run_ntp $'apply-ntp\n{"enabled":true,"servers":["new.example.com"]}\n'
assert_ntp_error "stateful failed-state apply rollback" "ntp_service_failed"
[[ ! -e "${sentinel_ts}" ]] || fail "failed-state rollback left sentinel.conf"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 6 ]] \
    || fail "unexpected failed-state rollback call count: ${ntp_lines[*]}"
[[ "${ntp_lines[4]}" == "show -p LoadState -p UnitFileState -p ActiveState systemd-timesyncd.service" ]] \
    || fail "failed-state call 4: ${ntp_lines[4]}"
[[ "${ntp_lines[5]}" == "stop systemd-timesyncd.service" ]] \
    || fail "failed-state call 5: ${ntp_lines[5]}"
[[ "$(cat "${stateful_failed_dir}/${ts_key}.active")" == "inactive" ]] \
    || fail "failed ActiveState was not restored via stop"
ok "rollback treats failed (non-active) -> active as needing stop"

# invalid apply-ntp inputs are rejected without writing or calling systemctl
check_invalid_settings() {
    local desc="$1" json="$2"
    local input
    input=$'apply-ntp\n'"${json}"$'\n'
    : > "${ntp_calls}"
    rm -f "${sentinel_ts}"
    run_ntp "${input}"
    [[ "${RC}" -ne 0 ]] \
        || fail "invalid NTP settings accepted (${desc}): ${OUT}"
    [[ "${OUT}" == "error ntp_invalid_request: "* ]] \
        || fail "invalid NTP settings (${desc}) wrong error: ${OUT}"
    assert_clean_output "invalid NTP settings ${desc}" "${OUT}"
    (( ${#OUT} <= 300 )) || fail "invalid NTP settings (${desc}) reply too long"
    [[ ! -s "${ntp_calls}" ]] \
        || fail "invalid NTP settings (${desc}) invoked systemctl: $(cat "${ntp_calls}")"
    [[ ! -e "${sentinel_ts}" ]] \
        || fail "invalid NTP settings (${desc}) wrote sentinel.conf"
}

ntp_etc="${work}/etc"
ntp_scenario="timesyncd-active"
check_invalid_settings "space in server" '{"enabled":true,"servers":["bad host"]}'
[[ "${OUT}" == "error ntp_invalid_request: invalid NTP server list" ]] \
    || fail "invalid server detail was: ${OUT}"
check_invalid_settings "newline in server" '{"enabled":true,"servers":["bad\nhost"]}'
check_invalid_settings "leading dash server" '{"enabled":true,"servers":["-oX"]}'
check_invalid_settings "semicolon server" '{"enabled":true,"servers":["host;id"]}'
check_invalid_settings "command substitution server" '{"enabled":true,"servers":["$(id)"]}'
check_invalid_settings "backtick server" '{"enabled":true,"servers":["`id`"]}'
check_invalid_settings "quote in server" '{"enabled":true,"servers":["bad\"quote"]}'
long_host="$(printf 'a%.0s' {1..254})"
check_invalid_settings "overlong server" "{\"enabled\":true,\"servers\":[\"${long_host}\"]}"
many_servers=""
for i in 1 2 3 4 5 6 7 8 9; do
    if [[ -n "${many_servers}" ]]; then many_servers="${many_servers},"; fi
    many_servers="${many_servers}\"s${i}.example.com\""
done
check_invalid_settings "more than 8 servers" "{\"enabled\":true,\"servers\":[${many_servers}]}"
check_invalid_settings "enabled is string" '{"enabled":"true","servers":["ntp.example.com"]}'
check_invalid_settings "servers is string" '{"enabled":true,"servers":"ntp.example.com"}'
check_invalid_settings "server item is number" '{"enabled":true,"servers":[123]}'
check_invalid_settings "extra field" '{"enabled":true,"servers":["ntp.example.com"],"extra":1}'
check_invalid_settings "duplicate key" '{"enabled":true,"enabled":false,"servers":["ntp.example.com"]}'
check_invalid_settings "missing servers" '{"enabled":true}'
check_invalid_settings "empty list when enabled" '{"enabled":true,"servers":[]}'
check_invalid_settings "duplicate servers (case-insensitive)" '{"enabled":true,"servers":["Ntp.Example.com","ntp.example.com"]}'
check_invalid_settings "invalid IPv4" '{"enabled":true,"servers":["999.1.1.1"]}'
check_invalid_settings "short IPv4" '{"enabled":true,"servers":["1.2.3"]}'
check_invalid_settings "digits-only single label" '{"enabled":true,"servers":["123"]}'
check_invalid_settings "digits-only trailing dot" '{"enabled":true,"servers":["123."]}'
check_invalid_settings "too many IPv4 octets" '{"enabled":true,"servers":["1.2.3.4.5"]}'
check_invalid_settings "IPv6 zone id" '{"enabled":true,"servers":["fe80::1%eth0"]}'
check_invalid_settings "invalid IPv6" '{"enabled":true,"servers":["2001:db8:::1"]}'
check_invalid_settings "bracketed IPv6" '{"enabled":true,"servers":["[::1]"]}'
check_invalid_settings "invalid IPv6 tail" '{"enabled":true,"servers":["::1:zz"]}'
check_invalid_settings "bare colon" '{"enabled":true,"servers":[":"]}'
check_invalid_settings "IPv6 with trailing space" '{"enabled":true,"servers":["::1 "]}'
check_invalid_settings "dash-prefixed IPv6" '{"enabled":true,"servers":["-::1"]}'
check_invalid_settings "trailing dot" '{"enabled":true,"servers":["ntp.example.com."]}'
check_invalid_settings "leading dot" '{"enabled":true,"servers":[".example.com"]}'
check_invalid_settings "leading colon" '{"enabled":true,"servers":[":bad"]}'
check_invalid_settings "underscore" '{"enabled":true,"servers":["bad_host"]}'
check_invalid_settings "empty server" '{"enabled":true,"servers":[""]}'
check_invalid_settings "disabled with invalid server" '{"enabled":false,"servers":["bad host"]}'
check_invalid_settings "malformed JSON" '{'
check_invalid_settings "top-level array" '[]'
check_invalid_settings "second line too long" "{\"enabled\":true,\"servers\":[\"$(printf 'a%.0s' {1..5000})\"]}"
ok "invalid apply-ntp inputs are rejected without writing or calling systemctl"

# numeric-prefixed labels containing letters are valid hostnames
ntp_etc="${work}/etc"
ntp_scenario="timesyncd-active"
sentinel_ts="${ntp_etc}/systemd/timesyncd.conf.d/sentinel.conf"
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["123abc","123.example.com"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "numeric-prefixed hostnames were rejected: rc=${RC} out=${OUT} err=${ERR}"
grep -Fxq 'NTP=123abc 123.example.com' "${sentinel_ts}" \
    || fail "numeric-prefixed hostnames were not written: $(cat "${sentinel_ts}")"
rm -f "${sentinel_ts}"
ok "hostnames with letters after digits remain valid (123abc, 123.example.com)"

# extra line after the JSON body is rejected
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\nextra\n'
[[ "${RC}" -ne 0 && "${OUT}" == "error ntp_invalid_request: "* ]] \
    || fail "extra apply-ntp line was accepted: rc=${RC} out=${OUT}"
[[ ! -s "${ntp_calls}" ]] || fail "extra line invoked systemctl"
[[ ! -e "${sentinel_ts}" ]] || fail "extra line wrote sentinel.conf"
ok "apply-ntp rejects unexpected extra input lines"

# only the first line (EOF) fails immediately
start_sec="$(date +%s)"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n'
elapsed=$(( $(date +%s) - start_sec ))
[[ "${RC}" -ne 0 && "${OUT}" == "error ntp_invalid_request: "* ]] \
    || fail "apply-ntp EOF failed incorrectly: rc=${RC} out=${OUT}"
[[ "${elapsed}" -lt 3 ]] || fail "apply-ntp EOF waited too long (${elapsed}s)"
[[ ! -s "${ntp_calls}" ]] || fail "apply-ntp EOF invoked systemctl"
ok "apply-ntp with only the request line fails without hanging"

# only the first line (timeout) fails after the second-line deadline
timeout_fifo="${work}/apply-timeout.fifo"
mkfifo "${timeout_fifo}"
timeout_out="${work}/apply-timeout.out"
timeout_err="${work}/apply-timeout.err"
env SENTINEL_CONTROL_TESTING=1 \
    SENTINEL_CONTROL_UPGRADE_LOCK="${work}/ntp-state/.upgrade-rollback.lock" \
    SENTINEL_CONTROL_NTP_LOCK="${ntp_lock}" \
    SENTINEL_CONTROL_TEST_PATH="${fakebin}" \
    SENTINEL_CONTROL_NTP_ETC="${ntp_etc}" \
    FAKE_SYSTEMCTL_LOG="${ntp_calls}" \
    FAKE_SYSTEMCTL_NTP_SCENARIO="timesyncd-active" \
    python3 "${helper}" <"${timeout_fifo}" >"${timeout_out}" 2>"${timeout_err}" &
timeout_pid=$!
exec 8>"${timeout_fifo}"
printf 'apply-ntp\n' >&8
timeout_start="$(date +%s)"
timeout_done=0
for _ in $(seq 1 120); do
    if ! kill -0 "${timeout_pid}" 2>/dev/null; then
        timeout_done=1
        break
    fi
    sleep 0.1
done
if ((timeout_done == 0)); then
    exec 8>&- || true
    wait "${timeout_pid}" 2>/dev/null || true
    fail "apply-ntp second-line timeout did not finish within 12s"
fi
exec 8>&-
set +e
wait "${timeout_pid}"
timeout_rc=$?
set -e
timeout_elapsed=$(( $(date +%s) - timeout_start ))
[[ "${timeout_rc}" -ne 0 ]] || fail "apply-ntp timeout exited 0"
[[ "$(cat "${timeout_out}")" == "error ntp_invalid_request: NTP settings timeout" ]] \
    || fail "apply-ntp timeout output was: $(cat "${timeout_out}")"
[[ "${timeout_elapsed}" -ge 4 && "${timeout_elapsed}" -le 12 ]] \
    || fail "apply-ntp timeout elapsed ${timeout_elapsed}s"
[[ ! -s "${ntp_calls}" ]] || fail "apply-ntp timeout invoked systemctl"
ok "apply-ntp second-line timeout returns an error after the deadline"

# NTP control mutex: busy for apply/resync, read-only status unaffected
busy_dir="${work}/ntp-busy-state"
mkdir -p "${busy_dir}"
chmod 0700 "${busy_dir}"
busy_lock="${busy_dir}/.ntp-control.lock"
: > "${busy_lock}"
chmod 0600 "${busy_lock}"
busy_ready="${busy_dir}/ready"
python3 - "${busy_lock}" "${busy_ready}" <<'PY' &
import fcntl
import os
import sys
import time

fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX)
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write("ready")
time.sleep(60)
PY
lock_holder_pid=$!
for _ in $(seq 1 100); do
    [[ -f "${busy_ready}" ]] && break
    sleep 0.05
done
if [[ ! -f "${busy_ready}" ]]; then
    kill "${lock_holder_pid}" 2>/dev/null || true
    wait "${lock_holder_pid}" 2>/dev/null || true
    fail "NTP lock holder did not start"
fi
saved_ntp_lock="${ntp_lock}"
ntp_lock="${busy_lock}"
ntp_etc="${work}/etc"
ntp_scenario="timesyncd-active"
sentinel_ts="${ntp_etc}/systemd/timesyncd.conf.d/sentinel.conf"
rm -f "${sentinel_ts}"
: > "${ntp_calls}"
run_ntp $'apply-ntp\n{"enabled":true,"servers":["ntp.example.com"]}\n'
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "apply-ntp did not reply busy while locked: rc=${RC} out=${OUT}"
[[ ! -s "${ntp_calls}" ]] || fail "busy apply-ntp invoked systemctl"
[[ ! -e "${sentinel_ts}" ]] || fail "busy apply-ntp wrote sentinel.conf"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
[[ "${RC}" -eq 0 && "${OUT}" == "busy" ]] \
    || fail "ntp-resync did not reply busy while locked: rc=${RC} out=${OUT}"
[[ ! -s "${ntp_calls}" ]] || fail "busy ntp-resync invoked systemctl"
: > "${ntp_calls}"
run_ntp $'ntp-status\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok "* ]] \
    || fail "ntp-status should ignore the NTP lock: rc=${RC} out=${OUT}"
kill "${lock_holder_pid}" 2>/dev/null || true
wait "${lock_holder_pid}" 2>/dev/null || true
ntp_lock="${saved_ntp_lock}"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "ntp-resync after lock release failed: rc=${RC} out=${OUT} err=${ERR}"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "second ntp-resync after lock release failed: rc=${RC} out=${OUT} err=${ERR}"
ok "NTP control mutex returns busy, keeps status unlocked, and releases after execution"

# ntp-resync success/failure/no-service
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "ntp-resync timesyncd failed: rc=${RC} out=${OUT} err=${ERR}"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 3 \
    && "${ntp_lines[2]}" == "restart systemd-timesyncd.service" ]] \
    || fail "unexpected timesyncd resync calls: ${ntp_lines[*]}"
ntp_scenario="chrony-active"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
[[ "${RC}" -eq 0 && "${OUT}" == "ok" ]] \
    || fail "ntp-resync chrony failed: rc=${RC} out=${OUT} err=${ERR}"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 3 \
    && "${ntp_lines[2]}" == "restart chrony.service" ]] \
    || fail "unexpected chrony resync calls: ${ntp_lines[*]}"
ntp_scenario="none"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
assert_ntp_error "ntp-resync no service" "ntp_no_service"
[[ "${OUT}" == "error ntp_no_service: no supported NTP service found" ]] \
    || fail "unexpected no-service resync output: ${OUT}"
[[ "$(ntp_call_args | wc -l)" -eq 2 ]] \
    || fail "resync without service ran beyond detection"
ntp_scenario="both-inactive"
: > "${ntp_calls}"
run_ntp $'ntp-resync\n'
assert_ntp_error "ntp-resync loaded inactive" "ntp_no_service"
[[ "${OUT}" == "error ntp_no_service: no active NTP service found" ]] \
    || fail "unexpected loaded-inactive resync output: ${OUT}"
mapfile -t ntp_lines < <(ntp_call_args)
[[ "${#ntp_lines[@]}" -eq 2 ]] \
    || fail "resync on loaded inactive service called systemctl beyond detection: ${ntp_lines[*]}"
ntp_scenario="timesyncd-active"
: > "${ntp_calls}"
FAKE_SYSTEMCTL_FAIL_MATCH="restart systemd-timesyncd.service" run_ntp $'ntp-resync\n'
assert_ntp_error "ntp-resync failure" "ntp_service_failed"
[[ "${OUT}" == *"first line second line"* ]] \
    || fail "ntp-resync failure detail was not sanitised: ${OUT}"
ok "ntp-resync restarts the active service and reports failures"

# lock is released before reply; state restore classifies non-active states
etc_reply="${work}/etc-reply"
mkdir -p "${etc_reply}/systemd/timesyncd.conf.d"
chmod 0755 "${etc_reply}" "${etc_reply}/systemd" \
    "${etc_reply}/systemd/timesyncd.conf.d"
reply_lock_dir="${work}/ntp-reply-lock"
mkdir -p "${reply_lock_dir}"
chmod 0700 "${reply_lock_dir}"
reply_lock="${reply_lock_dir}/.ntp-control.lock"
python3 - "${helper}" "${fakebin}" "${etc_reply}" "${reply_lock}" <<'PY' \
    || fail "lock release before reply / state classification test failed"
import fcntl
import importlib.util
import os
import sys

helper, fakebin, etc_root, lock_path = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("service_control_helper_reply", helper)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

os.environ.update({
    "SENTINEL_CONTROL_TESTING": "1",
    "SENTINEL_CONTROL_UPGRADE_LOCK": lock_path + ".upgrade-unused",
    "SENTINEL_CONTROL_NTP_LOCK": lock_path,
    "SENTINEL_CONTROL_TEST_PATH": fakebin,
    "SENTINEL_CONTROL_NTP_ETC": etc_root,
    "FAKE_SYSTEMCTL_LOG": "/dev/null",
    "FAKE_SYSTEMCTL_NTP_SCENARIO": "timesyncd-active",
    "FAKE_SYSTEMCTL_FAIL": "0",
    "FAKE_SYSTEMCTL_FAIL_MATCH": "",
    "FAKE_SYSTEMCTL_STATE_DIR": "",
})

replies = []


def assert_lock_free(context):
    fd = os.open(lock_path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AssertionError("NTP lock still held at reply: " + context)
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def fake_send_reply(text):
    assert_lock_free(text)
    replies.append(text)


module.send_reply = fake_send_reply


class FakeReader:
    def __init__(self, line):
        self.line = line

    def readline(self, timeout):
        return self.line

    def has_extra_line(self):
        return False


# ntp-resync success, immediate second call, then failure
replies.clear()
assert module.command_ntp_resync() == 0
assert replies == ["ok"], replies
replies.clear()
assert module.command_ntp_resync() == 0
assert replies == ["ok"], replies
os.environ["FAKE_SYSTEMCTL_FAIL_MATCH"] = "restart systemd-timesyncd.service"
replies.clear()
assert module.command_ntp_resync() == 1
assert len(replies) == 1 and replies[0].startswith("error ntp_service_failed: "), replies
os.environ["FAKE_SYSTEMCTL_FAIL_MATCH"] = ""

# apply-ntp success, immediate second call, then failure
replies.clear()
assert module.command_apply_ntp(
    FakeReader('{"enabled":true,"servers":["reply.example.com"]}')
) == 0
assert replies == ["ok"], replies
replies.clear()
assert module.command_apply_ntp(
    FakeReader('{"enabled":false,"servers":[]}')
) == 0
assert replies == ["ok"], replies
os.environ["FAKE_SYSTEMCTL_FAIL_MATCH"] = "enable --now"
replies.clear()
assert module.command_apply_ntp(
    FakeReader('{"enabled":true,"servers":["other.example.com"]}')
) == 1
assert len(replies) == 1 and replies[0].startswith("error ntp_service_failed: "), replies
os.environ["FAKE_SYSTEMCTL_FAIL_MATCH"] = ""
assert not os.path.exists(os.path.join(etc_root, "systemd", "timesyncd.conf.d", "sentinel.conf"))

# restore_service_state classifies any non-active state as not active
orig_read = module.read_unit_state
orig_run = module.run_systemctl
calls = []


def fake_run_ok(args, timeout=None):
    calls.append(list(args))
    return 0, ""


def check_restore(prev_state, cur_state, expected):
    calls.clear()
    module.read_unit_state = lambda unit: cur_state
    module.run_systemctl = fake_run_ok
    module.restore_service_state("systemd-timesyncd", prev_state)
    assert calls == expected, (prev_state, cur_state, calls)


check_restore(
    {"UnitFileState": "enabled", "ActiveState": "active"},
    {"UnitFileState": "enabled", "ActiveState": "activating"},
    [["start", "systemd-timesyncd.service"]],
)
check_restore(
    {"UnitFileState": "disabled", "ActiveState": "failed"},
    {"UnitFileState": "disabled", "ActiveState": "active"},
    [["stop", "systemd-timesyncd.service"]],
)
check_restore(
    {"UnitFileState": "enabled", "ActiveState": "deactivating"},
    {"UnitFileState": "disabled", "ActiveState": "active"},
    [
        ["stop", "systemd-timesyncd.service"],
        ["enable", "systemd-timesyncd.service"],
    ],
)
check_restore(
    {"UnitFileState": "disabled", "ActiveState": "failed"},
    {"UnitFileState": "enabled", "ActiveState": "failed"},
    [["disable", "systemd-timesyncd.service"]],
)


def fake_run_fail(args, timeout=None):
    calls.append(list(args))
    return 1, "boom"


orig_log = module.log_journal
logs = []
module.log_journal = lambda message: logs.append(message)
calls.clear()
module.read_unit_state = lambda unit: {
    "UnitFileState": "enabled",
    "ActiveState": "inactive",
}
module.run_systemctl = fake_run_fail
module.restore_service_state(
    "systemd-timesyncd",
    {"UnitFileState": "enabled", "ActiveState": "active"},
)
assert calls == [["start", "systemd-timesyncd.service"]], calls
assert any("failed to restore NTP service state" in line for line in logs), logs
module.read_unit_state = orig_read
module.run_systemctl = orig_run
module.log_journal = orig_log
PY
ok "lock releases before replies; restore_service_state handles activating/deactivating/failed"

log "all service-control-helper tests passed"
