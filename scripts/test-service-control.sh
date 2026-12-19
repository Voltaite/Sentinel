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
exit 0
EOF
chmod 0755 "${fakebin}/systemctl"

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
import os
import sys

helper, fakebin, override = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("service_control_helper", helper)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

os.environ.pop("SENTINEL_CONTROL_TESTING", None)
os.environ["SENTINEL_CONTROL_UPGRADE_LOCK"] = override + "/.upgrade-rollback.lock"
os.environ["SENTINEL_CONTROL_TEST_PATH"] = fakebin
directory, name = module.resolve_lock_path()
assert directory + "/" + name == module.DEFAULT_LOCK_PATH, (directory, name)
systemctl = module.find_systemctl()
assert systemctl is None or not systemctl.startswith(fakebin + os.sep), systemctl

os.environ["SENTINEL_CONTROL_TESTING"] = "0"
directory, name = module.resolve_lock_path()
assert directory + "/" + name == module.DEFAULT_LOCK_PATH, (directory, name)

os.environ["SENTINEL_CONTROL_TESTING"] = "1"
directory, name = module.resolve_lock_path()
assert directory + "/" + name == override + "/.upgrade-rollback.lock", (directory, name)
assert module.find_systemctl() == os.path.join(fakebin, "systemctl")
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

log "all service-control-helper tests passed"
