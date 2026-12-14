#!/usr/bin/env bash
# Start/stop a development Suricata capture for Sentinel.
#
# This is a helper for a workstation or a test host: it renders one of
# `deploy/suricata/suricata-*.yaml.tmpl` and runs Suricata as a foreground
# daemon with a pid file. It never installs or reloads systemd units and never
# changes sysctls; production uses the packaged unit and the same templates.
#
# Usage:
#   scripts/suricata-dev.sh start [--interface lo] [--mode auto|af-xdp|af-packet]
#                                  [--threads 2] [--promisc yes|no]
#                                  [--socket PATH] [--ring DIR] [--log-dir DIR]
#                                  [--run-dir DIR] [--stats-interval SECONDS]
#                                  [--home-net CIDRS] [--suricata BIN]
#                                  [--command-socket PATH] [--rule-dir DIR]
#   scripts/suricata-dev.sh stop
#   scripts/suricata-dev.sh status
#   scripts/suricata-dev.sh smoke     # local echo traffic that hits the dev rule
#
# `--mode auto` tries AF_XDP first and falls back to AF_PACKET when the engine
# cannot start on the interface (the expected outcome on `lo`).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
template_dir="${repo_root}/deploy/suricata"

interface="lo"
mode="auto"
threads="2"
promisc="yes"
eve_socket="/run/sentinel/eve.sock"
command_socket="/run/sentinel/suricata-command.sock"
ring_dir="/var/lib/sentinel/pcap/ring"
log_dir="/var/log/sentinel"
run_dir="/run/sentinel"
stats_interval="10"
home_net="[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"
suricata_bin="${SURICATA_BIN:-suricata}"
# Rule management keeps versions below deploy/rules and flips `current`
# atomically; the legacy placeholder is used until the first successful update.
rule_dir="${repo_root}/deploy/rules/current"
legacy_rule_dir="${repo_root}/deploy/suricata/rules"

config_path=""
pid_file=""

die() {
    printf '[suricata-dev] %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
}

parse_args() {
    while (($# > 0)); do
        case "$1" in
            --interface) interface="${2:?}"; shift 2 ;;
            --mode) mode="${2:?}"; shift 2 ;;
            --threads) threads="${2:?}"; shift 2 ;;
            --promisc) promisc="${2:?}"; shift 2 ;;
            --socket) eve_socket="${2:?}"; shift 2 ;;
            --command-socket) command_socket="${2:?}"; shift 2 ;;
            --rule-dir) rule_dir="${2:?}"; shift 2 ;;
            --ring) ring_dir="${2:?}"; shift 2 ;;
            --log-dir) log_dir="${2:?}"; shift 2 ;;
            --run-dir) run_dir="${2:?}"; shift 2 ;;
            --stats-interval) stats_interval="${2:?}"; shift 2 ;;
            --home-net) home_net="${2:?}"; shift 2 ;;
            --suricata) suricata_bin="${2:?}"; shift 2 ;;
            -h | --help) usage ;;
            *) die "unknown option: $1" ;;
        esac
    done

    case "${mode}" in
        auto | af-xdp | af-packet) ;;
        *) die "--mode must be auto, af-xdp or af-packet" ;;
    esac
    [[ "${interface}" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid interface name: ${interface}"
    [[ "${threads}" =~ ^[1-9][0-9]*$ ]] || die "--threads must be a positive integer"
    [[ "${promisc}" == "yes" || "${promisc}" == "no" ]] || die "--promisc must be yes or no"
    [[ "${stats_interval}" =~ ^[1-9][0-9]*$ ]] || die "--stats-interval must be a positive integer"
    [[ -n "${home_net}" ]] || die "--home-net must not be empty"

    config_path="${run_dir}/suricata-dev.yaml"
    pid_file="${run_dir}/suricata-dev.pid"
}

render() {
    local engine="$1" output="$2" template disable_promisc
    template="${template_dir}/suricata-${engine}.yaml.tmpl"
    [[ -f "${template}" ]] || die "missing template ${template}"
    if [[ "${promisc}" == "yes" ]]; then
        disable_promisc="no"
    else
        disable_promisc="yes"
    fi
    sed \
        -e "s|{{interface}}|${interface}|g" \
        -e "s|{{threads}}|${threads}|g" \
        -e "s|{{disable_promisc}}|${disable_promisc}|g" \
        -e "s|{{eve_socket}}|${eve_socket}|g" \
        -e "s|{{command_socket}}|${command_socket}|g" \
        -e "s|{{ring_dir}}|${ring_dir}|g" \
        -e "s|{{log_dir}}|${log_dir}|g" \
        -e "s|{{rule_dir}}|${rule_dir}|g" \
        -e "s|{{stats_interval}}|${stats_interval}|g" \
        -e "s|{{home_net}}|${home_net}|g" \
        "${template}" >"${output}"
}

resolve_rule_dir() {
    if [[ -e "${rule_dir}/sentinel.rules" ]]; then
        return 0
    fi
    if [[ -e "${legacy_rule_dir}/sentinel.rules" ]]; then
        printf '[suricata-dev] no managed ruleset at %s; using the legacy placeholder %s\n' \
            "${rule_dir}" "${legacy_rule_dir}"
        rule_dir="${legacy_rule_dir}"
        return 0
    fi
    die "no ruleset at ${rule_dir}/sentinel.rules; run 'sentinel rules update' first"
}

pid_alive() {
    [[ -f "${pid_file}" ]] || return 1
    local pid
    pid="$(cat "${pid_file}" 2>/dev/null || true)"
    [[ -n "${pid}" ]] || return 1
    kill -0 "${pid}" 2>/dev/null
}

wait_until_ready() {
    local i
    # Suricata is the EVE *client*: the socket is created by `sentinel serve`,
    # not by Suricata, so readiness is "the daemon is still alive".
    for i in $(seq 1 30); do
        if ! pid_alive; then
            return 1
        fi
        sleep 0.1
    done
    pid_alive
}

start_engine() {
    local engine="$1" capture_flag log_file log_offset new_log
    case "${engine}" in
        af-packet) capture_flag="--af-packet" ;;
        af-xdp) capture_flag="--af-xdp" ;;
        *) die "unknown engine: ${engine}" ;;
    esac
    printf '[suricata-dev] starting Suricata with the %s engine on %s\n' "${engine}" "${interface}"
    render "${engine}" "${config_path}"

    if [[ -e "${eve_socket}" && ! -S "${eve_socket}" ]]; then
        die "${eve_socket} exists and is not a socket; remove it first"
    fi

    log_file="${log_dir}/suricata.log"
    log_offset="$(stat -c %s "${log_file}" 2>/dev/null || echo 0)"

    "${suricata_bin}" -c "${config_path}" -l "${log_dir}" "${capture_flag}" -D \
        --pidfile "${pid_file}" >"${log_dir}/suricata-dev.out" 2>&1 || true
    if wait_until_ready; then
        # A live daemon is not enough: a large managed ruleset takes tens of
        # seconds to parse before workers appear, and AF_XDP on an interface
        # without usable queues starts with zero capture threads and silently
        # sees nothing. A usable engine creates at least one worker
        # (`W#01-...`), so wait for that instead of only for the pid.
        local i
        new_log=""
        for i in $(seq 1 900); do
            new_log="$(tail -c +$((log_offset + 1)) "${log_file}" 2>/dev/null || true)"
            if printf '%s\n' "${new_log}" | grep -qE 'W#[0-9]+'; then
                break
            fi
            if ! pid_alive; then
                break
            fi
            sleep 0.1
        done
        if printf '%s\n' "${new_log}" | grep -qE 'W#[0-9]+'; then
            printf '[suricata-dev] engine %s is up (pid %s); EVE socket %s is created by sentinel serve\n' \
                "${engine}" "$(cat "${pid_file}")" "${eve_socket}"
            return 0
        fi
        printf '[suricata-dev] engine %s started no capture workers; last log lines:\n' "${engine}" >&2
        printf '%s\n' "${new_log}" | tail -n 20 >&2 || true
        stop_process >/dev/null 2>&1 || true
        return 1
    fi

    printf '[suricata-dev] engine %s did not come up; last log lines:\n' "${engine}" >&2
    tail -n 20 "${log_dir}/suricata-dev.out" >&2 || true
    stop_process >/dev/null 2>&1 || true
    return 1
}

stop_process() {
    if pid_alive; then
        local pid
        pid="$(cat "${pid_file}")"
        printf '[suricata-dev] stopping pid %s\n' "${pid}"
        kill -TERM "${pid}" 2>/dev/null || true
        local i
        for i in $(seq 1 50); do
            kill -0 "${pid}" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "${pid}" 2>/dev/null; then
            printf '[suricata-dev] pid %s ignored SIGTERM, sending SIGKILL\n' "${pid}" >&2
            kill -KILL "${pid}" 2>/dev/null || true
        fi
    fi
    rm -f "${pid_file}"
    # The EVE socket belongs to `sentinel serve` (Suricata is its client);
    # never remove it here.
}

cmd_start() {
    resolve_rule_dir
    mkdir -p "${run_dir}" "${log_dir}" "${ring_dir}" "${rule_dir}"
    if pid_alive; then
        die "Suricata dev instance is already running (pid $(cat "${pid_file}")); run stop first"
    fi
    rm -f "${pid_file}"

    case "${mode}" in
        af-packet)
            start_engine af-packet || die "AF_PACKET capture did not start"
            ;;
        af-xdp)
            start_engine af-xdp || die "AF_XDP capture did not start (as requested)"
            ;;
        auto)
            if start_engine af-xdp; then
                return 0
            fi
            printf '[suricata-dev] AF_XDP unavailable on %s, falling back to AF_PACKET\n' "${interface}"
            start_engine af-packet || die "AF_PACKET capture did not start either"
            ;;
    esac
}

cmd_smoke() {
    command -v python3 >/dev/null 2>&1 || die "python3 is required for the smoke listener"
    printf '[suricata-dev] sending SENTINEL-P2-SMOKE to 127.0.0.1:7777\n'
    python3 -c '
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 7777))
    server.listen(1)
    connection, _ = server.accept()
    with connection:
        connection.recv(1024)
' >/dev/null 2>&1 &
    local listener=$!
    local i ready=""
    for i in $(seq 1 30); do
        if ss -ltn 2>/dev/null | grep -q ':7777 '; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ -z "${ready}" ]]; then
        kill "${listener}" 2>/dev/null || true
        die "the smoke listener on 127.0.0.1:7777 did not start"
    fi
    if ! { exec 3<>/dev/tcp/127.0.0.1/7777; } 2>/dev/null; then
        kill "${listener}" 2>/dev/null || true
        die "cannot connect to 127.0.0.1:7777"
    fi
    printf 'SENTINEL-P2-SMOKE' >&3
    exec 3>&-
    wait "${listener}" 2>/dev/null || true
    printf '[suricata-dev] smoke traffic sent\n'
}

print_ruleset() {
    local current="${rule_dir}"
    if [[ ! -L "${current}" && -L "${repo_root}/deploy/rules/current" ]]; then
        current="${repo_root}/deploy/rules/current"
    fi
    if [[ -L "${current}" ]]; then
        local target version rules
        target="$(readlink -f "${current}" 2>/dev/null || true)"
        version="$(basename "${target}")"
        rules="$(grep -cE '^(alert|drop|pass|reject)' "${target}/sentinel.rules" 2>/dev/null || true)"
        printf '[suricata-dev] ruleset current -> %s (%s rules)\n' "${version}" "${rules:-?}"
    elif [[ -f "${legacy_rule_dir}/sentinel.rules" ]]; then
        printf '[suricata-dev] ruleset legacy placeholder: %s\n' "${legacy_rule_dir}/sentinel.rules"
    fi
}

cmd_status() {
    if pid_alive; then
        printf '[suricata-dev] running, pid %s, config %s\n' "$(cat "${pid_file}")" "${config_path}"
        if [[ -S "${eve_socket}" ]]; then
            printf '[suricata-dev] EVE socket present: %s\n' "${eve_socket}"
        else
            printf '[suricata-dev] EVE socket missing: %s\n' "${eve_socket}"
        fi
        if [[ -S "${command_socket}" ]]; then
            printf '[suricata-dev] command socket present: %s\n' "${command_socket}"
        else
            printf '[suricata-dev] command socket missing: %s\n' "${command_socket}"
        fi
        print_ruleset
    else
        printf '[suricata-dev] not running\n'
        return 1
    fi
}

command="${1:-}"
[[ $# -gt 0 ]] && shift
case "${command}" in
    start) parse_args "$@"; cmd_start ;;
    stop) parse_args "$@"; stop_process ;;
    status) parse_args "$@"; cmd_status ;;
    smoke) parse_args "$@"; cmd_smoke ;;
    "" | -h | --help) usage ;;
    *) die "unknown command: ${command}" ;;
esac
