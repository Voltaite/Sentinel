#!/usr/bin/env bash
# Create and verify a Sentinel backup bundle.
#
# Usage:
#   scripts/backup.sh --out DIR [--config PATH] [options]
#
# Options map to `sentinel backup create`:
#   --config PATH                    sentinel config (default: config/sentinel.toml)
#   --include-pcap                   include extracted *.pcap.zst under pcap.flows_dir
#   --skip-clickhouse                explicit partial backup without ClickHouse
#   --allow-concurrent-writes        online backup (consistency=concurrent; reduced CH checks)
#   --clickhouse-server-dir PATH     staging dir as seen by the ClickHouse server
#                                    (must be inside backups.allowed_path)
#   --clickhouse-local-dir PATH      host path mapped to the server staging dir
#
# Environment:
#   SENTINEL_BIN       sentinel binary (default: sentinel)
#   SENTINEL_CONFIG    default --config value
set -euo pipefail

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

bin="${SENTINEL_BIN:-sentinel}"
config="${SENTINEL_CONFIG:-}"
out=""
args=()

while (($#)); do
    case "$1" in
        --out)
            [[ $# -ge 2 ]] || { echo "error: --out needs a directory" >&2; exit 2; }
            out="$2"; args+=("$1" "$2"); shift 2 ;;
        --config)
            [[ $# -ge 2 ]] || { echo "error: --config needs a path" >&2; exit 2; }
            config="$2"; shift 2 ;;
        --include-pcap|--skip-clickhouse|--allow-concurrent-writes)
            args+=("$1"); shift ;;
        --clickhouse-server-dir|--clickhouse-local-dir)
            [[ $# -ge 2 ]] || { echo "error: $1 needs a path" >&2; exit 2; }
            args+=("$1" "$2"); shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$out" ]]; then
    echo "error: --out DIR is required" >&2
    usage >&2
    exit 2
fi

cmd=("$bin")
if [[ -n "$config" ]]; then
    cmd+=(--config "$config")
fi
cmd+=(backup create "${args[@]}")

"${cmd[@]}"
"$bin" backup verify "$out"
