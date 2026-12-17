#!/usr/bin/env bash
# Verify a Sentinel backup bundle and restore it into a clean environment.
#
# Usage:
#   scripts/restore.sh --bundle DIR --config TARGET_CONFIG [options]
#   scripts/restore.sh DIR --config TARGET_CONFIG [options]
#
# Options map to `sentinel backup restore`:
#   --force                          overwrite a non-empty target environment
#   --target-clickhouse-database N   restore ClickHouse into database N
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
bundle=""
args=()

while (($#)); do
    case "$1" in
        --bundle)
            [[ $# -ge 2 ]] || { echo "error: --bundle needs a directory" >&2; exit 2; }
            bundle="$2"; shift 2 ;;
        --config)
            [[ $# -ge 2 ]] || { echo "error: --config needs a path" >&2; exit 2; }
            config="$2"; shift 2 ;;
        --force)
            args+=("$1"); shift ;;
        --target-clickhouse-database|--clickhouse-server-dir|--clickhouse-local-dir)
            [[ $# -ge 2 ]] || { echo "error: $1 needs a value" >&2; exit 2; }
            args+=("$1" "$2"); shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        -*)
            echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
        *)
            if [[ -z "$bundle" ]]; then
                bundle="$1"; shift
            else
                echo "error: unexpected argument: $1" >&2; usage >&2; exit 2
            fi ;;
    esac
done

if [[ -z "$bundle" ]]; then
    echo "error: --bundle DIR is required" >&2
    usage >&2
    exit 2
fi
if [[ -z "$config" ]]; then
    echo "error: --config TARGET_CONFIG is required" >&2
    usage >&2
    exit 2
fi

"$bin" backup verify "$bundle"
"$bin" --config "$config" backup restore "$bundle" "${args[@]}"
