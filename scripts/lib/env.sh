#!/usr/bin/env bash
# Toolchain discovery shared by scripts/ci.sh and the remote command in
# scripts/remote.sh. This file is sourced, never executed, and it must not
# change the caller's shell options.
#
# The development server keeps its tools outside the default non-interactive
# PATH: cargo in ~/.cargo/bin, pnpm in ~/.local/share/pnpm/bin, and Node 24 in
# a versioned directory under ~/.local/opt (the system node is v20). On GitHub
# Actions those directories do not exist and the runners' PATH is used as-is.

# Prepend a directory to PATH once; absent or already-present directories are
# no-ops so sourcing this file twice is safe.
sentinel_prepend_path() {
    local dir="$1"
    [[ -n "${dir}" && -d "${dir}" ]] || return 0
    case ":${PATH}:" in
        *":${dir}:"*) return 0 ;;
    esac
    PATH="${dir}:${PATH}"
}

# pnpm and cargo first, then Node 24 so its `node` wins over the system one.
# The Node directory name carries the version (node-v24.24.0-linux-x64), so
# glob for the v24 prefix instead of pinning a single build.
sentinel_prepend_path "${HOME}/.local/share/pnpm/bin"
sentinel_prepend_path "${HOME}/.cargo/bin"

for sentinel_node_bin in "${HOME}"/.local/opt/node-v24*/bin; do
    if [[ -d "${sentinel_node_bin}" ]]; then
        sentinel_prepend_path "${sentinel_node_bin}"
        break
    fi
done
unset sentinel_node_bin

unset -f sentinel_prepend_path
export PATH
