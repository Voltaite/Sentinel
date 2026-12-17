#!/usr/bin/env bash
# Shared path validation and destination containment helpers.
#
# Sourced by install.sh and uninstall.sh. It expects archive/paths die helpers;
# paths_die() is defined here so each script can map it to its own logger.

_paths_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! declare -F paths_die >/dev/null; then
    paths_die() { printf '[paths] ERROR: %s\n' "$*" >&2; exit 1; }
fi

# Validate and normalize an installation prefix. Allowed characters are
# deliberately narrow so the value is safe in unit files and paths.
validate_prefix() {
    local raw="$1" p comp
    [[ -n "${raw}" ]] || paths_die "--prefix must not be empty"
    [[ "${raw}" == /* ]] || paths_die "--prefix must be absolute: ${raw}"
    p="${raw}"
    while [[ "${p}" != "/" && "${p}" == */ ]]; do
        p="${p%/}"
    done
    [[ "${p}" != "/" ]] || paths_die "--prefix must not be /"
    [[ "${p}" =~ ^/[A-Za-z0-9._/-]+$ ]] \
        || paths_die "--prefix contains unsupported characters (allowed: A-Z a-z 0-9 . _ - /): ${raw}"
    [[ "${p}" != *//* ]] || paths_die "--prefix contains an empty path component: ${raw}"
    local -a comps
    IFS='/' read -r -a comps <<< "${p#/}"
    for comp in "${comps[@]}"; do
        case "${comp}" in
            ""|"."|"..") paths_die "--prefix contains a forbidden path component: ${raw}" ;;
        esac
    done
    printf '%s\n' "${p}"
}

# Validate a relative/system path used internally: absolute, no empty/dot/dot-
# dot components, never "/".
validate_rel_path() {
    local raw="$1" comp
    [[ -n "${raw}" ]] || paths_die "path must not be empty"
    [[ "${raw}" == /* ]] || paths_die "path must be absolute: ${raw}"
    [[ "${raw}" != *//* ]] || paths_die "path contains an empty component: ${raw}"
    [[ "${raw}" != "/" ]] || paths_die "refusing to operate on /: ${raw}"
    local -a comps
    IFS='/' read -r -a comps <<< "${raw#/}"
    [[ ${#comps[@]} -gt 0 ]] || paths_die "refusing to operate on /: ${raw}"
    for comp in "${comps[@]}"; do
        case "${comp}" in
            ""|"."|"..") paths_die "path contains a forbidden component: ${raw}" ;;
        esac
    done
    [[ "${raw}" != *$'\n'* && "${raw}" != *$'\r'* ]] || paths_die "path contains a newline: ${raw}"
    printf '%s\n' "${raw}"
}

# Validate --destdir without creating it. Rejects empty, relative, dot-dot/dot
# components, and any path resolving to /. Prints the canonical path.
validate_destdir() {
    local raw="$1" trimmed comp resolved
    [[ -n "${raw}" ]] || paths_die "--destdir must not be empty"
    [[ "${raw}" == /* ]] || paths_die "--destdir must be absolute: ${raw}"
    [[ "${raw}" != *$'\n'* && "${raw}" != *$'\r'* ]] || paths_die "--destdir contains a newline: ${raw}"
    [[ "${raw}" != *//* ]] || paths_die "--destdir contains an empty path component: ${raw}"
    trimmed="${raw}"
    while [[ "${trimmed}" != "/" && "${trimmed}" == */ ]]; do
        trimmed="${trimmed%/}"
    done
    [[ "${trimmed}" != "/" ]] || paths_die "--destdir must not be /"
    local -a comps
    IFS='/' read -r -a comps <<< "${trimmed#/}"
    for comp in "${comps[@]}"; do
        case "${comp}" in
            ""|"."|"..") paths_die "--destdir contains a forbidden path component: ${raw}" ;;
        esac
    done
    resolved="$(realpath -m -- "${trimmed}")" || paths_die "cannot resolve --destdir: ${raw}"
    [[ "${resolved}" != "/" ]] || paths_die "--destdir resolves to /: ${raw}"
    if [[ -L "${trimmed}" ]]; then
        paths_die "--destdir must not be a symlink: ${raw}"
    fi
    printf '%s\n' "${resolved}"
}

# Reject symlink intermediate components and verify canonical containment.
# $1 = canonical destdir (non-empty), $2 = absolute path under it.
_check_destdir_walk() {
    local destdir="$1" rel="$2" include_final="$3"
    local cur="${destdir}" rest="${rel#/}" next comp resolved
    local -a comps
    IFS='/' read -r -a comps <<< "${rest}"
    local last=$(( ${#comps[@]} - 1 ))
    local i
    for i in "${!comps[@]}"; do
        comp="${comps[$i]}"
        next="${cur}/${comp}"
        if (( i == last )) && [[ "${include_final}" == "0" ]]; then
            # Final component may be a symlink when removing: only check its
            # parent boundary below.
            :
        else
            if [[ -L "${next}" ]]; then
                paths_die "refusing symlink path component under --destdir: ${next}"
            fi
            if (( i < last )) && [[ -e "${next}" && ! -d "${next}" ]]; then
                paths_die "path component is not a directory under --destdir: ${next}"
            fi
        fi
        cur="${next}"
    done
    local parent
    if [[ "${rel}" == */* ]]; then
        parent="${rel%/*}"
        [[ -n "${parent}" ]] || parent="/"
    else
        parent="/"
    fi
    local check_path="${destdir}${parent}"
    resolved="$(realpath -m -- "${check_path}")" || paths_die "cannot resolve parent: ${check_path}"
    case "${resolved}" in
        "${destdir}"|"${destdir}/"*) ;;
        *) paths_die "target escapes --destdir: ${rel} -> ${resolved} (destdir ${destdir})" ;;
    esac
}

# Walk an absolute live-root path component by component, rejecting existing
# symlink components (including a dangling final symlink) and non-directory
# intermediate components. Normal system directories such as /usr /etc /var
# pass because they are real directories, not symlinks.
_check_system_walk() {
    local rel="$1" include_final="$2" system_root="${3:-}"
    local rest="${rel#/}" cur comp next
    system_root="${system_root%/}"
    cur="${system_root}"
    local -a comps
    IFS='/' read -r -a comps <<< "${rest}"
    local last=$(( ${#comps[@]} - 1 ))
    local i
    for i in "${!comps[@]}"; do
        comp="${comps[$i]}"
        next="${cur}/${comp}"
        if (( i == last )) && [[ "${include_final}" == "0" ]]; then
            :
        else
            if [[ -L "${next}" ]]; then
                paths_die "refusing symlink path component: ${next}"
            fi
            if (( i < last )) && [[ -e "${next}" && ! -d "${next}" ]]; then
                paths_die "path component is not a directory: ${next}"
            fi
        fi
        cur="${next}"
    done
}

# Return the safe target path for installing/writing. Rejects symlinks in all
# existing components including the final target, for both --destdir staging
# and the live root.
checked_install_path() {
    local destdir="$1" rel
    rel="$(validate_rel_path "$2")" || exit $?
    if [[ -n "${destdir}" ]]; then
        local target="${destdir}${rel}"
        _check_destdir_walk "${destdir}" "${rel}" 1
        local resolved
        resolved="$(realpath -m -- "${target}")" || paths_die "cannot resolve target: ${target}"
        case "${resolved}" in
            "${destdir}/"*) ;;
            *) paths_die "target escapes --destdir: ${target} -> ${resolved}" ;;
        esac
        printf '%s\n' "${target}"
    else
        _check_system_walk "${rel}" 1
        printf '%s\n' "${rel}"
    fi
}

# Validate an explicit directory to act as a test-only live root. It uses the
# same absolute/no-parent/no-symlink rules as --destdir and must already exist.
validate_system_root() {
    local raw="$1" trimmed comp resolved
    [[ -n "${raw}" ]] || paths_die "test system root must not be empty"
    [[ "${raw}" == /* ]] || paths_die "test system root must be absolute: ${raw}"
    [[ "${raw}" != *$'\n'* && "${raw}" != *$'\r'* ]] || paths_die "test system root contains a newline: ${raw}"
    [[ "${raw}" != *//* ]] || paths_die "test system root contains an empty path component: ${raw}"
    trimmed="${raw}"
    while [[ "${trimmed}" != "/" && "${trimmed}" == */ ]]; do
        trimmed="${trimmed%/}"
    done
    [[ "${trimmed}" != "/" ]] || paths_die "test system root must not be /"
    local -a comps
    IFS='/' read -r -a comps <<< "${trimmed#/}"
    for comp in "${comps[@]}"; do
        case "${comp}" in
            ""|"."|"..") paths_die "test system root contains a forbidden path component: ${raw}" ;;
        esac
    done
    [[ ! -L "${trimmed}" ]] || paths_die "test system root must not be a symlink: ${raw}"
    resolved="$(realpath -m -- "${trimmed}")" || paths_die "cannot resolve test system root: ${raw}"
    [[ "${resolved}" != "/" ]] || paths_die "test system root resolves to /: ${raw}"
    [[ -d "${resolved}" && ! -L "${resolved}" ]] \
        || paths_die "test system root is not a directory: ${raw}"
    printf '%s\n' "${resolved}"
}

# Explicit helper for live-root callers/tests. With one argument it checks the
# real root and returns the absolute path; with an optional second argument it
# checks the same relative path under that system root (test-only) and returns
# <root><rel>.
# PRECONDITION for the two-argument form: system_root must already be the
# canonical non-symlink directory returned by validate_system_root(), and must
# never be "/" or empty. Callers must not pass raw user input directly.
checked_system_path() {
    local rel="$1" system_root="${2:-}"
    if [[ -n "${system_root}" ]]; then
        system_root="${system_root%/}"
        [[ -n "${system_root}" && "${system_root}" != "/" ]] \
            || paths_die "invalid system root: ${system_root:-/}"
        [[ -d "${system_root}" && ! -L "${system_root}" ]] \
            || paths_die "system root is not a directory or is a symlink: ${system_root}"
        rel="$(validate_rel_path "${rel}")" || exit $?
        _check_system_walk "${rel}" 1 "${system_root}"
        printf '%s%s\n' "${system_root}" "${rel}"
    else
        checked_install_path "" "${rel}"
    fi
}

# Return the safe target path for removal. Intermediate components must not be
# symlinks; the final component may be a symlink (safe removal deletes the link
# itself, never its target). $1 = canonical destdir or empty for live root.
checked_remove_path() {
    local destdir="$1" rel
    rel="$(validate_rel_path "$2")" || exit $?
    if [[ -n "${destdir}" ]]; then
        local target="${destdir}${rel}"
        _check_destdir_walk "${destdir}" "${rel}" 0
        local parent resolved
        if [[ "${rel}" == */* ]]; then parent="${rel%/*}"; else parent="/"; fi
        resolved="$(realpath -m -- "${destdir}${parent}")" || paths_die "cannot resolve parent: ${target}"
        case "${resolved}" in
            "${destdir}"|"${destdir}/"*) ;;
            *) paths_die "target escapes --destdir: ${target} -> ${resolved}" ;;
        esac
        printf '%s\n' "${target}"
    else
        # For the live root, reject symlinks in existing intermediate
        # components; the final component itself may be a symlink to delete.
        _check_system_walk "${rel}" 0
        printf '%s\n' "${rel}"
    fi
}

# Remove a file or symlink without following a final symlink.
safe_remove_file() {
    local destdir="$1" rel="$2" target
    target="$(checked_remove_path "${destdir}" "${rel}")" || exit $?
    if [[ -L "${target}" ]]; then
        rm -f -- "${target}" || paths_die "failed to remove symlink: ${target}"
        return 0
    fi
    if [[ -e "${target}" ]]; then
        [[ -f "${target}" ]] || paths_die "refusing to remove non-file: ${target}"
        rm -f -- "${target}" || paths_die "failed to remove file: ${target}"
    fi
}

# Remove a directory tree (or a final symlink). Fixed callers only; refues
# dangerous roots.
safe_remove_dir() {
    local destdir="$1" rel="$2" target
    target="$(checked_remove_path "${destdir}" "${rel}")" || exit $?
    [[ "${target}" != "/" && -n "${target}" ]] || paths_die "refusing to remove dangerous path: ${target}"
    if [[ -L "${target}" ]]; then
        rm -f -- "${target}" || paths_die "failed to remove symlink: ${target}"
        return 0
    fi
    if [[ -d "${target}" ]]; then
        rm -rf -- "${target}" || paths_die "failed to remove directory: ${target}"
    elif [[ -e "${target}" ]]; then
        paths_die "refusing to remove non-directory: ${target}"
    fi
}
