#!/usr/bin/env bash
# Build a versioned, reproducible Sentinel release tarball.
#
# Usage:
#   scripts/package.sh [--out DIR] [--version VERSION]
#   scripts/package.sh --reproducible-check [--version VERSION]
#   scripts/package.sh --verify TARBALL [--keep]
#
# Defaults:
#   --out      target/dist (relative to the repository root)
#   --version  workspace version from Cargo.toml (or SENTINEL_VERSION)
#
# The package is written as
#   <out>/sentinel-<version>-linux-x86_64.tar.gz
#   <out>/sentinel-<version>-linux-x86_64.tar.gz.sha256
#
# Reproducibility:
#   SOURCE_DATE_EPOCH is honoured for manifest timestamps, tar mtimes and the
#   release build. Release builds should set it explicitly. Without it the git
#   commit time is used; on checkouts without .git (scripts/remote.sh) the
#   Cargo.toml mtime is used with a warning, only for development/repro checks.
#   The build uses CARGO_INCREMENTAL=0 and --remap-path-prefix so host paths do
#   not leak into the binary. Tar entries are owner/group 0/0, mtimes are fixed,
#   paths are sorted and gzip is invoked with -n.
#
# --reproducible-check rebuilds the WebUI and forces the sentinel crate (with
# its build.rs embedding step) to recompile twice while reusing cached Rust
# dependency artifacts, packages both runs, and compares binary, WebUI tree,
# manifest and tarball sha256. It does not write to --out. --verify delegates
# to scripts/verify-package.sh.
set -euo pipefail
umask 022

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

# shellcheck source=scripts/lib/env.sh
source "${repo_root}/scripts/lib/env.sh"

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

log() { printf '[package] %s\n' "$*"; }
die() { printf '[package] ERROR: %s\n' "$*" >&2; exit 1; }

mode="package"
out_arg=""
version_arg="${SENTINEL_VERSION:-}"
verify_tarball=""
verify_keep=0

while (($#)); do
    case "$1" in
        --out)
            [[ $# -ge 2 ]] || die "--out needs a directory"
            out_arg="$2"; shift 2 ;;
        --out=*)
            out_arg="${1#--out=}"; shift ;;
        --version)
            [[ $# -ge 2 ]] || die "--version needs a value"
            version_arg="$2"; shift 2 ;;
        --version=*)
            version_arg="${1#--version=}"; shift ;;
        --reproducible-check)
            mode="repro"; shift ;;
        --verify)
            [[ $# -ge 2 ]] || die "--verify needs a tarball path"
            mode="verify"; verify_tarball="$2"; shift 2 ;;
        --verify=*)
            mode="verify"; verify_tarball="${1#--verify=}"; shift ;;
        --keep)
            verify_keep=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "unknown option: $1 (try --help)" ;;
    esac
done

if [[ "${mode}" == "verify" ]]; then
    verify_args=("${verify_tarball}")
    if ((verify_keep)); then
        verify_args+=(--keep)
    fi
    exec bash "${repo_root}/scripts/verify-package.sh" "${verify_args[@]}"
fi

workspace_version() {
    local version
    version="$(sed -n '/^\[workspace\.package\]/,/^\[/ s/^version = "\([^"]*\)"/\1/p' \
        "${repo_root}/Cargo.toml" | head -n 1)"
    [[ -n "${version}" ]] || die "cannot read [workspace.package].version from Cargo.toml"
    printf '%s\n' "${version}"
}

resolve_epoch() {
    if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        [[ "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]] \
            || die "SOURCE_DATE_EPOCH must be an integer: ${SOURCE_DATE_EPOCH}"
        printf '%s\n' "${SOURCE_DATE_EPOCH}"
        return 0
    fi
    local epoch=""
    if epoch="$(git -C "${repo_root}" log -1 --format=%ct 2>/dev/null)" \
        && [[ "${epoch}" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "${epoch}"
        return 0
    fi
    # scripts/remote.sh mirrors the worktree without .git; the preserved mtime
    # of Cargo.toml is stable across runs on the same synced tree. This is a
    # development fallback only: release builds must set SOURCE_DATE_EPOCH.
    epoch="$(stat -c %Y "${repo_root}/Cargo.toml" 2>/dev/null || true)"
    if [[ "${epoch}" =~ ^[0-9]+$ ]]; then
        printf '[package] WARN SOURCE_DATE_EPOCH not set and no git metadata; using Cargo.toml mtime %s (set SOURCE_DATE_EPOCH for releases)\n' \
            "${epoch}" >&2
        printf '%s\n' "${epoch}"
        return 0
    fi
    die "cannot determine SOURCE_DATE_EPOCH (set it explicitly)"
}

user_rustflags="${RUSTFLAGS:-}"

workspace_v="$(workspace_version)"
if [[ -n "${version_arg}" && "${version_arg}" != "${workspace_v}" ]]; then
    die "--version ${version_arg} does not match Cargo.toml workspace version ${workspace_v}; the binary embeds that version, so package and binary would disagree"
fi
version="${version_arg:-${workspace_v}}"
[[ "${version}" =~ ^[A-Za-z0-9._+-]+$ ]] || die "invalid package version: ${version}"
epoch="$(resolve_epoch)"
export SOURCE_DATE_EPOCH="${epoch}"
# SvelteKit's default kit.version.name is Date.now().toString(), which makes
# every build's asset hashes differ. Pin it deterministically via the temporary
# Vite config generated in build_binary().
export SENTINEL_WEB_VERSION="${SENTINEL_WEB_VERSION:-${version}+${epoch}}"
web_version="${SENTINEL_WEB_VERSION}"

if [[ -z "${out_arg}" ]]; then
    out_dir="${repo_root}/target/dist"
elif [[ "${out_arg}" == /* ]]; then
    out_dir="${out_arg}"
else
    out_dir="${repo_root}/${out_arg}"
fi

arch="$(uname -m)"
case "${arch}" in
    x86_64|aarch64) ;;
    *) die "unsupported build architecture: ${arch}" ;;
esac
pkgname="sentinel-${version}-linux-${arch}"

command -v python3 >/dev/null || die "python3 is required"
command -v tar >/dev/null || die "tar is required"
command -v gzip >/dev/null || die "gzip is required"

target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -n 1
}

web_asset_token() {
    local token
    token="$(grep -oE '_app/immutable/[A-Za-z0-9._/-]+\.js' web/build/index.html \
        | head -n 1 || true)"
    if [[ -z "${token}" ]]; then
        token="$(find web/build -type f -printf '%P\n' | LC_ALL=C sort | head -n 1 || true)"
    fi
    printf '%s\n' "${token}"
}

web_tree_digest() {
    (
        cd "${repo_root}/web/build"
        {
            while IFS= read -r f; do
                printf '%s  %s\n' "$(sha256sum -- "$f" | awk '{print $1}')" "$f"
            done < <(find . -type f -printf '%P\n' | LC_ALL=C sort)
        } | sha256sum | awk '{print $1}'
    )
}

build_binary() {
    local clean_sentinel="$1"
    command -v pnpm >/dev/null || die "pnpm is required (source scripts/lib/env.sh)"
    command -v cargo >/dev/null || die "cargo is required (source scripts/lib/env.sh)"

    export CARGO_INCREMENTAL=0
    local remap
    remap="--remap-path-prefix=${repo_root}=/sentinel --remap-path-prefix=${HOME}=/build"
    # Build from the caller's captured flags rather than the exported value so
    # repeated builds in one process (--reproducible-check) see identical flags
    # and reuse cached dependency artifacts.
    export RUSTFLAGS="${user_rustflags:+${user_rustflags} }${remap}"

    log "building WebUI (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}, SENTINEL_WEB_VERSION=${web_version})"
    rm -rf "${repo_root}/web/build"
    pnpm -C web install --frozen-lockfile >/dev/null

    # Wrap web/svelte.config.js + web/vite.config.ts in a temporary Vite config
    # outside the repository, adding the deterministic version name. The
    # symlinked node_modules lets ESM resolve the plugins from the temp dir.
    local cfg_dir
    cfg_dir="$(mktemp -d "${work_dir}/vite-cfg.XXXXXX")"
    ln -s "${repo_root}/web/node_modules" "${cfg_dir}/node_modules"
    cat > "${cfg_dir}/vite.config.mjs" <<VITE_EOF
import svelteConfig from "${repo_root}/web/svelte.config.js";
import tailwindcss from "@tailwindcss/vite";
import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

const { kit = {}, preprocess, extensions, compilerOptions, vitePlugin, onwarn } = svelteConfig;

export default defineConfig({
  plugins: [
    tailwindcss(),
    sveltekit({
      ...kit,
      ...(preprocess !== undefined ? { preprocess } : {}),
      ...(extensions !== undefined ? { extensions } : {}),
      ...(compilerOptions !== undefined ? { compilerOptions } : {}),
      ...(vitePlugin !== undefined ? { vitePlugin } : {}),
      ...(onwarn !== undefined ? { onwarn } : {}),
      version: { ...(kit.version ?? {}), name: process.env.SENTINEL_WEB_VERSION ?? "sentinel" }
    })
  ]
});
VITE_EOF
    if ! (cd web && pnpm exec vite build --config "${cfg_dir}/vite.config.mjs"); then
        rm -rf "${cfg_dir}"
        die "WebUI build failed"
    fi
    rm -rf "${cfg_dir}"
    [[ -f web/build/index.html ]] || die "WebUI build did not produce web/build/index.html"

    if [[ "${clean_sentinel}" == "1" ]]; then
        # Force the sentinel crate (and its build.rs embedding step) to be
        # recompiled and relinked without discarding cached dependency
        # artifacts.
        log "forcing sentinel crate rebuild"
        touch "${repo_root}/crates/sentinel/build.rs" \
            "${repo_root}/crates/sentinel/src/lib.rs"
    fi
    log "building release binary"
    cargo build --release -p sentinel

    local tdir binary token
    tdir="$(target_dir)"
    binary="${tdir}/release/sentinel"
    [[ -x "${binary}" ]] || die "release binary missing: ${binary}"

    local version_out version_first
    version_out="$("${binary}" --version 2>&1)" \
        || die "built binary --version failed: ${version_out}"
    version_first="${version_out%%$'\n'*}"
    [[ "${version_first}" == "sentinel ${version}" ]] \
        || die "built binary --version '${version_first}' does not match package version 'sentinel ${version}'"

    token="$(web_asset_token)"
    [[ -n "${token}" ]] || die "cannot find a WebUI asset token under web/build"
    if ! grep -a -F -q -- "${token}" "${binary}"; then
        die "binary does not embed WebUI asset ${token}"
    fi
    if grep -a -F -q -- 'NO_WEB_BUILD' "${binary}"; then
        die "binary contains the NO_WEB_BUILD placeholder; WebUI was not embedded"
    fi
    log "embedded WebUI verified (${token})"
}

stage_package() {
    local pkgroot="$1"
    local binary="$2"
    local web_digest="$3"

    install -d -m 0755 "${pkgroot}"
    install -d -m 0755 \
        "${pkgroot}/bin" \
        "${pkgroot}/lib/systemd/system/suricata.service.d" \
        "${pkgroot}/lib/systemd/system/clickhouse-server.service.d" \
        "${pkgroot}/etc/sentinel" \
        "${pkgroot}/share/sentinel/rules/overrides" \
        "${pkgroot}/share/sentinel/suricata/rules" \
        "${pkgroot}/share/sentinel/clickhouse" \
        "${pkgroot}/share/sentinel/scripts/lib" \
        "${pkgroot}/share/doc/sentinel/sbom"

    install -m 0755 "${binary}" "${pkgroot}/bin/sentinel"

    install -m 0644 deploy/systemd/sentinel.service \
        "${pkgroot}/lib/systemd/system/sentinel.service"
    install -m 0644 deploy/systemd/sentinel-control.socket \
        "${pkgroot}/lib/systemd/system/sentinel-control.socket"
    install -m 0644 deploy/systemd/sentinel-control@.service \
        "${pkgroot}/lib/systemd/system/sentinel-control@.service"
    install -m 0644 deploy/systemd/suricata.service.d/sentinel.conf \
        "${pkgroot}/lib/systemd/system/suricata.service.d/sentinel.conf"
    install -m 0644 deploy/systemd/clickhouse-server.service.d/sentinel.conf \
        "${pkgroot}/lib/systemd/system/clickhouse-server.service.d/sentinel.conf"

    install -m 0640 config/sentinel.example.toml "${pkgroot}/etc/sentinel/sentinel.toml"

    for f in disable.conf enable.conf modify.conf; do
        [[ -f "deploy/rules/overrides/${f}" ]] || die "missing deploy/rules/overrides/${f}"
        install -m 0644 "deploy/rules/overrides/${f}" \
            "${pkgroot}/share/sentinel/rules/overrides/${f}"
    done
    install -m 0644 deploy/rules/README.md "${pkgroot}/share/sentinel/rules/README.md"
    install -m 0644 deploy/rules/LICENSES.md "${pkgroot}/share/sentinel/rules/LICENSES.md"

    install -m 0644 deploy/suricata/README.md \
        "${pkgroot}/share/sentinel/suricata/README.md"
    install -m 0644 deploy/suricata/suricata-af-packet.yaml.tmpl \
        "${pkgroot}/share/sentinel/suricata/suricata-af-packet.yaml.tmpl"
    install -m 0644 deploy/suricata/suricata-af-xdp.yaml.tmpl \
        "${pkgroot}/share/sentinel/suricata/suricata-af-xdp.yaml.tmpl"
    install -m 0644 deploy/suricata/rules/sentinel.rules \
        "${pkgroot}/share/sentinel/suricata/rules/sentinel.rules"
    [[ -f "deploy/clickhouse/backfill-et-classification.sql" ]] \
        || die "missing deploy/clickhouse/backfill-et-classification.sql"
    install -m 0644 deploy/clickhouse/backfill-et-classification.sql \
        "${pkgroot}/share/sentinel/clickhouse/backfill-et-classification.sql"

    local script lib
    for script in backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh service-control-helper.py; do
        [[ -f "scripts/${script}" ]] || die "required operations script missing: scripts/${script}"
        install -m 0755 "scripts/${script}" "${pkgroot}/share/sentinel/scripts/${script}"
    done
    for lib in archive.sh archive_check.py paths.sh; do
        [[ -f "scripts/lib/${lib}" ]] || die "required shared library missing: scripts/lib/${lib}"
        install -m 0644 "scripts/lib/${lib}" "${pkgroot}/share/sentinel/scripts/lib/${lib}"
    done

    local doc
    for doc in LICENSE docs/THIRD_PARTY.md docs/SUPPLY_CHAIN.md docs/INSTALL.md docs/PACKAGING.md docs/UPGRADE.md docs/ADMIN.md docs/USER.md docs/RUNBOOK.md docs/KNOWN_ISSUES.md docs/CHANGELOG.md; do
        [[ -f "${doc}" ]] || die "required distribution document missing: ${doc}"
        install -m 0644 "${doc}" "${pkgroot}/share/doc/sentinel/$(basename "${doc}")"
    done
    [[ -f docs/sbom/sentinel-sbom.cdx.json ]] \
        || die "required SBOM missing: docs/sbom/sentinel-sbom.cdx.json"
    install -m 0644 docs/sbom/sentinel-sbom.cdx.json \
        "${pkgroot}/share/doc/sentinel/sbom/sentinel-sbom.cdx.json"

    local build_commit
    if [[ -n "${SENTINEL_BUILD_COMMIT:-}" ]]; then
        build_commit="${SENTINEL_BUILD_COMMIT}"
    else
        build_commit="$(git -C "${repo_root}" rev-parse HEAD 2>/dev/null || echo unknown)"
    fi

    local token web_count rustc_v cargo_v node_v pnpm_v
    token="$(web_asset_token)"
    web_count="$(find web/build -type f | wc -l | tr -d ' ')"
    rustc_v="$(rustc --version)"
    cargo_v="$(cargo --version)"
    node_v="$(node --version)"
    pnpm_v="$(pnpm --version)"

    PACKAGE_VERSION="${version}" \
    SENTINEL_VERSION_VALUE="${version}" \
    BUILD_COMMIT="${build_commit}" \
    BUILD_EPOCH="${epoch}" \
    RUSTC_VERSION="${rustc_v}" \
    CARGO_VERSION="${cargo_v}" \
    NODE_VERSION="${node_v}" \
    PNPM_VERSION="${pnpm_v}" \
    WEB_VERSION="${web_version}" \
    WEB_ASSET_TOKEN="${token}" \
    WEB_TREE_SHA256="${web_digest}" \
    WEB_FILE_COUNT="${web_count}" \
    PKG_NAME="${pkgname}" \
    python3 - "${pkgroot}" <<'PY'
import datetime
import hashlib
import json
import os
import sys

root = sys.argv[1]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


files = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        files.append(
            {
                "path": rel,
                "size": os.path.getsize(full),
                "sha256": sha256(full),
            }
        )
files.sort(key=lambda item: item["path"])

binary_rel = "bin/sentinel"
binary_path = os.path.join(root, binary_rel)
binary_size = os.path.getsize(binary_path)
binary_sha = sha256(binary_path)

epoch = int(os.environ["BUILD_EPOCH"])
build_time = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)

manifest = {
    "schema_version": 1,
    "package": {
        "name": "sentinel",
        "version": os.environ["PACKAGE_VERSION"],
        "archive": os.environ["PKG_NAME"] + ".tar.gz",
        "format": "tar.gz",
        "target": "linux-x86_64" if os.uname().machine == "x86_64" else "linux-" + os.uname().machine,
    },
    "sentinel": {
        "version": os.environ["SENTINEL_VERSION_VALUE"],
        "binary": binary_rel,
        "binary_sha256": binary_sha,
        "binary_size": binary_size,
        "build_commit": os.environ["BUILD_COMMIT"],
        "build_time": build_time,
        "source_date_epoch": epoch,
    },
    "toolchain": {
        "rustc": os.environ["RUSTC_VERSION"],
        "cargo": os.environ["CARGO_VERSION"],
        "node": os.environ["NODE_VERSION"],
        "pnpm": os.environ["PNPM_VERSION"],
    },
    "web": {
        "version": os.environ["WEB_VERSION"],
        "asset_token": os.environ["WEB_ASSET_TOKEN"],
        "tree_sha256": os.environ["WEB_TREE_SHA256"],
        "file_count": int(os.environ["WEB_FILE_COUNT"]),
    },
    "files": files,
    "licenses": {
        "project": "Apache-2.0",
        "license_file": "share/doc/sentinel/LICENSE",
        "third_party": "share/doc/sentinel/THIRD_PARTY.md",
        "supply_chain": "share/doc/sentinel/SUPPLY_CHAIN.md",
        "sbom": "share/doc/sentinel/sbom/sentinel-sbom.cdx.json",
    },
    "disclaimer": (
        "Provided under the Apache License 2.0 without warranties or conditions "
        "of any kind. Third-party components and rule sources remain under their "
        "own licenses; see share/doc/sentinel/THIRD_PARTY.md and the SBOM."
    ),
}

out = os.path.join(root, "manifest.json")
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True, ensure_ascii=False)
    fh.write("\n")
os.chmod(out, 0o644)
PY

    (
        cd "${pkgroot}"
        find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort \
            | while IFS= read -r f; do
                sha256sum -- "${f}"
            done > SHA256SUMS
    )
    chmod 0644 "${pkgroot}/SHA256SUMS"

    log "scanning staged package for host/build path leaks"
    python3 "${repo_root}/scripts/lib/leak_scan.py" --include-binary "${pkgroot}" \
        || die "host/build path leak detected in staged package"
}

make_tarball() {
    local pkgroot="$1"
    local out_tar="$2"
    local parent
    parent="$(dirname "${pkgroot}")"
    mkdir -p "$(dirname "${out_tar}")"
    (
        cd "${parent}"
        tar --sort=name \
            --mtime="@${epoch}" \
            --owner=0 --group=0 --numeric-owner \
            --format=gnu \
            -cf - "$(basename "${pkgroot}")" | gzip -n -9 > "${out_tar}.tmp"
    )
    mv -f "${out_tar}.tmp" "${out_tar}"
}

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-pkg.XXXXXX")"
cleanup() {
    if [[ -n "${work_dir:-}" && -d "${work_dir}" ]]; then
        rm -rf "${work_dir}"
    fi
}
trap cleanup EXIT

if [[ "${mode}" == "repro" ]]; then
    declare -a bin_shas=() tar_shas=() web_shas=() manifest_shas=()
    for pass in 1 2; do
        log "reproducible check pass ${pass}/2"
        build_binary 1
        tdir="$(target_dir)"
        binary="${tdir}/release/sentinel"
        web_digest="$(web_tree_digest)"
        pass_root="${work_dir}/pass${pass}"
        pkgroot="${pass_root}/${pkgname}"
        mkdir -p "${pass_root}"
        stage_package "${pkgroot}" "${binary}" "${web_digest}"
        tarball="${pass_root}/${pkgname}.tar.gz"
        make_tarball "${pkgroot}" "${tarball}"
        bin_shas+=("$(sha256sum -- "${binary}" | awk '{print $1}')")
        web_shas+=("${web_digest}")
        manifest_shas+=("$(sha256sum -- "${pkgroot}/manifest.json" | awk '{print $1}')")
        tar_shas+=("$(sha256sum -- "${tarball}" | awk '{print $1}')")
        log "pass ${pass}: binary=${bin_shas[$((pass - 1))]} web=${web_shas[$((pass - 1))]}"
        log "pass ${pass}: tarball=${tar_shas[$((pass - 1))]}"
    done

    status=0
    if [[ "${bin_shas[0]}" != "${bin_shas[1]}" ]]; then
        printf '[package] FAIL reproducible binary differs: %s vs %s\n' \
            "${bin_shas[0]}" "${bin_shas[1]}" >&2
        status=1
    else
        log "OK binary sha256 identical across both builds"
    fi
    if [[ "${web_shas[0]}" != "${web_shas[1]}" ]]; then
        printf '[package] FAIL WebUI tree differs: %s vs %s\n' \
            "${web_shas[0]}" "${web_shas[1]}" >&2
        status=1
    else
        log "OK WebUI tree sha256 identical across both builds"
    fi
    if [[ "${manifest_shas[0]}" != "${manifest_shas[1]}" ]]; then
        printf '[package] FAIL manifest.json differs: %s vs %s\n' \
            "${manifest_shas[0]}" "${manifest_shas[1]}" >&2
        status=1
    else
        log "OK manifest.json identical across both builds"
    fi
    if [[ "${tar_shas[0]}" != "${tar_shas[1]}" ]]; then
        printf '[package] FAIL tarball differs: %s vs %s\n' \
            "${tar_shas[0]}" "${tar_shas[1]}" >&2
        status=1
    else
        log "OK tarball sha256 identical across both builds"
    fi
    if ((status != 0)); then
        exit 1
    fi
    printf '[package] reproducible check OK: %s\n' "${tar_shas[0]}"
    exit 0
fi

build_binary 0
binary="$(target_dir)/release/sentinel"
web_digest="$(web_tree_digest)"
pkgroot="${work_dir}/${pkgname}"
stage_package "${pkgroot}" "${binary}" "${web_digest}"
tarball="${out_dir}/${pkgname}.tar.gz"
make_tarball "${pkgroot}" "${tarball}"
(
    cd "${out_dir}"
    sha256sum -- "${pkgname}.tar.gz" > "${pkgname}.tar.gz.sha256"
)
log "wrote ${tarball}"
log "wrote ${tarball}.sha256"
log "sha256 $(sha256sum -- "${tarball}" | awk '{print $1}')"
log "binary $(sha256sum -- "${binary}" | awk '{print $1}')"
log "package version ${version} (built at ${epoch})"
