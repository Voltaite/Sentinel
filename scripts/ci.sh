#!/usr/bin/env bash
# Single entry point for the CI gate (PLAN.md:737-743).
#
# GitHub Actions and local runs both call this script, so the commands in the
# workflow file and the commands a developer runs can never drift apart.
#
# Usage:
#   scripts/ci.sh                # every stage, in PLAN order
#   scripts/ci.sh fmt clippy     # selected stages
#
# Stages: rust fmt clippy test web openapi replay clickhouse e2e geoip embed
# Optional (opt-in by name, not in the default list): supply-chain
#
# A stage whose inputs do not exist yet prints SKIP and succeeds; the guards are
# marked TODO(slice *) so later slices can drop them.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

# cargo, pnpm and Node 24 live outside the default PATH on the dev server; on
# GitHub Actions the runner PATH is used as-is. Kept in one place so
# scripts/remote.sh and this script agree.
# shellcheck source=scripts/lib/env.sh
source "${repo_root}/scripts/lib/env.sh"

fail() {
    printf '\n[ci] FAIL %s (exit %s)\n' "$1" "$2" >&2
    exit "$2"
}

run() {
    local label="$1"
    shift
    printf '\n[ci] RUN %s\n' "${label}"
    local rc=0
    "$@" || rc=$?
    ((rc == 0)) || fail "${label}" "${rc}"
    printf '[ci] OK %s\n' "${label}"
}

skip() {
    printf '\n[ci] SKIP %s (%s)\n' "$1" "$2"
}

require_file() {
    local path="$1" label="$2"
    if [[ ! -f "${path}" ]]; then
        printf '\n[ci] FAIL %s (%s missing)\n' "${label}" "${path}" >&2
        exit 1
    fi
    printf '[ci] OK %s (%s exists)\n' "${label}" "${path}"
}

# --- Rust gate: fmt, clippy, test ----------------------------------------

stage_fmt() {
    run 'cargo fmt --check' cargo fmt --all --check
}

stage_clippy() {
    run 'cargo clippy -- -D warnings' cargo clippy --workspace --all-targets -- -D warnings
}

stage_test() {
    run 'cargo test' cargo test --workspace
}

# --- Frontend lint + test -------------------------------------------------

stage_web() {
    if [[ -f web/package.json ]]; then
        run 'pnpm install --frozen-lockfile' pnpm -C web install --frozen-lockfile
        run 'web lint' pnpm -C web lint
        run 'web svelte-kit sync' pnpm -C web exec svelte-kit sync
        run 'web svelte-check' pnpm -C web exec svelte-check --tsconfig ./tsconfig.json
        run 'web test' pnpm -C web test
    else
        skip 'web lint + test' 'web/package.json not present yet'
    fi
}

# --- OpenAPI contract diff ------------------------------------------------

stage_openapi() {
    if [[ -f scripts/openapi-check.sh ]]; then
        # scripts/openapi-check.sh runs `pnpm -C web gen:api`, which needs
        # web/node_modules. No CI job installs it as a separate step, so the
        # stage does it once with the lockfile enforced.
        if [[ -f web/package.json ]]; then
            run 'pnpm install --frozen-lockfile' pnpm -C web install --frozen-lockfile
        fi
        run 'OpenAPI contract diff' bash scripts/openapi-check.sh
    else
        skip 'OpenAPI contract diff' 'scripts/openapi-check.sh not present yet'
    fi
}

# --- PCAP replay smoke ----------------------------------------------------

stage_replay() {
    if [[ -f scripts/replay-smoke.sh ]]; then
        # TODO(slice D): provided together with `sentinel pcap replay`.
        run 'PCAP replay smoke' bash scripts/replay-smoke.sh
    else
        skip 'PCAP replay smoke' 'scripts/replay-smoke.sh not present yet'
    fi
}

# --- Build WebUI and embed it into the binary -----------------------------

# A content-hashed asset path from the built WebUI. SvelteKit names every
# chunk under `_app/immutable` with a hash, so such a name can only show up in
# the executable if `web/build` was really embedded; the fallback keeps the
# check honest for a build tree without hashed chunks.
web_asset_token() {
    local token
    token="$(grep -oE '_app/immutable/[A-Za-z0-9._/-]+\.js' web/build/index.html \
        | head -n 1 || true)"
    if [[ -z "${token}" ]]; then
        token="$(find web/build -type f -printf '%P\n' | head -n 1 || true)"
    fi
    printf '%s\n' "${token}"
}

# Assert the release binary carries the WebUI and not the placeholder that
# build.rs writes when web/build is missing. Release is mandatory: with
# rust-embed's `debug-embed` feature a debug binary reads assets from disk and
# would pass this check without embedding anything.
assert_embedded() {
    local token target_dir binary
    token="$(web_asset_token)"
    if [[ -z "${token}" ]]; then
        printf '\n[ci] FAIL embedded WebUI (no asset found under web/build)\n' >&2
        exit 1
    fi

    # Do not assume a binary path: CARGO_TARGET_DIR and cargo config may move
    # the target directory.
    target_dir="$(cargo metadata --format-version 1 --no-deps \
        | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -n 1)"
    binary="${target_dir}/release/sentinel"
    if [[ ! -f "${binary}" ]]; then
        printf '\n[ci] FAIL embedded WebUI (%s missing)\n' "${binary}" >&2
        exit 1
    fi

    if ! grep -a -F -q -- "${token}" "${binary}"; then
        printf '\n[ci] FAIL embedded WebUI (%s not found in %s)\n' \
            "${token}" "${binary}" >&2
        exit 1
    fi
    if grep -a -F -q -- 'NO_WEB_BUILD' "${binary}"; then
        printf '\n[ci] FAIL embedded WebUI (%s holds the placeholder, not web/build)\n' \
            "${binary}" >&2
        exit 1
    fi
    printf '[ci] OK embedded WebUI (%s is inside %s)\n' "${token}" "${binary}"
}

stage_embed() {
    if [[ -f web/package.json ]]; then
        # Order matters: build.rs copies web/build into $OUT_DIR/web when the
        # crate compiles, so the frontend build has to happen first.
        run 'pnpm install --frozen-lockfile' pnpm -C web install --frozen-lockfile
        run 'build WebUI' pnpm -C web build
        require_file 'web/build/index.html' 'build WebUI and embed'
        run 'cargo build --release -p sentinel' cargo build --release -p sentinel
        assert_embedded
    else
        skip 'build WebUI and embed' 'web/package.json not present yet'
    fi
}

# --- ClickHouse integration tests (opt-in) --------------------------------

# The migration/writer and overview aggregation tests need a live ClickHouse.
# They stay #[ignore]d for the default CI job; set SENTINEL_TEST_CLICKHOUSE=1
# to run them here.
stage_clickhouse() {
    if [[ "${SENTINEL_TEST_CLICKHOUSE:-}" == "1" ]]; then
        run 'ClickHouse integration tests' \
            cargo test --workspace --test clickhouse_migrate -- --ignored
        run 'ClickHouse overview tests' \
            cargo test --workspace --test overview -- --ignored
        run 'ClickHouse compromise tests' \
            cargo test -p sentinel --test compromise -- --ignored
        run 'ClickHouse watchlist tests' \
            cargo test -p sentinel --test watchlist_clickhouse -- --ignored
        run 'ClickHouse protocol anomaly tests' \
            cargo test -p sentinel --test protocol_anomaly -- --ignored
    else
        skip 'ClickHouse integration tests' 'set SENTINEL_TEST_CLICKHOUSE=1 and provide a server'
    fi
}

# --- Browser E2E (opt-in, real server + ClickHouse) -----------------------

# The Playwright suite runs against a real `sentinel serve`, a real ClickHouse
# database created per run (unique name, dropped on teardown) and temporary
# directories. Like the ClickHouse tests it is skipped unless
# SENTINEL_TEST_CLICKHOUSE=1. Chromium itself is installed by the stage (cached
# in ~/.cache/ms-playwright); on a fresh host run
# `pnpm -C web exec playwright install --with-deps chromium` once to also get
# the shared libraries. Set SENTINEL_E2E_PLAYWRIGHT_WITH_DEPS=1 to make the
# stage install the system libraries itself (used by GitHub Actions, where
# `sudo` is available).
stage_e2e() {
    if [[ "${SENTINEL_TEST_CLICKHOUSE:-}" != "1" ]]; then
        skip 'E2E browser tests' 'set SENTINEL_TEST_CLICKHOUSE=1 and provide a server'
        return
    fi
    if [[ ! -f web/package.json ]]; then
        skip 'E2E browser tests' 'web/package.json not present yet'
        return
    fi
    run 'pnpm install --frozen-lockfile' pnpm -C web install --frozen-lockfile
    run 'build WebUI for E2E' pnpm -C web build
    require_file 'web/build/index.html' 'E2E WebUI build'
    local playwright_install=(pnpm -C web exec playwright install)
    if [[ "${SENTINEL_E2E_PLAYWRIGHT_WITH_DEPS:-}" == "1" ]]; then
        playwright_install+=(--with-deps)
    fi
    run 'install Chromium for Playwright' "${playwright_install[@]}" chromium
    run 'cargo build sentinel (E2E)' cargo build -p sentinel
    local target_dir binary
    target_dir="$(cargo metadata --format-version 1 --no-deps \
        | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -n 1)"
    binary="${target_dir}/debug/sentinel"
    require_file "${binary}" 'E2E sentinel binary'
    run 'E2E browser tests' env SENTINEL_E2E_BIN="${binary}" pnpm -C web test:e2e
}

# --- GeoIP integration test (opt-in) ---------------------------------------

# `tests/geoip_mmdb.rs` ships no database; it is skipped unless
# SENTINEL_GEOIP_TEST_CITY_MMDB is set. Point SENTINEL_GEOIP_TEST_DIR at a
# directory holding MaxMind/DB-IP files and this stage finds the city and ASN
# databases there and runs the test for real.
stage_geoip() {
    if [[ -n "${SENTINEL_GEOIP_TEST_DIR:-}" ]]; then
        local city asn
        city="$(find "${SENTINEL_GEOIP_TEST_DIR}" -maxdepth 1 -iname '*city*.mmdb' | head -n1)"
        asn="$(find "${SENTINEL_GEOIP_TEST_DIR}" -maxdepth 1 -iname '*asn*.mmdb' | head -n1)"
        if [[ -z "${city}" ]]; then
            printf '\n[ci] FAIL GeoIP integration test (no *city*.mmdb in %s)\n' \
                "${SENTINEL_GEOIP_TEST_DIR}" >&2
            exit 1
        fi
        if [[ -n "${asn}" ]]; then
            SENTINEL_GEOIP_TEST_CITY_MMDB="${city}" \
                SENTINEL_GEOIP_TEST_ASN_MMDB="${asn}" \
                run 'GeoIP integration test' cargo test -p sentinel --test geoip_mmdb
        else
            SENTINEL_GEOIP_TEST_CITY_MMDB="${city}" \
                run 'GeoIP integration test' cargo test -p sentinel --test geoip_mmdb
        fi
    else
        skip 'GeoIP integration test' 'set SENTINEL_GEOIP_TEST_DIR to a directory of .mmdb files'
    fi
}

# --- Supply-chain checks (opt-in, not in the default stage list) ----------

# PLAN §9/§12.6: cargo audit, cargo deny, pnpm audit, SBOM check (read-only)
# and license inventory. Kept out of the default list so a missing
# cargo-audit/cargo-deny only SKIPs when explicitly requested;
# `scripts/supply-chain.sh --strict` turns missing tools into failures. Run
# `bash scripts/ci.sh supply-chain`; update the SBOM explicitly with
# `scripts/supply-chain.sh --update-sbom`.
stage_supply_chain() {
    if [[ -f scripts/supply-chain.sh ]]; then
        run 'supply-chain checks' bash scripts/supply-chain.sh
    else
        skip 'supply-chain checks' 'scripts/supply-chain.sh not present yet'
    fi
}

# --- dispatch -------------------------------------------------------------

stages=("$@")
if ((${#stages[@]} == 0)); then
    stages=(rust web openapi replay clickhouse e2e geoip embed)
fi

for stage in "${stages[@]}"; do
    case "${stage}" in
        rust)
            stage_fmt
            stage_clippy
            stage_test
            ;;
        fmt) stage_fmt ;;
        clippy) stage_clippy ;;
        test) stage_test ;;
        web) stage_web ;;
        openapi) stage_openapi ;;
        replay) stage_replay ;;
        clickhouse) stage_clickhouse ;;
        e2e) stage_e2e ;;
        geoip) stage_geoip ;;
        embed) stage_embed ;;
        supply-chain) stage_supply_chain ;;
        *)
            printf '[ci] unknown stage: %s\n' "${stage}" >&2
            exit 2
            ;;
    esac
done

printf '\n[ci] all requested stages passed\n'
