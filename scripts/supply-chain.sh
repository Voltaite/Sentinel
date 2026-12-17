#!/usr/bin/env bash
# Supply-chain checks: dependency vulnerability scans, SBOM and license
# inventory. PLAN.md §9 and §12.6.
#
# Usage:
#   scripts/supply-chain.sh                 # all steps; SBOM is verified read-only
#   scripts/supply-chain.sh audit deny      # selected steps
#   scripts/supply-chain.sh --strict        # fail when a required tool/input is missing
#   scripts/supply-chain.sh --update-sbom   # explicitly rewrite docs/sbom/*.json
#   bash scripts/ci.sh supply-chain         # same checks as an opt-in CI stage
#
# Steps: audit  cargo audit (RustSec advisories)
#        deny   cargo deny check advisories bans licenses sources
#        pnpm-audit  pnpm -C web audit --prod (gate) + full lockfile audit (warn)
#        sbom   verify docs/sbom/sentinel-sbom.cdx.json (read-only; --update-sbom writes)
#        licenses  write target/supply-chain/licenses.tsv from the SBOM
#
# Missing tools are reported as SKIP and do not fail the run unless --strict
# (or SENTINEL_SUPPLY_STRICT=1) is set. Missing pnpm/node_modules for SBOM/license
# checks may SKIP in non-strict mode, but never writes files or prints OK;
# stale node_modules/lockfile mismatch or npm license lookup failure is
# fail-closed. A real vulnerability report or SBOM check failure returns
# non-zero. Reports/logs go to target/supply-chain/ (override with
# SENTINEL_SUPPLY_REPORT_DIR).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

# On the dev server cargo/pnpm/Node 24 live outside the default PATH.
# shellcheck source=scripts/lib/env.sh
source "${repo_root}/scripts/lib/env.sh"

report_dir="${SENTINEL_SUPPLY_REPORT_DIR:-${repo_root}/target/supply-chain}"
strict="${SENTINEL_SUPPLY_STRICT:-0}"
update_sbom=0
web_deps_unavailable=""

fail() {
    printf '[supply-chain] FAIL %s\n' "$*" >&2
    exit 1
}

skip() {
    printf '[supply-chain] SKIP %s\n' "$*"
    if [[ "${strict}" == "1" ]]; then
        fail "required tool/input missing: $*"
    fi
}

have_tool() {
    command -v "$1" >/dev/null 2>&1
}

ensure_report_dir() {
    mkdir -p "${report_dir}"
}

run_logged() {
    local log="$1"
    shift
    local rc=0
    "$@" >"${log}" 2>&1 || rc=$?
    cat "${log}"
    return "${rc}"
}

step_audit() {
    if ! have_tool cargo-audit; then
        skip 'cargo audit (cargo-audit not installed; run: cargo install cargo-audit)'
        return 0
    fi
    ensure_report_dir
    printf '\n[supply-chain] RUN cargo audit\n'
    local json="${report_dir}/cargo-audit.json"
    local err="${report_dir}/cargo-audit.err"
    local rc=0
    cargo audit --json >"${json}" 2>"${err}" || rc=$?
    local parse_rc=0
    if have_tool python3 && [[ -s "${json}" ]]; then
        python3 - "${json}" <<'PY' || parse_rc=$?
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
vulns = data.get("vulnerabilities") or {}
warnings = data.get("warnings") or {}
unmaintained = warnings.get("unmaintained") or []
print(
    "[supply-chain] cargo audit: vulnerabilities=%s unmaintained=%d"
    % (vulns.get("count", 0), len(unmaintained))
)
for entry in unmaintained:
    advisory = entry.get("advisory") or {}
    package = entry.get("package") or {}
    print(
        "  - %s %s@%s: %s"
        % (
            advisory.get("id", "?"),
            package.get("name", "?"),
            package.get("version", "?"),
            advisory.get("title", "unmaintained"),
        )
    )
PY
    else
        parse_rc=1
    fi
    if ((parse_rc != 0)); then
        printf '[supply-chain] WARN cargo audit JSON could not be parsed (see %s)\n' "${json}"
        if ((rc != 0)); then
            cat "${err}" >&2 || true
        fi
        if [[ "${strict}" == "1" ]]; then
            fail "cargo audit JSON parse failed (or python3 unavailable)"
        fi
    fi
    if ((rc != 0)); then
        cat "${err}" >&2 || true
        fail "cargo audit reported issues (see ${json})"
    fi
    printf '[supply-chain] OK cargo audit\n'
}

step_deny() {
    if ! have_tool cargo-deny; then
        skip 'cargo deny (cargo-deny not installed; run: cargo install cargo-deny)'
        return 0
    fi
    if [[ ! -f deny.toml ]]; then
        skip 'cargo deny (deny.toml missing)'
        return 0
    fi
    ensure_report_dir
    printf '\n[supply-chain] RUN cargo deny check advisories bans licenses sources\n'
    local log="${report_dir}/cargo-deny.log"
    local rc=0
    run_logged "${log}" cargo deny check advisories bans licenses sources || rc=$?
    if ((rc != 0)); then
        fail "cargo deny check failed (see ${log})"
    fi
    printf '[supply-chain] OK cargo deny\n'
}

step_pnpm_audit() {
    if [[ ! -f web/package.json ]]; then
        skip 'pnpm audit (web/package.json missing)'
        return 0
    fi
    if ! have_tool pnpm; then
        skip 'pnpm audit (pnpm not installed)'
        return 0
    fi
    ensure_report_dir
    # The gate is the production dependency graph (what ships in the static
    # WebUI build). The full lockfile audit still runs and reports dev-only
    # advisories; --strict turns a dev high/critical (or parse failure) into a
    # failure as well.
    printf '\n[supply-chain] RUN pnpm -C web audit --prod\n'
    local prod_log="${report_dir}/pnpm-audit-prod.log"
    local rc=0
    run_logged "${prod_log}" pnpm -C web audit --prod || rc=$?
    if ((rc != 0)); then
        fail "pnpm audit --prod reported issues (see ${prod_log})"
    fi
    printf '\n[supply-chain] RUN pnpm -C web audit (full lockfile, dev included)\n'
    local json="${report_dir}/pnpm-audit-all.json"
    local err="${report_dir}/pnpm-audit-all.err"
    local all_rc=0
    pnpm -C web audit --json >"${json}" 2>"${err}" || all_rc=$?
    local parse_rc=0
    local high_count=""
    if have_tool python3 && [[ -s "${json}" ]]; then
        high_count="$(python3 - "${json}" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
advisories = data.get("advisories") or {}
counts = data.get("metadata", {}).get("vulnerabilities", {})
severity = {"critical": 4, "high": 3, "moderate": 2, "low": 1, "info": 0}
for adv in advisories.values():
    if severity.get(adv.get("severity", ""), 0) >= severity["high"]:
        print(
            "  - %s %s %s (fixed: %s): %s"
            % (
                adv.get("severity"),
                adv.get("module_name"),
                adv.get("vulnerable_versions"),
                adv.get("patched_versions"),
                adv.get("title"),
            ),
            file=sys.stderr,
        )
print(counts.get("critical", 0) + counts.get("high", 0))
PY
)" || parse_rc=$?
    else
        parse_rc=1
    fi
    if ((parse_rc != 0)); then
        printf '[supply-chain] WARN full pnpm audit JSON could not be parsed (see %s)\n' "${json}"
        if ((all_rc != 0)); then
            cat "${err}" >&2 || true
        fi
        if [[ "${strict}" == "1" ]]; then
            fail "pnpm audit (full lockfile) JSON parse failed (or python3 unavailable)"
        fi
    elif [[ "${high_count}" =~ ^[0-9]+$ ]] && ((high_count > 0)); then
        printf '[supply-chain] WARN full pnpm audit has %s dev high/critical advisories (see %s and docs/SUPPLY_CHAIN.md)\n' "${high_count}" "${json}"
        if [[ "${strict}" == "1" ]]; then
            fail "pnpm audit (full lockfile) has high/critical advisories; see docs/SUPPLY_CHAIN.md"
        fi
    elif ((all_rc != 0)); then
        printf '[supply-chain] WARN full pnpm audit failed (exit %s); see %s\n' "${all_rc}" "${err}"
        if [[ "${strict}" == "1" ]]; then
            fail "pnpm audit (full lockfile) failed"
        fi
    else
        printf '[supply-chain] OK pnpm audit (full lockfile also clean)\n'
    fi
    printf '[supply-chain] OK pnpm audit --prod\n'
}

# Make sure web/node_modules matches web/pnpm-lock.yaml. Returns 2 when pnpm
# is unavailable (caller may SKIP only in non-strict mode, without writing or
# printing OK); any install/lock mismatch or failure is fail-closed.
ensure_web_deps() {
    [[ -f web/package.json ]] || return 0
    if ! have_tool pnpm; then
        web_deps_unavailable="pnpm not installed"
        return 2
    fi
    printf '[supply-chain] verifying web/node_modules against pnpm-lock.yaml\n'
    if ! pnpm -C web install --frozen-lockfile; then
        fail "pnpm -C web install --frozen-lockfile failed; web/node_modules is missing or out of sync with pnpm-lock.yaml"
    fi
    return 0
}

step_sbom() {
    if ! have_tool python3; then
        skip 'SBOM check (python3 not installed; no files written)'
        return 0
    fi
    local deps_rc=0
    ensure_web_deps || deps_rc=$?
    if ((deps_rc == 2)); then
        skip "SBOM check (${web_deps_unavailable}; no files written)"
        return 0
    fi
    if [[ "${update_sbom}" == "1" ]]; then
        printf '\n[supply-chain] RUN scripts/sbom.py --update\n'
        python3 scripts/sbom.py --update --output docs/sbom/sentinel-sbom.cdx.json \
            || fail "SBOM update failed"
        printf '[supply-chain] OK SBOM updated (docs/sbom/sentinel-sbom.cdx.json)\n'
    else
        printf '\n[supply-chain] RUN scripts/sbom.py --check\n'
        python3 scripts/sbom.py --check --output docs/sbom/sentinel-sbom.cdx.json \
            || fail "SBOM check failed; run scripts/supply-chain.sh --update-sbom to refresh it"
        printf '[supply-chain] OK SBOM check (docs/sbom/sentinel-sbom.cdx.json)\n'
    fi
}

step_licenses() {
    if ! have_tool python3; then
        skip 'license inventory (python3 not installed; no files written)'
        return 0
    fi
    local deps_rc=0
    ensure_web_deps || deps_rc=$?
    if ((deps_rc == 2)); then
        skip "license inventory (${web_deps_unavailable}; no files written)"
        return 0
    fi
    ensure_report_dir
    printf '\n[supply-chain] RUN license inventory\n'
    local report="${report_dir}/licenses.tsv"
    python3 scripts/sbom.py \
        --update \
        --output "${report_dir}/sbom-licenses-check.cdx.json" \
        --licenses-report "${report}" \
        || fail "license inventory failed"
    printf '[supply-chain] OK license inventory (%s)\n' "${report}"
}

steps=()
for arg in "$@"; do
    case "${arg}" in
        --strict) strict=1 ;;
        --update-sbom) update_sbom=1 ;;
        -h | --help)
            sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        audit | deny | pnpm-audit | sbom | licenses) steps+=("${arg}") ;;
        all) steps=(audit deny pnpm-audit sbom licenses) ;;
        *)
            printf '[supply-chain] unknown step: %s\n' "${arg}" >&2
            exit 2
            ;;
    esac
done
if ((${#steps[@]} == 0)); then
    steps=(audit deny pnpm-audit sbom licenses)
fi

for step in "${steps[@]}"; do
    "step_${step//-/_}"
done

printf '\n[supply-chain] requested steps finished\n'
