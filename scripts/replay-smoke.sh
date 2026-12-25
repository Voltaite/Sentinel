#!/usr/bin/env bash
# PCAP replay smoke test (PLAN.md:742), called by `scripts/ci.sh replay`.
#
# All runs use `--dry-run`, so the script needs neither Suricata nor
# ClickHouse and is safe on a bare CI runner. `cargo run` builds the binary on
# demand, which also means the script never depends on where the rust stage put
# `target/` (CARGO_TARGET_DIR included).
#
# Assertions:
#   1. fixtures/eve/alert.jsonl            -> exit 0, summary has alerts >= 3
#   2. fixtures/eve/malformed.jsonl        -> exit 2, summary has errors >= 2
#   3. fixtures/eve/anomaly.jsonl          -> exit 0, summary has anomaly == 2
#   4. fixtures/eve/anomaly-suricata8.jsonl -> exit 0, summary has anomaly == 3
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

# On the dev server cargo lives in ~/.cargo/bin; on GitHub Actions the runner
# PATH is already correct and the helper is a no-op.
# shellcheck source=scripts/lib/env.sh
source "${repo_root}/scripts/lib/env.sh"

fail() {
    printf '[replay-smoke] FAIL %s\n' "$1" >&2
    exit 1
}

run_sentinel() {
    cargo run -q -p sentinel -- "$@"
}

# field NAME TEXT: the last `NAME=<digits>` value in TEXT, empty when absent.
field() {
    printf '%s\n' "$2" | grep -oE "$1=[0-9]+" | tail -n 1 | cut -d= -f2 || true
}

printf '[replay-smoke] replaying fixtures/eve/alert.jsonl (dry run)\n'
output="$(run_sentinel pcap replay fixtures/eve/alert.jsonl --dry-run 2>&1)" \
    || fail "replay of fixtures/eve/alert.jsonl exited non-zero"
printf '%s\n' "${output}"

alerts="$(field alerts "${output}")"
[[ -n "${alerts}" ]] || fail "no alerts=<n> in the replay summary"
((alerts >= 3)) || fail "expected alerts >= 3, got ${alerts}"

printf '[replay-smoke] replaying fixtures/eve/malformed.jsonl (dry run)\n'
set +e
output="$(run_sentinel pcap replay fixtures/eve/malformed.jsonl --dry-run 2>&1)"
status=$?
set -e
printf '%s\n' "${output}"

((status == 2)) || fail "malformed replay exited ${status}, expected 2"
errors="$(field errors "${output}")"
[[ -n "${errors}" ]] || fail "no errors=<n> in the replay summary"
((errors >= 2)) || fail "expected errors >= 2, got ${errors}"

printf '[replay-smoke] replaying fixtures/eve/anomaly.jsonl (dry run)\n'
output="$(run_sentinel pcap replay fixtures/eve/anomaly.jsonl --dry-run 2>&1)" \
    || fail "replay of fixtures/eve/anomaly.jsonl exited non-zero"
printf '%s\n' "${output}"

anomaly="$(field anomaly "${output}")"
[[ -n "${anomaly}" ]] || fail "no anomaly=<n> in the replay summary"
((anomaly == 2)) || fail "expected anomaly=2, got ${anomaly}"

printf '[replay-smoke] replaying fixtures/eve/anomaly-suricata8.jsonl (dry run)\n'
output="$(run_sentinel pcap replay fixtures/eve/anomaly-suricata8.jsonl --dry-run 2>&1)" \
    || fail "replay of fixtures/eve/anomaly-suricata8.jsonl exited non-zero"
printf '%s\n' "${output}"

anomaly8="$(field anomaly "${output}")"
[[ -n "${anomaly8}" ]] || fail "no anomaly=<n> in the replay summary"
((anomaly8 == 3)) || fail "expected anomaly=3, got ${anomaly8}"

printf '[replay-smoke] OK alerts=%s errors=%s anomaly=%s anomaly8=%s\n' \
    "${alerts}" "${errors}" "${anomaly}" "${anomaly8}"
