#!/usr/bin/env bash
# End-to-end upgrade -> config import/rules rollback -> binary rollback
# (-> second upgrade + rollback with --restore-backup) drill.
#
# Safe to run on a shared host: it uses its own random temporary directory,
# random ports, a throwaway ClickHouse container with a random password,
# temporary SQLite/secrets/rules/PCAP directories and temporary ClickHouse
# database. It never touches the system `sentinel` service, Suricata, or the
# production `sentinel` ClickHouse database, and removes everything it created
# on exit (success or failure).
#
# Usage:
#   SENTINEL_BIN=target/debug/sentinel \
#   SENTINEL_OLD_BIN=/path/to/old/sentinel \
#   bash scripts/upgrade-drill.sh [--old-source-dir DIR] [--summary-out FILE]
#
# If SENTINEL_OLD_BIN is not set, --old-source-dir DIR is built with
# `cargo build -p sentinel` (DIR must contain the old (main 04f9f9f) source and
# the target directory DIR/target/debug/sentinel is used).
set -euo pipefail

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
new_bin="${SENTINEL_BIN:-${repo_root}/target/debug/sentinel}"
old_bin="${SENTINEL_OLD_BIN:-}"
old_source_dir="${SENTINEL_OLD_SRC:-}"
summary_out=""

while (($#)); do
    case "$1" in
        --old-source-dir)
            [[ $# -ge 2 ]] || { echo "error: --old-source-dir needs a path" >&2; exit 2; }
            old_source_dir="$2"; shift 2 ;;
        --old-binary)
            [[ $# -ge 2 ]] || { echo "error: --old-binary needs a path" >&2; exit 2; }
            old_bin="$2"; shift 2 ;;
        --new-binary)
            [[ $# -ge 2 ]] || { echo "error: --new-binary needs a path" >&2; exit 2; }
            new_bin="$2"; shift 2 ;;
        --summary-out)
            [[ $# -ge 2 ]] || { echo "error: --summary-out needs a path" >&2; exit 2; }
            summary_out="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: required command not found: $1" >&2; exit 2; }
}
for cmd in docker python3 curl sha256sum stat cp mv chmod mkdir; do
    need_cmd "$cmd"
done
[[ -f "$new_bin" && -x "$new_bin" ]] || { echo "error: new binary not found: $new_bin (set SENTINEL_BIN)" >&2; exit 2; }
if [[ -z "$old_bin" && -n "$old_source_dir" ]]; then
    [[ -d "$old_source_dir" ]] || { echo "error: old source dir not found: $old_source_dir" >&2; exit 2; }
    echo "drill: building old binary from $old_source_dir"
    if [[ -f "$old_source_dir/scripts/lib/env.sh" ]]; then
        # shellcheck disable=SC1091
        source "$old_source_dir/scripts/lib/env.sh"
    fi
    (cd "$old_source_dir" && cargo build -p sentinel --bin sentinel)
    old_bin="$old_source_dir/target/debug/sentinel"
fi
[[ -n "$old_bin" ]] || { echo "error: set SENTINEL_OLD_BIN (or --old-binary/--old-source-dir)" >&2; exit 2; }
[[ -f "$old_bin" && -x "$old_bin" ]] || { echo "error: old binary not found: $old_bin" >&2; exit 2; }
new_bin="$(cd "$(dirname -- "$new_bin")" && pwd)/$(basename -- "$new_bin")"
old_bin="$(cd "$(dirname -- "$old_bin")" && pwd)/$(basename -- "$old_bin")"
new_sha="$(sha256sum -- "$new_bin" | awk '{print $1}')"
old_sha="$(sha256sum -- "$old_bin" | awk '{print $1}')"
[[ "$new_sha" != "$old_sha" ]] || { echo "error: old and new binaries are identical" >&2; exit 2; }

tmp_base="${SENTINEL_DRILL_TMP:-${TMPDIR:-/tmp}}"
mkdir -p "$tmp_base"
work="$(mktemp -d "$tmp_base/sentinel-upgrade-drill.XXXXXX")"
ch_pass="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
admin_pass="correct horse battery staple"
hex="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
container_name="sentinel-p4-upgrade-${hex}"
container_id=""
db_name="sentinel_p4_upgrade_${hex}"
sentinel_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
ch_port=""
old_pid=""
fake_pid=""
lock_holder=""
watcher=""

cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -f "$work/run/sentinel.pid" ]]; then
        local pid=""
        pid="$(cat "$work/run/sentinel.pid" 2>/dev/null)"
        if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null
            for _ in $(seq 1 10); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 1
            done
            if kill -0 "$pid" 2>/dev/null; then
                kill -KILL "$pid" 2>/dev/null
            fi
        fi
    fi
    if [[ -n "$ch_port" ]]; then
        curl -sS -m 5 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" \
            --data-binary "DROP DATABASE IF EXISTS ${db_name}" >/dev/null 2>&1
    fi
    for extra_pid in ${fake_pid:-} ${lock_holder:-} ${watcher:-}; do
        if [[ "$extra_pid" =~ ^[0-9]+$ ]] && kill -0 "$extra_pid" 2>/dev/null; then
            kill -TERM "$extra_pid" 2>/dev/null
            kill -KILL "$extra_pid" 2>/dev/null
        fi
    done
    if [[ -n "$container_id" ]]; then
        docker rm -f "$container_id" >/dev/null 2>&1
    fi
    if [[ -n "$work" && -d "$work" ]]; then
        chmod -R u+rwX "$work" 2>/dev/null
        rm -rf "$work"
    fi
    if (( rc != 0 )); then
        exit "$rc"
    fi
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    if [[ -d "$work" ]]; then
        for log in "$work/log/sentinel.log" "$work/state/upgrade-"*.json "$work/state/rollback-"*.json; do
            [[ -f "$log" ]] || continue
            echo "--- $log (tail) ---" >&2
            tail -n 40 "$log" >&2 || true
        done
    fi
    exit 1
}

wait_health() {
    local url="$1"
    local timeout="${2:-60}"
    local deadline=$(( $(date +%s) + timeout ))
    local body=""
    while [[ "$(date +%s)" -le "$deadline" ]]; do
        if body="$(curl -fsS -m 3 "$url" 2>/dev/null)" &&
            printf '%s' "$body" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"'; then
            wait_ch_migration_lock_free 30 || return 1
            return 0
        fi
        sleep 1
    done
    return 1
}

old_version="$("$old_bin" --version 2>&1)"
new_version="$("$new_bin" --version 2>&1)"
echo "drill: old binary $old_bin ($old_version) sha256=$old_sha"
echo "drill: new binary $new_bin ($new_version) sha256=$new_sha"

# --- throwaway ClickHouse container ---------------------------------------
mkdir -p "$work/chbackups"
chmod 2777 "$work/chbackups"
cat > "$work/backups.xml" <<'XML'
<clickhouse>
  <backups>
    <allowed_path>/var/backups/clickhouse</allowed_path>
  </backups>
</clickhouse>
XML
container_id="$(docker run -d --name "$container_name" \
    -p "127.0.0.1::8123" \
    --group-add "$(id -g)" \
    -e CLICKHOUSE_USER=default \
    -e CLICKHOUSE_PASSWORD="$ch_pass" \
    -v "$work/chbackups:/var/backups/clickhouse" \
    -v "$work/backups.xml:/etc/clickhouse-server/config.d/backups.xml:ro" \
    clickhouse/clickhouse-server:26.8)"
ch_port="$(docker port "$container_id" 8123/tcp | head -n 1 | sed 's/.*://')"
for _ in $(seq 1 120); do
    if curl -sS -m 2 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
        break
    fi
    if ! docker inspect -f '{{.State.Running}}' "$container_id" 2>/dev/null | grep -q true; then
        docker logs "$container_id" >&2 2>/dev/null || true
        fail "throwaway ClickHouse container exited during startup"
    fi
    sleep 1
done
if ! curl -sS -f -m 5 "http://127.0.0.1:${ch_port}/ping" -u "default:${ch_pass}" >/dev/null 2>&1; then
    docker logs "$container_id" >&2 2>/dev/null || true
    fail "throwaway ClickHouse did not start"
fi
echo "drill: ClickHouse container $container_name on 127.0.0.1:$ch_port database=$db_name"

ch_sql() {
    curl -sS -f -m 60 "http://127.0.0.1:${ch_port}/" -u "default:${ch_pass}" --data-binary "$1"
}

# A freshly restarted serve holds the ClickHouse migration lock briefly even
# when no migrations are pending. Stopping it again inside that window leaves
# the lock row for its 300s TTL and makes the next `migrate` wait 60s and fail.
# Wait for the old service's startup migration to release the lock before
# testing an immediate upgrade.
wait_ch_migration_lock_free() {
    local timeout="${1:-30}"
    local deadline=$(( $(date +%s) + timeout ))
    while [[ "$(date +%s)" -le "$deadline" ]]; do
        if [[ "$(ch_sql "SELECT count() FROM ${db_name}.schema_migrations_lock FINAL WHERE name = 'migration'")" == "0" ]]; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# A child process killed right after it starts (e.g. the pidfile-write failure
# test) can leave the startup migration lock behind until its 300s TTL. When
# the drill knows no Sentinel process is running, reset the lock table so the
# next test is not blocked by a stale row.
clear_ch_migration_lock() {
    ch_sql "TRUNCATE TABLE ${db_name}.schema_migrations_lock" >/dev/null
    wait_ch_migration_lock_free 10
}

# Stopping a just-started process can leave SQLite's -wal sidecar without
# -shm; the read-only schema status CLI refuses that combination. Checkpoint
# and remove the empty sidecars while the service is known to be stopped.
checkpoint_sqlite_clean() {
    python3 - "$work/data/sentinel.db" <<'PY'
import os, sqlite3, sys
db = sys.argv[1]
conn = sqlite3.connect(db)
try:
    row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
finally:
    conn.close()
if row and row[0]:
    print(f"checkpoint busy={row[0]}", file=sys.stderr)
    raise SystemExit(1)
for suffix in ("-wal", "-shm"):
    path = db + suffix
    if os.path.exists(path):
        os.remove(path)
PY
}

# --- temporary Sentinel environment ---------------------------------------
mkdir -p "$work/data/spool" "$work/log" "$work/run" "$work/pcap/ring" \
    "$work/pcap/flows/2026/12/16" "$work/rules/sources" "$work/rules/staging" \
    "$work/rules/overrides" "$work/geoip" "$work/bin" "$work/state" "$work/backups"
chmod 0700 "$work/data" "$work/rules" "$work/pcap"
config="$work/sentinel.toml"
cat > "$config" <<TOML
[sensor]
id = "drill-upgrade"
interface = "lo"

[capture]
ring_dir = "$work/pcap/ring"

[syslog]
enabled = false
host = "10.10.10.10"
port = 6514
protocol = "udp"
facility = "local0"

[paths]
data_dir = "$work/data"
log_dir = "$work/log"
run_dir = "$work/run"
pcap_dir = "$work/pcap"

[storage.sqlite]
path = "$work/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:$ch_port"
database = "$db_name"
user = "default"
password = "$ch_pass"
spool_dir = "$work/data/spool"
operation_timeout_ms = 5000

[pcap]
enabled = true
flows_dir = "$work/pcap/flows"
retention_days = 3650
max_bytes = 104857600
per_flow_max_bytes = 10485760

[rules]
enabled = false
rules_dir = "$work/rules"
sources_dir = "$work/rules/sources"
staging_dir = "$work/rules/staging"
overrides_dir = "$work/rules/overrides"
max_failed_rules = 0
reload_settle_ms = 500

[geoip]
dir = "$work/geoip"
enabled = false

[auth]
require_auth = true
cookie_secure = false

[server]
bind = "127.0.0.1:$sentinel_port"

[suricata]
binary = "/nonexistent/suricata"
eve_socket = "$work/run/eve.sock"
command_socket = "$work/run/suricata-command.socket"
socket_group = "sentinel-capture"

[doctor]
min_free_bytes = 1048576
required_kernel_major = 1

[doctor.checks]
kernel_version = false
interfaces = false
capture = false
suricata = false
clickhouse = true
disk_space = false
permissions = true
paths = true
TOML
grep -v '^password = ' "$config" > "$work/snapshot.toml"

mkdir -p "$work/data/secrets/active" "$work/data/secrets/pending"
chmod 0700 "$work/data/secrets/active" "$work/data/secrets/pending"
printf '%s' "$ch_pass" > "$work/data/secrets/active/storage-clickhouse-password"
chmod 0600 "$work/data/secrets/active/storage-clickhouse-password"

# --- seed old environment --------------------------------------------------
printf '%s\n' "$admin_pass" | "$old_bin" --config "$config" user add admin --role admin --password-stdin >/dev/null
"$old_bin" --config "$config" asset add --name web-drill --type host \
    --criticality high --group dmz --cidr 10.0.0.0/8 >/dev/null

python3 - "$work/data/sentinel.db" "$work/snapshot.toml" <<'PY'
import json, sqlite3, sys
db, snapshot_path = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db)
cur = con.cursor()
uid = cur.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
ts = "2026-12-16T00:00:00.000Z"
cur.execute("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000202", uid, "drill-session-hash", "2030-01-01T00:00:00.000Z"))
cur.execute("INSERT INTO api_tokens (id, user_id, name, token_hash, scope) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000203", uid, "drill-token", "drill-token-hash", "read"))
cur.execute("INSERT INTO alert_state (id, alert_id, status, note) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000206", "123456789", "acknowledged", "drill triage"))
cur.execute("INSERT INTO suppressions (id, match_type, match_value, reason) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000207", "signature", "9001", "drill suppression"))
cur.execute("INSERT INTO event_type_map (id, match_type, match_value, event_type, priority, enabled) VALUES (?, ?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000208", "category", "ET SCAN", "scan", 10, 1))
cur.execute("INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (9001, 1, "drill", "to_server", "drill rule 1", ts))
cur.execute("INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (9002, 1, "drill", "to_server", "drill rule 2", ts))
cur.execute("INSERT INTO geoip_files (id, path, source, version, sha256) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000209", "/tmp/drill-city.mmdb", "drill", "2026.12", "ee" * 32))
cur.execute("INSERT INTO audit_log (id, action, object_type, result, source_ip) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-00000000020a", "asset.create", "asset", "success", "127.0.0.1"))
snapshot = open(snapshot_path, encoding="utf-8").read()
secret_keys = json.dumps(["storage.clickhouse.password"])
cur.execute(
    "INSERT INTO config_versions (id, version, diff, status, actor_id, created_at, updated_at, "
    "config_toml, secret_keys, status_message, files, source_version) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, '[]', NULL)",
    ("drill-cfg-1", 1, "initial drill config", "applied", ts, ts, snapshot, secret_keys, "applied for drill"),
)
cur.execute(
    "INSERT INTO settings_desired (id, config_toml, secret_keys, updated_at) VALUES (1, ?, ?, ?)",
    (snapshot, secret_keys, ts),
)
con.commit()
con.close()
PY

# Rule versions: current (2 rules) -> previous accepted (1 rule).
python3 - "$work/rules" <<'PY'
import json, os, sys
rules_dir = sys.argv[1]
versions = rules_dir + "/versions"
def write_version(name, created_at, rules):
    directory = os.path.join(versions, name)
    os.makedirs(directory, exist_ok=True)
    rules_text = "\n".join(rule["text"] for rule in rules) + "\n"
    with open(os.path.join(directory, "sentinel.rules"), "w", encoding="utf-8") as handle:
        handle.write(rules_text)
    manifest = {
        "version": name,
        "created_at": created_at,
        "sensor_id": "drill-upgrade",
        "rules_total": len(rules),
        "max_failed_rules": 0,
        "sources": [],
        "overrides": {"disabled": 0, "enabled": 0, "modified": 0, "local": 0},
        "accepted": True,
        "verified": True,
    }
    with open(os.path.join(directory, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    with open(os.path.join(directory, "rules.jsonl"), "w", encoding="utf-8") as handle:
        for rule in rules:
            row = {
                "signature_id": rule["sid"],
                "rev": 1,
                "source": "drill",
                "direction": "to_server",
                "signature": rule["text"],
            }
            handle.write(json.dumps(row) + "\n")
write_version("20261216T000000Z", "2026-12-16T00:00:00Z", [
    {"sid": 9001, "text": 'alert tcp any any -> any any (msg:"drill rule 1"; sid:9001; rev:1;)'},
])
write_version("20261216T010000Z", "2026-12-16T01:00:00Z", [
    {"sid": 9001, "text": 'alert tcp any any -> any any (msg:"drill rule 1"; sid:9001; rev:1;)'},
    {"sid": 9002, "text": 'alert tcp any any -> any any (msg:"drill rule 2"; sid:9002; rev:1;)'},
])
link = os.path.join(rules_dir, "current")
tmp = link + ".tmp"
if os.path.lexists(tmp):
    os.unlink(tmp)
os.symlink("versions/20261216T010000Z", tmp)
os.replace(tmp, link)
with open(os.path.join(rules_dir, "status.json"), "w", encoding="utf-8") as handle:
    json.dump({"current_version": "20261216T010000Z", "sources": []}, handle, indent=2)
PY

for fixture in alert flow dns tls http stats; do
    "$old_bin" --config "$config" pcap replay "$repo_root/fixtures/eve/$fixture.jsonl" >/dev/null
done

pcap_rel="2026/12/16/424242.pcap.zst"
pcap_file="$work/pcap/flows/$pcap_rel"
printf 'upgrade-drill-pcap-zstd-bytes-0123456789' > "$pcap_file"
chmod 0600 "$pcap_file"
pcap_size="$(stat -c %s "$pcap_file")"
pcap_sha="$(sha256sum "$pcap_file" | cut -d' ' -f1)"
ch_sql "INSERT INTO ${db_name}.pcap VALUES \
    (now64(6), 'drill-upgrade', 424242, 9001, '$pcap_file', $pcap_size, \
     toFixedString('$pcap_sha', 64), now64(6), now64(6), 1, 0)" >/dev/null
ch_sql "INSERT INTO ${db_name}.rule_sources VALUES \
    (now64(6), 'drill-upgrade', 'drill-src', 'https://example.test/rules', 'MIT', 1, 24, \
     'v1', now64(6), '{}')" >/dev/null
ch_sql "INSERT INTO ${db_name}.rule_updates VALUES \
    (now64(6), 'drill-upgrade', 'drill-src', 'v1', 'update', 'ok', 10, 'drill update', '{}')" >/dev/null
ch_sql "INSERT INTO ${db_name}.flows_1m SELECT \
    now64(6), 'drill-upgrade', toIPv6('::1'), toIPv6('::2'), 443, 'TCP', 'tls', \
    countState(), sumState(toUInt64(10)), sumState(toUInt64(10))" >/dev/null
ch_sql "INSERT INTO ${db_name}.sensor_stats VALUES \
    (now64(6), 'drill-upgrade', 1000, 0, 0, 0, 0, 10, 5, 0, 0, '{}')" >/dev/null

# --- start the old instance ------------------------------------------------
cp -- "$old_bin" "$work/bin/sentinel"
chmod 0755 "$work/bin/sentinel"
health_url="http://127.0.0.1:${sentinel_port}/api/v1/health"
nohup "$work/bin/sentinel" serve --config "$config" >> "$work/log/sentinel.log" 2>&1 </dev/null &
old_pid=$!
printf '%s\n' "$old_pid" > "$work/run/sentinel.pid"
wait_health "$health_url" 60 || fail "old instance did not become healthy (log: $work/log/sentinel.log)"
echo "drill: old instance healthy at $health_url"
"$old_bin" --config "$config" rules status --json > "$work/old-rules-status.json"

# --- upgrade old -> new ----------------------------------------------------
upgrade_args=(
    --service-mode pidfile
    --pid-file "$work/run/sentinel.pid"
    --log-file "$work/log/sentinel.log"
    --current-binary "$work/bin/sentinel"
    --binary-target "$work/bin/sentinel"
    --new-binary "$new_bin"
    --config "$config"
    --state-dir "$work/state"
    --backup-dir "$work/backups"
    --health-url "$health_url"
    --health-timeout 60
    --include-pcap
    --clickhouse-server-dir /var/backups/clickhouse
    --clickhouse-local-dir "$work/chbackups"
)
rollback_common=(
    --state-dir "$work/state"
    --config "$config"
    --binary-target "$work/bin/sentinel"
    --service-mode pidfile
    --pid-file "$work/run/sentinel.pid"
    --log-file "$work/log/sentinel.log"
    --health-url "$health_url"
    --health-timeout 60
)
if ! bash "$repo_root/scripts/upgrade.sh" "${upgrade_args[@]}" > "$work/upgrade-run.log" 2>&1; then
    cat "$work/upgrade-run.log" >&2
    fail "scripts/upgrade.sh failed"
fi
cat "$work/upgrade-run.log"
upgrade_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
python3 - "$upgrade_report" "$new_sha" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
new_sha, old_sha = sys.argv[2], sys.argv[3]
assert report["ok"] is True, report
assert report["old_binary"]["sha256"] == old_sha
assert report["new_binary"]["sha256"] == new_sha
assert report["backup"]["verified"] is True
assert report["backup"]["consistency"] == "strict"
assert all(check["ok"] for check in report["checks"]), report["checks"]
assert report["previous_binary"]["binary"]
print("drill: upgrade report OK, checks=" + ",".join(c["name"] for c in report["checks"]))
PY
installed_sha="$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')"
[[ "$installed_sha" == "$new_sha" ]] || fail "installed binary sha256 is not the new binary"
prev_sha="$(python3 - "$work/state/previous/latest.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["sha256"])
PY
)"
[[ "$prev_sha" == "$old_sha" ]] || fail "previous binary metadata sha256 mismatch"
prev_bin_path="$(python3 - "$work/state/previous/latest.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["binary"])
PY
)"
[[ -x "$prev_bin_path" ]] || fail "saved previous binary missing: $prev_bin_path"
[[ "$(stat -c '%a' "$prev_bin_path")" == "755" ]] || fail "saved previous binary mode is not 755"
metadata_path="$(dirname -- "$prev_bin_path")/metadata.json"
[[ "$(stat -c '%a' "$metadata_path")" == "600" ]] || fail "previous metadata mode is not 600"
[[ "$(sha256sum -- "$prev_bin_path" | awk '{print $1}')" == "$old_sha" ]] || fail "saved previous binary checksum mismatch"
backup_bundle="$(python3 - "$upgrade_report" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["backup"]["path"])
PY
)"
[[ -f "$backup_bundle/manifest.json" ]] || fail "backup bundle manifest missing: $backup_bundle"
"$new_bin" backup verify "$backup_bundle" > "$work/backup-verify.log" 2>&1 || { cat "$work/backup-verify.log" >&2; fail "pre-upgrade backup verify failed"; }
grep -q 'backup verify: OK' "$work/backup-verify.log" || fail "backup verify did not report OK"
echo "drill: backup verified at $backup_bundle"
python3 - "$work/state/upgrade-$(basename "$upgrade_report" .json | sed 's/^upgrade-//').json" "$upgrade_report" <<'PY'
import os, sys
assert os.path.exists(sys.argv[2]), sys.argv
mode = os.stat(sys.argv[2]).st_mode & 0o777
assert mode == 0o600, oct(mode)
PY
python3 - "$metadata_path" "$work/state" <<'PY'
import json, os, sys
metadata = json.load(open(sys.argv[1], encoding="utf-8"))
assert metadata.get("schema_before"), metadata
assert metadata.get("schema_after"), metadata
assert metadata.get("migrations_applied") is not None, metadata
assert (os.stat(sys.argv[1]).st_mode & 0o777) == 0o600
assert (os.stat(sys.argv[2]).st_mode & 0o777) == 0o700
print("drill: metadata has schema_before/after and private permissions")
PY

# --- metadata trust and migration-guard negative tests ---------------------
python3 - "$metadata_path" "$work/state/previous/fake-migrations.json" <<'PY'
import json, os, sys
metadata = json.load(open(sys.argv[1], encoding="utf-8"))
metadata["schema_before"] = {"sqlite": [1, 2, 3, 4], "clickhouse": ["0001_schema.sql"]}
metadata["schema_after"] = {"sqlite": [1, 2, 3, 4, 5], "clickhouse": ["0001_schema.sql"]}
metadata["migrations_applied"] = {"sqlite": [5], "clickhouse": []}
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump(metadata, handle, indent=2)
os.chmod(sys.argv[2], 0o600)
PY
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --metadata "$work/state/previous/fake-migrations.json" > "$work/rollback-migrations-guard.log" 2>&1; then
    fail "rollback accepted metadata with new schema migrations"
fi
grep -q "new schema migrations" "$work/rollback-migrations-guard.log" || { cat "$work/rollback-migrations-guard.log" >&2; fail "migration guard refusal message missing"; }
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$new_sha" ]] || fail "migration guard rollback changed the binary"
wait_health "$health_url" 30 || fail "service unhealthy after migration-guard refusal"
python3 - "$metadata_path" "$work/state/previous/fake-world-writable.json" <<'PY'
import shutil, sys, os
shutil.copyfile(sys.argv[1], sys.argv[2])
os.chmod(sys.argv[2], 0o666)
PY
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --metadata "$work/state/previous/fake-world-writable.json" > "$work/rollback-trust.log" 2>&1; then
    fail "rollback accepted group/world-writable metadata"
fi
grep -q "group/other writable" "$work/rollback-trust.log" || { cat "$work/rollback-trust.log" >&2; fail "metadata permission refusal message missing"; }
ln -sf "$metadata_path" "$work/state/previous/symlink-metadata.json"
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --metadata "$work/state/previous/symlink-metadata.json" > "$work/rollback-symlink.log" 2>&1; then
    fail "rollback accepted symlink metadata"
fi
grep -q "symlink" "$work/rollback-symlink.log" || { cat "$work/rollback-symlink.log" >&2; fail "symlink metadata refusal message missing"; }
ln -sfn "$work/state" "$work/state-link"
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --state-dir "$work/state-link" > "$work/rollback-state-symlink.log" 2>&1; then
    fail "rollback accepted symlink state-dir component"
fi
grep -q "symlink components" "$work/rollback-state-symlink.log" || { cat "$work/rollback-state-symlink.log" >&2; fail "state-dir symlink refusal message missing"; }
wait_health "$health_url" 30 || fail "service unhealthy after metadata trust refusals"
echo "drill: migration guard and metadata trust refusals verified"

# --- config save/apply and import/export path (HTTP API: v1 -> v2 -> v3) ---
# Seeded v1 starts at host=10.10.10.10. PATCH + apply records v2 with
# host=10.20.30.40; editing the exported sanitized TOML and POST /import
# restores host=10.10.10.10 and records v3 (internal applied sequence stays 3).
api_base="http://127.0.0.1:${sentinel_port}"
cookies="$work/cookies.txt"
login_body="$(python3 -c 'import json,sys; print(json.dumps({"username":"admin","password":sys.argv[1]}))' "$admin_pass")"
curl -sS -f -c "$cookies" -H 'Content-Type: application/json' --data-binary "$login_body" \
    "$api_base/api/v1/auth/login" > "$work/login.json" || fail "admin login failed"
csrf="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf_token"])' "$work/login.json")"
curl -sS -f -b "$cookies" "$api_base/api/v1/settings/export" > "$work/export-v1.json"
python3 - "$work/export-v1.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
assert "version" not in export, export
assert export.get("format") == "sentinel-settings/v1", export
assert 'host = "10.10.10.10"' in export["config_toml"], export["config_toml"]
print("drill: initial config export has no version field, host=10.10.10.10")
PY
curl -sS -f -b "$cookies" -c "$cookies" -X PATCH \
    -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    --data-binary '{"syslog_host":"10.20.30.40","syslog_port":6515}' \
    "$api_base/api/v1/settings" > "$work/patch.json" || fail "settings patch failed"
curl -sS -f -b "$cookies" -c "$cookies" -X POST \
    -H "X-CSRF-Token: $csrf" "$api_base/api/v1/settings/apply" > "$work/apply.json" \
    || fail "settings apply failed"
python3 - "$work/apply.json" <<'PY'
import json, sys
applied = json.load(open(sys.argv[1], encoding="utf-8"))
for field in ("applied_runtime", "needs_restart", "files", "drift", "drift_files", "message"):
    assert field in applied, (field, applied)
for field in ("version", "status", "diff", "draft_pending", "source_version"):
    assert field not in applied, (field, applied)
assert applied["message"] == "configuration applied", applied
assert applied["drift"] is False, applied
assert len(applied["files"]) == 5, applied["files"]
print("drill: config apply response has new fields/no version, files=5")
PY
curl -sS -f -b "$cookies" "$api_base/api/v1/settings/export" > "$work/export-v2.json"
python3 - "$work/export-v2.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
assert "version" not in export, export
assert 'host = "10.20.30.40"' in export["config_toml"], export["config_toml"]
assert 'port = 6515' in export["config_toml"], export["config_toml"]
print("drill: applied config verified: host=10.20.30.40 port=6515")
PY
python3 - "$work/export-v2.json" "$work/import.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
toml = export["config_toml"]
assert 'host = "10.20.30.40"' in toml, toml
edited = toml.replace('host = "10.20.30.40"', 'host = "10.10.10.10"', 1)
edited = edited.replace("port = 6515", "port = 6514", 1)
assert edited != toml, toml
assert 'host = "10.10.10.10"' in edited, edited
assert 'host = "10.20.30.40"' not in edited, edited
assert "port = 6514" in edited, edited
secrets = {key: "***" for key in export.get("secrets_configured", []) if isinstance(key, str)}
payload = {"config_toml": edited, "secrets": secrets}
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump(payload, handle)
PY
curl -sS -f -b "$cookies" -c "$cookies" -X POST \
    -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    --data-binary "@$work/import.json" "$api_base/api/v1/settings/import" > "$work/import-response.json" \
    || fail "settings import failed"
python3 - "$work/import-response.json" <<'PY'
import json, sys
imported = json.load(open(sys.argv[1], encoding="utf-8"))
for field in ("applied_runtime", "needs_restart", "files", "drift", "drift_files", "message"):
    assert field in imported, (field, imported)
for field in ("version", "status", "diff", "draft_pending", "source_version"):
    assert field not in imported, (field, imported)
assert imported["message"] == "configuration applied", imported
assert imported["drift"] is False, imported
assert len(imported["files"]) == 5, imported["files"]
print("drill: config import response has new fields/no version, files=5")
PY
curl -sS -f -b "$cookies" "$api_base/api/v1/settings/export" > "$work/export-v3.json"
curl -sS -f -b "$cookies" "$api_base/api/v1/settings" > "$work/settings-after-import.json"
python3 - "$work/export-v3.json" "$work/settings-after-import.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
settings = json.load(open(sys.argv[2], encoding="utf-8"))
assert "version" not in export, export
assert 'host = "10.10.10.10"' in export["config_toml"], export["config_toml"]
assert 'host = "10.20.30.40"' not in export["config_toml"]
assert "port = 6514" in export["config_toml"], export["config_toml"]
assert settings["applied_version"] == 3, settings
last = settings.get("last_apply") or {}
assert last.get("version") == 3 and last.get("status") == "applied", last
print("drill: config import verified: applied_version=3, host restored to 10.10.10.10")
PY

# --- rules rollback path ---------------------------------------------------
"$work/bin/sentinel" --config "$config" rules status --json > "$work/rules-before.json"
python3 - "$work/rules-before.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["current_version"] == "20261216T010000Z", status
print("drill: rules current=20261216T010000Z (2 rules)")
PY
"$work/bin/sentinel" --config "$config" rules rollback > "$work/rules-rollback.log" 2>&1 \
    || { cat "$work/rules-rollback.log" >&2; fail "rules rollback failed"; }
cat "$work/rules-rollback.log"
"$work/bin/sentinel" --config "$config" rules status --json > "$work/rules-after.json"
python3 - "$work/rules-after.json" "$work/rules/status.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["current_version"] == "20261216T000000Z", status
assert status.get("last_update", {}).get("status") == "rolled-back", status
print("drill: rules rollback verified: current=20261216T000000Z status=rolled-back")
PY
"$work/bin/sentinel" --config "$config" schema status --json > "$work/schema-rules-after.json"
python3 - "$work/schema-rules-after.json" <<'PY'
import json, sys
schema = json.load(open(sys.argv[1], encoding="utf-8"))
assert schema["sqlite"]["tables"]["rule_sids"] == 1, schema["sqlite"]["tables"]
print("drill: rules rollback updated rule_sids rows to 1")
PY

# --- binary rollback (keep upgraded data) ----------------------------------
if ! bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" > "$work/rollback-run.log" 2>&1; then
    cat "$work/rollback-run.log" >&2
    fail "scripts/rollback.sh failed"
fi
cat "$work/rollback-run.log"
rollback_report="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
python3 - "$rollback_report" "$old_sha" "$new_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
old_sha, new_sha = sys.argv[2], sys.argv[3]
assert report["ok"] is True, report
assert report["installed_binary"]["sha256"] == old_sha
assert report["replaced_binary"]["sha256"] == new_sha
assert report["restore_backup"]["performed"] is False
assert all(check["ok"] for check in report["checks"]), report["checks"]
print("drill: rollback report OK, checks=" + ",".join(c["name"] for c in report["checks"]))
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "binary after rollback is not the old binary"
wait_health "$health_url" 30 || fail "old service unhealthy after rollback"
# Independent post-rollback check with the new binary (old binary predates
# `schema status` / `config export`).
"$new_bin" --config "$config" schema status --json > "$work/post-rollback-schema.json"
"$new_bin" --config "$config" config export --format json > "$work/post-rollback-export.json"
python3 - "$work/post-rollback-export.json" "$work/post-rollback-schema.json" "$work/rules-after.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
schema = json.load(open(sys.argv[2], encoding="utf-8"))
rules = json.load(open(sys.argv[3], encoding="utf-8"))
assert export["version"] == 3, export["version"]
assert 'host = "10.10.10.10"' in export["config_toml"], export["config_toml"]
assert rules["current_version"] == "20261216T000000Z"
assert schema["sqlite"]["applied_config_version"] == 3, schema["sqlite"]
assert schema["clickhouse"]["reachable"] is True
print("drill: post-rollback data/config/rules preserved (applied_config_version=3, rules=20261216T000000Z)")
PY
[[ "$(sha256sum -- "$pcap_file" | awk '{print $1}')" == "$pcap_sha" ]] || fail "PCAP file changed after rollback"

# --- second cycle: verify rollback --restore-backup ------------------------
if ! bash "$repo_root/scripts/upgrade.sh" "${upgrade_args[@]}" > "$work/upgrade2-run.log" 2>&1; then
    cat "$work/upgrade2-run.log" >&2
    fail "second scripts/upgrade.sh failed"
fi
upgrade2_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
upgrade2_backup="$(python3 - "$upgrade2_report" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["backup"]["path"])
PY
)"
[[ "$upgrade2_backup" != "$backup_bundle" ]] || fail "second backup unexpectedly equals the first backup"
echo "drill: second upgrade OK; metadata records $upgrade2_backup; restoring different bundle $backup_bundle during rollback"
if ! bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --restore-backup "$backup_bundle" --force \
    --clickhouse-server-dir /var/backups/clickhouse \
    --clickhouse-local-dir "$work/chbackups" > "$work/rollback-restore-run.log" 2>&1; then
    cat "$work/rollback-restore-run.log" >&2
    fail "scripts/rollback.sh --restore-backup failed"
fi
cat "$work/rollback-restore-run.log"
restore_report="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
python3 - "$restore_report" "$old_sha" "$backup_bundle" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is True, report
assert report["installed_binary"]["sha256"] == sys.argv[2]
assert report["restore_backup"]["performed"] is True
assert report["restore_backup"]["ok"] is True
assert report["restore_backup"]["bundle"] == sys.argv[3]
assert all(check["ok"] for check in report["checks"]), report["checks"]
checks = {check["name"]: check for check in report["checks"]}
assert "manifest=1 post=1" in checks["config_applied_version"]["detail"], checks["config_applied_version"]
print("drill: rollback --restore-backup verified against the actual bundle manifest (different from metadata backup)")
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "binary after restore-rollback is not the old binary"
wait_health "$health_url" 30 || fail "old service unhealthy after restore-rollback"
"$new_bin" --config "$config" config export --format json > "$work/restore-export.json"
python3 - "$work/restore-export.json" <<'PY'
import json, sys
export = json.load(open(sys.argv[1], encoding="utf-8"))
assert export["version"] == 1, export["version"]
assert 'host = "10.10.10.10"' in export["config_toml"], export["config_toml"]
print("drill: restored bundle state verified (applied version=1)")
PY

# --- auto rollback on migration failure ------------------------------------
failing_new="$work/failing-new-sentinel"
cat > "$failing_new" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
    if [[ "\$arg" == "migrate" ]]; then
        echo "simulated migration failure" >&2
        exit 1
    fi
done
exec "$new_bin" "\$@"
EOF
chmod 0755 "$failing_new"
upgrade_fail_args=("${upgrade_args[@]}")
for i in "${!upgrade_fail_args[@]}"; do
    if [[ "${upgrade_fail_args[$i]}" == "--new-binary" ]]; then
        upgrade_fail_args[$((i + 1))]="$failing_new"
    fi
done
pre_fail_reports="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
if bash "$repo_root/scripts/upgrade.sh" "${upgrade_fail_args[@]}" > "$work/upgrade-fail-run.log" 2>&1; then
    cat "$work/upgrade-fail-run.log" >&2
    fail "upgrade with a failing migrate unexpectedly succeeded"
fi
cat "$work/upgrade-fail-run.log"
upgrade_fail_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
[[ "$upgrade_fail_report" != "$pre_fail_reports" ]] || fail "failure report was not written"
python3 - "$upgrade_fail_report" "$old_sha" <<'FAILPY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert report["rollback"]["performed"] is True, report["rollback"]
assert report["rollback"]["ok"] is True, report["rollback"]
assert report["rollback"]["command"], report["rollback"]
assert "migration failed" in (report["failure"] or ""), report["failure"]
assert report["new_binary"]["sha256"] != sys.argv[2]
print("drill: failure report ok=false, auto rollback performed/ok, command recorded")
FAILPY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "auto rollback did not restore the old binary"
wait_health "$health_url" 30 || fail "old service unhealthy after auto rollback"
echo "drill: automatic rollback after migration failure verified"

# --- concurrent lock, identity, failure-injection and fail-open tests ------
# 1. second concurrent upgrade/rollback must be rejected by the state-dir lock
lock_file="$work/state/.upgrade-rollback.lock"
bash -c 'exec 9<>"$1"; flock -x 9; sleep 6' _ "$lock_file" &
lock_holder=$!
sleep 0.3
if bash "$repo_root/scripts/upgrade.sh" "${upgrade_args[@]}" > "$work/lock-upgrade.log" 2>&1; then
    kill "$lock_holder" 2>/dev/null || true
    fail "concurrent upgrade was not rejected by the lock"
fi
grep -q "another upgrade/rollback" "$work/lock-upgrade.log" || { kill "$lock_holder" 2>/dev/null || true; cat "$work/lock-upgrade.log" >&2; fail "lock rejection message missing for upgrade"; }
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" > "$work/lock-rollback.log" 2>&1; then
    kill "$lock_holder" 2>/dev/null || true
    fail "concurrent rollback was not rejected by the lock"
fi
grep -q "another upgrade/rollback" "$work/lock-rollback.log" || { kill "$lock_holder" 2>/dev/null || true; cat "$work/lock-rollback.log" >&2; fail "lock rejection message missing for rollback"; }
kill "$lock_holder" 2>/dev/null || true
wait "$lock_holder" 2>/dev/null || true
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "lock test changed the binary"
wait_health "$health_url" 30 || fail "service unhealthy after lock rejection"
echo "drill: concurrent upgrade/rollback lock rejection verified"

# 2. pidfile pointing at an unrelated process must not be signalled
sleep 60 &
fake_pid=$!
printf '%s\n' "$fake_pid" > "$work/run/fake.pid"
fake_args=("${upgrade_args[@]}" --skip-pre-health)
for i in "${!fake_args[@]}"; do
    if [[ "${fake_args[$i]}" == "--pid-file" ]]; then
        fake_args[$((i + 1))]="$work/run/fake.pid"
    fi
done
pre_fake_reports="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
if bash "$repo_root/scripts/upgrade.sh" "${fake_args[@]}" > "$work/fake-pid.log" 2>&1; then
    kill "$fake_pid" 2>/dev/null || true
    fail "upgrade signalled or accepted a pidfile pointing at an unrelated process"
fi
kill -0 "$fake_pid" 2>/dev/null || fail "unrelated fake pid process was killed"
cat "$work/fake-pid.log"
grep -q "refusing to signal pid" "$work/fake-pid.log" || { kill "$fake_pid" 2>/dev/null || true; fail "pid identity refusal message missing"; }
fake_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
[[ "$fake_report" != "$pre_fake_reports" ]] || fail "fake-pid failure report missing"
python3 - "$fake_report" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert "failed to stop" in (report["failure"] or ""), report["failure"]
assert report["new_binary"]["sha256"] != sys.argv[2]
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "fake-pid test changed the binary"
wait_health "$health_url" 30 || fail "old service unhealthy after fake-pid refusal"
fake_health_args=("${upgrade_args[@]}")
for i in "${!fake_health_args[@]}"; do
    if [[ "${fake_health_args[$i]}" == "--pid-file" ]]; then
        fake_health_args[$((i + 1))]="$work/run/fake.pid"
    fi
done
if bash "$repo_root/scripts/upgrade.sh" "${fake_health_args[@]}" > "$work/fake-pid-health.log" 2>&1; then
    kill "$fake_pid" 2>/dev/null || true
    fail "health check accepted another instance while pidfile process was unrelated"
fi
grep -q "current service health check failed" "$work/fake-pid-health.log" || { kill "$fake_pid" 2>/dev/null || true; cat "$work/fake-pid-health.log" >&2; fail "pid-aware pre-health failure message missing"; }
kill -0 "$fake_pid" 2>/dev/null || fail "fake pid process was killed during pre-health check"
kill "$fake_pid" 2>/dev/null || true
wait "$fake_pid" 2>/dev/null || true
rm -f "$work/run/fake.pid"
echo "drill: stale/reused pidfile identity refusal verified"

# 3. failure while saving the previous binary must restart the old service
state_save="$work/state-savefail"
mkdir -p "$state_save"
chmod 0700 "$state_save"
: > "$state_save/previous"
chmod 0600 "$state_save/previous"
save_args=("${upgrade_args[@]}")
for i in "${!save_args[@]}"; do
    if [[ "${save_args[$i]}" == "--state-dir" ]]; then
        save_args[$((i + 1))]="$state_save"
    fi
done
if bash "$repo_root/scripts/upgrade.sh" "${save_args[@]}" > "$work/save-fail.log" 2>&1; then
    fail "upgrade succeeded despite previous-binary save failure"
fi
cat "$work/save-fail.log"
save_report="$(ls -1t "$state_save"/upgrade-*.json | head -n 1)"
python3 - "$save_report" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert "previous-binary directory" in (report["failure"] or ""), report["failure"]
assert report["old_binary"]["sha256"] == sys.argv[2]
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "save-failure test changed the binary"
wait_health "$health_url" 30 || fail "old service not restored after save-stage failure"
grep -q "restarted the previous service; it is healthy" "$work/save-fail.log" || fail "save-failure log did not confirm restart"
echo "drill: save-stage failure restarted the old service with a failure report"

# 4. pidfile write failure: stop the service first so the test is clean
old_pid="$(cat "$work/run/sentinel.pid")"
kill -TERM "$old_pid" 2>/dev/null || true
for _ in $(seq 1 40); do
    kill -0 "$old_pid" 2>/dev/null || break
    sleep 0.25
done
if kill -0 "$old_pid" 2>/dev/null; then
    kill -KILL "$old_pid" 2>/dev/null || true
    for _ in $(seq 1 40); do
        kill -0 "$old_pid" 2>/dev/null || break
        sleep 0.1
    done
fi
rm -f "$work/run/sentinel.pid"
checkpoint_sqlite_clean || fail "could not checkpoint SQLite after stopping the service"
mkdir -p "$work/readonly-pid-dir"
chmod 0500 "$work/readonly-pid-dir"
bad_pid_args=("${upgrade_args[@]}" --skip-pre-health)
for i in "${!bad_pid_args[@]}"; do
    if [[ "${bad_pid_args[$i]}" == "--pid-file" ]]; then
        bad_pid_args[$((i + 1))]="$work/readonly-pid-dir/sentinel.pid"
    fi
done
pre_badpid_reports="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
if bash "$repo_root/scripts/upgrade.sh" "${bad_pid_args[@]}" > "$work/bad-pidpath.log" 2>&1; then
    fail "upgrade succeeded despite unwritable pidfile path"
fi
cat "$work/bad-pidpath.log"
badpid_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
[[ "$badpid_report" != "$pre_badpid_reports" ]] || fail "bad-pidpath failure report missing"
python3 - "$badpid_report" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert "failed to start" in (report["failure"] or ""), report["failure"]
assert report["rollback"]["performed"] is True, report["rollback"]
assert report["rollback"]["ok"] is False, report["rollback"]
assert report["rollback"]["error"], report["rollback"]
PY
grep -q "cannot create temporary pid file" "$work/bad-pidpath.log" || fail "pidfile write failure log missing"
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "bad-pidpath test did not restore old binary"
if ps -eo args | grep -F "$work/bin/sentinel serve --config $config" | grep -v grep >/dev/null; then
    fail "sentinel process left running after pidfile write failure"
fi
clear_ch_migration_lock || fail "could not clear stale ClickHouse migration lock after killed child"
echo "drill: pidfile write failure returned failure, killed child and restored old binary"

# 5. upgrade to new (service was stopped) for rollback fail-open test
upgrade_nohealth=("${upgrade_args[@]}" --skip-pre-health)
if ! bash "$repo_root/scripts/upgrade.sh" "${upgrade_nohealth[@]}" > "$work/upgrade-after-stop.log" 2>&1; then
    cat "$work/upgrade-after-stop.log" >&2
    fail "upgrade from stopped state failed"
fi
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$new_sha" ]] || fail "upgrade after stopped state did not install new binary"
wait_health "$health_url" 30 || fail "new service unhealthy after upgrade from stopped state"

# 6. rollback post-check failure (inspect schema status) must fail, not skip
cat > "$work/inspect-fail-schema" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "--config" && "\${3:-}" == "schema" && "\${4:-}" == "status" ]]; then
    echo "simulated inspect schema status failure" >&2
    exit 1
fi
exec "$new_bin" "\$@"
EOF
chmod 0755 "$work/inspect-fail-schema"
pre_inspect_reports="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --inspect-binary "$work/inspect-fail-schema" > "$work/rollback-inspect-fail.log" 2>&1; then
    fail "rollback succeeded despite failing inspect schema status"
fi
cat "$work/rollback-inspect-fail.log"
inspect_fail_report="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
[[ "$inspect_fail_report" != "$pre_inspect_reports" ]] || fail "rollback fail-open failure report missing"
python3 - "$inspect_fail_report" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert "post-rollback verification failed" in (report["failure"] or ""), report["failure"]
checks = {check["name"]: check for check in report["checks"]}
assert checks["schema_status"]["ok"] is False, checks["schema_status"]
assert "simulated inspect schema status failure" in checks["schema_status"]["detail"], checks["schema_status"]
assert report["installed_binary"]["sha256"] == sys.argv[2]
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "rollback fail-open test did not restore old binary"
wait_health "$health_url" 30 || fail "old service unhealthy after rollback fail-open test"
wait_ch_migration_lock_free 30 || fail "old service's startup ClickHouse migration did not release its lock"
echo "drill: rollback post-check failure is fatal (no fail-open)"

# 7. upgrade post-check failure (rules status fails after install) must rollback
cp "$work/rules/status.json" "$work/rules-status.backup"
(
    while [[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" != "$new_sha" ]]; do
        sleep 0.05
    done
    printf '{broken json\n' > "$work/rules/status.json"
) &
watcher=$!
pre_rules_reports="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
if bash "$repo_root/scripts/upgrade.sh" "${upgrade_args[@]}" > "$work/upgrade-rules-fail.log" 2>&1; then
    wait "$watcher" 2>/dev/null || true
    fail "upgrade succeeded despite failing post-upgrade rules status"
fi
wait "$watcher" 2>/dev/null || true
cat "$work/upgrade-rules-fail.log"
rules_fail_report="$(ls -1t "$work/state"/upgrade-*.json | head -n 1)"
[[ "$rules_fail_report" != "$pre_rules_reports" ]] || fail "rules fail-open failure report missing"
python3 - "$rules_fail_report" "$old_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert report["rollback"]["performed"] is True, report["rollback"]
assert report["rollback"]["ok"] is True, report["rollback"]
checks = {check["name"]: check for check in report["checks"]}
assert checks["rules_current_version"]["ok"] is False, checks["rules_current_version"]
assert "rules status exited" in checks["rules_current_version"]["detail"], checks["rules_current_version"]
assert report["old_binary"]["sha256"] == sys.argv[2]
PY
cp "$work/rules-status.backup" "$work/rules/status.json"
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$old_sha" ]] || fail "upgrade fail-open test did not restore old binary"
wait_health "$health_url" 30 || fail "old service unhealthy after upgrade fail-open test"
echo "drill: upgrade post-check failure is fatal and rolled back"

# 8. restore-mode binary replacement failure must not start the new binary
if ! bash "$repo_root/scripts/upgrade.sh" "${upgrade_args[@]}" > "$work/upgrade-for-restore-fail.log" 2>&1; then
    cat "$work/upgrade-for-restore-fail.log" >&2
    fail "upgrade before restore-replace failure test failed"
fi
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$new_sha" ]] || fail "pre-restore-failure upgrade did not install new binary"
wait_health "$health_url" 30 || fail "new service unhealthy before restore-replace failure test"
cat > "$work/restore-then-block-target" <<EOF
#!/usr/bin/env bash
"$new_bin" "\$@"
rc=\$?
if (( rc == 0 )); then
    chmod 0500 "$work/bin"
fi
exit \$rc
EOF
chmod 0755 "$work/restore-then-block-target"
pre_restore_fail_reports="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
if bash "$repo_root/scripts/rollback.sh" "${rollback_common[@]}" \
    --restore-backup "$backup_bundle" --force \
    --restore-binary "$work/restore-then-block-target" \
    --clickhouse-server-dir /var/backups/clickhouse \
    --clickhouse-local-dir "$work/chbackups" > "$work/rollback-restore-replace-fail.log" 2>&1; then
    fail "rollback succeeded despite binary replacement failure after restore"
fi
cat "$work/rollback-restore-replace-fail.log"
restore_fail_report="$(ls -1t "$work/state"/rollback-*.json | head -n 1)"
[[ "$restore_fail_report" != "$pre_restore_fail_reports" ]] || fail "restore-replace-failure report missing"
python3 - "$restore_fail_report" "$new_sha" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] is False, report
assert report["restore_backup"]["performed"] is True, report["restore_backup"]
assert report["restore_backup"]["ok"] is True, report["restore_backup"]
assert "binary replacement failed" in (report["failure"] or ""), report["failure"]
assert report["installed_binary"]["sha256"] == sys.argv[2], report["installed_binary"]
PY
[[ "$(sha256sum -- "$work/bin/sentinel" | awk '{print $1}')" == "$new_sha" ]] || fail "restore-replace-failure changed the binary unexpectedly"
if [[ -f "$work/run/sentinel.pid" ]]; then
    pid_now="$(cat "$work/run/sentinel.pid" 2>/dev/null || true)"
    if [[ "$pid_now" =~ ^[0-9]+$ ]] && kill -0 "$pid_now" 2>/dev/null; then
        fail "restore-mode replacement failure left a service process running"
    fi
fi
if ps -eo args | grep -F "$work/bin/sentinel serve --config $config" | grep -v grep >/dev/null; then
    fail "restore-mode replacement failure started a service process"
fi
chmod 0700 "$work/bin" 2>/dev/null || true
echo "drill: restore-mode binary replacement failure left service stopped and new binary untouched"

# --- summary ---------------------------------------------------------------
echo "drill: ALL OK"
echo "drill: old_sha256=$old_sha new_sha256=$new_sha"
echo "drill: upgrade_report=$upgrade_report"
echo "drill: rollback_report=$rollback_report"
echo "drill: restore_rollback_report=$restore_report"
echo "drill: backup_bundle=$backup_bundle"
echo "drill: config_import=v1->v2->v3(applied,host=10.10.10.10)"
echo "drill: rules_rollback=20261216T010000Z->20261216T000000Z(status=rolled-back)"

if [[ -n "$summary_out" ]]; then
    SUMMARY_OUT="$summary_out" \
    DRILL_OLD_SHA="$old_sha" \
    DRILL_NEW_SHA="$new_sha" \
    DRILL_UPGRADE_REPORT="$upgrade_report" \
    DRILL_ROLLBACK_REPORT="$rollback_report" \
    DRILL_RESTORE_REPORT="$restore_report" \
    DRILL_BACKUP_BUNDLE="$backup_bundle" \
    python3 - <<'PY'
import json, os
summary = {
    "old_sha256": os.environ["DRILL_OLD_SHA"],
    "new_sha256": os.environ["DRILL_NEW_SHA"],
    "upgrade_report": os.environ["DRILL_UPGRADE_REPORT"],
    "rollback_report": os.environ["DRILL_ROLLBACK_REPORT"],
    "restore_rollback_report": os.environ["DRILL_RESTORE_REPORT"],
    "backup_bundle": os.environ["DRILL_BACKUP_BUNDLE"],
    "config_import": "v1->v2->v3(applied,host=10.10.10.10)",
    "rules_rollback": "20261216T010000Z->20261216T000000Z",
    "note": "temporary directories, containers and databases were removed on exit",
}
with open(os.environ["SUMMARY_OUT"], "w", encoding="utf-8") as handle:
    json.dump(summary, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
PY
fi
