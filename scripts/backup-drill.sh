#!/usr/bin/env bash
# End-to-end backup/verify/restore drill against a throwaway ClickHouse
# container. Safe to run on a shared host: it uses only its own temporary
# directories, a unique container name, temporary databases inside that
# container, and removes all of them on exit.
#
# Usage:
#   SENTINEL_BIN=target/debug/sentinel bash scripts/backup-drill.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${SENTINEL_BIN:-${repo_root}/target/debug/sentinel}"
[[ -x "$bin" ]] || { echo "error: sentinel binary not found: $bin (set SENTINEL_BIN)" >&2; exit 2; }
command -v docker >/dev/null || { echo "error: docker is required for the throwaway ClickHouse container" >&2; exit 2; }
command -v python3 >/dev/null || { echo "error: python3 is required for seeding SQLite" >&2; exit 2; }
command -v curl >/dev/null || { echo "error: curl is required" >&2; exit 2; }

tmp_base="${SENTINEL_DRILL_TMP:-/tmp/opencode}"
mkdir -p "$tmp_base"
work="$(mktemp -d "$tmp_base/sentinel-p4-drill.XXXXXX")"
ch_port=""
container_name="sentinel-p4-drill-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
container_id=""

cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -n "$container_id" ]]; then
        docker rm -f "$container_id" >/dev/null 2>&1 || true
    fi
    if [[ -n "$work" && -d "$work" ]]; then
        rm -rf "$work"
    fi
    if (( rc != 0 )); then
        exit "$rc"
    fi
}
trap cleanup EXIT

ch_pass="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
if [[ "$ch_pass" == *$'\n'* || "$ch_pass" == *$'\r'* ]]; then
    echo "error: generated ClickHouse password contains a newline" >&2
    exit 2
fi
ch_curl_cfg="$work/ch-curl.cfg"
ch_env_file="$work/clickhouse.env"
# Credentials stay in 0600 files; never pass the password in argv.
_curl_user="default:${ch_pass}"
_curl_user="${_curl_user//\\/\\\\}"
_curl_user="${_curl_user//\"/\\\"}"
printf 'user = "%s"\n' "$_curl_user" > "$ch_curl_cfg"
chmod 0600 "$ch_curl_cfg"
unset _curl_user
printf 'CLICKHOUSE_USER=default\nCLICKHOUSE_PASSWORD=%s\n' "$ch_pass" > "$ch_env_file"
chmod 0600 "$ch_env_file"

# --- throwaway ClickHouse with backups.allowed_path ------------------------
mkdir -p "$work/chbackups"
chmod 2777 "$work/chbackups"
cat > "$work/backups.xml" <<XML
<clickhouse>
  <backups>
    <allowed_path>/var/backups/clickhouse</allowed_path>
  </backups>
</clickhouse>
XML
chmod 0644 "$work/backups.xml"
container_id="$(docker run -d --name "$container_name" \
    -p "127.0.0.1::8123" \
    --group-add "$(id -g)" \
    --env-file "$ch_env_file" \
    -v "$work/chbackups:/var/backups/clickhouse" \
    -v "$work/backups.xml:/etc/clickhouse-server/config.d/backups.xml:ro" \
    clickhouse/clickhouse-server:26.8)"
ch_port="$(docker port "$container_id" 8123/tcp | head -n 1 | sed 's/.*://')"
for _ in $(seq 1 60); do
    if curl -sS -m 2 "http://127.0.0.1:$ch_port/ping" -K "$ch_curl_cfg" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
curl -sS -f -m 5 "http://127.0.0.1:$ch_port/ping" -K "$ch_curl_cfg" >/dev/null
echo "drill: ClickHouse container $container_name on 127.0.0.1:$ch_port"

ch_sql() {
    curl -sS -f -m 60 "http://127.0.0.1:$ch_port/" -K "$ch_curl_cfg" --data-binary "$1"
}
ch_sql "DROP DATABASE IF EXISTS sentinel_p4_drill_src" >/dev/null
ch_sql "DROP DATABASE IF EXISTS sentinel_p4_drill_dst" >/dev/null

# --- source environment ----------------------------------------------------
src="$work/src"
mkdir -p "$src/data/spool" "$src/log" "$src/run" "$src/pcap/ring" \
    "$src/pcap/flows/2026/12/16" "$src/rules/sources" "$src/rules/staging" \
    "$src/rules/overrides" "$src/geoip"
src_config="$src/sentinel.toml"
cat > "$src_config" <<TOML
[sensor]
id = "drill-src"
interface = "lo"

[syslog]
host = "10.10.10.10"

[paths]
data_dir = "$src/data"
log_dir = "$src/log"
run_dir = "$src/run"
pcap_dir = "$src/pcap"

[storage.sqlite]
path = "$src/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:$ch_port"
database = "sentinel_p4_drill_src"
user = "default"
password = "$ch_pass"
spool_dir = "$src/data/spool"

[pcap]
flows_dir = "$src/pcap/flows"

[rules]
rules_dir = "$src/rules"
sources_dir = "$src/rules/sources"
staging_dir = "$src/rules/staging"
overrides_dir = "$src/rules/overrides"

[geoip]
dir = "$src/geoip"
enabled = false

[server]
bind = "127.0.0.1:18081"
TOML
chmod 0600 "$src_config"
grep -v '^password = ' "$src_config" > "$src/snapshot.toml"
chmod 0600 "$src/snapshot.toml"

# Active secret (the ClickHouse password) and a pending value that must not be
# backed up.
mkdir -p "$src/data/secrets/active" "$src/data/secrets/pending"
chmod 0700 "$src/data/secrets/active" "$src/data/secrets/pending"
printf '%s' "$ch_pass" > "$src/data/secrets/active/storage-clickhouse-password"
chmod 0600 "$src/data/secrets/active/storage-clickhouse-password"
printf '%s' 'drill-pending-secret-must-not-copy' > "$src/data/secrets/pending/storage-clickhouse-password"
chmod 0600 "$src/data/secrets/pending/storage-clickhouse-password"

# Seed SQLite through the CLI, then add rows across all tables.
printf 'correct horse battery staple\n' | \
    "$bin" --config "$src_config" user add admin --role admin --password-stdin >/dev/null
"$bin" --config "$src_config" asset add --name web-drill --type host \
    --criticality high --group dmz --cidr 10.0.0.0/8 >/dev/null

python3 - "$src/data/sentinel.db" "$src/snapshot.toml" <<'PY'
import json, sqlite3, sys
db, snapshot_path = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db)
cur = con.cursor()
uid = cur.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
ts = "2026-12-16T00:00:00.000Z"
cur.execute("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000002", uid, "drill-session-hash", "2030-01-01T00:00:00.000Z"))
cur.execute("INSERT INTO api_tokens (id, user_id, name, token_hash, scope) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000003", uid, "drill-token", "drill-token-hash", "read"))
cur.execute("INSERT INTO alert_state (id, alert_id, status, note) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000006", "123456789", "acknowledged", "drill triage"))
cur.execute("INSERT INTO suppressions (id, match_type, match_value, reason) VALUES (?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000007", "signature", "9001", "drill suppression"))
cur.execute("INSERT INTO event_type_map (id, match_type, match_value, event_type, priority, enabled) VALUES (?, ?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000008", "category", "ET SCAN", "scan", 10, 1))
cur.execute("INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (9001, 2, "drill", "to_server", "drill rule", ts))
cur.execute("INSERT INTO geoip_files (id, path, source, version, sha256) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-000000000009", "/tmp/drill-city.mmdb", "drill", "2026.12", "ff" * 32))
cur.execute("INSERT INTO audit_log (id, action, object_type, result, source_ip) VALUES (?, ?, ?, ?, ?)",
            ("00000000-0000-7000-8000-00000000000a", "asset.create", "asset", "success", "127.0.0.1"))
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

# Small PCAP file and its ClickHouse pcap row (absolute source path).
pcap_rel="2026/12/16/424242.pcap.zst"
pcap_file="$src/pcap/flows/$pcap_rel"
printf 'drill-pcap-zstd-bytes-0123456789' > "$pcap_file"
chmod 0600 "$pcap_file"
pcap_size="$(stat -c %s "$pcap_file")"
pcap_sha="$(sha256sum "$pcap_file" | cut -d' ' -f1)"

# Replay fixtures into alerts/flows/dns/tls/http/sensor_stats.
for fixture in alert flow dns tls http stats; do
    "$bin" --config "$src_config" pcap replay "$repo_root/fixtures/eve/$fixture.jsonl" >/dev/null
done
# Populate the remaining ClickHouse business tables.
ch_sql "INSERT INTO sentinel_p4_drill_src.pcap VALUES \
    (now64(6), 'drill-src', 424242, 9001, '$pcap_file', $pcap_size, \
     toFixedString('$pcap_sha', 64), now64(6), now64(6), 1, 0)" >/dev/null
ch_sql "INSERT INTO sentinel_p4_drill_src.rule_sources VALUES \
    (now64(6), 'drill-src', 'drill-src', 'https://example.test/rules', 'MIT', 1, 24, \
     'v1', now64(6), '{}')" >/dev/null
ch_sql "INSERT INTO sentinel_p4_drill_src.rule_updates VALUES \
    (now64(6), 'drill-src', 'drill-src', 'v1', 'update', 'ok', 10, 'drill update', '{}')" >/dev/null
ch_sql "INSERT INTO sentinel_p4_drill_src.flows_1m SELECT \
    now64(6), 'drill-src', toIPv6('::1'), toIPv6('::2'), 443, 'TCP', 'tls', \
    countState(), sumState(toUInt64(10)), sumState(toUInt64(10))" >/dev/null
ch_sql "INSERT INTO sentinel_p4_drill_src.sensor_stats VALUES \
    (now64(6), 'drill-src', 1000, 0, 0, 0, 0, 10, 5, 0, 0, '{}')" >/dev/null

ch_tables=(alerts flows flows_1m dns tls http pcap sensor_stats rule_sources rule_updates)
ch_counts() {
    local db="$1"
    for table in "${ch_tables[@]}"; do
        printf '%s\t%s\n' "$table" "$(ch_sql "SELECT count() FROM $db.$table")"
    done
}
ch_counts sentinel_p4_drill_src > "$work/src_ch_counts.txt"

# --- backup create + verify ------------------------------------------------
"$bin" --config "$src_config" backup create --out "$work/bundle" --include-pcap \
    --clickhouse-server-dir /var/backups/clickhouse \
    --clickhouse-local-dir "$work/chbackups" | tee "$work/create.log"
if ! python3 - "$ch_env_file" "$work/bundle/config" "$work/bundle/manifest.json" <<'PY'
import os, sys

env_path = sys.argv[1]
secret = None
with open(env_path, encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("CLICKHOUSE_PASSWORD="):
            secret = line.split("=", 1)[1].rstrip("\n").encode("utf-8")
            break
if not secret:
    print("FAIL: cannot read the temporary password for the bundle leak scan", file=sys.stderr)
    sys.exit(2)

def files(path):
    if os.path.isdir(path):
        for dirpath, _dirnames, names in os.walk(path):
            for name in names:
                yield os.path.join(dirpath, name)
    elif os.path.isfile(path):
        yield path

for root in sys.argv[2:]:
    for path in files(root):
        with open(path, "rb") as handle:
            if secret in handle.read():
                print(f"FAIL: plaintext secret leaked into {path}", file=sys.stderr)
                sys.exit(1)
PY
then
    echo "FAIL: plaintext secret leaked into config/manifest bundle files" >&2
    exit 1
fi
"$bin" backup verify "$work/bundle" | tee "$work/verify.log"
grep -q 'backup verify: OK' "$work/verify.log"

# --- restore into a clean, differently located environment ----------------
dst="$work/dst"
mkdir -p "$dst/data" "$dst/log" "$dst/run" "$dst/pcap" "$dst/rules/sources" \
    "$dst/rules/staging" "$dst/rules/overrides" "$dst/geoip"
dst_config="$dst/sentinel.toml"
cat > "$dst_config" <<TOML
[sensor]
id = "drill-dst"
interface = "lo"

[syslog]
host = "10.0.0.99"

[paths]
data_dir = "$dst/data"
log_dir = "$dst/log"
run_dir = "$dst/run"
pcap_dir = "$dst/pcap"

[storage.sqlite]
path = "$dst/data/sentinel.db"

[storage.clickhouse]
url = "http://127.0.0.1:$ch_port"
database = "sentinel_p4_drill_dst"
user = "default"
password = "$ch_pass"
spool_dir = "$dst/data/spool"

[pcap]
flows_dir = "$dst/pcap/flows"

[rules]
rules_dir = "$dst/rules"
sources_dir = "$dst/rules/sources"
staging_dir = "$dst/rules/staging"
overrides_dir = "$dst/rules/overrides"

[geoip]
dir = "$dst/geoip"
enabled = false

[server]
bind = "127.0.0.1:18082"
TOML
chmod 0600 "$dst_config"

"$bin" --config "$dst_config" backup restore "$work/bundle" \
    --clickhouse-server-dir /var/backups/clickhouse \
    --clickhouse-local-dir "$work/chbackups" | tee "$work/restore.log"
grep -q 'backup restore: OK' "$work/restore.log"

# --- compare source and restored environment --------------------------------
python3 - "$src/data/sentinel.db" "$dst/data/sentinel.db" "$work" <<'PY'
import sqlite3, sys
src_db, dst_db, work = sys.argv[1], sys.argv[2], sys.argv[3]
def snapshot(path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    cur = con.cursor()
    assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok", path
    tables = [r[0] for r in cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    rows = [(t, cur.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]) for t in tables]
    con.close()
    return rows
src, dst = snapshot(src_db), snapshot(dst_db)
for name, rows in (("src", src), ("dst", dst)):
    with open(f"{work}/{name}_sqlite_counts.txt", "w", encoding="utf-8") as fh:
        for table, count in rows:
            fh.write(f"{table}\t{count}\n")
if src != dst:
    print("SQLite row counts differ:", src, dst, file=sys.stderr)
    sys.exit(1)
print(f"sqlite: integrity=ok, {len(dst)} tables row counts match ({sum(c for _, c in dst)} rows)")
PY

ch_counts sentinel_p4_drill_dst > "$work/dst_ch_counts.txt"
diff -u "$work/src_ch_counts.txt" "$work/dst_ch_counts.txt"
echo "clickhouse: 10 table row counts match"
echo "clickhouse source rows:"
sed 's/^/  /' "$work/src_ch_counts.txt"

# Restored applied config must be used by serve-like reads (config export reads
# the applied SQLite snapshot) and keep source behavior with target paths.
"$bin" --config "$dst_config" config export --format json > "$work/dst-export.json"
python3 - "$work/dst-export.json" "$dst" "$ch_env_file" <<'PY'
import json, sys
path, dst, env_path = sys.argv[1], sys.argv[2], sys.argv[3]
password = None
with open(env_path, encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("CLICKHOUSE_PASSWORD="):
            password = line.split("=", 1)[1].rstrip("\n")
            break
if not password:
    print("FAIL: cannot read the temporary password for the config export check", file=sys.stderr)
    sys.exit(2)
export = json.load(open(path, encoding="utf-8"))
assert export["format"] == "sentinel-settings/v1"
assert export["version"] == 1, export["version"]
toml = export["config_toml"]
assert "***" in toml
assert password not in toml
assert f'data_dir = "{dst}/data"' in toml, toml
assert f'flows_dir = "{dst}/pcap/flows"' in toml, toml
assert 'database = "sentinel_p4_drill_dst"' in toml, toml
assert 'id = "drill-src"' in toml
assert 'host = "10.10.10.10"' in toml
print("config: restored applied version=1, secrets masked, source behavior + target paths")
PY

src_secret_hash="$(sha256sum "$src/data/secrets/active/storage-clickhouse-password" | cut -d' ' -f1)"
dst_secret_hash="$(sha256sum "$dst/data/secrets/active/storage-clickhouse-password" | cut -d' ' -f1)"
[[ "$src_secret_hash" == "$dst_secret_hash" ]]
[[ "$(stat -c %a "$dst/data/secrets/active/storage-clickhouse-password")" == "600" ]]
[[ "$(stat -c %a "$dst/data/secrets/active")" == "700" ]]
[[ ! -e "$dst/data/secrets/pending/storage-clickhouse-password" ]]
echo "secrets: active file sha256 match ($dst_secret_hash), mode 0600, pending excluded"

src_pcap_hash="$(sha256sum "$pcap_file" | cut -d' ' -f1)"
dst_pcap_hash="$(sha256sum "$dst/pcap/flows/$pcap_rel" | cut -d' ' -f1)"
[[ "$src_pcap_hash" == "$dst_pcap_hash" ]]
[[ "$(stat -c %a "$dst/pcap/flows/$pcap_rel")" == "600" ]]
echo "pcap: $pcap_rel sha256 match ($dst_pcap_hash), mode 0600"

rebased_path="$(ch_sql "SELECT path FROM sentinel_p4_drill_dst.pcap ORDER BY path")"
[[ "$rebased_path" == "$dst/pcap/flows/$pcap_rel" ]]
echo "pcap row path rebased to target: $rebased_path"

echo "drill OK"
