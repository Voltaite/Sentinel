#!/usr/bin/env bash
# Synthetic EVE capacity smoke test for Sentinel (PLAN.md §8.1).
#
# Reuses the soak harness (scripts/soak.sh) to start a throwaway Sentinel
# instance + independent ClickHouse test database, then offers synthetic EVE
# events at a sequence of fixed target rates (default 100/500/1000/2500
# events/s for 15 s each). For every step it records the sender's achieved
# events/s, ClickHouse rows ingested per table, drain time, API/ClickHouse query
# latency and Sentinel resource use. Escalation stops at the first saturated
# step (drops, parse errors, spool pressure or send timeout). The highest clean
# rate is reported as the measured synthetic sustainable rate.
#
# IMPORTANT: this is synthetic EVE over a UNIX socket, not 300 Mbps of mirrored
# traffic through real Suricata decoding. It does not validate the PLAN 300 Mbps
# target; that needs a SPAN/mirror testbed (see docs/STABILITY.md).
#
# Environment (all optional):
#   PERF_RATES                     space/comma separated target event rates (default "100 500 1000 2500")
#   PERF_STEP_SECONDS              seconds per rate step (default 15)
#   PERF_MIX                       event mix weights (default alert:10,flow:40,dns:20,tls:12,http:12,stats:6)
#   PERF_BATCH_INTERVAL_SECONDS    loader pacing tick seconds (default 0.2)
#   PERF_SAMPLE_INTERVAL_SECONDS   sampling interval (default 2)
#   PERF_DRAIN_TIMEOUT_SECONDS     drain timeout per step (default 30, positive integer)
#   PERF_SEND_TIMEOUT_SECONDS      loader sendall timeout (default 10)
#   SOAK_BIN / SENTINEL_BIN        sentinel binary (default target/debug/sentinel)
#   SOAK_CH_URL / SENTINEL_TEST_CLICKHOUSE_URL, SOAK_CH_USER, SOAK_CH_PASSWORD
#   SOAK_TMP_BASE, SOAK_REPORT_DIR (defaults /tmp/opencode, <repo>/target/soak)
#
# Exit status: 0 = measurement completed with at least one clean rate step,
# 1 = no clean step or correctness/harness failure, 2 = usage/precondition.
set -euo pipefail
umask 077

LOG_PREFIX="${LOG_PREFIX:-perf-smoke}"
# shellcheck source=scripts/soak.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/soak.sh"

PERF_RATES="${PERF_RATES:-100 500 1000 2500}"
PERF_STEP_SECONDS="${PERF_STEP_SECONDS:-15}"
PERF_MIX="${PERF_MIX:-alert:10,flow:40,dns:20,tls:12,http:12,stats:6}"
PERF_BATCH_INTERVAL_SECONDS="${PERF_BATCH_INTERVAL_SECONDS:-0.2}"
PERF_SAMPLE_INTERVAL_SECONDS="${PERF_SAMPLE_INTERVAL_SECONDS:-2}"
PERF_DRAIN_TIMEOUT_SECONDS="${PERF_DRAIN_TIMEOUT_SECONDS:-30}"
PERF_SEND_TIMEOUT_SECONDS="${PERF_SEND_TIMEOUT_SECONDS:-10}"

perf_probe_extra() {
    local out="$1"
    local t1 t2
    t1="$(curl -sS -m 5 -K "$CH_CURL_CFG" -o /dev/null -w '%{time_total}' \
        "$SOAK_CH_URL/" --data-binary "SELECT 1" 2>/dev/null || true)"
    t2="$(curl -sS -m 10 -K "$CH_CURL_CFG" -o /dev/null -w '%{time_total}' \
        "$SOAK_CH_URL/" --data-binary "SELECT count() FROM \`${SOAK_DB}\`.alerts" 2>/dev/null || true)"
    python3 - "$out" "$t1" "$t2" <<'PY'
import json, os, sys
out, t1, t2 = sys.argv[1], sys.argv[2], sys.argv[3]
def ms(value):
    try:
        return round(float(value) * 1000.0, 3)
    except (TypeError, ValueError):
        return None
obj = {"ch_select1_ms": ms(t1), "ch_count_alerts_ms": ms(t2)}
tmp = out + ".tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(obj, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
os.replace(tmp, out)
PY
}

perf_update_cumulative() {
    local cumulative="$1" step_result="$2" step_progress="$3"
    python3 - "$cumulative" "$step_result" "$step_progress" <<'PY'
import json, os, sys
cumulative, result_path, progress_path = sys.argv[1:4]
prev = {"sent_total": 0, "sent_by_type": {}}
if os.path.exists(cumulative):
    try:
        prev = json.load(open(cumulative, encoding="utf-8"))
    except Exception:
        pass
step = {}
for path in (result_path, progress_path):
    try:
        step = json.load(open(path, encoding="utf-8"))
        if step:
            break
    except Exception:
        continue
by = dict(prev.get("sent_by_type") or {})
for key, value in (step.get("sent_by_type") or {}).items():
    by[key] = int(by.get(key, 0)) + int(value)
total = int(prev.get("sent_total", 0)) + int(step.get("sent_total", 0))
obj = {"sent_total": total, "sent_by_type": by, "completed": True}
tmp = cumulative + ".tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(obj, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
os.replace(tmp, cumulative)
PY
}

perf_sensor_state() {
    local sensor_file="$1" cumulative_total="$2"
    python3 - "$sensor_file" "$cumulative_total" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("drained=0 pressure=0")
    sys.exit(0)
total = int(sys.argv[2])
ing = d.get("ingest") or {}
sp = d.get("spool") or {}
drained = (
    ing.get("clickhouse_healthy") is True
    and int(ing.get("queue_depth") or 0) == 0
    and int(ing.get("events_total") or 0) >= total
    and int(sp.get("files") or 0) == 0
    and int(sp.get("bytes") or 0) == 0
)
pressure = any(int(v or 0) > 0 for v in (
    ing.get("parse_errors"), ing.get("truncated_lines"), ing.get("dropped_under_pressure"),
    ing.get("rejected_peers"), sp.get("dropped_non_alert"), sp.get("write_failures"),
    sp.get("corrupt_files"),
))
print(f"drained={1 if drained else 0} pressure={1 if pressure else 0}")
PY
}

# Write one step summary JSON and exit 0 clean / 10 capacity / 11 correctness.
perf_record_step() {
    local step_json="$1" step_index="$2" rate="$3" step_seconds="$4" step_start_epoch="$5" \
        before_counts="$6" after_counts="$7" step_result="$8" samples_file="$9" \
        cumulative="${10}" drain_ok="${11}" drain_seconds="${12}" loader_rc="${13}" \
        serve_alive="${14}"
    python3 - "$step_json" "$step_index" "$rate" "$step_seconds" "$step_start_epoch" \
        "$before_counts" "$after_counts" "$step_result" "$samples_file" "$cumulative" \
        "$drain_ok" "$drain_seconds" "$loader_rc" "$serve_alive" <<'PY'
import json, math, os, sys, time

(step_json, step_index, rate, step_seconds, step_start_epoch, before_path, after_path,
 result_path, samples_path, cumulative_path, drain_ok, drain_seconds, loader_rc,
 serve_alive) = sys.argv[1:15]
step_index = int(step_index)
rate = float(rate)
step_seconds = float(step_seconds)
step_start_epoch = float(step_start_epoch)
loader_rc_int = int(loader_rc)
serve_alive_ok = str(serve_alive) == "1"
drain_ok_ok = str(drain_ok) == "1"

def load_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {}

def read_counts(path):
    obj = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 4:
                    obj[parts[0]] = {"rows": int(parts[1]), "u1": int(parts[2]), "u2": int(parts[3])}
    except Exception:
        pass
    return obj

def read_samples(path, step):
    items = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    sample = json.loads(line)
                except ValueError:
                    continue
                if int(sample.get("step", -1)) == step:
                    items.append(sample)
    except OSError:
        pass
    return items

def percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, int(math.ceil(p * len(ordered))))
    return round(ordered[min(rank - 1, len(ordered) - 1)], 3)

def sensor_data_healthy(sample):
    sen = sample.get("sensor") or {}
    return (
        sen.get("http") == 200
        and sen.get("clickhouse_healthy") is True
        and sen.get("storage_clickhouse") == "ok"
        and sen.get("storage_schema_ready") is True
    )

result = load_json(result_path)
before = read_counts(before_path)
after = read_counts(after_path)
samples = read_samples(samples_path, step_index)
samples.sort(key=lambda s: float(s.get("epoch") or 0))
final_sample = samples[-1] if samples else {}
sensor = final_sample.get("sensor") or {}

sent_by = result.get("sent_by_type") or {}
sent = {
    "alert": int(sent_by.get("alert", 0)), "flow": int(sent_by.get("flow", 0)),
    "dns": int(sent_by.get("dns", 0)), "tls": int(sent_by.get("tls", 0)),
    "http": int(sent_by.get("http", 0)), "stats": int(sent_by.get("stats", 0)),
}
sent_total = int(result.get("sent_total", sum(sent.values())))
table_for = {"alert": "alerts", "flow": "flows", "dns": "dns", "tls": "tls", "http": "http", "stats": "sensor_stats"}
rows_delta = {}
unique_delta = {}
for kind, table in table_for.items():
    b = before.get(table, {"rows": 0, "u1": 0, "u2": 0})
    a = after.get(table, {"rows": 0, "u1": 0, "u2": 0})
    rows_delta[table] = a["rows"] - b["rows"]
    if table in ("alerts", "flows", "dns", "tls", "http"):
        unique_delta[table] = {"u1": a["u1"] - b["u1"], "u2": a["u2"] - b["u2"]}
    else:
        unique_delta[table] = {"u1": 0, "u2": a["u2"] - b["u2"]}

counts_mismatch = []
for kind, table in table_for.items():
    if rows_delta[table] != sent[kind]:
        counts_mismatch.append(f"{table}: rows_delta={rows_delta[table]} sent={sent[kind]}")
    ud = unique_delta[table]
    if table == "alerts":
        if ud["u1"] != sent[kind] or ud["u2"] != sent[kind]:
            counts_mismatch.append(f"alerts: uniq delta u1={ud['u1']} u2={ud['u2']} sent={sent[kind]}")
    elif table in ("flows", "dns", "tls", "http"):
        if ud["u1"] != sent[kind]:
            counts_mismatch.append(f"{table}: uniq flow_id delta={ud['u1']} sent={sent[kind]}")
        if table in ("dns", "tls", "http") and ud["u2"] != sent[kind]:
            counts_mismatch.append(f"{table}: uniq content delta={ud['u2']} sent={sent[kind]}")
    elif table == "sensor_stats":
        if ud["u2"] != sent[kind]:
            counts_mismatch.append(f"sensor_stats: uniq ts delta={ud['u2']} sent={sent[kind]}")

def value(name, default=0):
    v = sensor.get(name)
    return default if v is None else v

reasons = []
capacity_reasons = []
correctness_reasons = []
if loader_rc_int != 0:
    reasons.append(f"loader exited {loader_rc_int}: {result.get('error') or 'see loader log'}")
    if result.get("error"):
        capacity_reasons.append(reasons[-1])
    else:
        correctness_reasons.append(reasons[-1])
if not result.get("completed"):
    reasons.append("loader did not complete the step duration")
    if not any("loader exited" in r for r in reasons):
        capacity_reasons.append("loader did not complete the step duration")
for field in ("parse_errors", "truncated_lines", "rejected_peers",
              "spool_write_failures", "spool_corrupt_files"):
    if int(value(field)) > 0:
        reasons.append(f"{field}={value(field)}")
        correctness_reasons.append(f"{field}={value(field)}")
for field in ("dropped_under_pressure", "spool_dropped_non_alert"):
    if int(value(field)) > 0:
        reasons.append(f"{field}={value(field)}")
        capacity_reasons.append(f"{field}={value(field)}")
if int(value("queue_depth")) != 0:
    reasons.append(f"queue_depth={value('queue_depth')}")
    capacity_reasons.append(f"queue_depth not drained: {value('queue_depth')}")
if int(value("spool_files")) != 0 or int(value("spool_bytes")) != 0:
    reasons.append(f"spool files={value('spool_files')} bytes={value('spool_bytes')}")
    capacity_reasons.append("spool not drained")
if value("clickhouse_healthy") is not True:
    reasons.append("clickhouse_healthy is not true")
    correctness_reasons.append("clickhouse_healthy is not true")
if counts_mismatch:
    reasons.extend(counts_mismatch)
    if int(value("dropped_under_pressure")) > 0 or int(value("spool_dropped_non_alert")) > 0:
        capacity_reasons.extend(counts_mismatch)
    else:
        correctness_reasons.extend(counts_mismatch)
if not drain_ok_ok and not reasons:
    reasons.append("drain did not converge")
    capacity_reasons.append("drain did not converge")
if not serve_alive_ok:
    reasons.append("sentinel process not alive")
    correctness_reasons.append("sentinel process not alive")

def latency_stats(key):
    vals = []
    for s in samples:
        v = (s.get(key) or {}).get("latency_ms")
        if isinstance(v, (int, float)):
            vals.append(float(v))
    if not vals:
        return {"avg_ms": None, "p95_ms": None, "max_ms": None, "samples": 0}
    return {
        "avg_ms": round(sum(vals) / len(vals), 3),
        "p95_ms": percentile(vals, 0.95),
        "max_ms": round(max(vals), 3),
        "samples": len(vals),
    }

def probe_stats(key):
    vals = []
    for s in samples:
        v = (s.get("probe") or {}).get(key)
        if isinstance(v, (int, float)):
            vals.append(float(v))
    if not vals:
        return {"avg_ms": None, "p95_ms": None, "max_ms": None, "samples": 0}
    return {
        "avg_ms": round(sum(vals) / len(vals), 3),
        "p95_ms": percentile(vals, 0.95),
        "max_ms": round(max(vals), 3),
        "samples": len(vals),
    }

rss = []
cpu_percents = []
queue_peak = 0
spool_peak_files = 0
spool_peak_bytes = 0
threads_max = 0
for s in samples:
    proc = s.get("process") or {}
    if proc.get("alive") and isinstance(proc.get("vmrss_kb"), (int, float)) and proc.get("vmrss_kb", 0) > 0:
        rss.append(float(proc["vmrss_kb"]) / 1024.0)
    threads_max = max(threads_max, int(proc.get("threads") or 0))
    sen = s.get("sensor") or {}
    queue_peak = max(queue_peak, int(sen.get("queue_depth") or 0))
    spool_peak_files = max(spool_peak_files, int(sen.get("spool_files") or 0))
    spool_peak_bytes = max(spool_peak_bytes, int(sen.get("spool_bytes") or 0))
for prev, cur in zip(samples, samples[1:]):
    p0, p1 = prev.get("process") or {}, cur.get("process") or {}
    if not p0.get("alive") or not p1.get("alive"):
        continue
    dt = float(cur.get("epoch") or 0) - float(prev.get("epoch") or 0)
    dcpu = float(p1.get("cpu_seconds") or 0) - float(p0.get("cpu_seconds") or 0)
    if dt > 0 and dcpu >= 0:
        cpu_percents.append(dcpu / dt * 100.0)

duration = float(result.get("duration_seconds") or 0.0)
achieved = round(sent_total / duration, 4) if duration > 0 else None
batch_interval = float(result.get("batch_interval_seconds") or 0.2)
target_duration = float(result.get("target_duration_seconds") or step_seconds)
max_overrun_default = max(0.5, 2.0 * batch_interval)
max_overrun = float(result.get("max_overrun_seconds") or max_overrun_default)
overrun_seconds = (
    round(max(0.0, duration - target_duration), 3)
    if duration > 0 and target_duration > 0
    else None
)
duration_ok = (
    duration > 0
    and target_duration > 0
    and (target_duration - 0.05) <= duration <= (target_duration + max_overrun)
)
target_events = int(result.get("target_events", int(math.floor(rate * step_seconds + 1e-9))))
min_expected_events = int(result.get("min_expected_events", max(0, target_events - int(math.ceil(rate * batch_interval)))))
tolerance_events = int(result.get("tolerance_events", target_events - min_expected_events))
shortfall_events = max(0, target_events - sent_total)
achieved_ok = (
    duration_ok
    and min_expected_events > 0
    and sent_total > 0
    and sent_total >= min_expected_events
    and bool(result.get("completed"))
)
min_achieved_rate = round(min_expected_events / duration, 4) if duration > 0 else None
if not achieved_ok:
    target_reason = (
        f"target/duration check failed: sent={sent_total} min_expected={min_expected_events} "
        f"(target={target_events}, tolerance={tolerance_events}, achieved={achieved} ev/s, "
        f"min_achieved={min_achieved_rate} ev/s, duration={duration}s, target_duration={target_duration}s, "
        f"overrun={overrun_seconds}s, max_overrun={max_overrun}s, duration_ok={duration_ok}, "
        f"loader_completed={result.get('completed')})"
    )
    reasons.append(target_reason)
    capacity_reasons.append(target_reason)
rows_total = sum(rows_delta.values())
ch_ingest_rate = round(rows_total / duration, 2) if duration > 0 else None

health_bad = [s for s in samples if (s.get("health") or {}).get("http") != 200 or (s.get("health") or {}).get("status") != "ok" or (s.get("health") or {}).get("schema_ready") is not True]
health_data_bad = [s for s in health_bad if not sensor_data_healthy(s)]
sensor_unhealthy = [s for s in samples if not sensor_data_healthy(s)]
final_health = final_sample.get("health") or {}
final_health_ok = (
    final_health.get("http") == 200
    and final_health.get("status") == "ok"
    and final_health.get("schema_ready") is True
)
max_consecutive_bad = 0
consecutive_bad = 0
for s in samples:
    h = s.get("health") or {}
    bad = h.get("http") != 200 or h.get("status") != "ok" or h.get("schema_ready") is not True
    consecutive_bad = consecutive_bad + 1 if bad else 0
    max_consecutive_bad = max(max_consecutive_bad, consecutive_bad)
allowed_bad = max(1, len(samples) // 10)
health_ok = (
    bool(samples)
    and final_health_ok
    and not health_data_bad
    and not sensor_unhealthy
    and max_consecutive_bad < 3
    and len(health_bad) <= allowed_bad
)
if not health_ok:
    health_reason = (
        f"health check failed: bad={len(health_bad)}/{len(samples)} allowed<={allowed_bad} "
        f"max_consecutive={max_consecutive_bad} final_ok={final_health_ok} "
        f"health_data_unhealthy={len(health_data_bad)} sensor_unhealthy_samples={len(sensor_unhealthy)}"
    )
    reasons.append(health_reason)
    correctness_reasons.append(health_reason)

clean = not reasons
if clean:
    failure_kind = "none"
elif capacity_reasons and not correctness_reasons:
    failure_kind = "capacity"
else:
    failure_kind = "correctness"

summary = {
    "step": step_index,
    "rate_target_events_per_s": rate,
    "step_seconds": step_seconds,
    "sent_total": sent_total,
    "sent_by_type": sent,
    "loader_duration_seconds": duration,
    "achieved_events_per_s": round(achieved, 2) if achieved is not None else None,
    "achieved_events_per_s_exact": achieved,
    "min_achieved_rate_events_per_s": round(min_achieved_rate, 2) if min_achieved_rate is not None else None,
    "achieved_ok": achieved_ok,
    "duration_ok": duration_ok,
    "overrun_seconds": overrun_seconds,
    "max_overrun_seconds": max_overrun,
    "target_events": target_events,
    "min_expected_events": min_expected_events,
    "tolerance_events": tolerance_events,
    "shortfall_events": shortfall_events,
    "batch_interval_seconds": batch_interval,
    "target_duration_seconds": target_duration,
    "loader_error": result.get("error") or None,
    "loader_completed": result.get("completed"),
    "loader_rc": loader_rc_int,
    "send_block_max_ms": result.get("send_block_max_ms"),
    "bytes_sent": result.get("bytes_sent"),
    "counts_before": before,
    "counts_after": after,
    "rows_delta": rows_delta,
    "unique_delta": unique_delta,
    "ch_rows_delta_total": rows_total,
    "ch_ingest_rows_per_s": ch_ingest_rate,
    "counts_match": not counts_mismatch,
    "drain_ok": drain_ok_ok,
    "drain_seconds": float(drain_seconds) if drain_seconds not in (None, "") else None,
    "clean": clean,
    "saturated": not clean,
    "failure_kind": failure_kind,
    "reasons": reasons,
    "sensor_final": {
        "events_total": sensor.get("events_total"),
        "alerts_total": sensor.get("alerts_total"),
        "flows_total": sensor.get("flows_total"),
        "stats_total": sensor.get("stats_total"),
        "parse_errors": sensor.get("parse_errors"),
        "truncated_lines": sensor.get("truncated_lines"),
        "dropped_under_pressure": sensor.get("dropped_under_pressure"),
        "spool_dropped_non_alert": sensor.get("spool_dropped_non_alert"),
        "spooled_batches": sensor.get("spooled_batches"),
        "replayed_batches": sensor.get("replayed_batches"),
        "queue_depth": sensor.get("queue_depth"),
        "spool_files": sensor.get("spool_files"),
        "spool_bytes": sensor.get("spool_bytes"),
        "clickhouse_healthy": sensor.get("clickhouse_healthy"),
    },
    "health": {
        "ok": health_ok,
        "bad_samples": len(health_bad),
        "allowed_bad_samples": allowed_bad,
        "max_consecutive_bad": max_consecutive_bad,
        "final_http": final_health.get("http"),
        "final_status": final_health.get("status"),
        "final_schema_ready": final_health.get("schema_ready"),
        "data_path_unhealthy_samples": len(health_data_bad),
        "sensor_unhealthy_samples": len(sensor_unhealthy),
    },
    "latency": {
        "health": latency_stats("health"),
        "sensor": latency_stats("sensor"),
        "ch_select1": probe_stats("ch_select1_ms"),
        "ch_count_alerts": probe_stats("ch_count_alerts_ms"),
    },
    "resources": {
        "rss_start_mb": round(rss[0], 2) if rss else None,
        "rss_end_mb": round(rss[-1], 2) if rss else None,
        "rss_peak_mb": round(max(rss), 2) if rss else None,
        "cpu_avg_percent": round(sum(cpu_percents) / len(cpu_percents), 2) if cpu_percents else None,
        "cpu_max_percent": round(max(cpu_percents), 2) if cpu_percents else None,
        "threads_max": threads_max,
        "queue_peak": queue_peak,
        "spool_peak_files": spool_peak_files,
        "spool_peak_bytes": spool_peak_bytes,
        "samples": len(samples),
    },
}
with open(step_json, "w", encoding="utf-8") as handle:
    json.dump(summary, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
if clean:
    sys.exit(0)
if failure_kind == "capacity":
    sys.exit(10)
sys.exit(11)
PY
}

perf_finalize_report() {
    local harness_error="${1:-}"
    local report_dir="$SOAK_REPORT_DIR"
    mkdir -p "$report_dir"
    python3 - "$WORK_ROOT/steps.ndjson" "$SAMPLES_FILE" "$WORK_ROOT/post.json" "$META_FILE" \
        "$report_dir/perf-smoke-report.json" "$report_dir/perf-smoke-summary.txt" \
        "$harness_error" "$WORK_ROOT" <<'PY'
import datetime, json, math, os, sys, time

(steps_file, samples_file, post_file, meta_file, out_json, out_txt, harness_error, work_root) = sys.argv[1:9]

def load_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {}

def load_ndjson(path):
    items = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return items

meta = load_json(meta_file)
post = load_json(post_file)
steps = load_ndjson(steps_file)
samples = load_ndjson(samples_file)

meta_rates = meta.get("rates") or []
clean_steps_raw = [s for s in steps if s.get("clean")]
invalid_clean_steps = [
    s for s in clean_steps_raw
    if int(s.get("sent_total") or 0) <= 0 or float(s.get("achieved_events_per_s") or 0.0) <= 0.0
]
clean_steps = [s for s in clean_steps_raw if s not in invalid_clean_steps]
saturated_steps = [s for s in steps if not s.get("clean")]
correctness_steps = [s for s in steps if s.get("failure_kind") == "correctness"]
sustainable_achieved = max((float(s.get("achieved_events_per_s") or 0.0) for s in clean_steps), default=None)
sustainable_target = max((float(s.get("rate_target_events_per_s") or 0.0) for s in clean_steps), default=None)
highest_tested_target = max((float(s.get("rate_target_events_per_s") or 0.0) for s in steps), default=None)
highest_achieved = max((float(s.get("achieved_events_per_s") or 0.0) for s in steps), default=None)
saturation_target_rate = float(saturated_steps[0].get("rate_target_events_per_s") or 0.0) if saturated_steps else None
saturation_achieved_rate = float(saturated_steps[0].get("achieved_events_per_s") or 0.0) if saturated_steps else None
spool_after = post.get("spool_dir_after_stop") or {}
sqlite_ok = post.get("sqlite_integrity") == "ok"
spool_ok = spool_after.get("exists") is True and spool_after.get("files") == 0 and spool_after.get("bytes") == 0 and spool_after.get("bad_files") == 0

failures = []
if harness_error:
    failures.append(f"harness: {harness_error}")
if not steps:
    failures.append("no rate steps completed")
if invalid_clean_steps:
    failures.append(
        "clean step(s) with zero events or non-positive achieved rate: "
        + ", ".join(f"step {s.get('step')} sent={s.get('sent_total')} achieved={s.get('achieved_events_per_s')}" for s in invalid_clean_steps)
    )
if clean_steps and not correctness_steps and not harness_error:
    pass
elif not clean_steps:
    failures.append("no clean rate step (lowest offered rate could not be sustained within target/duration tolerance without drops/errors)")
for s in correctness_steps:
    failures.append(f"step {s.get('step')} ({s.get('rate_target_events_per_s')} ev/s target) correctness: {'; '.join(s.get('reasons') or [])}")
if clean_steps and (sustainable_achieved is None or sustainable_achieved <= 0.0):
    failures.append(f"sustainable measured achieved rate is not positive ({sustainable_achieved!r}); refusing PASS")
if not post:
    failures.append("post_checks missing (cannot verify graceful stop, SQLite integrity, spool cleanup)")
if not sqlite_ok:
    failures.append(f"sqlite_integrity={post.get('sqlite_integrity')}")
if not spool_ok:
    failures.append(f"spool_dir_after_stop not clean: {spool_after}")
if not post or post.get("serve_stop_mode") != "term":
    failures.append(f"serve did not stop gracefully (serve_stop_mode={post.get('serve_stop_mode')})")

ok = bool(
    not failures
    and clean_steps
    and not correctness_steps
    and not harness_error
    and sqlite_ok
    and spool_ok
    and sustainable_achieved is not None
    and sustainable_achieved > 0.0
)

warnings = []
if meta.get("binary_profile") == "debug":
    warnings.append("debug binary (target/debug/sentinel): throughput/latency are not release-build capacity claims")
if saturated_steps:
    warnings.append(
        f"capacity/target limit observed at target={saturation_target_rate} ev/s achieved={saturation_achieved_rate} ev/s; "
        f"sustainable measured achieved rate reported from clean steps ({sustainable_achieved} ev/s at target {sustainable_target} ev/s)"
    )
if steps and all(s.get("clean") for s in steps):
    warnings.append(f"highest tested target {highest_tested_target} ev/s (achieved {highest_achieved} ev/s) was clean; true capacity above it was not probed")

limitations = [
    "synthetic EVE JSON lines over the EVE UNIX socket; no packet capture, no real Suricata decode/detect, no SPAN/mirror traffic",
    "synthetic event rate is not network bandwidth: 300 Mbps line-rate capacity remains UNVERIFIED (needs a real SPAN/Suricata testbed)",
    "single host: Sentinel, ClickHouse container and the Python loader share the same 4 vCPU / 8 GiB host; ClickHouse is not sized for the PLAN 8C/16G target",
    "each rate step is short (seconds), so cache warmup/compaction and longer-term stability are not measured here; use scripts/soak.sh for stability",
    "achieved rate must meet target_events - ceil(rate*batch_interval), sent_total > 0, min_expected_events > 0 and duration within [target-0.05s, target+max(0.5s,2*batch_interval)] for a step to count as clean/sustainable; sustainable_synthetic_events_per_s is the measured achieved rate of clean steps, not the offered target",
    "every step sample must show healthy /api/v1/sensor (HTTP 200, clickhouse_healthy=true, storage_clickhouse=ok, schema_ready=true); health failures, missing post checks or non-graceful stop fail the report",
]
if meta.get("binary_profile") == "debug":
    limitations.append("debug binary build; release-build capacity was not measured")

report = {
    "schema": "sentinel-perf-smoke-report/v1",
    "tool": "perf-smoke",
    "ok": bool(ok),
    "result": "PASS" if ok else "FAIL",
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "harness_error": harness_error,
    "failures": failures,
    "warnings": warnings,
    "meta": meta,
    "summary": {
        "tested_target_rates_events_per_s": meta_rates,
        "clean_steps": [s.get("step") for s in clean_steps],
        "sustainable_synthetic_events_per_s": sustainable_achieved if clean_steps else None,
        "sustainable_synthetic_events_per_s_basis": "measured achieved rate of the clean step(s)",
        "sustainable_target_rate_events_per_s": sustainable_target if clean_steps else None,
        "highest_tested_target_rate_events_per_s": highest_tested_target,
        "highest_achieved_rate_events_per_s": highest_achieved,
        "saturated": bool(saturated_steps),
        "saturation_target_rate_events_per_s": saturation_target_rate,
        "saturation_achieved_rate_events_per_s": saturation_achieved_rate,
        "correctness_failure": bool(correctness_steps),
        "steps_completed": len(steps),
    },
    "cleanup": {"status": "pending_at_report_write", "recorded_after_exit": True},
    "post_checks": post,
    "steps": steps,
    "limitations": limitations,
    "samples": samples,
}

tmp_json = out_json + ".tmp"
with open(tmp_json, "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.replace(tmp_json, out_json)
os.chmod(out_json, 0o600)

lines = [
    "Sentinel synthetic EVE perf smoke report",
    f"result: {report['result']}",
    f"sustainable_synthetic_events_per_s: {report['summary']['sustainable_synthetic_events_per_s']} (measured achieved; clean steps: {report['summary']['clean_steps']})",
    f"sustainable_target_rate_events_per_s: {report['summary']['sustainable_target_rate_events_per_s']}",
    f"highest_tested_target_rate_events_per_s: {report['summary']['highest_tested_target_rate_events_per_s']} highest_achieved_rate_events_per_s: {report['summary']['highest_achieved_rate_events_per_s']} saturation={report['summary']['saturated']} at_target={saturation_target_rate} at_achieved={saturation_achieved_rate}",
]
if failures:
    lines.append("failures:")
    lines.extend(f"  - {f}" for f in failures)
if warnings:
    lines.append("warnings:")
    lines.extend(f"  - {w}" for w in warnings)
lines.extend([
    f"binary: {meta.get('binary')} version={meta.get('binary_version')} profile={meta.get('binary_profile')} sha256={meta.get('binary_sha256')}",
    f"host: {json.dumps(meta.get('host') or {}, sort_keys=True)}",
    f"database: {meta.get('database')} url={meta.get('clickhouse_url')} (cleanup result is recorded in report.cleanup and the cleanup line appended on exit)",
    f"step_seconds={meta.get('step_seconds')} mix={meta.get('mix')} sample_interval_s={meta.get('sample_interval_seconds')} batch_interval_s={meta.get('batch_interval_seconds')}",
    "steps:",
])
for s in steps:
    lat = s.get("latency") or {}
    res = s.get("resources") or {}
    hlat = lat.get("health") or {}
    slat = lat.get("ch_count_alerts") or {}
    hstate = s.get("health") or {}
    lines.append(
        "  step {step} target={rate} achieved={ach} ev/s min_achieved={minach} ev/s achieved_ok={achok} duration_ok={dur_ok} "
        "overrun={overrun}s clean={clean} kind={kind} sent={sent} "
        "ch_rows={rows} ({chrate} rows/s) alerts={alerts} flows={flows} drops={drops} parse={parse} health_ok={healthok} health_bad={hbad} "
        "sensor_unhealthy={sunhealthy} drain={drain}s health_p95={hp95}ms ch_count_p95={cp95}ms rss_peak={rss}MB cpu_avg={cpu}%".format(
            step=s.get("step"), rate=s.get("rate_target_events_per_s"), ach=s.get("achieved_events_per_s"),
            minach=s.get("min_achieved_rate_events_per_s"), achok=s.get("achieved_ok"),
            dur_ok=s.get("duration_ok"), overrun=s.get("overrun_seconds"), clean=s.get("clean"),
            kind=s.get("failure_kind"), sent=s.get("sent_total"),
            rows=s.get("ch_rows_delta_total"), chrate=s.get("ch_ingest_rows_per_s"),
            alerts=(s.get("rows_delta") or {}).get("alerts"), flows=(s.get("rows_delta") or {}).get("flows"),
            drops=(s.get("sensor_final") or {}).get("dropped_under_pressure"),
            parse=(s.get("sensor_final") or {}).get("parse_errors"),
            healthok=hstate.get("ok"), hbad=hstate.get("bad_samples"),
            sunhealthy=hstate.get("sensor_unhealthy_samples"),
            drain=s.get("drain_seconds"), hp95=hlat.get("p95_ms"), cp95=slat.get("p95_ms"),
            rss=res.get("rss_peak_mb"), cpu=res.get("cpu_avg_percent"),
        )
    )
    if s.get("reasons"):
        lines.append("    reasons: " + "; ".join(s["reasons"]))
lines.extend([
    f"sqlite_integrity={post.get('sqlite_integrity')} spool_dir_after_stop={spool_after} serve_stop_mode={post.get('serve_stop_mode')}",
    "limitations:",
])
lines.extend(f"  - {x}" for x in limitations)
summary = "\n".join(lines) + "\n"
tmp_txt = out_txt + ".tmp"
with open(tmp_txt, "w", encoding="utf-8") as handle:
    handle.write(summary)
os.replace(tmp_txt, out_txt)
os.chmod(out_txt, 0o600)
print(summary, end="")
sys.exit(0 if ok else 1)
PY
}

perf_main() {
    while (($#)); do
        case "$1" in
            --self-test)
                soak_self_test
                exit $?
                ;;
            -h|--help)
                soak_usage
                exit 0
                ;;
            *)
                printf '[%s] FAIL unknown argument: %s (configured by environment variables; see --help)\n' "$LOG_PREFIX" "$1" >&2
                exit 2
                ;;
        esac
    done

    soak_validate_db_prefix_or_exit
    soak_validate_ch_url_or_exit
    PERF_RATES="$(printf '%s' "$PERF_RATES" | tr ',' ' ')"
    local rates_str="$PERF_RATES"
    soak_require_positive_number PERF_STEP_SECONDS "$PERF_STEP_SECONDS"
    soak_require_positive_number PERF_BATCH_INTERVAL_SECONDS "$PERF_BATCH_INTERVAL_SECONDS"
    soak_require_positive_number PERF_SAMPLE_INTERVAL_SECONDS "$PERF_SAMPLE_INTERVAL_SECONDS"
    soak_require_positive_int PERF_DRAIN_TIMEOUT_SECONDS "$PERF_DRAIN_TIMEOUT_SECONDS"
    soak_require_positive_number PERF_SEND_TIMEOUT_SECONDS "$PERF_SEND_TIMEOUT_SECONDS"
    local rate_check
    read -r -a rate_check <<< "$rates_str"
    ((${#rate_check[@]} > 0)) || {
        printf '[%s] FAIL PERF_RATES must list at least one rate\n' "$LOG_PREFIX" >&2
        exit 2
    }
    local rate_value
    for rate_value in "${rate_check[@]}"; do
        soak_require_positive_number PERF_RATES "$rate_value"
        if ! soak_valid_event_target "$PERF_STEP_SECONDS" "$rate_value" "$PERF_BATCH_INTERVAL_SECONDS"; then
            printf '[%s] FAIL invalid PERF event target for rate %s (see above); refusing zero-event/zero-lower-bound step\n' "$LOG_PREFIX" "$rate_value" >&2
            exit 2
        fi
    done

    ABORT_REPORT_FN="perf_finalize_report"
    REPORT_WRITTEN=0
    CURRENT_STEP="0"
    soak_init perf

    local meta_rates_json
    meta_rates_json="$(python3 - "$rates_str" <<'PY'
import json, sys
print(json.dumps([float(x) for x in sys.argv[1].split() if x]))
PY
)"
    python3 - "$META_FILE" "$meta_rates_json" "$PERF_STEP_SECONDS" "$PERF_MIX" \
        "$PERF_SAMPLE_INTERVAL_SECONDS" "$PERF_DRAIN_TIMEOUT_SECONDS" "$PERF_SEND_TIMEOUT_SECONDS" \
        "$PERF_BATCH_INTERVAL_SECONDS" <<'PY'
import json, sys
(meta_path, rates_json, step_seconds, mix, sample_interval, drain_timeout, send_timeout,
 batch_interval) = sys.argv[1:9]
meta = json.load(open(meta_path, encoding="utf-8"))
meta.update({
    "rates": json.loads(rates_json),
    "step_seconds": float(step_seconds),
    "mix": mix,
    "sample_interval_seconds": float(sample_interval),
    "drain_timeout_seconds": int(drain_timeout),
    "send_timeout_seconds": float(send_timeout),
    "batch_interval_seconds": float(batch_interval),
})
with open(meta_path, "w", encoding="utf-8") as handle:
    json.dump(meta, handle, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
PY

    SAMPLES_FILE="$WORK_ROOT/samples.ndjson"
    local steps_file="$WORK_ROOT/steps.ndjson"
    : > "$SAMPLES_FILE"
    : > "$steps_file"
    local cumulative_result="$WORK_ROOT/cumulative-result.json"
    python3 - "$cumulative_result" <<'PY'
import json, sys
obj = {"sent_total": 0, "sent_by_type": {}, "completed": True}
json.dump(obj, open(sys.argv[1], "w", encoding="utf-8"), separators=(",", ":"), sort_keys=True)
PY

    local harness_error=""
    local step_index=0 last_loader_rc=0 last_drain_ok=1
    local rate
    for rate in $rates_str; do
        [[ -z "$harness_error" ]] || break
        CURRENT_STEP="$step_index"
        local step_start_epoch
        step_start_epoch="$(python3 -c 'import time; print(time.time())')"
        local before_counts="$WORK_ROOT/step-${step_index}-before.tsv"
        local after_counts="$WORK_ROOT/step-${step_index}-after.tsv"
        local step_progress="$WORK_ROOT/step-${step_index}-progress.json"
        local step_result="$WORK_ROOT/step-${step_index}-result.json"
        local step_probe="$WORK_ROOT/step-${step_index}-probe.json"
        local step_probe_final="$WORK_ROOT/step-${step_index}-probe-final.json"
        local step_json="$WORK_ROOT/step-${step_index}-summary.json"
        PROGRESS_FILE="$step_progress"
        LOADER_RESULT_FILE="$step_result"
        soak_ch_counts_file "$before_counts" || {
            harness_error="cannot read ClickHouse counts before step ${step_index}"
            break
        }
        local base_flow=$((8900000000000 + step_index * 1000000000))
        soak_log "step ${step_index}: offering ${rate} ev/s for ${PERF_STEP_SECONDS}s (base_flow_id=${base_flow})"
        python3 "$REPO_ROOT/scripts/lib/soak_load.py" \
            --socket "$EVE_SOCK" \
            --fixtures-dir "$REPO_ROOT/fixtures/eve" \
            --duration "$PERF_STEP_SECONDS" \
            --rate "$rate" \
            --mix "$PERF_MIX" \
            --batch-interval "$PERF_BATCH_INTERVAL_SECONDS" \
            --run-id "$step_index" \
            --base-flow-id "$base_flow" \
            --progress-file "$step_progress" \
            --result-file "$step_result" \
            --connect-timeout 30 \
            --send-timeout "$PERF_SEND_TIMEOUT_SECONDS" \
            >"$WORK_ROOT/loader-step-${step_index}.log" 2>&1 &
        LOADER_PID=$!
        local serve_alive=1
        while soak_pid_alive "$LOADER_PID"; do
            if ! soak_pid_alive "$SENTINEL_PID"; then
                serve_alive=0
                harness_error="sentinel process exited during step ${step_index}"
                break
            fi
            perf_probe_extra "$step_probe"
            soak_sample_once periodic "$SAMPLES_FILE" "$step_probe" "" "$step_start_epoch"
            if ! soak_pid_alive "$LOADER_PID"; then
                break
            fi
            sleep "$PERF_SAMPLE_INTERVAL_SECONDS"
        done
        local loader_rc=0
        if soak_pid_alive "$LOADER_PID"; then
            soak_stop_pid "$LOADER_PID" 5
            loader_rc=1
            MAIN_LOADER_STOP_MODE="$SOAK_STOP_RESULT"
        else
            wait "$LOADER_PID" 2>/dev/null || loader_rc=$?
        fi
        LOADER_PID=""
        last_loader_rc="$loader_rc"
        soak_log "step ${step_index} sender done rc=${loader_rc}: $(tail -n 1 "$WORK_ROOT/loader-step-${step_index}.log" 2>/dev/null || true)"

        perf_update_cumulative "$cumulative_result" "$step_result" "$step_progress"
        local cum_total
        cum_total="$(python3 - "$cumulative_result" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("sent_total", 0))
PY
)"

        local drain_ok=0 step_pressure=0 pressure_deadline=0
        local drain_started drain_seconds
        drain_started="$(python3 -c 'import time; print(time.time())')"
        if (( serve_alive == 1 )); then
            local drain_deadline=$((SECONDS + PERF_DRAIN_TIMEOUT_SECONDS))
            while (( SECONDS < drain_deadline )); do
                local sensor_file="$WORK_ROOT/step-${step_index}-drain-sensor.json"
                local smeta scode
                smeta="$(soak_api_meta /api/v1/sensor "$sensor_file")"
                read -r scode _ <<< "$smeta"
                if [[ "$scode" == "200" ]]; then
                    local state drained pressure
                    state="$(perf_sensor_state "$sensor_file" "$cum_total")"
                    read -r drained pressure <<< "$state"
                    if [[ "$pressure" == "pressure=1" ]]; then
                        step_pressure=1
                    fi
                    if [[ "$drained" == "drained=1" ]]; then
                        if soak_ch_counts_file "$WORK_ROOT/.step-after.tmp" 2>/dev/null && \
                            soak_verify_counts "$WORK_ROOT/.step-after.tmp" "$cumulative_result" >"$WORK_ROOT/step-${step_index}-drain-check.txt" 2>&1; then
                            mv -f "$WORK_ROOT/.step-after.tmp" "$after_counts"
                            drain_ok=1
                            break
                        fi
                        if (( step_pressure == 1 || loader_rc != 0 )); then
                            if (( pressure_deadline == 0 )); then
                                pressure_deadline=$((SECONDS + 3))
                            elif (( SECONDS >= pressure_deadline )); then
                                break
                            fi
                        fi
                    fi
                fi
                sleep 0.5
            done
        fi
        drain_seconds="$(python3 -c 'import sys,time; print(round(time.time()-float(sys.argv[1]),3))' "$drain_started")"
        if [[ ! -f "$after_counts" ]]; then
            soak_ch_counts_file "$after_counts" 2>/dev/null || : > "$after_counts"
        fi
        if (( serve_alive == 1 )); then
            perf_probe_extra "$step_probe_final"
            soak_sample_once step_final "$SAMPLES_FILE" "$step_probe_final" "$after_counts" "$step_start_epoch"
        fi
        last_drain_ok="$drain_ok"

        local record_rc=0
        perf_record_step "$step_json" "$step_index" "$rate" "$PERF_STEP_SECONDS" "$step_start_epoch" \
            "$before_counts" "$after_counts" "$step_result" "$SAMPLES_FILE" "$cumulative_result" \
            "$drain_ok" "$drain_seconds" "$loader_rc" "$serve_alive" || record_rc=$?
        python3 - "$steps_file" "$step_json" <<'PY'
import json, sys
steps_file, step_json = sys.argv[1], sys.argv[2]
try:
    step = json.load(open(step_json, encoding="utf-8"))
except Exception as exc:
    print(f"cannot read step summary: {exc}", file=sys.stderr)
    sys.exit(1)
with open(steps_file, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(step, separators=(",", ":"), sort_keys=True) + "\n")
PY
        soak_log "step ${step_index} record: clean=$([[ $record_rc -eq 0 ]] && echo 1 || echo 0) rc=${record_rc} drain_s=${drain_seconds} pressure=${step_pressure}"
        if (( record_rc == 0 )); then
            :
        else
            break
        fi
        step_index=$((step_index + 1))
    done

    if [[ -z "$harness_error" ]]; then
        local smeta scode
        smeta="$(soak_api_meta /api/v1/sensor "$WORK_ROOT/final-sensor.json")"
        read -r scode _ <<< "$smeta"
        if [[ "$scode" != "200" ]]; then
            harness_error="final /api/v1/sensor returned HTTP ${scode}"
        fi
    fi

    local stop_mode="none"
    if [[ -n "${SENTINEL_PID:-}" ]]; then
        soak_stop_pid "$SENTINEL_PID" 20
        stop_mode="$SOAK_STOP_RESULT"
        SENTINEL_PID=""
        if [[ "$stop_mode" != "none" ]]; then
            MAIN_SENTINEL_STOP_MODE="$stop_mode"
        fi
    fi
    local sqlite_integrity="missing"
    if [[ -f "$WORK_ROOT/data/sentinel.db" ]]; then
        sqlite_integrity="$(soak_sqlite_integrity "$WORK_ROOT/data/sentinel.db")"
    fi
    soak_spool_dir_json "$SPOOL_DIR" "$WORK_ROOT/spool-after.json"
    soak_write_post "$WORK_ROOT/post.json" "$last_loader_rc" "$stop_mode" "$sqlite_integrity" \
        "$last_drain_ok" "" "$WORK_ROOT/spool-after.json" "$harness_error" || true
    soak_log "stopped: ${stop_mode}; SQLite integrity_check=${sqlite_integrity}"

    local result_rc=0
    perf_finalize_report "" || result_rc=$?
    REPORT_WRITTEN=1
    soak_log "report: ${SOAK_REPORT_DIR}/perf-smoke-report.json ; summary: ${SOAK_REPORT_DIR}/perf-smoke-summary.txt"
    exit "$result_rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    perf_main "$@"
fi
