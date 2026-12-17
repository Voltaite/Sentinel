#!/usr/bin/env python3
"""Synthetic EVE client for the Sentinel stability soak and perf smoke tests.

The Sentinel consumer binds the EVE UNIX stream socket and accepts one client
(the Suricata role). This helper plays that client: it connects with retries,
generates synthetic EVE JSON lines from the repository fixtures at a paced
target rate, writes progress and final counters as JSON, and exits cleanly when
the requested duration elapses.

Every event gets a monotonically increasing timestamp (base + microsecond
sequence) and every non-stats event gets a unique flow_id (base_flow_id +
sequence). Alert signature_id is left at the fixture value so the alert hash
stays unique through the unique (flow_id, timestamp) pair. DNS queries, TLS
SNI values and HTTP URLs carry the global sequence number so each row can be
counted uniquely even when a table has no flow_id check.

This script is intentionally dependency-free (standard library only).
"""

import argparse
import datetime
import json
import math
import os
import secrets
import signal
import socket
import sys
import time

EVENT_TYPES = ("alert", "flow", "dns", "tls", "http", "stats")
DEFAULT_MIX = "alert:10,flow:40,dns:20,tls:12,http:12,stats:6"
DEFAULT_BASE_FLOW_ID = 8_800_000_000_000
FIXTURES = {
    "alert": "alert.jsonl",
    "flow": "flow.jsonl",
    "dns": "dns.jsonl",
    "tls": "tls.jsonl",
    "http": "http.jsonl",
    "stats": "stats.jsonl",
}

_stop = False


def _on_signal(_signum, _frame):
    global _stop
    _stop = True


def format_ts_us(ts_us):
    seconds, micros = divmod(int(ts_us), 1_000_000)
    dt = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{micros:06d}+0000"


def expected_events(rate, duration, batch_interval):
    """Return (min_expected, target, tolerance) for the completion check.

    The loop sends whole batches at each pacing tick; the last partial tick
    before the deadline is not sent, so up to one tick (ceil(rate * interval))
    events are legitimately missing. Anything beyond that is a shortfall and
    must make `completed` false.
    """
    target = int(math.floor(rate * duration + 1e-9))
    tolerance = int(math.ceil(rate * batch_interval))
    return max(0, target - tolerance), target, tolerance


def max_overrun_seconds(batch_interval):
    """Maximum allowed overshoot of the requested duration (seconds)."""
    return max(0.5, 2.0 * batch_interval)


def evaluate_completion(sent_total, min_expected, elapsed, target_duration, max_overrun):
    """Return (completed, error_text) for one loader run.

    A run is complete only when it sent a positive number of events, the
    configured target yields a positive expected lower bound, it reached that
    lower bound, did not stop early, and did not overrun the requested duration
    by more than `max_overrun` (e.g. a sendall that blocked past the deadline).
    """
    if sent_total <= 0:
        return False, "no events sent"
    if min_expected <= 0:
        return False, f"invalid event target: min_expected={min_expected} <= 0"
    if sent_total < min_expected:
        return False, f"target not reached: sent={sent_total} < min_expected={min_expected}"
    if elapsed < target_duration - 0.05:
        return False, f"loader ended early: elapsed={elapsed:.3f}s < target_duration={target_duration:g}s"
    if elapsed > target_duration + max_overrun:
        overrun = elapsed - target_duration
        return (
            False,
            f"send overrun: elapsed={elapsed:.3f}s > target_duration={target_duration:g}s + max_overrun={max_overrun:g}s (overrun={overrun:.3f}s)",
        )
    return True, ""


def parse_mix(spec):
    weights = {}
    for raw in spec.replace(";", ",").split(","):
        item = raw.strip()
        if not item:
            continue
        if ":" in item:
            name, value = item.split(":", 1)
        elif "=" in item:
            name, value = item.split("=", 1)
        else:
            raise SystemExit(f"invalid mix entry {item!r}; expected name:weight")
        name = name.strip().lower()
        if name not in EVENT_TYPES:
            raise SystemExit(f"unknown event type {name!r} in mix")
        try:
            weight = float(value)
        except ValueError as exc:
            raise SystemExit(f"invalid weight for {name!r}: {value!r}") from exc
        if weight < 0 or math.isnan(weight) or math.isinf(weight):
            raise SystemExit(f"weight for {name!r} must be a finite number >= 0")
        weights[name] = weights.get(name, 0.0) + weight
    total = sum(weights.values())
    if total <= 0:
        raise SystemExit("event mix must have at least one positive weight")
    keys = [name for name in EVENT_TYPES if weights.get(name, 0.0) > 0]
    normalized = {name: weights[name] / total for name in keys}
    return keys, normalized


class WeightedPicker:
    """Smooth weighted round-robin (no RNG; deterministic and repeatable)."""

    def __init__(self, keys, weights):
        self.keys = list(keys)
        self.weights = dict(weights)
        self.current = {key: 0.0 for key in self.keys}

    def next(self):
        best = self.keys[0]
        best_value = None
        for key in self.keys:
            self.current[key] += self.weights[key]
            if best_value is None or self.current[key] > best_value:
                best_value = self.current[key]
                best = key
        self.current[best] -= 1.0
        return best


def load_templates(fixtures_dir):
    templates = {}
    for kind, filename in FIXTURES.items():
        path = os.path.join(fixtures_dir, filename)
        found = None
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        value = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(value, dict) and value.get("event_type"):
                        found = value
                        break
        except OSError as exc:
            raise SystemExit(f"cannot read fixture {path}: {exc}") from exc
        if found is None:
            raise SystemExit(f"no EVE event found in fixture {path}")
        templates[kind] = found
    return templates


def build_event(kind, seq, ts_us, base_flow_id, templates, state, run_id):
    event = templates[kind]
    event["timestamp"] = format_ts_us(ts_us)
    if kind == "stats":
        event.pop("flow_id", None)
        stats = event.setdefault("stats", {})
        stats["uptime"] = state["uptime"] + seq
        capture = stats.setdefault("capture", {})
        capture["kernel_packets"] = state["kernel_packets"] + seq * 100
        capture["kernel_drops"] = 0
        capture["errors"] = 0
        return event

    event["flow_id"] = base_flow_id + seq
    if kind == "alert":
        event["src_port"] = 1024 + (seq % 60000)
    elif kind == "flow":
        pass
    elif kind == "dns":
        dns = event.setdefault("dns", {})
        queries = dns.get("queries")
        if isinstance(queries, list) and queries and isinstance(queries[0], dict):
            queries[0]["rrname"] = f"q{run_id}-{seq}.soak.example.test"
        dns["id"] = seq % 65536
    elif kind == "tls":
        tls = event.setdefault("tls", {})
        tls["sni"] = f"t{run_id}-{seq}.soak.example.test"
    elif kind == "http":
        http = event.setdefault("http", {})
        http["url"] = f"/soak/{run_id}/{seq}"
        http["hostname"] = f"h{run_id}-{seq}.soak.example.test"
    return event


def atomic_write_json(path, payload):
    if not path:
        return
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def connect(path, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline and not _stop:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(path)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
            time.sleep(0.1)
    raise SystemExit(f"cannot connect to EVE socket {path}: {last_error}")


def self_test():
    import shutil
    import subprocess
    import tempfile
    import threading

    ok = True

    def expect(cond, message):
        nonlocal ok
        if not cond:
            ok = False
            print(f"FAIL: {message}", file=sys.stderr)

    for sent, rate, duration, interval, should_pass in (
        (29990, 50.0, 600.0, 0.2, True),
        (29989, 50.0, 600.0, 0.2, False),
        (1480, 100.0, 15.0, 0.2, True),
        (1479, 100.0, 15.0, 0.2, False),
        (0, 50.0, 600.0, 0.2, False),
        (990, 50.0, 20.0, 0.2, True),
        (989, 50.0, 20.0, 0.2, False),
    ):
        min_expected, target, tolerance = expected_events(rate, duration, interval)
        expect((sent >= min_expected) == should_pass,
               f"completion sent={sent} rate={rate} duration={duration} min_expected={min_expected} target={target} tolerance={tolerance}")

    # Completion boundary cases: overrun beyond max_overrun, early stop, zero
    # events, and a zero min_expected lower bound must all fail.
    for sent, min_expected, elapsed, duration, max_overrun, should_pass, expected_error in (
        (29990, 29990, 600.0, 600.0, 0.5, True, ""),
        (29990, 29990, 600.4, 600.0, 0.5, True, ""),
        (29990, 29990, 600.6, 600.0, 0.5, False, "overrun"),
        (29990, 29990, 590.0, 600.0, 0.5, False, "early"),
        (0, 100, 15.0, 15.0, 0.5, False, "no events"),
        (5, 0, 15.0, 15.0, 0.5, False, "invalid event target"),
    ):
        passed, error = evaluate_completion(sent, min_expected, elapsed, duration, max_overrun)
        expect(passed == should_pass, f"evaluate_completion sent={sent} min={min_expected} elapsed={elapsed} -> passed={passed} error={error!r}")
        if expected_error:
            expect(expected_error in error, f"evaluate_completion expected error containing {expected_error!r}, got {error!r}")

    stamps = [format_ts_us(1_700_000_000_000_000 + i) for i in range(3)]
    expect(stamps[0] < stamps[1] < stamps[2], f"timestamps not strictly increasing: {stamps}")

    fixtures = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fixtures", "eve"))

    def run_mock(mode, loader_args):
        local_tmp = tempfile.mkdtemp(prefix="soak-load-self-test-")
        srv = None
        evt = threading.Event()
        th = None
        try:
            sock_path = os.path.join(local_tmp, "eve.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            if mode == "overrun":
                try:
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                except OSError:
                    pass
            srv.bind(sock_path)
            srv.listen(1)

            def serve():
                try:
                    conn, _ = srv.accept()
                    if mode == "block":
                        evt.wait(3.0)
                        conn.close()
                        return
                    # Delayed reader: let the first sendall block past the
                    # requested duration, then read and close so sendall
                    # returns without hitting send_timeout.
                    time.sleep(1.0)
                    try:
                        conn.settimeout(0.5)
                        while conn.recv(65536):
                            pass
                    except OSError:
                        pass
                    conn.close()
                except OSError:
                    pass

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            result_path = os.path.join(local_tmp, "result.json")
            proc = subprocess.run(
                [
                    sys.executable, os.path.abspath(__file__),
                    "--socket", sock_path,
                    "--fixtures-dir", fixtures,
                    *loader_args,
                    "--result-file", result_path,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=12,
                check=False,
            )
            try:
                data = json.load(open(result_path, encoding="utf-8"))
            except Exception as exc:
                data = {}
                expect(False, f"{mode} mock result not readable: {exc}")
            return proc, data, result_path
        finally:
            evt.set()
            if srv is not None:
                try:
                    srv.close()
                except OSError:
                    pass
            if th is not None:
                th.join(timeout=1.5)
            shutil.rmtree(local_tmp, ignore_errors=True)

    # Invalid target configuration (duration <= batch_interval) is rejected
    # before connecting/sending: zero-event clean PASS is impossible.
    proc = subprocess.run(
        [
            sys.executable, os.path.abspath(__file__),
            "--socket", "/nonexistent/soak-self-test.sock",
            "--fixtures-dir", fixtures,
            "--duration", "0.1",
            "--rate", "50",
            "--batch-interval", "0.2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )
    expect(proc.returncode == 2, f"zero-target config exit={proc.returncode} expected 2 (stderr={proc.stderr.decode('utf-8', 'replace').strip()!r})")
    expect(b"invalid event target" in proc.stderr, f"zero-target config stderr missing invalid event target: {proc.stderr!r}")

    # Mock 1: peer stalls and sendall hits send_timeout.
    proc, data, _ = run_mock("block", [
        "--duration", "0.6",
        "--rate", "20000",
        "--batch-interval", "0.2",
        "--send-timeout", "0.2",
    ])
    expect(proc.returncode != 0, f"blocked mock socket loader exit={proc.returncode} expected non-zero")
    expect(data.get("completed") is False, f"blocked mock socket completed={data.get('completed')} expected false")
    expect(bool(data.get("error")) and "send timed out" in str(data.get("error")), f"blocked mock socket error={data.get('error')!r} expected send timeout")
    expect(data.get("sent_total", 0) < int(20000 * 0.6), "mock socket sent_total unexpectedly reached target")

    # Mock 2: peer reads only after the deadline; sendall returns before the
    # send timeout but elapsed overruns the allowed duration upper bound.
    proc, data, _ = run_mock("overrun", [
        "--duration", "0.1",
        "--rate", "20000",
        "--batch-interval", "0.05",
        "--send-timeout", "4.0",
    ])
    expect(proc.returncode != 0, f"overrun mock socket loader exit={proc.returncode} expected non-zero")
    expect(data.get("completed") is False, f"overrun mock socket completed={data.get('completed')} expected false")
    expect(bool(data.get("error")) and "overrun" in str(data.get("error")), f"overrun mock socket error={data.get('error')!r} expected overrun")
    expect(data.get("elapsed_ok") is False, f"overrun mock socket elapsed_ok={data.get('elapsed_ok')} expected false")
    expect((data.get("overrun_seconds") or 0) > (data.get("max_overrun_seconds") or 0), f"overrun mock socket overrun fields mismatch: {data.get('overrun_seconds')} / {data.get('max_overrun_seconds')}")

    if not ok:
        print("soak_load self-test: FAILED", file=sys.stderr)
        return 1
    print("soak_load self-test: OK")
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        return self_test()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, help="Sentinel EVE UNIX stream socket")
    parser.add_argument("--fixtures-dir", required=True, help="directory with fixtures/eve JSONL files")
    parser.add_argument("--duration", type=float, default=60.0, help="send duration in seconds")
    parser.add_argument("--rate", type=float, default=50.0, help="target event rate (events/s)")
    parser.add_argument("--mix", default=DEFAULT_MIX, help="weighted event mix, e.g. alert:10,flow:40")
    parser.add_argument("--base-flow-id", type=int, default=DEFAULT_BASE_FLOW_ID)
    parser.add_argument("--run-id", default="0", help="prefix for unique DNS/TLS/HTTP content tokens")
    parser.add_argument("--batch-interval", type=float, default=0.2, help="pacing tick in seconds")
    parser.add_argument("--connect-timeout", type=float, default=30.0)
    parser.add_argument("--send-timeout", type=float, default=30.0, help="max blocking time for one sendall")
    parser.add_argument("--progress-file", default="", help="JSON file rewritten while sending")
    parser.add_argument("--result-file", default="", help="JSON file written when the run ends")
    parser.add_argument("--ready-file", default="", help="optional marker written after connect")
    args = parser.parse_args()

    if args.duration <= 0:
        parser.error("--duration must be > 0")
    if args.rate <= 0:
        parser.error("--rate must be > 0")
    if args.batch_interval <= 0:
        parser.error("--batch-interval must be > 0")
    if args.base_flow_id < 0:
        parser.error("--base-flow-id must be >= 0")

    min_expected, target_events, tolerance_events = expected_events(
        args.rate, args.duration, args.batch_interval
    )
    if args.duration <= args.batch_interval or min_expected <= 0:
        print(
            f"soak_load: invalid event target configuration: duration={args.duration:g} "
            f"batch_interval={args.batch_interval:g} rate={args.rate:g} "
            f"target_events={target_events} tolerance_events={tolerance_events} "
            f"min_expected_events={min_expected}; require duration > batch_interval and "
            f"min_expected_events > 0",
            file=sys.stderr,
        )
        return 2
    max_overrun = max_overrun_seconds(args.batch_interval)

    keys, weights = parse_mix(args.mix)
    picker = WeightedPicker(keys, weights)
    templates = load_templates(args.fixtures_dir)

    if args.base_flow_id == DEFAULT_BASE_FLOW_ID:
        # Make accidental collisions between independent runs unlikely while
        # keeping the value well inside u64.
        args.base_flow_id += secrets.randbelow(1_000_000_000)

    state = {
        "uptime": 3600,
        "kernel_packets": 100_000,
    }

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    sent_by_type = {kind: 0 for kind in EVENT_TYPES}
    sent_total = 0
    bytes_sent = 0
    batches = 0
    send_block_total = 0.0
    send_block_max = 0.0
    error_text = ""
    interrupted = False
    started_at = time.time()
    last_ts_us = 0

    sock = connect(args.socket, args.connect_timeout)
    if args.ready_file:
        with open(args.ready_file, "w", encoding="utf-8") as handle:
            handle.write("ready\n")

    start = time.monotonic()
    deadline = start + args.duration
    max_burst = max(1, int(math.ceil(args.rate * args.batch_interval * 4.0)))
    max_burst = max(max_burst, 50)
    last_progress = 0.0

    def progress_payload(elapsed):
        return {
            "started_at": started_at,
            "elapsed_seconds": round(elapsed, 3),
            "sent_total": sent_total,
            "sent_by_type": sent_by_type,
            "bytes_sent": bytes_sent,
            "batches": batches,
            "achieved_rate": round(sent_total / elapsed, 3) if elapsed > 0 else 0.0,
            "send_block_total_ms": round(send_block_total * 1000.0, 3),
            "send_block_max_ms": round(send_block_max * 1000.0, 3),
            "error": error_text,
        }

    try:
        sock.settimeout(args.send_timeout)
        try:
            while not _stop:
                now = time.monotonic()
                if now >= deadline:
                    break
                elapsed = now - start
                due = int(args.rate * min(elapsed, args.duration))
                if due > sent_total:
                    count = min(due - sent_total, max_burst)
                    payload = bytearray()
                    batch_wall_us = time.time_ns() // 1000
                    if batch_wall_us <= last_ts_us:
                        batch_wall_us = last_ts_us + 1
                    for offset in range(count):
                        kind = picker.next()
                        ts_us = batch_wall_us + offset
                        if ts_us <= last_ts_us:
                            ts_us = last_ts_us + 1
                        last_ts_us = ts_us
                        event = build_event(
                            kind,
                            sent_total,
                            ts_us,
                            args.base_flow_id,
                            templates,
                            state,
                            args.run_id,
                        )
                        payload += json.dumps(event, separators=(",", ":")).encode("utf-8")
                        payload += b"\n"
                        sent_by_type[kind] += 1
                        sent_total += 1
                    before = time.monotonic()
                    sock.sendall(payload)
                    block = time.monotonic() - before
                    send_block_total += block
                    if block > send_block_max:
                        send_block_max = block
                    bytes_sent += len(payload)
                    batches += 1
                now = time.monotonic()
                if now - last_progress >= 0.25 or now >= deadline:
                    last_progress = now
                    atomic_write_json(args.progress_file, progress_payload(min(now - start, args.duration)))
                next_tick = start + (math.floor((now - start) / args.batch_interval) + 1) * args.batch_interval
                sleep_for = min(next_tick - time.monotonic(), max(0.0, deadline - time.monotonic()))
                while sleep_for > 0 and not _stop:
                    step = min(sleep_for, 0.1)
                    time.sleep(step)
                    sleep_for -= step
        except socket.timeout:
            error_text = f"send timed out after {args.send_timeout:g}s (socket backpressure)"
        except OSError as exc:
            error_text = f"socket write failed: {exc}"
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if _stop and not error_text:
        interrupted = True

    elapsed = max(time.monotonic() - start, 0.000001)
    finished_at = time.time()
    completed, completion_error = evaluate_completion(
        sent_total, min_expected, elapsed, args.duration, max_overrun
    )
    if not error_text and not interrupted and completion_error:
        if completion_error.startswith("target not reached"):
            completion_error = (
                f"{completion_error} (target={target_events}, rate={args.rate:g}, "
                f"duration={args.duration:g}, batch_interval={args.batch_interval:g})"
            )
        error_text = completion_error
    if interrupted:
        completed = False
    if error_text:
        completed = False
    overrun = max(0.0, elapsed - args.duration)
    elapsed_ok = (args.duration - 0.05) <= elapsed <= (args.duration + max_overrun)
    final = progress_payload(min(elapsed, args.duration) if elapsed > args.duration else elapsed)
    final.update(
        {
            "finished_at": finished_at,
            "elapsed_seconds": round(elapsed, 3),
            "duration_seconds": round(elapsed, 3),
            "target_duration_seconds": args.duration,
            "overrun_seconds": round(overrun, 3),
            "max_overrun_seconds": round(max_overrun, 3),
            "elapsed_ok": elapsed_ok,
            "target_rate": args.rate,
            "batch_interval_seconds": args.batch_interval,
            "target_events": target_events,
            "min_expected_events": min_expected,
            "tolerance_events": tolerance_events,
            "mix": args.mix,
            "run_id": args.run_id,
            "base_flow_id": args.base_flow_id,
            "timestamp_mode": "wall_clock_batch_microseconds",
            "completed": completed,
            "interrupted": interrupted,
            "error": error_text,
        }
    )
    atomic_write_json(args.progress_file, final)
    atomic_write_json(args.result_file, final)

    print(
        "soak_load: sent={} rate={:.1f}/s elapsed={:.2f}s by_type={} error={}".format(
            sent_total,
            sent_total / elapsed,
            elapsed,
            ",".join(f"{k}={sent_by_type[k]}" for k in EVENT_TYPES),
            error_text or "none",
        )
    )
    if error_text or not completed:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
