#!/usr/bin/env python3
"""EVE socket client used by scripts/fault-drill.sh.

The Sentinel consumer binds the EVE UNIX stream socket and accepts a client
connection (Suricata is the client). This helper plays that client role:
it connects with retries, sends JSONL events built from a fixture, and can
hold the connection open until a release file appears to simulate a Suricata
process staying connected or disconnecting.
"""

import argparse
import datetime
import json
import os
import socket
import sys
import time


def parse_fixture(path):
    events = []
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
                events.append(value)
    if not events:
        raise SystemExit(f"no EVE events found in fixture {path}")
    return events


def format_ts(value):
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond:06d}+0000"


def build_events(args):
    templates = parse_fixture(args.fixture)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    base = now - datetime.timedelta(seconds=args.count + 5)
    events = []
    for index in range(args.count):
        template = templates[index % len(templates)]
        event = json.loads(json.dumps(template))
        event["timestamp"] = format_ts(base + datetime.timedelta(seconds=index))
        if "flow_id" in event:
            event["flow_id"] = args.base_flow_id + index
        if event.get("event_type") == "stats":
            stats = event.setdefault("stats", {})
            capture = stats.setdefault("capture", {})
            base_packets = capture.get("kernel_packets", 0)
            capture["kernel_packets"] = base_packets + (args.base_flow_id % 1000 + index) * 100
            if "uptime" in stats:
                stats["uptime"] = stats["uptime"] + index
        events.append(event)
    return events


def connect(path, timeout, send_timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(send_timeout)
            sock.connect(path)
            return sock
        except OSError as error:
            last_error = error
            sock.close()
            time.sleep(0.1)
    raise SystemExit(f"cannot connect to EVE socket {path}: {last_error}")


def send_lines(sock, events):
    payload = "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events)
    try:
        sock.sendall(payload.encode("utf-8"))
    except socket.timeout as error:
        raise SystemExit(f"timed out sending {len(events)} EVE event(s): {error}") from error
    except OSError as error:
        raise SystemExit(f"cannot send {len(events)} EVE event(s): {error}") from error


def cmd_send(args):
    events = build_events(args)
    sock = connect(args.socket, args.timeout, args.send_timeout)
    try:
        send_lines(sock, events)
    finally:
        sock.close()
    print(f"sent={len(events)} fixture={os.path.basename(args.fixture)}")


def cmd_hold(args):
    events = build_events(args)
    sock = connect(args.socket, args.timeout, args.send_timeout)
    try:
        send_lines(sock, events)
        if args.ready_file:
            with open(args.ready_file, "w", encoding="utf-8") as handle:
                handle.write("ready\n")
        deadline = time.monotonic() + args.hold_timeout
        while time.monotonic() < deadline:
            if not args.release_file or os.path.exists(args.release_file):
                break
            time.sleep(0.05)
        else:
            print("hold timeout reached", file=sys.stderr)
            return 2
    finally:
        sock.close()
    print(f"held={len(events)} released")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("send", "hold"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--socket", required=True)
        cmd.add_argument("--fixture", required=True)
        cmd.add_argument("--count", type=int, default=1)
        cmd.add_argument("--base-flow-id", type=int, default=900000000)
        cmd.add_argument("--timeout", type=float, default=15.0)
        cmd.add_argument("--send-timeout", type=float, default=10.0)
        if name == "hold":
            cmd.add_argument("--ready-file", required=True)
            cmd.add_argument("--release-file", required=True)
            cmd.add_argument("--hold-timeout", type=float, default=60.0)
    args = parser.parse_args()
    if args.count <= 0:
        parser.error("--count must be greater than 0")
    if args.count > 10000:
        parser.error("--count must be at most 10000")
    if args.base_flow_id < 0:
        parser.error("--base-flow-id must not be negative")
    if args.send_timeout <= 0 or args.timeout <= 0:
        parser.error("--timeout and --send-timeout must be greater than 0")
    if args.command == "send":
        cmd_send(args)
        return 0
    return cmd_hold(args)


if __name__ == "__main__":
    sys.exit(main())
