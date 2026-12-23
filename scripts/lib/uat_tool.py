#!/usr/bin/env python3
"""Helpers for scripts/uat-smoke.sh (UAT automated smoke test).

Subcommands:
  ring-pcap       write a synthetic Suricata-style ring PCAP for the alert fixture
  syslog-collect  local TCP RFC 6587 octet-counted receiver for RFC 5424 frames
  api auth        login, cookie/CSRF and RBAC checks
  api alerts      alert list/detail/related/timeline checks
  api triage      triage write/read checks
  api dashboard   dashboard stat shape/count checks
  api assets      asset add + network + list checks
  api rules       rule status + four source state checks
  api settings    settings read/export/import/apply checks (save/apply semantics)
  api settings-cleanup  apply a tiny pcap budget for the retention check
  api pcap-download     wait for extraction, download and verify PCAP + audit
  api triage-persist    verify triage survived a serve restart
  api alert-asset       inject-time asset enrichment check after restart
  api pcap-cleanup      verify retention deleted the capture file and row
  api syslog-verify     syslog test message + live alert frames at the receiver

The helper reads work/uat-state.json (paths/ids, never secrets) and loads
passwords from 0600 files during the run. It never prints credentials, tokens
or cookies. Standard library only.
"""

import argparse
import datetime
import hashlib
import http.cookiejar
import json
import os
import re
import signal
import socket
import sqlite3
import stat
import struct
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

STATE_FILE = "uat-state.json"
TIMEOUT_DEFAULT = 45


class CheckError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise CheckError(message)


def load_state(work):
    with open(os.path.join(work, STATE_FILE), encoding="utf-8") as handle:
        return json.load(handle)


def save_state(work, state):
    path = os.path.join(work, STATE_FILE)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


def write_evidence(state, name, payload):
    path = os.path.join(state["evidence"], name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return path


class Api:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )

    def request(self, method, path, body=None, csrf=None, headers=None, timeout=20):
        data = None
        hdrs = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if csrf is not None:
            hdrs["X-CSRF-Token"] = csrf
        req = urllib.request.Request(
            self.base + path, data=data, headers=hdrs, method=method
        )
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return (
                    resp.status,
                    {k.lower(): v for k, v in resp.headers.items()},
                    resp.read(),
                )
        except urllib.error.HTTPError as err:
            return (
                err.code,
                {k.lower(): v for k, v in err.headers.items()},
                err.read(),
            )


def parse_json(body, what="response body"):
    try:
        return json.loads(body.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - diagnostic path
        raise CheckError(f"{what} is not valid JSON: {exc}") from exc


def error_code(body):
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    return data.get("error", {}).get("code")


def login(state, user, role):
    password_path = os.path.join(state["work"], "passwords", user + ".pw")
    with open(password_path, encoding="utf-8") as handle:
        password = handle.read().rstrip("\n")
    api = Api(state["base_url"])
    status, _headers, body = api.request(
        "POST",
        "/api/v1/auth/login",
        {"username": user, "password": password},
    )
    check(status == 200, f"login {user}: expected 200, got {status}")
    data = parse_json(body, f"login {user}")
    account = data.get("user", {})
    check(account.get("username") == user, f"login {user}: wrong username in response")
    check(
        account.get("role") == role and account.get("effective_role") == role,
        f"login {user}: role/effective_role is {account.get('role')}/{account.get('effective_role')}, expected {role}",
    )
    check(isinstance(data.get("csrf_token"), str) and data["csrf_token"], f"login {user}: missing csrf_token")
    return api, data["csrf_token"], account


def expect_status(api, method, path, expected, what, body=None, csrf=None):
    status, headers, raw = api.request(method, path, body=body, csrf=csrf)
    check(
        status == expected,
        f"{what}: expected HTTP {expected}, got {status}: {raw[:300]!r}",
    )
    return headers, raw


def poll(fn, timeout, interval=0.5, what="condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise CheckError(f"timed out after {timeout}s waiting for {what}")


# ---------------------------------------------------------------------------
# Synthetic PCAP fixture and syslog receiver
# ---------------------------------------------------------------------------


def ipv4_frame(src, dst, sport, dport, payload):
    def ip_octets(text):
        return bytes(int(part) for part in text.split("."))

    src_ip = ip_octets(src)
    dst_ip = ip_octets(dst)
    eth = bytes([0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00])
    total_len = 20 + 20 + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0x4000,
        64,
        6,
        0,
        src_ip,
        dst_ip,
    )
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        1,
        0,
        0x50,
        0x18,
        64240,
        0,
        0,
    )
    return eth + ip + tcp + payload


def cmd_ring_pcap(args):
    now_us = int(time.time() * 1_000_000)
    frames = [
        (
            now_us - 2_000_000,
            ipv4_frame(
                args.src,
                args.dst,
                args.sport,
                args.dport,
                b"GET / HTTP/1.1\r\nHost: uat.example.test\r\n\r\n",
            ),
        ),
        (
            now_us - 1_000_000,
            ipv4_frame(
                args.dst,
                args.src,
                args.dport,
                args.sport,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
            ),
        ),
    ]
    out = []
    out.append(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for ts_us, frame in frames:
        sec, usec = divmod(ts_us, 1_000_000)
        out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        out.append(frame)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as handle:
        handle.write(b"".join(out))
    os.chmod(args.out, 0o600)
    print(f"ring pcap: {args.out} packets={len(frames)} bytes={os.path.getsize(args.out)}")


_stop = threading.Event()


def _syslog_handle(conn, out_handle, lock):
    buf = b""
    conn.settimeout(0.5)
    try:
        while not _stop.is_set():
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while True:
                space = buf.find(b" ")
                if space <= 0:
                    break
                header = buf[:space]
                if not header.isdigit():
                    break
                length = int(header)
                if len(buf) < space + 1 + length:
                    break
                frame = buf[space + 1 : space + 1 + length]
                try:
                    text = frame.decode("utf-8")
                except UnicodeDecodeError:
                    text = frame.decode("utf-8", "replace")
                with lock:
                    out_handle.write(text.replace("\n", "\\n") + "\n")
                    out_handle.flush()
                buf = buf[space + 1 + length :]
    finally:
        try:
            conn.close()
        except OSError:
            pass


def cmd_syslog_collect(args):
    def _stop_handler(_signum, _frame):
        _stop.set()

    signal.signal(signal.SIGTERM, _stop_handler)
    signal.signal(signal.SIGINT, _stop_handler)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", args.port))
    server.listen(16)
    server.settimeout(0.5)
    with open(args.out, "a", encoding="utf-8") as out_handle:
        lock = threading.Lock()
        with open(args.ready_file, "w", encoding="utf-8") as ready:
            ready.write("ready\n")
        print(f"syslog collector listening on 127.0.0.1:{args.port} out={args.out}")
        try:
            while not _stop.is_set():
                try:
                    conn, _addr = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(
                    target=_syslog_handle,
                    args=(conn, out_handle, lock),
                    daemon=True,
                ).start()
        finally:
            server.close()


# ---------------------------------------------------------------------------
# API checks
# ---------------------------------------------------------------------------


def cmd_api_auth(args):
    state = load_state(args.work)
    base = state["base_url"]
    checks = []

    anon = Api(base)
    status, _headers, body = anon.request("GET", "/api/v1/alerts")
    check(status == 401, f"unauthenticated GET /alerts: expected 401, got {status}")
    check(error_code(body) == "unauthorized", "unauthenticated GET /alerts: wrong error code")
    status, _headers, body = anon.request("GET", "/api/v1/health")
    check(status == 200, f"public GET /health: expected 200, got {status}")
    checks.append("unauthenticated API rejected (401), health public (200)")

    viewer, vcsrf, _ = login(state, "viewer", "viewer")
    expect_status(viewer, "GET", "/api/v1/alerts", 200, "viewer GET alerts")
    _h, body = expect_status(viewer, "GET", "/api/v1/settings", 403, "viewer GET settings")
    check(error_code(body) == "forbidden", "viewer GET settings: wrong error code")
    _h, body = expect_status(
        viewer,
        "PATCH",
        "/api/v1/alerts/999999999/state",
        403,
        "viewer PATCH alert state",
        body={"status": "acknowledged"},
        csrf=vcsrf,
    )
    check(error_code(body) == "forbidden", "viewer PATCH alert state: wrong error code")
    checks.append("viewer read-only: alerts 200, settings 403, triage write 403")

    analyst, acsrf, _ = login(state, "analyst", "analyst")
    expect_status(analyst, "GET", "/api/v1/alerts", 200, "analyst GET alerts")
    _h, body = expect_status(
        analyst,
        "PATCH",
        "/api/v1/settings",
        403,
        "analyst PATCH settings",
        body={"pcap_retention_days": 45},
        csrf=acsrf,
    )
    check(error_code(body) == "forbidden", "analyst PATCH settings: wrong error code")
    checks.append("analyst blocked from settings writes (403)")

    admin, csrf, _ = login(state, "admin", "admin")
    expect_status(admin, "GET", "/api/v1/settings", 200, "admin GET settings")
    _h, body = expect_status(
        admin,
        "PATCH",
        "/api/v1/alerts/999999999/state",
        403,
        "admin cookie write without CSRF",
        body={"status": "acknowledged"},
    )
    check(error_code(body) == "csrf_failed", "cookie write without CSRF: expected csrf_failed")
    checks.append("admin cookie write without CSRF rejected (403 csrf_failed)")

    write_evidence(state, "api-auth.json", {"checks": checks})
    print("OK api auth: " + "; ".join(checks))


def find_alert(api, state, flow_id, timeout=TIMEOUT_DEFAULT):
    def lookup():
        status, _headers, body = api.request("GET", "/api/v1/alerts?limit=100")
        check(status == 200, f"GET /alerts: expected 200, got {status}")
        data = parse_json(body, "GET /alerts")
        for item in data.get("items", []):
            if str(item.get("flow_id")) == str(flow_id):
                return item
        return None

    return poll(lookup, timeout, 0.5, f"alert flow_id={flow_id}")


def cmd_api_alerts(args):
    state = load_state(args.work)
    sensor_id = state["sensor_id"]
    flow_id = state["pcap_flow_id"]
    viewer, _csrf, _ = login(state, "viewer", "viewer")

    item = find_alert(viewer, state, flow_id)
    check(item["signature_id"] == 2010935, f"alert signature_id={item['signature_id']}, expected 2010935")
    check("Log4j" in item["signature"], f"unexpected signature text: {item['signature']}")
    check(item["src_ip"] == "192.0.2.10", f"unexpected src_ip: {item['src_ip']}")
    check(item["src_port"] == 54321, f"unexpected src_port: {item['src_port']}")
    check(item["dest_ip"] == "198.51.100.20", f"unexpected dest_ip: {item['dest_ip']}")
    check(item["dest_port"] == 80, f"unexpected dest_port: {item['dest_port']}")
    check(item["proto"] == "TCP", f"unexpected proto: {item['proto']}")
    check(item["severity"] == 1, f"unexpected severity: {item['severity']}")
    check(item["sensor_id"] == sensor_id, f"unexpected sensor_id: {item['sensor_id']}")
    alert_id = item["alert_id"]
    check(isinstance(alert_id, str) and alert_id.isdigit(), f"alert_id is not a decimal string: {alert_id!r}")

    _h, detail_raw = expect_status(
        viewer,
        "GET",
        f"/api/v1/alerts/{alert_id}?sensor_id={sensor_id}",
        200,
        "GET alert detail",
    )
    detail = parse_json(detail_raw, "alert detail")
    check(detail["alert_id"] == alert_id, "detail alert_id mismatch")
    check(detail["signature_id"] == 2010935, "detail signature_id mismatch")
    check(detail["flow_id"] == str(flow_id), "detail flow_id mismatch")

    _h, related_raw = expect_status(
        viewer,
        "GET",
        f"/api/v1/alerts/{alert_id}/related?sensor_id={sensor_id}",
        200,
        "GET related alerts",
    )
    related = parse_json(related_raw, "related alerts")
    base = related.get("base")
    check(isinstance(base, dict), f"related base is not an object: {related}")
    check(base.get("alert_id") == alert_id, "related base alert_id mismatch")
    check(base.get("signature_id") == item["signature_id"], "related base signature_id mismatch")
    check(str(base.get("flow_id")) == str(flow_id), "related base flow_id mismatch")
    check(isinstance(base.get("ts"), str) and base.get("ts"), "related base ts missing")
    window_seconds = related.get("window_seconds")
    check(
        isinstance(window_seconds, int) and 1 <= window_seconds <= 86400,
        f"related window_seconds invalid: {window_seconds!r}",
    )
    check(isinstance(related.get("truncated"), bool), "related truncated is not a boolean")
    related_counts = {}
    for key in ("same_flow", "same_five_tuple", "same_src", "same_dst"):
        group = related.get(key)
        check(isinstance(group, list), f"related response missing list {key}")
        for entry in group:
            check(isinstance(entry, dict), f"related {key} entry is not an object")
            check(
                isinstance(entry.get("alert_id"), str) and entry["alert_id"].isdigit(),
                f"related {key} entry has invalid alert_id: {entry.get('alert_id')!r}",
            )
            check(isinstance(entry.get("sensor_id"), str) and entry.get("sensor_id"), f"related {key} entry missing sensor_id")
            check(isinstance(entry.get("signature_id"), int), f"related {key} entry missing signature_id")
        related_counts[key] = len(group)

    _h, timeline_raw = expect_status(
        viewer,
        "GET",
        f"/api/v1/alerts/{alert_id}/timeline?sensor_id={sensor_id}",
        200,
        "GET alert timeline",
    )
    timeline = parse_json(timeline_raw, "alert timeline")
    check(timeline.get("alert_id") == alert_id, "timeline alert_id mismatch")
    check(timeline.get("flow_id") == str(flow_id), "timeline flow_id mismatch")
    kinds = [entry.get("kind") for entry in timeline.get("items", [])]
    check("alert" in kinds, f"timeline has no alert entry: {kinds}")
    check("flow" in kinds, f"timeline has no flow entry: {kinds}")

    state["alert_id"] = alert_id
    save_state(args.work, state)
    write_evidence(
        state,
        "api-alerts.json",
        {
            "alert": item,
            "detail": {
                "alert_id": detail["alert_id"],
                "flow_id": detail["flow_id"],
                "signature_id": detail["signature_id"],
                "src_ip": detail["src_ip"],
                "dest_ip": detail["dest_ip"],
                "event_type": detail["event_type"],
            },
            "related": {
                "base": {"alert_id": base.get("alert_id"), "flow_id": base.get("flow_id"), "signature_id": base.get("signature_id")},
                "window_seconds": window_seconds,
                "same_flow": related_counts["same_flow"],
                "same_five_tuple": related_counts["same_five_tuple"],
                "same_src": related_counts["same_src"],
                "same_dst": related_counts["same_dst"],
                "truncated": related.get("truncated"),
            },
            "timeline": {
                "alert_id": timeline.get("alert_id"),
                "flow_id": timeline.get("flow_id"),
                "kinds": kinds,
                "items": len(timeline.get("items", [])),
            },
        },
    )
    print(
        f"OK api alerts: alert_id={alert_id} list/detail/related/timeline "
        f"(timeline kinds={','.join(kinds)})"
    )


def cmd_api_triage(args):
    state = load_state(args.work)
    alert_id = state["alert_id"]
    note = "UAT automated triage"
    analyst, csrf, _ = login(state, "analyst", "analyst")

    _h, raw = expect_status(analyst, "GET", f"/api/v1/alerts/{alert_id}/state", 200, "GET initial state")
    initial = parse_json(raw, "initial alert state")
    check(initial["status"] == "open" and initial["found"] is False, f"initial triage state is not open/untriaged: {initial}")

    _h, raw = expect_status(
        analyst,
        "PATCH",
        f"/api/v1/alerts/{alert_id}/state",
        200,
        "PATCH alert state",
        body={"status": "acknowledged", "note": note},
        csrf=csrf,
    )
    written = parse_json(raw, "PATCH alert state")
    check(written["status"] == "acknowledged", f"state not acknowledged: {written}")
    check(written["note"] == note, f"note not stored: {written}")
    check(written["found"] is True, "state row not found after write")
    check(bool(written.get("assignee_id")), "assignee_id missing after write")

    _h, raw = expect_status(analyst, "GET", f"/api/v1/alerts/{alert_id}/state", 200, "GET state after write")
    reread = parse_json(raw, "reread alert state")
    check(reread["status"] == "acknowledged" and reread["note"] == note, f"state reread mismatch: {reread}")

    viewer, vcsrf, _ = login(state, "viewer", "viewer")
    _h, body = expect_status(
        viewer,
        "PATCH",
        f"/api/v1/alerts/{alert_id}/state",
        403,
        "viewer PATCH real alert state",
        body={"status": "closed"},
        csrf=vcsrf,
    )
    check(error_code(body) == "forbidden", "viewer triage write: wrong error code")

    admin, _admin_csrf, _ = login(state, "admin", "admin")
    _h, raw = expect_status(
        admin,
        "GET",
        "/api/v1/audit?action=alert.state&limit=20",
        200,
        "GET audit alert.state",
    )
    audit = parse_json(raw, "audit alert.state")
    audit_hits = [
        entry
        for entry in audit.get("items", [])
        if entry.get("object_type") == "alert"
        and entry.get("object_id") == alert_id
        and entry.get("result") == "success"
    ]
    check(len(audit_hits) >= 1, f"no alert.state audit row for alert {alert_id}: {audit.get('items')}")

    state["triage_note"] = note
    save_state(args.work, state)
    write_evidence(
        state,
        "api-triage.json",
        {
            "alert_id": alert_id,
            "initial": initial,
            "written": written,
            "reread": reread,
            "viewer_write": "403 forbidden",
            "audit": audit_hits[:3],
        },
    )
    print(f"OK api triage: alert {alert_id} acknowledged + note persisted + alert.state audit, viewer write 403")


def cmd_api_dashboard(args):
    state = load_state(args.work)
    viewer, _csrf, _ = login(state, "viewer", "viewer")
    _h, raw = expect_status(viewer, "GET", "/api/v1/dashboard", 200, "GET dashboard")
    data = parse_json(raw, "dashboard")
    for key in (
        "window",
        "workbench",
        "top_sources",
        "top_targets",
        "event_types",
        "event_type_total",
        "trend",
        "recent_events",
        "sankey",
    ):
        check(key in data, f"dashboard missing key {key}")
    workbench = data["workbench"]
    check(workbench["total_alerts"] >= 1, f"dashboard total_alerts={workbench['total_alerts']}")
    check(workbench["high_alerts"] >= 1, f"dashboard high_alerts={workbench['high_alerts']}")
    status_counts = {item["status"]: item["count"] for item in workbench.get("status_counts", [])}
    check(status_counts.get("acknowledged", 0) >= 1, f"dashboard triage status_counts={status_counts}")
    check(len(data["event_types"]) >= 1, "dashboard event_types is empty")
    check(data["event_type_total"] >= 1, "dashboard event_type_total is 0")
    check(len(data["recent_events"]) >= 1, "dashboard recent_events is empty")
    check(len(data["sankey"].get("nodes", [])) >= 1, "dashboard sankey nodes empty")
    check(len(data["sankey"].get("links", [])) >= 1, "dashboard sankey links empty")
    check(len(data["trend"]) >= 1, "dashboard trend is empty")

    summary = {
        "window": data["window"],
        "workbench": workbench,
        "event_type_total": data["event_type_total"],
        "event_types": data["event_types"],
        "top_sources": data["top_sources"],
        "top_targets": data["top_targets"],
        "trend_points": len(data["trend"]),
        "recent_events": data["recent_events"][:5],
        "sankey": {
            "nodes": len(data["sankey"]["nodes"]),
            "links": len(data["sankey"]["links"]),
            "truncated": data["sankey"].get("truncated"),
            "node_kinds": sorted({node.get("kind") for node in data["sankey"]["nodes"]}),
        },
    }
    write_evidence(state, "api-dashboard.json", summary)
    print(
        f"OK api dashboard: total_alerts={workbench['total_alerts']} "
        f"event_types={len(data['event_types'])} sankey_nodes={len(data['sankey']['nodes'])} "
        f"sankey_links={len(data['sankey']['links'])}"
    )


def cmd_api_assets(args):
    state = load_state(args.work)
    admin, csrf, _ = login(state, "admin", "admin")
    name = state["asset_name"]
    group = state["asset_group"]
    cidr = state["asset_cidr"]
    _h, raw = expect_status(
        admin,
        "POST",
        "/api/v1/assets",
        201,
        "POST asset",
        body={
            "name": name,
            "asset_type": "network",
            "group": group,
            "owner": "uat",
            "criticality": "high",
            "tags": ["uat"],
            "description": "UAT synthetic asset",
        },
        csrf=csrf,
    )
    created = parse_json(raw, "created asset")
    asset_id = created["id"]
    check(created["name"] == name and created["group"] == group and created["criticality"] == "high", f"created asset mismatch: {created}")
    _h, raw = expect_status(
        admin,
        "POST",
        f"/api/v1/assets/{asset_id}/networks",
        201,
        "POST asset network",
        body={"cidr": cidr, "note": "UAT synthetic network"},
        csrf=csrf,
    )
    network = parse_json(raw, "created asset network")
    check(network["cidr"] == cidr, f"asset network cidr={network['cidr']}, expected {cidr}")

    _h, raw = expect_status(admin, "GET", "/api/v1/assets", 200, "GET assets")
    listed = parse_json(raw, "asset list")
    match = [item for item in listed.get("items", []) if item.get("name") == name]
    check(len(match) == 1, f"asset list has {len(match)} entries named {name}")
    check(any(net["cidr"] == cidr for net in match[0].get("networks", [])), "asset list missing network")

    state["asset_id"] = asset_id
    save_state(args.work, state)
    write_evidence(state, "api-assets.json", {"asset": match[0], "network": network})
    print(f"OK api assets: asset {name} id={asset_id} group={group} cidr={cidr} listed")


def cmd_api_rules(args):
    state = load_state(args.work)
    viewer, _csrf, _ = login(state, "viewer", "viewer")
    _h, raw = expect_status(viewer, "GET", "/api/v1/rules", 200, "GET rules status")
    rules = parse_json(raw, "rules status")
    _h, raw = expect_status(viewer, "GET", "/api/v1/rules/sources", 200, "GET rule sources")
    source_list = parse_json(raw, "rule sources")
    expected = {
        "et/open",
        "abuse.ch/sslbl-cert",
        "abuse.ch/threatfox",
        "abuse.ch/urlhaus",
    }
    names = {item["name"] for item in rules.get("sources", [])}
    check(names == expected, f"rules status sources={sorted(names)}, expected {sorted(expected)}")
    names2 = {item["name"] for item in source_list.get("items", [])}
    check(names2 == expected, f"rules/sources items={sorted(names2)}, expected {sorted(expected)}")
    check(rules.get("enabled") is False, f"rules.enabled should be false in the temp config, got {rules.get('enabled')}")
    for item in rules["sources"]:
        check(isinstance(item.get("status"), str) and item["status"], f"source {item['name']} missing status")

    write_evidence(
        state,
        "api-rules.json",
        {
            "enabled": rules.get("enabled"),
            "current_version": rules.get("current_version"),
            "rules": rules.get("rules"),
            "sources": rules.get("sources"),
        },
    )
    print(f"OK api rules: status {rules.get('rules')} rules, four sources present")


def _hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


GENERATED_BASENAMES = {
    "suricata.yaml",
    "rules-include.yaml",
    "retention-policy.json",
    "syslog.json",
    "sentinel.toml",
}


def _check_applied_files(state, apply_body, expected_needs_restart=()):
    files = apply_body.get("files", [])
    check(isinstance(files, list), "apply response files is not a list")
    basenames = {os.path.basename(str(item.get("path", ""))) for item in files}
    check(
        len(files) == 5 and basenames == GENERATED_BASENAMES,
        f"apply generated files mismatch: count={len(files)} names={sorted(basenames)}",
    )
    paths = [str(item.get("path", "")) for item in files]
    check(len(set(paths)) == 5, f"apply generated files contain duplicate paths: {paths}")
    needs_restart = apply_body.get("needs_restart")
    check(
        isinstance(needs_restart, list)
        and needs_restart == list(expected_needs_restart),
        f"apply needs_restart={needs_restart!r}, expected {list(expected_needs_restart)!r}",
    )
    checked = []
    for item in files:
        path = item["path"]
        check(os.path.isfile(path), f"generated file missing: {path}")
        check(_hash_file(path) == item["sha256"], f"generated file hash mismatch: {path}")
        checked.append({"path": path, "sha256": item["sha256"]})
    return checked


def _check_internal_snapshot(state, expected_version):
    db_path = os.path.join(state["work"], "data", "sentinel.db")
    check(os.path.isfile(db_path), f"SQLite database missing: {db_path}")
    db_uri = f"file:{urllib.parse.quote(db_path, safe='/')}?mode=ro"
    conn = sqlite3.connect(db_uri, uri=True, timeout=5)
    try:
        conn.execute("PRAGMA query_only = ON")
        row = conn.execute(
            "SELECT version, files, config_toml FROM config_versions "
            "WHERE status = 'applied' ORDER BY version DESC LIMIT 1"
        ).fetchone()
    finally:
        conn.close()
    check(row is not None, "no applied config_versions row")
    version, files_raw, config_toml = row
    check(
        version == expected_version,
        f"latest applied config_versions.version={version!r}, expected {expected_version}",
    )
    check(
        files_raw is None or isinstance(files_raw, (str, bytes, bytearray)),
        f"config_versions.files is not text: {type(files_raw).__name__}",
    )
    try:
        files = json.loads(files_raw or "[]")
    except Exception as exc:  # noqa: BLE001 - diagnostic path
        raise CheckError(f"config_versions.files is not valid JSON: {exc}") from exc
    check(isinstance(files, list), "config_versions.files is not a list")
    for item in files:
        check(
            isinstance(item, dict),
            f"config_versions.files item is not an object: {type(item).__name__}",
        )
    basenames = {os.path.basename(str(item.get("path", ""))) for item in files}
    check(
        len(files) == 5 and basenames == GENERATED_BASENAMES,
        f"internal snapshot files mismatch: count={len(files)} names={sorted(basenames)}",
    )
    for item in files:
        path = item.get("path")
        check(isinstance(path, str) and path, "config_versions.files item path is not a string")
        check(os.path.isfile(path), f"internal snapshot file missing: {path}")
        check(_hash_file(path) == item.get("sha256"), f"internal snapshot file hash mismatch: {path}")
    check(
        isinstance(config_toml, str) and config_toml.strip(),
        f"config_versions.config_toml is not a non-empty string: {type(config_toml).__name__}",
    )
    try:
        parsed = tomllib.loads(config_toml)
    except tomllib.TOMLDecodeError as exc:
        raise CheckError(f"config_versions.config_toml is not valid TOML: {exc}") from exc
    storage = parsed.get("storage")
    clickhouse = storage.get("clickhouse") if isinstance(storage, dict) else None
    snapshot_password = clickhouse.get("password", "") if isinstance(clickhouse, dict) else ""
    check(snapshot_password in ("", "***"), "internal snapshot stores a plaintext ClickHouse password")
    return {
        "version": version,
        "files": [{"path": item.get("path"), "sha256": item.get("sha256")} for item in files],
        "password_sanitized": True,
    }


def cmd_api_settings(args):
    state = load_state(args.work)
    admin, csrf, _ = login(state, "admin", "admin")
    generated_retention = os.path.join(
        state["work"], "data", "generated", "retention-policy.json"
    )

    def check_settings_view(body, what):
        check(
            body.get("note")
            == "PATCH / PUT /api/v1/settings 保存配置更改，POST /api/v1/settings/apply 使更改生效；标为 needs_restart 的项需重启 serve。",
            f"{what}: unexpected settings note: {body.get('note')!r}",
        )
        for field in ("draft_pending", "diff", "last_applied_at"):
            check(field not in body, f"{what}: removed field {field} still present")
        check(isinstance(body.get("last_apply"), (dict, type(None))), f"{what}: last_apply shape: {body.get('last_apply')!r}")

    def check_apply_view(body, what):
        for field in ("version", "status", "diff", "draft_pending", "source_version"):
            check(field not in body, f"{what}: removed field {field} still present")
        check(body.get("message") == "configuration applied", f"{what}: message={body.get('message')!r}")

    def check_last_apply(body, version, what):
        last = body.get("last_apply")
        check(isinstance(last, dict), f"{what}: last_apply is not an object: {last!r}")
        check(last.get("version") == version, f"{what}: last_apply.version={last.get('version')!r}, expected {version}")
        check(last.get("status") == "applied", f"{what}: last_apply.status={last.get('status')!r}")
        files = last.get("files", [])
        check(
            isinstance(files, list)
            and len(files) == 5
            and {os.path.basename(str(item.get("path", ""))) for item in files} == GENERATED_BASENAMES,
            f"{what}: last_apply files mismatch: {files}",
        )
        check(isinstance(last.get("at"), str) and last["at"], f"{what}: last_apply.at is empty: {last!r}")

    _h, raw = expect_status(admin, "GET", "/api/v1/settings", 200, "GET settings")
    initial = parse_json(raw, "settings")
    check_settings_view(initial, "initial settings")
    check(initial.get("editable") is True, "settings not editable")
    check(initial.get("pcap_enabled") is True, "settings pcap_enabled is not true")
    check(initial.get("pcap_retention_days") == 90, f"settings pcap_retention_days={initial.get('pcap_retention_days')}, expected 90")
    check(
        initial.get("storage_clickhouse_password") in ("***", ""),
        "settings response leaked a plaintext ClickHouse password",
    )
    check(initial.get("last_apply") is None, f"initial settings last_apply={initial.get('last_apply')!r}")

    # Removed version history / rollback routes must not exist.
    expect_status(admin, "GET", "/api/v1/settings/versions", 404, "GET settings versions removed")
    expect_status(
        admin,
        "POST",
        "/api/v1/settings/rollback",
        404,
        "POST settings rollback removed",
        body={"version": 1},
        csrf=csrf,
    )

    # apply #1: 45
    _h, raw = expect_status(
        admin,
        "PATCH",
        "/api/v1/settings",
        200,
        "PATCH settings (45)",
        body={"pcap_retention_days": 45},
        csrf=csrf,
    )
    patched1 = parse_json(raw, "PATCH settings (45)")
    check_settings_view(patched1, "PATCH settings (45)")
    check(patched1["pcap_retention_days"] == 45, "PATCH did not report 45")
    check(patched1.get("last_apply") is None, "PATCH before first apply changed last_apply")
    check(patched1.get("applied_version") is None, "PATCH before first apply set applied_version")

    _h, raw = expect_status(admin, "POST", "/api/v1/settings/apply", 200, "apply settings v1", csrf=csrf)
    applied1 = parse_json(raw, "apply v1")
    check_apply_view(applied1, "apply v1")
    check(applied1["drift"] is False, "apply v1 left drift")
    check("pcap.retention_days" in applied1.get("applied_runtime", []), f"apply v1 did not hot-apply pcap.retention_days: {applied1.get('applied_runtime')}")
    files1 = _check_applied_files(state, applied1, expected_needs_restart=())
    with open(generated_retention, encoding="utf-8") as handle:
        retention1 = handle.read()
    check('"retention_days": 45' in retention1, f"retention-policy.json did not update to 45: {retention1}")

    _h, raw = expect_status(admin, "GET", "/api/v1/settings", 200, "GET settings after v1")
    after1 = parse_json(raw, "settings after v1")
    check_settings_view(after1, "settings after v1")
    check(after1["applied_version"] == 1 and after1["pcap_retention_days"] == 45 and after1["drift"] is False, "settings after v1 mismatch")
    check_last_apply(after1, 1, "settings after v1")

    # apply #2: 60
    _h, raw = expect_status(
        admin,
        "PATCH",
        "/api/v1/settings",
        200,
        "PATCH settings (60)",
        body={"pcap_retention_days": 60},
        csrf=csrf,
    )
    patched2 = parse_json(raw, "PATCH settings (60)")
    check_settings_view(patched2, "PATCH settings (60)")
    check(patched2.get("applied_version") == 1, f"PATCH after v1 applied_version={patched2.get('applied_version')!r}")
    _h, raw = expect_status(admin, "POST", "/api/v1/settings/apply", 200, "apply settings v2", csrf=csrf)
    applied2 = parse_json(raw, "apply v2")
    check_apply_view(applied2, "apply v2")
    _check_applied_files(state, applied2, expected_needs_restart=())
    _h, raw = expect_status(admin, "GET", "/api/v1/settings", 200, "GET settings after v2")
    after2 = parse_json(raw, "settings after v2")
    check_settings_view(after2, "settings after v2")
    check(after2["applied_version"] == 2 and after2["pcap_retention_days"] == 60, "settings after v2 mismatch")
    check_last_apply(after2, 2, "settings after v2")
    with open(generated_retention, encoding="utf-8") as handle:
        retention2 = handle.read()
    check('"retention_days": 60' in retention2, f"retention-policy.json did not update to 60: {retention2}")

    _h, raw = expect_status(admin, "GET", "/api/v1/settings/export", 200, "GET settings export")
    export = parse_json(raw, "settings export")
    check("version" not in export, f"export response still exposes version: {export}")
    check(export.get("format") == "sentinel-settings/v1", f"export format mismatch: {export.get('format')!r}")
    export_toml = export.get("config_toml")
    check(isinstance(export_toml, str) and export_toml.strip(), "export config_toml is empty")
    exported = tomllib.loads(export_toml)
    export_password = exported.get("storage", {}).get("clickhouse", {}).get("password", "")
    check(export_password in ("", "***"), "export contains a plaintext ClickHouse password")
    check(
        exported.get("pcap", {}).get("retention_days") == 60,
        f"export config_toml does not reflect applied retention 60: {exported.get('pcap', {}).get('retention_days')!r}",
    )
    secret_keys = export.get("secrets_configured")
    check(isinstance(secret_keys, list), "export secrets_configured is not a list")
    if initial.get("storage_clickhouse_password_configured") is True:
        check("storage.clickhouse.password" in secret_keys, f"export secrets_configured missing storage.clickhouse.password: {secret_keys}")

    # import #3: edit the exported TOML back to retention 45, keeping secrets as *** masks.
    import_toml, replaced = re.subn(
        r"(?m)^(\s*retention_days\s*=\s*)60\s*$", r"\g<1>45", export_toml, count=1
    )
    check(replaced == 1, "exported config_toml did not contain retention_days = 60")
    check(
        tomllib.loads(import_toml).get("pcap", {}).get("retention_days") == 45,
        "import TOML edit did not set retention_days = 45",
    )
    import_secrets = {key: "***" for key in secret_keys if isinstance(key, str)}
    _h, raw = expect_status(
        admin,
        "POST",
        "/api/v1/settings/import",
        200,
        "import settings (45)",
        body={"config_toml": import_toml, "secrets": import_secrets},
        csrf=csrf,
    )
    imported = parse_json(raw, "import settings")
    check_apply_view(imported, "import settings")
    check(imported.get("drift") is False, "import settings left drift")
    files3 = _check_applied_files(state, imported, expected_needs_restart=())
    with open(generated_retention, encoding="utf-8") as handle:
        retention3 = handle.read()
    check('"retention_days": 45' in retention3, f"retention-policy.json did not update to 45 after import: {retention3}")

    _h, raw = expect_status(admin, "GET", "/api/v1/settings", 200, "GET settings after import")
    after3 = parse_json(raw, "settings after import")
    check_settings_view(after3, "settings after import")
    check(
        after3["applied_version"] == 3
        and after3["pcap_retention_days"] == 45
        and after3["drift"] is False,
        "settings after import mismatch",
    )
    check_last_apply(after3, 3, "settings after import")
    snapshot = _check_internal_snapshot(state, 3)

    state["settings_version"] = 3
    save_state(args.work, state)
    write_evidence(
        state,
        "api-settings.json",
        {
            "initial": {
                "applied_version": initial.get("applied_version"),
                "pcap_retention_days": initial.get("pcap_retention_days"),
                "pcap_max_bytes": initial.get("pcap_max_bytes"),
                "last_apply": initial.get("last_apply"),
            },
            "apply_v1": {
                "message": applied1.get("message"),
                "applied_runtime": applied1.get("applied_runtime"),
                "needs_restart": applied1.get("needs_restart"),
                "files": files1,
                "needs_restart_asserted_empty": True,
            },
            "settings_after_v1": {
                "applied_version": after1.get("applied_version"),
                "last_apply": after1.get("last_apply"),
                "drift": after1.get("drift"),
            },
            "apply_v2": {
                "message": applied2.get("message"),
                "applied_runtime": applied2.get("applied_runtime"),
                "needs_restart": applied2.get("needs_restart"),
            },
            "settings_after_v2": {
                "applied_version": after2.get("applied_version"),
                "last_apply": after2.get("last_apply"),
                "drift": after2.get("drift"),
            },
            "export": {
                "version_field_present": "version" in export,
                "secret_keys": secret_keys,
                "config_toml_len": len(export_toml),
                "password_sanitized": True,
            },
            "import": {
                "message": imported.get("message"),
                "applied_runtime": imported.get("applied_runtime"),
                "needs_restart": imported.get("needs_restart"),
                "files": files3,
                "needs_restart_asserted_empty": True,
                "retention_days": 45,
            },
            "settings_after_import": {
                "applied_version": after3.get("applied_version"),
                "last_apply": after3.get("last_apply"),
                "drift": after3.get("drift"),
            },
            "internal_snapshot": snapshot,
            "removed_routes": {"versions": 404, "rollback": 404},
        },
    )
    print("OK api settings: apply v1=45, apply v2=60, export+import v3=45 (save/apply contract; version/rollback endpoints removed)")


def cmd_api_settings_cleanup(args):
    state = load_state(args.work)
    admin, csrf, _ = login(state, "admin", "admin")
    _h, raw = expect_status(
        admin,
        "PATCH",
        "/api/v1/settings",
        200,
        "PATCH settings (tiny pcap budget)",
        body={"pcap_max_bytes": 1, "pcap_per_flow_max_bytes": 1},
        csrf=csrf,
    )
    patched = parse_json(raw, "PATCH tiny budget")
    check(patched.get("pcap_max_bytes") == 1 and patched.get("pcap_per_flow_max_bytes") == 1, "PATCH did not accept the tiny pcap budget")
    check("draft_pending" not in patched and "diff" not in patched, "PATCH tiny budget still exposes draft/diff fields")
    _h, raw = expect_status(admin, "POST", "/api/v1/settings/apply", 200, "apply settings cleanup", csrf=csrf)
    applied = parse_json(raw, "apply cleanup")
    for field in ("version", "status", "diff", "draft_pending", "source_version"):
        check(field not in applied, f"apply cleanup: removed field {field} still present")
    check(applied.get("message") == "configuration applied", f"apply cleanup message={applied.get('message')!r}")
    _check_applied_files(state, applied, expected_needs_restart=())
    expected_version = int(state.get("settings_version", 0)) + 1
    _h, raw = expect_status(admin, "GET", "/api/v1/settings", 200, "GET settings after cleanup apply")
    after = parse_json(raw, "settings after cleanup apply")
    check(after["applied_version"] == expected_version and after["pcap_max_bytes"] == 1, "settings after cleanup apply mismatch")
    last = after.get("last_apply")
    check(isinstance(last, dict) and last.get("version") == expected_version and last.get("status") == "applied", f"cleanup last_apply mismatch: {last!r}")
    state["settings_version"] = expected_version
    save_state(args.work, state)
    write_evidence(
        state,
        "api-settings-cleanup.json",
        {
            "applied_version": expected_version,
            "last_apply_version": last.get("version"),
            "pcap_max_bytes": after["pcap_max_bytes"],
            "pcap_per_flow_max_bytes": after["pcap_per_flow_max_bytes"],
            "applied_runtime": applied.get("applied_runtime"),
            "needs_restart": applied.get("needs_restart"),
        },
    )
    print(f"OK api settings-cleanup: sequence {expected_version} applied with pcap budget 1 byte (retention check)")


def cmd_api_sensor(args):
    state = load_state(args.work)
    admin, _csrf, _ = login(state, "admin", "admin")
    _h, raw = expect_status(admin, "GET", "/api/v1/sensor", 200, "GET sensor")
    sensor = parse_json(raw, "sensor")
    check(sensor.get("id") == state["sensor_id"], f"sensor id={sensor.get('id')}")
    check(sensor.get("version") == state["version"], f"sensor version={sensor.get('version')}")
    pcap = sensor.get("pcap")
    check(isinstance(pcap, dict), "sensor pcap metrics are null")
    check(pcap.get("written_files", 0) >= 1, f"sensor pcap written_files={pcap.get('written_files')}")
    check(pcap.get("rows_written", 0) >= 1, f"sensor pcap rows_written={pcap.get('rows_written')}")
    check(pcap.get("packets", 0) >= 2, f"sensor pcap packets={pcap.get('packets')}")
    check(pcap.get("extraction_failures") == 0, f"sensor pcap extraction_failures={pcap.get('extraction_failures')}")
    check(pcap.get("queue_full_drops") == 0, f"sensor pcap queue_full_drops={pcap.get('queue_full_drops')}")
    write_evidence(
        state,
        "api-sensor.json",
        {
            "id": sensor.get("id"),
            "version": sensor.get("version"),
            "clickhouse_database": sensor.get("clickhouse_database"),
            "pcap": pcap,
            "ingest": sensor.get("ingest"),
            "spool": sensor.get("spool"),
            "alerts": sensor.get("alerts"),
        },
    )
    print(
        f"OK api sensor: id={sensor['id']} version={sensor['version']} "
        f"pcap written={pcap['written_files']} rows={pcap['rows_written']} packets={pcap['packets']}"
    )


def cmd_api_pcap_download(args):
    state = load_state(args.work)
    flow_id = state["pcap_flow_id"]
    viewer, _csrf, _ = login(state, "viewer", "viewer")

    def fetch_list():
        status, _headers, body = viewer.request(
            "GET", f"/api/v1/pcap?flow_id={flow_id}"
        )
        check(status == 200, f"GET /pcap?flow_id: expected 200, got {status}")
        data = parse_json(body, "pcap list")
        items = data.get("items", [])
        return items[0] if items else None

    item = poll(fetch_list, TIMEOUT_DEFAULT, 0.5, f"pcap row for flow {flow_id}")
    check(item["flow_id"] == str(flow_id), f"pcap flow_id={item['flow_id']}")
    check(item["sensor_id"] == state["sensor_id"], f"pcap sensor_id={item['sensor_id']}")
    check(item["signature_id"] == 2010935, f"pcap signature_id={item['signature_id']}")
    check(item["packets"] >= 2, f"pcap packets={item['packets']}, expected >= 2")
    check(item["truncated"] is False, "pcap capture is truncated")
    check(item["size"] > 0, "pcap size is 0")
    check(len(item["sha256"]) == 64, f"pcap sha256 is not 64 hex chars: {item['sha256']!r}")

    headers, blob = expect_status(
        viewer, "GET", f"/api/v1/pcap/{flow_id}", 200, "download pcap"
    )
    check(headers.get("content-type", "").startswith("application/zstd"), f"pcap content-type={headers.get('content-type')!r}")
    disposition = headers.get("content-disposition", "")
    check(f"{flow_id}.pcap.zst" in disposition, f"pcap content-disposition={disposition!r}")
    check(len(blob) == item["size"], f"downloaded bytes={len(blob)} but list size={item['size']}")
    digest = hashlib.sha256(blob).hexdigest()
    check(digest == item["sha256"], "downloaded pcap sha256 differs from list sha256")
    check(blob[:4] == b"\x28\xb5\x2f\xfd", "downloaded capture is not zstd")
    evidence_file = os.path.join(state["evidence"], f"pcap-{flow_id}.pcap.zst")
    with open(evidence_file, "wb") as handle:
        handle.write(blob)

    full_path = os.path.join(state["work"], "pcap", "flows", item["path"])
    check(os.path.isfile(full_path), f"extracted capture file missing on disk: {full_path}")
    mode = stat.S_IMODE(os.stat(full_path).st_mode)
    check(mode == 0o600, f"capture file mode is {mode:o}, expected 600")
    date_dir = os.path.dirname(full_path)
    dir_mode = stat.S_IMODE(os.stat(date_dir).st_mode)
    check(dir_mode == 0o700, f"capture date directory mode is {dir_mode:o}, expected 700")
    flows_dir_mode = stat.S_IMODE(
        os.stat(os.path.join(state["work"], "pcap", "flows")).st_mode
    )
    check(flows_dir_mode == 0o700, f"flows_dir mode is {flows_dir_mode:o}, expected 700")

    admin, _admin_csrf, _ = login(state, "admin", "admin")
    _h, raw = expect_status(
        admin,
        "GET",
        "/api/v1/audit?action=pcap.download&limit=20",
        200,
        "GET audit pcap.download",
    )
    audit = parse_json(raw, "audit")
    hits = [
        entry
        for entry in audit.get("items", [])
        if entry.get("object_type") == "pcap"
        and entry.get("object_id") == str(flow_id)
        and entry.get("result") == "success"
    ]
    check(len(hits) >= 1, f"no pcap.download audit row for flow {flow_id}: {audit.get('items')}")

    state["pcap_file_path"] = full_path
    state["pcap_sha256"] = item["sha256"]
    save_state(args.work, state)
    write_evidence(
        state,
        "api-pcap.json",
        {
            "item": item,
            "download": {
                "content_type": headers.get("content-type"),
                "content_disposition": disposition,
                "bytes": len(blob),
                "sha256": digest,
                "zstd_magic": True,
                "evidence_file": os.path.basename(evidence_file),
            },
            "on_disk": {
                "path": full_path,
                "mode": f"{mode:o}",
                "date_dir_mode": f"{dir_mode:o}",
                "flows_dir_mode": f"{flows_dir_mode:o}",
            },
            "audit": hits[:3],
        },
    )
    print(
        f"OK api pcap: extracted flow={flow_id} packets={item['packets']} bytes={item['size']} "
        f"downloaded+hash+mode0600+audit"
    )


def cmd_api_triage_persist(args):
    state = load_state(args.work)
    alert_id = state["alert_id"]
    analyst, _csrf, _ = login(state, "analyst", "analyst")
    _h, raw = expect_status(analyst, "GET", f"/api/v1/alerts/{alert_id}/state", 200, "GET state after restart")
    current = parse_json(raw, "state after restart")
    check(current.get("status") == "acknowledged", f"triage status after restart: {current}")
    check(current.get("note") == state.get("triage_note"), f"triage note after restart: {current}")
    check(current.get("found") is True and bool(current.get("assignee_id")), f"triage row missing after restart: {current}")
    write_evidence(state, "api-triage-persist.json", {"alert_id": alert_id, "state": current})
    print(f"OK api triage-persist: alert {alert_id} still acknowledged after serve restart")


def cmd_api_alert_asset(args):
    state = load_state(args.work)
    flow_id = state["second_alert_flow_id"]
    viewer, _csrf, _ = login(state, "viewer", "viewer")
    item = find_alert(viewer, state, flow_id, timeout=args.timeout)
    check(item.get("dst_asset") == state["asset_name"], f"alert dst_asset={item.get('dst_asset')!r}, expected {state['asset_name']!r}")
    check(item.get("asset_group") == state["asset_group"], f"alert asset_group={item.get('asset_group')!r}, expected {state['asset_group']!r}")
    check(str(item.get("criticality", "")).lower() == "high", f"alert criticality={item.get('criticality')!r}, expected high")
    check(item.get("signature_id") == 2010935, f"second alert signature_id={item.get('signature_id')}")
    state["alert2_id"] = item["alert_id"]
    save_state(args.work, state)
    write_evidence(
        state,
        "api-alert-asset.json",
        {
            "alert_id": item["alert_id"],
            "flow_id": item["flow_id"],
            "src_ip": item["src_ip"],
            "dest_ip": item["dest_ip"],
            "dst_asset": item["dst_asset"],
            "asset_group": item["asset_group"],
            "criticality": item["criticality"],
            "src_asset": item.get("src_asset"),
        },
    )
    print(
        f"OK api alert-asset: alert {item['alert_id']} enriched dst_asset={item['dst_asset']} "
        f"group={item['asset_group']} criticality={item['criticality']}"
    )


def cmd_api_pcap_cleanup(args):
    state = load_state(args.work)
    flow_id = state["pcap_flow_id"]
    viewer, _csrf, _ = login(state, "viewer", "viewer")
    admin, _ac, _ = login(state, "admin", "admin")
    saved_path = state.get("pcap_file_path", "")

    def gone():
        status, _headers, body = viewer.request(
            "GET", f"/api/v1/pcap?flow_id={flow_id}"
        )
        check(status == 200, f"GET /pcap after cleanup: expected 200, got {status}")
        items = parse_json(body, "pcap list after cleanup").get("items", [])
        if items:
            return None
        status2, _h2, _b2 = viewer.request("GET", f"/api/v1/pcap/{flow_id}")
        if status2 != 404:
            return None
        if saved_path and os.path.exists(saved_path):
            return None
        return {"list_items": len(items), "download_status": status2, "file_exists": False}

    result = poll(gone, args.timeout, 0.5, "retention to delete the capture file and row")
    leftovers = []
    flows_dir = os.path.join(state["work"], "pcap", "flows")
    if os.path.isdir(flows_dir):
        for dirpath, _dirnames, filenames in os.walk(flows_dir):
            for name in filenames:
                if name.endswith(".pcap.zst"):
                    leftovers.append(os.path.join(dirpath, name))
    check(not leftovers, f"capture files remain after retention: {leftovers}")

    _h, raw = expect_status(admin, "GET", "/api/v1/sensor", 200, "GET sensor after cleanup")
    sensor = parse_json(raw, "sensor after cleanup")
    pcap = sensor.get("pcap") or {}
    check(pcap.get("retention_deleted_files", 0) >= 1, f"sensor retention_deleted_files={pcap.get('retention_deleted_files')}")
    check(pcap.get("retention_failures") == 0, f"sensor retention_failures={pcap.get('retention_failures')}")
    write_evidence(
        state,
        "api-pcap-cleanup.json",
        {
            "flow_id": flow_id,
            "result": result,
            "leftover_files": leftovers,
            "pcap_metrics": pcap,
        },
    )
    print(
        f"OK api pcap-cleanup: flow {flow_id} file/row deleted by retention "
        f"(retention_deleted_files={pcap.get('retention_deleted_files')})"
    )


def cmd_api_syslog_verify(args):
    state = load_state(args.work)
    admin, csrf, _ = login(state, "admin", "admin")
    _h, raw = expect_status(admin, "GET", "/api/v1/sensor", 200, "GET sensor before syslog test")
    sensor_before = parse_json(raw, "sensor before syslog test")
    ingest_before = sensor_before.get("ingest") or {}
    sent_before = int(ingest_before.get("syslog_sent", 0))
    failures_before = int(ingest_before.get("syslog_send_failures", 0))
    _h, raw = expect_status(
        admin,
        "POST",
        "/api/v1/settings/syslog/test",
        200,
        "POST syslog test",
        csrf=csrf,
    )
    test_response = parse_json(raw, "syslog test")
    check(test_response.get("sent") is True, f"syslog test response: {test_response}")
    check(test_response.get("host") == "127.0.0.1", f"syslog test host={test_response.get('host')}")
    check(test_response.get("port") == state["syslog_port"], f"syslog test port={test_response.get('port')}")
    check(test_response.get("protocol") == "tcp", f"syslog test protocol={test_response.get('protocol')}")

    received_path = os.path.join(state["work"], "syslog-received.log")
    alert_id = state["alert_id"]

    def find_frames():
        if not os.path.exists(received_path):
            return None
        frames = []
        with open(received_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                start = line.find("{")
                if start < 0:
                    continue
                try:
                    payload = json.loads(line[start:])
                except json.JSONDecodeError:
                    continue
                frames.append((line, payload))
        test = [item for item in frames if item[1].get("kind") == "test"]
        alert = [
            item
            for item in frames
            if item[1].get("kind") == "alert"
            and str(item[1].get("alert_id")) == str(alert_id)
        ]
        if test and alert:
            return {"test": test[0], "alert": alert[0], "total": len(frames)}
        return None

    found = poll(find_frames, args.timeout, 0.5, "syslog test and alert frames at the local receiver")
    test_line, test_json = found["test"]
    alert_line, alert_json = found["alert"]
    check(test_line.startswith("<134>1 "), f"test frame PRI is not <134>1: {test_line[:40]}")
    check(" sentinel - test - " in test_line, "test frame lacks APP-NAME/MSGID delimiter")
    check(alert_line.startswith("<130>1 "), f"alert frame PRI is not <130>1 (severity 1 mapping): {alert_line[:40]}")
    check(" sentinel - alert - " in alert_line, "alert frame lacks APP-NAME/MSGID delimiter")
    for key in ("alert_id", "severity", "suricata_severity", "signature", "src_ip", "dest_ip", "proto", "event_type", "detail_url"):
        check(key in alert_json, f"alert syslog JSON missing {key}")
    check(alert_json.get("event_type") is not None and alert_json.get("event_type") != "", "alert syslog event_type is empty")

    def syslog_sent_grew():
        status, _headers, body = admin.request("GET", "/api/v1/sensor")
        check(status == 200, f"GET /sensor during syslog check: expected 200, got {status}")
        sensor = parse_json(body, "sensor after syslog test")
        ingest = sensor.get("ingest") or {}
        sent_after = int(ingest.get("syslog_sent", 0))
        failures_after = int(ingest.get("syslog_send_failures", 0))
        if sent_after >= sent_before + 1:
            return {
                "before_sent": sent_before,
                "after_sent": sent_after,
                "delta_sent": sent_after - sent_before,
                "before_send_failures": failures_before,
                "after_send_failures": failures_after,
            }
        return None

    growth = poll(syslog_sent_grew, args.timeout, 0.5, "syslog_sent to grow after the test message")
    check(
        growth["after_send_failures"] == failures_before,
        f"syslog_send_failures increased during syslog test: {growth}",
    )

    raw_copy = os.path.join(state["evidence"], "syslog-received.log")
    with open(received_path, encoding="utf-8") as src, open(raw_copy, "w", encoding="utf-8") as dst:
        dst.write(src.read())
    write_evidence(
        state,
        "api-syslog.json",
        {
            "test_response": test_response,
            "frames_total": found["total"],
            "test_frame": test_line,
            "alert_frame": alert_line,
            "alert_payload": alert_json,
            "raw_copy": os.path.basename(raw_copy),
            "syslog_sent": growth,
        },
    )
    print(
        f"OK api syslog: test <134>1 and alert <130>1 frames received for alert {alert_id}; "
        f"syslog_sent {growth['before_sent']}->{growth['after_sent']}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ring-pcap")
    p.add_argument("--out", required=True)
    p.add_argument("--src", default="192.0.2.10")
    p.add_argument("--dst", default="198.51.100.20")
    p.add_argument("--sport", type=int, default=54321)
    p.add_argument("--dport", type=int, default=80)
    p.set_defaults(func=cmd_ring_pcap)

    p = sub.add_parser("syslog-collect")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--ready-file", required=True)
    p.set_defaults(func=cmd_syslog_collect)

    api = sub.add_parser("api")
    api_sub = api.add_subparsers(dest="api_command", required=True)

    def add_api(name, func, timeout=None):
        cmd = api_sub.add_parser(name)
        cmd.add_argument("--work", required=True)
        if timeout is not None:
            cmd.add_argument("--timeout", type=float, default=timeout)
        cmd.set_defaults(func=func)

    add_api("auth", cmd_api_auth)
    add_api("alerts", cmd_api_alerts)
    add_api("triage", cmd_api_triage)
    add_api("dashboard", cmd_api_dashboard)
    add_api("assets", cmd_api_assets)
    add_api("rules", cmd_api_rules)
    add_api("settings", cmd_api_settings)
    add_api("settings-cleanup", cmd_api_settings_cleanup)
    add_api("sensor", cmd_api_sensor)
    add_api("pcap-download", cmd_api_pcap_download)
    add_api("triage-persist", cmd_api_triage_persist)
    add_api("alert-asset", cmd_api_alert_asset, timeout=TIMEOUT_DEFAULT)
    add_api("pcap-cleanup", cmd_api_pcap_cleanup, timeout=20)
    add_api("syslog-verify", cmd_api_syslog_verify, timeout=15)

    args = parser.parse_args()
    try:
        args.func(args)
    except CheckError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
