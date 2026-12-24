#!/usr/bin/env python3
"""Fixture builder for scripts/test-packaging.sh (negative package tests)."""

import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_archive(path):
    entries = []
    with tarfile.open(path, "r:gz") as tf:
        for member in tf.getmembers():
            data = None
            if member.isreg():
                fh = tf.extractfile(member)
                data = fh.read() if fh is not None else b""
            entries.append([member, data])
    return entries


def write_archive(entries, path):
    with tarfile.open(path, "w:gz") as tf:
        for member, data in entries:
            if data is not None:
                member.size = len(data)
                tf.addfile(member, io.BytesIO(data))
            else:
                tf.addfile(member)


def top_name(entries):
    for member, _ in entries:
        name = member.name.rstrip("/")
        if name and "/" not in name:
            return name
    raise SystemExit("no top-level directory entry")


def find_entry(entries, rel):
    for item in entries:
        member = item[0]
        name = member.name.rstrip("/")
        if name.endswith("/" + rel) or name == rel:
            if member.isreg():
                return item
    raise SystemExit(f"entry not found: {rel}")


def refresh_sums(entries, top):
    rows = []
    for member, data in entries:
        if not member.isreg():
            continue
        name = member.name.rstrip("/")
        if not name.startswith(top + "/"):
            continue
        rel = name[len(top) + 1 :]
        if rel == "SHA256SUMS":
            continue
        rows.append((rel, sha256(data)))
    rows.sort(key=lambda row: row[0])
    sums = "".join(f"{digest}  {rel}\n" for rel, digest in rows).encode()
    for item in entries:
        member = item[0]
        if member.isreg() and member.name.rstrip("/").endswith("/SHA256SUMS"):
            item[1] = sums
            return
    raise SystemExit("SHA256SUMS not found")


def set_entry_data(entries, rel, new_data):
    item = find_entry(entries, rel)
    item[1] = new_data


def write_sidecar(tarball):
    with open(tarball, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    base = os.path.basename(tarball)
    with open(tarball + ".sha256", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{digest}  {base}\n")


def cmd_repack(src, dst, mode):
    entries = read_archive(src)
    top = top_name(entries)
    if mode == "tamper-file":
        item = find_entry(entries, "etc/sentinel/sentinel.toml")
        item[1] = item[1] + b"\n# tampered\n"
    elif mode == "add-symlink":
        info = tarfile.TarInfo(f"{top}/evil-link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        info.mode = 0o777
        info.uid = info.gid = 0
        entries.append([info, None])
    elif mode == "add-hardlink":
        info = tarfile.TarInfo(f"{top}/evil-hard")
        info.type = tarfile.LNKTYPE
        info.linkname = f"{top}/bin/sentinel"
        info.mode = 0o755
        info.uid = info.gid = 0
        entries.append([info, None])
    elif mode == "add-dotdot":
        info = tarfile.TarInfo(f"{top}/../evil")
        info.type = tarfile.REGTYPE
        info.mode = 0o644
        info.uid = info.gid = 0
        entries.append([info, b"evil"])
    elif mode == "add-absolute":
        info = tarfile.TarInfo("/evil")
        info.type = tarfile.REGTYPE
        info.mode = 0o644
        info.uid = info.gid = 0
        entries.append([info, b"evil"])
    elif mode == "add-duplicate":
        item = find_entry(entries, "etc/sentinel/sentinel.toml")
        dup = tarfile.TarInfo(item[0].name)
        dup.type = tarfile.REGTYPE
        dup.mode = item[0].mode
        dup.uid = dup.gid = 0
        entries.append([dup, item[1]])
    elif mode == "setuid-mode":
        item = find_entry(entries, "bin/sentinel")
        item[0].mode = 0o4755
    elif mode == "group-write":
        item = find_entry(entries, "etc/sentinel/sentinel.toml")
        item[0].mode = 0o666
    elif mode == "add-control":
        info = tarfile.TarInfo(f"{top}/evil\x01name")
        info.type = tarfile.REGTYPE
        info.mode = 0o644
        info.uid = info.gid = 0
        entries.append([info, b"evil"])
    elif mode == "add-sparse":
        info = tarfile.TarInfo(f"{top}/sparse")
        info.type = tarfile.GNUTYPE_SPARSE
        info.mode = 0o644
        info.size = 0
        info.uid = info.gid = 0
        entries.append([info, None])
    elif mode == "dir-mode":
        target = None
        for item in entries:
            name = item[0].name.rstrip("/")
            if item[0].isdir() and name.endswith("/share/sentinel"):
                target = item
                break
        if target is None:
            raise SystemExit("dir-mode: share/sentinel directory entry not found")
        target[0].mode = 0o700
    elif mode == "sums-escape":
        item = find_entry(entries, "SHA256SUMS")
        lines = item[1].decode().splitlines()
        digest = lines[0].split("  ", 1)[0]
        lines[0] = f"{digest}  ../escape"
        item[1] = ("\n".join(lines) + "\n").encode()
    elif mode == "sums-control":
        item = find_entry(entries, "SHA256SUMS")
        lines = item[1].decode().splitlines()
        digest = lines[0].split("  ", 1)[0]
        lines[0] = f"{digest}  etc/\x01bad"
        item[1] = ("\n".join(lines) + "\n").encode()
    elif mode == "manifest-escape":
        m_item = find_entry(entries, "manifest.json")
        manifest = json.loads(m_item[1].decode())
        manifest["files"][0]["path"] = "../escape"
        m_item[1] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        refresh_sums(entries, top)
    elif mode == "manifest-license-escape":
        m_item = find_entry(entries, "manifest.json")
        manifest = json.loads(m_item[1].decode())
        manifest["licenses"]["sbom"] = "../outside.json"
        m_item[1] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        refresh_sums(entries, top)
    elif mode == "token-bad":
        m_item = find_entry(entries, "manifest.json")
        manifest = json.loads(m_item[1].decode())
        manifest["web"]["asset_token"] = "../evil.js"
        m_item[1] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        refresh_sums(entries, top)
    elif mode == "leak-doc":
        rel = "share/doc/sentinel/INSTALL.md"
        item = find_entry(entries, rel)
        item[1] = item[1] + b"\nsee /home/alice/secret/file\n"
        m_item = find_entry(entries, "manifest.json")
        manifest = json.loads(m_item[1].decode())
        for entry in manifest["files"]:
            if entry["path"] == rel:
                entry["size"] = len(item[1])
                entry["sha256"] = sha256(item[1])
        m_item[1] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        refresh_sums(entries, top)
    else:
        raise SystemExit(f"unknown repack mode: {mode}")
    write_archive(entries, dst)
    write_sidecar(dst)


def cmd_fake_package(dst_tar):
    top = "sentinel-0.1.0-linux-x86_64"
    tmp = dst_tar + ".work"
    if os.path.exists(tmp):
        shutil.rmtree(tmp)
    root = os.path.join(tmp, top)
    os.makedirs(root)

    files = {
        "bin/sentinel": (
            b"#!/bin/sh\n"
            b"# embedded token _app/immutable/entry/start.fake.js\n"
            b"if [ \"${1:-}\" = \"--version\" ]; then\n"
            b"  echo \"sentinel 0.1.0-rc\"\n"
            b"  exit 0\n"
            b"fi\n"
            b"case \"$*\" in\n"
            b"  *\"config check\"*) echo \"configuration dummy is valid\"; exit 0 ;;\n"
            b"esac\n"
            b"exit 0\n",
            0o755,
        ),
        "etc/sentinel/sentinel.toml": (b"# fake config\n", 0o640),
        "lib/systemd/system/sentinel.service": (
            b"[Unit]\nDescription=fake\n[Service]\n"
            b"ExecStart=/usr/bin/sentinel serve --config /etc/sentinel/sentinel.toml\n"
            b"[Install]\nWantedBy=multi-user.target\n",
            0o644,
        ),
        "lib/systemd/system/sentinel-control.socket": (
            b"[Socket]\nListenStream=/run/sentinel-control/control.sock\n"
            b"Accept=yes\nMaxConnections=8\nMaxConnectionsPerSource=2\n"
            b"TriggerLimitIntervalSec=10\nTriggerLimitBurst=20\n"
            b"SocketUser=sentinel\nSocketGroup=sentinel-capture\n"
            b"SocketMode=0600\nDirectoryMode=0755\nRemoveOnStop=yes\n"
            b"[Install]\nWantedBy=sockets.target\n",
            0o644,
        ),
        "lib/systemd/system/sentinel-control@.service": (
            b"[Service]\nType=oneshot\n"
            b"ExecStart=/usr/lib/sentinel/scripts/service-control-helper.py\n"
            b"ReadWritePaths=-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d "
            b"-/etc/chrony/sources.d\n",
            0o644,
        ),
        "lib/systemd/system/suricata.service.d/sentinel.conf": (b"[Service]\nNice=10\n", 0o644),
        "lib/systemd/system/clickhouse-server.service.d/sentinel.conf": (
            b"[Service]\nNice=10\n",
            0o644,
        ),
        "share/sentinel/rules/README.md": (b"# rules\n", 0o644),
        "share/sentinel/rules/LICENSES.md": (b"# licenses\n", 0o644),
        "share/sentinel/rules/overrides/disable.conf": (b"# disable\n", 0o644),
        "share/sentinel/rules/overrides/enable.conf": (b"# enable\n", 0o644),
        "share/sentinel/rules/overrides/modify.conf": (b"# modify\n", 0o644),
        "share/sentinel/suricata/README.md": (b"# suricata\n", 0o644),
        "share/sentinel/suricata/suricata-af-packet.yaml.tmpl": (b"# af-packet\n", 0o644),
        "share/sentinel/suricata/suricata-af-xdp.yaml.tmpl": (b"# af-xdp\n", 0o644),
        "share/sentinel/suricata/rules/sentinel.rules": (b"# rules\n", 0o644),
        "share/sentinel/clickhouse/backfill-et-classification.sql": (b"-- backfill\n", 0o644),
        "share/sentinel/scripts/backup.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/restore.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/upgrade.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/rollback.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/install.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/uninstall.sh": (b"#!/bin/sh\n", 0o755),
        "share/sentinel/scripts/service-control-helper.py": (b"#!/usr/bin/env python3\n", 0o755),
        "share/sentinel/scripts/lib/archive.sh": (b"# lib\n", 0o644),
        "share/sentinel/scripts/lib/archive_check.py": (b"# lib\n", 0o644),
        "share/sentinel/scripts/lib/paths.sh": (b"# lib\n", 0o644),
        "share/doc/sentinel/LICENSE": (b"license\n", 0o644),
        "share/doc/sentinel/THIRD_PARTY.md": (b"third party\n", 0o644),
        "share/doc/sentinel/SUPPLY_CHAIN.md": (b"supply chain\n", 0o644),
        "share/doc/sentinel/INSTALL.md": (b"install\n", 0o644),
        "share/doc/sentinel/PACKAGING.md": (b"packaging\n", 0o644),
        "share/doc/sentinel/UPGRADE.md": (b"upgrade\n", 0o644),
        "share/doc/sentinel/ADMIN.md": (b"admin\n", 0o644),
        "share/doc/sentinel/USER.md": (b"user\n", 0o644),
        "share/doc/sentinel/RUNBOOK.md": (b"runbook\n", 0o644),
        "share/doc/sentinel/KNOWN_ISSUES.md": (b"known issues\n", 0o644),
        "share/doc/sentinel/CHANGELOG.md": (b"changelog\n", 0o644),
        "share/doc/sentinel/sbom/sentinel-sbom.cdx.json": (b"{}\n", 0o644),
    }
    for rel, (data, mode) in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        os.chmod(full, mode)
    manifest = {
        "schema_version": 1,
        "package": {
            "name": "sentinel",
            "version": "0.1.0",
            "archive": f"{top}.tar.gz",
            "format": "tar.gz",
            "target": "linux-x86_64",
        },
        "sentinel": {
            "version": "0.1.0",
            "binary": "bin/sentinel",
            "binary_sha256": sha256(files["bin/sentinel"][0]),
            "binary_size": len(files["bin/sentinel"][0]),
            "build_commit": "test",
            "build_time": "2026-01-01T00:00:00Z",
            "source_date_epoch": 1767225600,
        },
        "toolchain": {"rustc": "rustc test", "cargo": "cargo test", "node": "v24", "pnpm": "12"},
        "web": {
            "version": "0.1.0+test",
            "asset_token": "_app/immutable/entry/start.fake.js",
            "tree_sha256": "0" * 64,
            "file_count": 1,
        },
        "files": [
            {"path": rel, "size": len(data), "sha256": sha256(data)}
            for rel, (data, _mode) in sorted(files.items())
        ],
        "licenses": {
            "project": "Apache-2.0",
            "license_file": "share/doc/sentinel/LICENSE",
            "third_party": "share/doc/sentinel/THIRD_PARTY.md",
            "supply_chain": "share/doc/sentinel/SUPPLY_CHAIN.md",
            "sbom": "share/doc/sentinel/sbom/sentinel-sbom.cdx.json",
        },
        "disclaimer": "test",
    }
    with open(os.path.join(root, "manifest.json"), "wb") as fh:
        fh.write((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    os.chmod(os.path.join(root, "manifest.json"), 0o644)
    rows = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel == "SHA256SUMS":
                continue
            with open(full, "rb") as fh:
                rows.append((rel, sha256(fh.read())))
    rows.sort(key=lambda row: row[0])
    with open(os.path.join(root, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        for rel, digest in rows:
            fh.write(f"{digest}  {rel}\n")
    os.chmod(os.path.join(root, "SHA256SUMS"), 0o644)

    parent = os.path.dirname(root)
    with tarfile.open(dst_tar, "w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            rel_dir = os.path.relpath(dirpath, parent).replace(os.sep, "/")
            info = tf.gettarinfo(dirpath, arcname=rel_dir)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tf.addfile(info)
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, parent).replace(os.sep, "/")
                info = tf.gettarinfo(full, arcname=rel)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                with open(full, "rb") as fh:
                    tf.addfile(info, fh)
    shutil.rmtree(tmp)
    write_sidecar(dst_tar)


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: test_fixtures.py repack SRC DST MODE | fake-package DST")
    cmd = sys.argv[1]
    if cmd == "repack":
        if len(sys.argv) != 5:
            raise SystemExit("usage: test_fixtures.py repack SRC DST MODE")
        cmd_repack(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "fake-package":
        if len(sys.argv) != 3:
            raise SystemExit("usage: test_fixtures.py fake-package DST_TAR")
        cmd_fake_package(sys.argv[2])
    else:
        raise SystemExit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
