#!/usr/bin/env python3
"""Generate fixtures/pcap/scan.pcap.

The pcap is hand-built with the standard library so the replay smoke test has
a checked-in capture that needs no packet-capture tooling. It contains:

* three TCP SYNs from 192.0.2.10 to ports 22, 80 and 443 (a port scan), and
* one complete TCP handshake plus a plaintext HTTP/1.1 ``GET /index.html``
  with ``Host: example.test`` and a small ``200 OK`` response.

Link type is Ethernet (1). Every IPv4 and TCP checksum is correct, because
Suricata's default configuration validates checksums and drops bad packets.

Usage:
    python3 fixtures/pcap/gen_fixture.py            # writes scan.pcap next to this file
    python3 fixtures/pcap/gen_fixture.py out.pcap   # writes out.pcap instead
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

PCAP_MAGIC = 0xA1B2C3D4  # microsecond timestamps, big-endian fields
LINKTYPE_ETHERNET = 1
SNAPLEN = 65535

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([198, 51, 100, 20])
BASE_SECONDS = 1768205730  # 2026-01-12T08:15:30Z, the fixture EVE timeline

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071) over an even-length buffer."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # version 4, IHL 5
        0,
        20 + len(payload),
        ident,
        0x4000,  # don't fragment
        64,
        proto,
        0,
        src,
        dst,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def tcp(
    src: bytes,
    dst: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    offset_flags = (5 << 12) | flags
    header = struct.pack(
        "!HHIIHHHH", sport, dport, seq, ack, offset_flags, 64240, 0, 0
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    segment_checksum = checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", segment_checksum) + header[18:]
    return header + payload


def frame(from_client: bool, payload: bytes) -> bytes:
    src, dst = (CLIENT_MAC, SERVER_MAC) if from_client else (SERVER_MAC, CLIENT_MAC)
    return dst + src + struct.pack("!H", 0x0800) + payload


def packet(
    ident: int,
    from_client: bool,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    if from_client:
        segment = tcp(CLIENT_IP, SERVER_IP, sport, dport, seq, ack, flags, payload)
        return frame(True, ipv4(CLIENT_IP, SERVER_IP, 6, segment, ident))
    segment = tcp(SERVER_IP, CLIENT_IP, dport, sport, seq, ack, flags, payload)
    return frame(False, ipv4(SERVER_IP, CLIENT_IP, 6, segment, ident))


def build_frames() -> list[bytes]:
    frames = []

    # Port scan: a bare SYN per target port, no handshake, no response.
    for index, port in enumerate((22, 80, 443), start=1):
        frames.append(
            packet(0x1000 + index, True, 40000 + index, port, 1000 + index, 0, TCP_SYN)
        )

    # Plaintext HTTP/1.1 exchange on its own flow (client port 40010).
    client_seq = 5000
    server_seq = 9000
    request = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.test\r\n"
        b"User-Agent: sentinel-p1-fixture/0.1\r\n"
        b"Accept: */*\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    body = b"hello sentinel"
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: "
        + str(len(body)).encode("ascii")
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )

    frames.append(packet(0x2001, True, 40010, 80, client_seq, 0, TCP_SYN))
    frames.append(
        packet(0x2002, False, 40010, 80, server_seq, client_seq + 1, TCP_SYN | TCP_ACK)
    )
    frames.append(
        packet(0x2003, True, 40010, 80, client_seq + 1, server_seq + 1, TCP_ACK)
    )
    frames.append(
        packet(
            0x2004,
            True,
            40010,
            80,
            client_seq + 1,
            server_seq + 1,
            TCP_PSH | TCP_ACK,
            request,
        )
    )
    frames.append(
        packet(
            0x2005,
            False,
            40010,
            80,
            server_seq + 1,
            client_seq + 1 + len(request),
            TCP_ACK,
        )
    )
    frames.append(
        packet(
            0x2006,
            False,
            40010,
            80,
            server_seq + 1,
            client_seq + 1 + len(request),
            TCP_PSH | TCP_ACK,
            response,
        )
    )
    frames.append(
        packet(
            0x2007,
            True,
            40010,
            80,
            client_seq + 1 + len(request),
            server_seq + 1 + len(response),
            TCP_ACK,
        )
    )
    frames.append(
        packet(
            0x2008,
            True,
            40010,
            80,
            client_seq + 1 + len(request),
            server_seq + 1 + len(response),
            TCP_ACK | TCP_FIN,
        )
    )
    frames.append(
        packet(
            0x2009,
            False,
            40010,
            80,
            server_seq + 1 + len(response),
            client_seq + 2 + len(request),
            TCP_ACK | TCP_FIN,
        )
    )
    frames.append(
        packet(
            0x200a,
            True,
            40010,
            80,
            client_seq + 2 + len(request),
            server_seq + 2 + len(response),
            TCP_ACK,
        )
    )
    return frames


def write_pcap(path: Path, frames: list[bytes]) -> None:
    with path.open("wb") as handle:
        handle.write(
            struct.pack(
                "!IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET
            )
        )
        for index, frame_bytes in enumerate(frames):
            usec = index * 1000
            handle.write(
                struct.pack(
                    "!IIII", BASE_SECONDS, usec, len(frame_bytes), len(frame_bytes)
                )
            )
            handle.write(frame_bytes)


def main(argv: list[str]) -> int:
    output = Path(argv[1]) if len(argv) > 1 else Path(__file__).with_name("scan.pcap")
    frames = build_frames()
    write_pcap(output, frames)
    print(f"wrote {len(frames)} packets to {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
