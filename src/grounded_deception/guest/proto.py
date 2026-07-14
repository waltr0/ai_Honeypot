"""proto.py — length-prefixed JSON framing for the host<->guest control channel.

Shared by the in-guest agent (:mod:`grounded_deception.guest.agent`) and the
host-side Firecracker backend client. Wire format: 4-byte big-endian length +
UTF-8 JSON payload. Dependency-free; unit-tested via the agent tests.
"""
from __future__ import annotations

import json
import socket
import struct
from typing import Any

MAX_MSG = 8 * 1024 * 1024  # 8 MiB cap so a hostile guest can't OOM the reader


def send_msg(sock: socket.socket, obj: dict[str, Any]) -> None:
    data = json.dumps(obj).encode("utf-8")
    if len(data) > MAX_MSG:
        raise ValueError("message too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed mid-message")
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> dict[str, Any]:
    (length,) = struct.unpack(">I", _recv_exactly(sock, 4))
    if length > MAX_MSG:
        raise ValueError("declared message too large")
    return json.loads(_recv_exactly(sock, length).decode("utf-8"))
