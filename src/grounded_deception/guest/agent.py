"""agent.py — in-guest control agent for the grounded sandbox.

Runs as a PID-controlled process INSIDE the ephemeral microVM. The host's
FirecrackerBackend connects over vsock and sends command requests; the agent
executes them in the guest and returns ``{rc, stdout, stderr, timed_out}``. This
is the only channel between host and guest — the attacker's shell session itself
is served separately; this agent is how the gate/orchestrator drives probes and
how Stage 3's reconciliation layer runs grounded commands.

Transports:
  * vsock (production): listens on AF_VSOCK inside the VM.
  * tcp   (testing): listens on 127.0.0.1:<port> so the exec protocol can be
    exercised without KVM/vsock (see tests/test_agent.py).

SAFETY: the agent runs behind the full Stage-2 containment (no-egress netns,
seccomp, cgroup caps, ephemeral overlay). It executes whatever the orchestrator
sends *inside that cage*; it has no path off-box.
"""
from __future__ import annotations

import argparse
import socket
import subprocess
import threading
from typing import Any

from grounded_deception.guest.proto import recv_msg, send_msg
from grounded_deception.logging_utils import configure_logging, get_logger

log = get_logger(__name__)

DEFAULT_PORT = 5252
VMADDR_CID_ANY = 0xFFFFFFFF


def handle_command(cmd: str, timeout: float = 10.0) -> dict[str, Any]:
    """Execute one command in the guest. Pure w.r.t. I/O plumbing -> unit-tested."""
    try:
        p = subprocess.run(
            ["/bin/sh", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
        return {"rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr, "timed_out": False}
    except subprocess.TimeoutExpired as e:
        return {"rc": 124, "stdout": e.stdout or "", "stderr": "timeout", "timed_out": True}
    except Exception as e:  # never let the agent die on one bad command
        log.warning("command execution error: %s", e)
        return {"rc": 1, "stdout": "", "stderr": f"agent-error: {e}", "timed_out": False}


def _serve_conn(conn: socket.socket) -> None:
    try:
        while True:
            try:
                req = recv_msg(conn)
            except (ConnectionError, ValueError):
                break
            op = req.get("op")
            if op == "ping":
                send_msg(conn, {"pong": True})
            elif op == "exec":
                send_msg(conn, handle_command(req.get("cmd", ""), float(req.get("timeout", 10.0))))
            else:
                send_msg(conn, {"rc": 1, "stderr": f"unknown op: {op!r}"})
    except OSError as exc:
        log.debug("connection closed: %s", exc)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve(listener: socket.socket) -> None:
    listener.listen(8)
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:  # listener closed -> stop serving
            break
        threading.Thread(target=_serve_conn, args=(conn,), daemon=True).start()


def _vsock_listener(port: int) -> socket.socket:
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)  # type: ignore[attr-defined]
    s.bind((VMADDR_CID_ANY, port))
    return s


def _tcp_listener(host: str, port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    return s


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="grounded sandbox in-guest agent")
    ap.add_argument("--mode", choices=["vsock", "tcp"], default="vsock")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--host", default="127.0.0.1")  # tcp mode only
    args = ap.parse_args(argv)
    configure_logging()
    listener = (_vsock_listener(args.port) if args.mode == "vsock"
                else _tcp_listener(args.host, args.port))
    log.info("agent listening (%s) port=%d", args.mode, args.port)
    serve(listener)


if __name__ == "__main__":
    main()
