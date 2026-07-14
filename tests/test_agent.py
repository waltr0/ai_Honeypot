"""Tests for guest/agent.py (exercised over TCP, no vsock needed)."""
import socket
import threading
import time

from grounded_deception.guest import agent as A
from grounded_deception.guest.proto import recv_msg, send_msg


def _start_agent() -> int:
    lst = A._tcp_listener("127.0.0.1", 0)
    port = lst.getsockname()[1]
    threading.Thread(target=A.serve, args=(lst,), daemon=True).start()
    time.sleep(0.1)
    return port


def _call(port: int, obj: dict) -> dict:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        send_msg(s, obj)
        return recv_msg(s)
    finally:
        s.close()


def test_handle_command_direct():
    r = A.handle_command("echo hello")
    assert r["rc"] == 0 and r["stdout"].strip() == "hello"


def test_exec_over_socket():
    port = _start_agent()
    r = _call(port, {"op": "exec", "cmd": "echo grounded"})
    assert r["rc"] == 0 and r["stdout"].strip() == "grounded"


def test_nonzero_exit_propagates():
    port = _start_agent()
    r = _call(port, {"op": "exec", "cmd": "sh -c 'exit 3'"})
    assert r["rc"] == 3


def test_timeout_is_reported():
    port = _start_agent()
    r = _call(port, {"op": "exec", "cmd": "sleep 5", "timeout": 1})
    assert r["timed_out"] is True and r["rc"] == 124


def test_ping():
    port = _start_agent()
    assert _call(port, {"op": "ping"}).get("pong") is True
