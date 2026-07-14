"""Tests for the simulated-internet sink."""
import socket
import struct
import threading
import time
import urllib.request

from grounded_deception.sandbox.sink import sink as S


def _build_query(name: str, qtype: int = 1) -> bytes:
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    return q


def test_dns_answers_sink_ip():
    resp, qname, qtype = S.build_dns_response(_build_query("evil.example.com"), "10.7.0.1")
    assert qname == "evil.example.com"
    assert qtype == 1
    assert resp[:2] == b"\x12\x34"                       # txid echoed
    ancount = struct.unpack(">H", resp[6:8])[0]
    assert ancount == 1
    assert resp[-4:] == socket.inet_aton("10.7.0.1")     # RDATA == sink IP


def test_dns_non_a_query_no_answer():
    resp, qname, qtype = S.build_dns_response(_build_query("evil.example.com", qtype=28), "10.7.0.1")
    assert struct.unpack(">H", resp[6:8])[0] == 0        # AAAA -> zero answers, still logged


def test_http_sink_serves_benign_and_logs():
    log = S.CaptureLog()
    srv = S.HTTPSink(("127.0.0.1", 0), log)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        body = urllib.request.urlopen(f"http://127.0.0.1:{port}/malware.bin", timeout=5).read()
        assert body == S.BENIGN_BODY                     # download "succeeds"
        rec = [r for r in log.records if r["kind"] == "http"][-1]
        assert rec["path"] == "/malware.bin"             # capture worked
    finally:
        srv.shutdown()
        srv.server_close()


def test_tcp_catchall_accepts_and_captures():
    log = S.CaptureLog()
    srv = S.TCPCatchAll(("127.0.0.1", 0), log)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(b"USER botnet\r\n")                    # looks like an IRC/C2 hello
        c.settimeout(2)
        try:
            c.recv(64)
        except TimeoutError:
            pass
        c.close()
        time.sleep(0.2)
        rec = [r for r in log.records if r["kind"] == "tcp"][-1]
        assert "626f746e6574" in rec["opening_bytes"]    # 'botnet' captured, never forwarded
    finally:
        srv.shutdown()
        srv.server_close()
