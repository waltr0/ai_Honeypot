"""Tests for the Firecracker backend: config generation, dry-run lifecycle,
   SandboxBackend protocol conformance (drops into Session), and the full
   backend->client->agent exec path over TCP."""
import threading
import time

from grounded_deception.guest import agent as A
from grounded_deception.sandbox.orchestrator.firecracker_backend import FirecrackerBackend
from grounded_deception.sandbox.orchestrator.session import Limits, Session, State


def _start_agent() -> int:
    lst = A._tcp_listener("127.0.0.1", 0)
    port = lst.getsockname()[1]
    threading.Thread(target=A.serve, args=(lst,), daemon=True).start()
    time.sleep(0.1)
    return port


def test_vm_config_structure():
    b = FirecrackerBackend(dry_run=True)
    cfg = b._vm_config("s1", "10.7.0.50", Limits(mem_bytes=256 * 1024**2))
    assert cfg["boot-source"]["kernel_image_path"].endswith("vmlinux")
    assert "ip=10.7.0.50::10.7.0.1:255.255.255.0::eth0:off" in cfg["boot-source"]["boot_args"]
    assert cfg["drives"][0]["is_root_device"] is True
    assert cfg["network-interfaces"][0]["host_dev_name"] == "tap_s1"
    assert cfg["vsock"]["uds_path"].endswith("v.sock")
    assert cfg["machine-config"]["mem_size_mib"] == 256


def test_jailer_and_cgroup_generation():
    b = FirecrackerBackend(dry_run=True)
    argv = b._jailer_argv("s1")
    assert "--id" in argv and "s1" in argv and "--netns" in argv
    cmds = b._cgroup_cmds("s1", Limits(cpu_quota_pct=50, mem_bytes=256 * 1024**2, pids_max=256))
    joined = "\n".join(cmds)
    assert "cpu.max" in joined and "50000 100000" in joined
    assert "memory.max" in joined and str(256 * 1024**2) in joined
    assert "pids.max" in joined and "256" in joined


def test_dryrun_lifecycle_records_steps():
    b = FirecrackerBackend(dry_run=True)
    b.spawn("s1", {"model": "vrouter"}, Limits())
    kinds = [a[0] for a in b.actions]
    for expected in ("neutralize_create", "write_config", "jailer", "cgroup", "await_agent"):
        assert expected in kinds, f"missing step {expected}"
    assert b.exec("ls").stdout.startswith("[dry-run]")
    b.destroy()
    assert ("destroy", "s1") in b.actions


def test_conforms_to_sandbox_backend_via_session():
    # Proves FirecrackerBackend satisfies the protocol Session expects.
    s = Session("s2", FirecrackerBackend(dry_run=True), persona={"model": "vrouter"})
    s.start()
    assert s.state is State.RUNNING
    assert s.exec("whoami").returncode == 0
    s.teardown()
    assert s.state is State.DESTROYED


def test_end_to_end_exec_through_client():
    # backend -> TcpClient -> live agent -> real command execution
    port = _start_agent()
    b = FirecrackerBackend(dry_run=True, tcp_test=("127.0.0.1", port))
    b.spawn("s3", {"model": "vrouter"}, Limits())   # dry_run wires TcpClient
    r = b.exec("echo end2end")
    assert r.returncode == 0 and r.stdout.strip() == "end2end"
