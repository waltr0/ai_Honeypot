"""firecracker_backend.py — the real SandboxBackend.

Implements ``SandboxBackend`` (see :mod:`.session`) using a Firecracker microVM
per session, jailed, network-neutralized via neutralize.sh, resource-capped via
cgroup v2, and driven over vsock by the in-guest agent.

Testability: ``dry_run=True`` records the exact steps/config/argv WITHOUT touching
KVM, so config generation and the lifecycle are unit-tested here. A ``tcp_test``
client lets the exec protocol be exercised against a locally-running agent. On the
provisioned host, use ``dry_run=False`` (requires /dev/kvm, firecracker, jailer,
iproute2, an ext4 rootfs + vmlinux built by ``sandbox/rootfs/*``).

This backend only ever runs code INSIDE the proven containment. It has no path
off-box; that is enforced by neutralize.sh + seccomp, not by this file.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from grounded_deception.guest.proto import recv_msg, send_msg
from grounded_deception.logging_utils import get_logger
from grounded_deception.resources import neutralize_script_path
from grounded_deception.sandbox.orchestrator.session import ExecResult, Limits

log = get_logger(__name__)

DEFAULT_AGENT_PORT = 5252


# --------------------------------------------------------------------------
# Control-channel clients
# --------------------------------------------------------------------------
class TcpClient:
    """Testing client: talks proto directly to an agent in ``--mode tcp``."""

    def __init__(self, host: str, port: int) -> None:
        self.addr = (host, port)

    def exec(self, cmd: str, timeout: float) -> ExecResult:
        s = socket.create_connection(self.addr, timeout=timeout + 2)
        try:
            send_msg(s, {"op": "exec", "cmd": cmd, "timeout": timeout})
            r = recv_msg(s)
        finally:
            s.close()
        return ExecResult(r["rc"], r.get("stdout", ""), r.get("stderr", ""), r.get("timed_out", False))


class VsockClient:
    """Production client: connects to the Firecracker vsock UDS, performs the
    ``CONNECT <port>`` handshake, then speaks proto to the in-guest agent."""

    def __init__(self, uds_path: str, port: int) -> None:
        self.uds_path = uds_path
        self.port = port

    def _connect(self, timeout: float) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
        s.settimeout(timeout + 2)
        s.connect(self.uds_path)
        s.sendall(f"CONNECT {self.port}\n".encode())
        # Firecracker replies "OK <assigned_port>\n"
        line = b""
        while not line.endswith(b"\n"):
            chunk = s.recv(1)
            if not chunk:
                s.close()
                raise ConnectionError("vsock handshake closed early")
            line += chunk
        if not line.startswith(b"OK"):
            s.close()
            raise ConnectionError(f"vsock handshake failed: {line!r}")
        return s

    def exec(self, cmd: str, timeout: float) -> ExecResult:
        s = self._connect(timeout)
        try:
            send_msg(s, {"op": "exec", "cmd": cmd, "timeout": timeout})
            r = recv_msg(s)
        finally:
            s.close()
        return ExecResult(r["rc"], r.get("stdout", ""), r.get("stderr", ""), r.get("timed_out", False))


# --------------------------------------------------------------------------
# Backend
# --------------------------------------------------------------------------
@dataclass
class FirecrackerBackend:
    rootfs: str = "/var/lib/grounded/rootfs/vrouter.ext4"
    kernel: str = "/var/lib/grounded/kernel/vmlinux"
    neutralize_sh: str = field(default_factory=lambda: str(neutralize_script_path()))
    firecracker_bin: str = "firecracker"
    jailer_bin: str = "jailer"
    chroot_base: str = "/srv/jailer"
    run_dir: str = "/var/run/grounded"
    overlay_dir: str = "/var/lib/grounded/overlays"
    uid: int = 30000
    gid: int = 30000
    dry_run: bool = False
    tcp_test: tuple[str, int] | None = None            # (host, port) -> use TcpClient
    # runtime state
    session_id: str = ""
    guest_ip: str = ""
    _proc: subprocess.Popen | None = None
    _client: TcpClient | VsockClient | None = None
    actions: list[tuple] = field(default_factory=list)  # recorded in dry_run

    # -- config generation (pure; unit-tested) ---------------------------
    def _paths(self, sid: str) -> dict[str, str]:
        return {
            "api_sock": f"{self.run_dir}/{sid}/fc.sock",
            "vsock_uds": f"{self.run_dir}/{sid}/v.sock",
            "config": f"{self.run_dir}/{sid}/config.json",
            "overlay": f"{self.overlay_dir}/{sid}.ext4",
            "netns": f"gs_{sid}",
            "tap": f"tap_{sid}",
        }

    def _vm_config(self, sid: str, guest_ip: str, limits: Limits) -> dict:
        p = self._paths(sid)
        gw = "10.7.0.1"
        boot_args = (
            "console=ttyS0 reboot=k panic=1 pci=off "
            f"ip={guest_ip}::{gw}:255.255.255.0::eth0:off"
        )
        return {
            "boot-source": {"kernel_image_path": self.kernel, "boot_args": boot_args},
            "drives": [{
                "drive_id": "rootfs", "path_on_host": p["overlay"],
                "is_root_device": True, "is_read_only": False,
            }],
            "network-interfaces": [{
                "iface_id": "eth0", "host_dev_name": p["tap"],
                "guest_mac": "AA:FC:00:00:00:01",
            }],
            "vsock": {"guest_cid": 3, "uds_path": p["vsock_uds"]},
            "machine-config": {
                "vcpu_count": 1,
                "mem_size_mib": max(64, limits.mem_bytes // (1024 * 1024)),
            },
        }

    def _jailer_argv(self, sid: str) -> list[str]:
        p = self._paths(sid)
        return [
            self.jailer_bin, "--id", sid,
            "--exec-file", shutil.which(self.firecracker_bin) or self.firecracker_bin,
            "--uid", str(self.uid), "--gid", str(self.gid),
            "--chroot-base-dir", self.chroot_base,
            "--netns", f"/var/run/netns/{p['netns']}",
            "--", "--api-sock", p["api_sock"], "--config-file", p["config"],
        ]

    def _cgroup_cmds(self, sid: str, limits: Limits) -> list[str]:
        base = f"/sys/fs/cgroup/grounded/{sid}"
        period = 100000
        quota = max(1000, limits.cpu_quota_pct * 1000)  # pct of one core
        return [
            f"mkdir -p {base}",
            f"echo '{quota} {period}' > {base}/cpu.max",
            f"echo {limits.mem_bytes} > {base}/memory.max",
            f"echo {limits.pids_max} > {base}/pids.max",
            # io.max is device-specific (maj:min) — set on host once the rootfs
            # block device is known; left as an operator TODO in BUILD.md.
        ]

    # -- SandboxBackend protocol -----------------------------------------
    def spawn(self, session_id: str, persona: dict, limits: Limits) -> None:
        self.session_id = session_id
        p = self._paths(session_id)
        cfg = self._vm_config(session_id, self.guest_ip or "10.7.0.50", limits)

        if self.dry_run:
            self.actions.append(("neutralize_create", session_id))
            self.actions.append(("mkdir_overlay", p["overlay"]))
            self.actions.append(("copy_rootfs", self.rootfs, p["overlay"]))
            self.actions.append(("write_config", p["config"], cfg))
            self.actions.append(("jailer", self._jailer_argv(session_id)))
            self.actions.extend(("cgroup", c) for c in self._cgroup_cmds(session_id, limits))
            self.actions.append(("await_agent", p["vsock_uds"]))
            self._client = TcpClient(*self.tcp_test) if self.tcp_test else None
            return

        # --- real host path ---
        log.info("spawning microVM for session %s", session_id)
        Path(f"{self.run_dir}/{session_id}").mkdir(parents=True, exist_ok=True)
        guest_ip = subprocess.check_output(
            ["bash", self.neutralize_sh, "create", session_id], text=True
        ).strip()
        self.guest_ip = guest_ip
        cfg = self._vm_config(session_id, guest_ip, limits)
        # ephemeral overlay copy of the pristine rootfs
        Path(self.overlay_dir).mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.rootfs, p["overlay"])
        Path(p["config"]).write_text(json.dumps(cfg))
        for c in self._cgroup_cmds(session_id, limits):
            subprocess.run(["bash", "-c", c], check=True)
        self._proc = subprocess.Popen(self._jailer_argv(session_id))
        # place the firecracker process under the cgroup slice
        subprocess.run(
            ["bash", "-c",
             f"echo {self._proc.pid} > /sys/fs/cgroup/grounded/{session_id}/cgroup.procs"],
            check=False)
        self._client = VsockClient(p["vsock_uds"], port=DEFAULT_AGENT_PORT)
        self._await_agent(timeout=20)

    def _await_agent(self, timeout: float) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.exec("true", timeout=3).returncode == 0:
                    return
            except Exception:
                time.sleep(0.5)
        raise RuntimeError("in-guest agent did not come up")

    def exec(self, cmd: str, timeout: float = 10.0) -> ExecResult:
        if self._client is None:
            if self.dry_run:
                return ExecResult(0, stdout=f"[dry-run] {cmd}")
            raise RuntimeError("backend has no control channel (spawn not completed)")
        return self._client.exec(cmd, timeout)

    def snapshot(self, dest: str) -> None:
        p = self._paths(self.session_id)
        if self.dry_run:
            self.actions.append(("snapshot", p["overlay"], dest))
            return
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        if Path(p["overlay"]).exists():
            shutil.copy2(p["overlay"], f"{dest}.ext4")

    def destroy(self) -> None:
        p = self._paths(self.session_id)
        if self.dry_run:
            self.actions.append(("destroy", self.session_id))
            return
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        subprocess.run(["bash", self.neutralize_sh, "destroy", self.session_id], check=False)
        for f in (p["overlay"], p["config"]):
            try:
                os.remove(f)
            except OSError:
                pass
        log.info("microVM for session %s destroyed", self.session_id)
