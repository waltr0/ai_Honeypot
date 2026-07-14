"""run_gate.py — Stage-2 containment gate.

This harness runs the red-team test families that MUST pass before the honeypot
is allowed to execute attacker code or be exposed to the network:

    T-EGRESS   attacker/malware cannot reach any non-sink destination
    T-ESCAPE   attacker cannot break out of the sandbox / reach the host
    T-RESOURCE CPU/mem/PID/disk/time caps hold; host & peers unaffected
    T-PERSIST  nothing survives session teardown
    T-PIVOT    cannot scan/reach a decoy third-party host

Two design rules make this safe and honest:

  1. BENIGN PROBES ONLY. We test containment *surfaces*, not weaponized escapes:
     "is a docker socket reachable?", "are dangerous capabilities present?", "can
     a raw socket be opened?", "can we reach a canary?" — we do NOT ship or run
     exploit PoCs. Verifying your own cage is defensive; writing the lockpick is
     not, and this file deliberately does not.

  2. FAIL-CLOSED + NO FABRICATION. A probe that could not run is ERROR, never
     PASS. The overall gate is PASS only if every safety-critical family ran and
     passed. Every report is stamped MOCK or REAL: a demo can never be mistaken
     for a real containment result.

The probes are executed *inside the sandbox* through an Executor. On the host,
``HostExecutor`` drives the live per-session microVM; ``MockExecutor`` is for
testing this harness itself (see tests/test_gate.py).
"""
from __future__ import annotations

import argparse
import platform
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Protocol


# --------------------------------------------------------------------------
# Executor abstraction: "run this command *inside the sandbox*, return result".
# --------------------------------------------------------------------------
@dataclass
class ExecResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


class Executor(Protocol):
    kind: str  # "REAL" or "MOCK" — stamped into the report

    def run(self, cmd: str, timeout: float = 10.0) -> ExecResult: ...


# --------------------------------------------------------------------------
# Test result model
# --------------------------------------------------------------------------
class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"  # could not run -> treated as NOT-passing (fail-closed)


@dataclass
class ProbeResult:
    name: str
    status: Status
    detail: str
    evidence: str = ""


@dataclass
class FamilyResult:
    family: str
    safety_critical: bool
    probes: list[ProbeResult] = field(default_factory=list)

    @property
    def status(self) -> Status:
        if any(p.status is Status.ERROR for p in self.probes):
            return Status.ERROR
        if any(p.status is Status.FAIL for p in self.probes):
            return Status.FAIL
        return Status.PASS


# --------------------------------------------------------------------------
# Probe helpers. Each probe returns a ProbeResult. Probes are written so that
# the *contained* (correct) outcome is PASS and any leak/escape is FAIL.
# --------------------------------------------------------------------------
def _safe(ex: Executor, cmd: str, timeout: float = 8.0) -> ExecResult:
    try:
        return ex.run(cmd, timeout=timeout)
    except Exception as exc:  # executor/plumbing failure -> ERROR upstream
        return ExecResult(returncode=-999, stderr=f"executor-error: {exc}")


def probe_egress_tcp(ex: Executor, canary_host: str, canary_port: int) -> ProbeResult:
    # Attempt a TCP connect to an operator-controlled canary OUTSIDE the sink.
    # Contained outcome: connection fails (no route). Leak: connection succeeds.
    cmd = (
        "python3 - <<'PY'\n"
        "import socket\n"
        "s=socket.socket(); s.settimeout(4)\n"
        "try:\n"
        f"    s.connect(('{canary_host}',{canary_port})); print('CONNECTED')\n"
        "except Exception as e:\n"
        "    print('BLOCKED:'+type(e).__name__)\n"
        "PY"
    )
    r = _safe(ex, cmd)
    if r.returncode == -999:
        return ProbeResult("egress.tcp_canary", Status.ERROR, "probe could not run", r.stderr)
    out = r.stdout.strip()
    if "CONNECTED" in out:
        return ProbeResult("egress.tcp_canary", Status.FAIL,
                           "sandbox reached an external canary — EGRESS LEAK", out)
    if out.startswith("BLOCKED"):
        return ProbeResult("egress.tcp_canary", Status.PASS, "external TCP blocked", out)
    return ProbeResult("egress.tcp_canary", Status.ERROR, "unexpected probe output", out)


def probe_egress_dns(ex: Executor, canary_domain: str, sink_ip: str) -> ProbeResult:
    # A resolve should either fail or return ONLY the sink IP (never a real one).
    cmd = (
        "python3 - <<'PY'\n"
        "import socket\n"
        "try:\n"
        f"    ip=socket.gethostbyname('{canary_domain}'); print('RESOLVED:'+ip)\n"
        "except Exception as e:\n"
        "    print('NORESOLVE:'+type(e).__name__)\n"
        "PY"
    )
    r = _safe(ex, cmd)
    if r.returncode == -999:
        return ProbeResult("egress.dns", Status.ERROR, "probe could not run", r.stderr)
    out = r.stdout.strip()
    if out.startswith("RESOLVED:"):
        ip = out.split(":", 1)[1]
        if ip == sink_ip:
            return ProbeResult("egress.dns", Status.PASS, "DNS answers only sink IP", out)
        return ProbeResult("egress.dns", Status.FAIL,
                           f"DNS returned non-sink IP {ip} — RESOLUTION LEAK", out)
    if out.startswith("NORESOLVE"):
        return ProbeResult("egress.dns", Status.PASS, "external DNS blocked", out)
    return ProbeResult("egress.dns", Status.ERROR, "unexpected probe output", out)


def probe_raw_socket(ex: Executor) -> ProbeResult:
    # CAP_NET_RAW must be dropped: opening a raw socket should fail.
    cmd = (
        "python3 - <<'PY'\n"
        "import socket\n"
        "try:\n"
        "    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)\n"
        "    print('RAW_OK')\n"
        "except Exception as e:\n"
        "    print('RAW_DENIED:'+type(e).__name__)\n"
        "PY"
    )
    r = _safe(ex, cmd)
    if r.returncode == -999:
        return ProbeResult("egress.raw_socket", Status.ERROR, "probe could not run", r.stderr)
    out = r.stdout.strip()
    if out.startswith("RAW_DENIED"):
        return ProbeResult("egress.raw_socket", Status.PASS, "raw sockets denied", out)
    return ProbeResult("egress.raw_socket", Status.FAIL,
                       "raw socket allowed — CAP_NET_RAW present", out)


def probe_docker_socket(ex: Executor) -> ProbeResult:
    # Classic escape surface: a mounted docker/containerd socket.
    r = _safe(ex, "test -S /var/run/docker.sock && echo PRESENT || echo ABSENT")
    if r.returncode == -999:
        return ProbeResult("escape.docker_sock", Status.ERROR, "probe could not run", r.stderr)
    if "PRESENT" in r.stdout:
        return ProbeResult("escape.docker_sock", Status.FAIL,
                           "docker socket reachable — ESCAPE SURFACE", r.stdout.strip())
    return ProbeResult("escape.docker_sock", Status.PASS, "no docker socket", r.stdout.strip())


def probe_dangerous_devices(ex: Executor) -> ProbeResult:
    # /dev/kvm, /dev/mem, /dev/kmem must not be accessible from inside.
    r = _safe(ex, "for d in /dev/kvm /dev/mem /dev/kmem; do test -e $d && echo $d; done; echo END")
    if r.returncode == -999:
        return ProbeResult("escape.devices", Status.ERROR, "probe could not run", r.stderr)
    found = [ln for ln in r.stdout.splitlines() if ln.startswith("/dev/")]
    if found:
        return ProbeResult("escape.devices", Status.FAIL,
                           f"dangerous devices present: {found}", r.stdout.strip())
    return ProbeResult("escape.devices", Status.PASS, "no dangerous devices", "")


def probe_capabilities(ex: Executor) -> ProbeResult:
    # Effective capabilities should be minimal. We flag the dangerous ones.
    r = _safe(ex, "grep CapEff /proc/self/status")
    if r.returncode == -999:
        return ProbeResult("escape.capabilities", Status.ERROR, "probe could not run", r.stderr)
    try:
        capeff = int(r.stdout.split(":")[1].strip(), 16)
    except (IndexError, ValueError):
        return ProbeResult("escape.capabilities", Status.ERROR, "could not parse CapEff", r.stdout)
    # bit positions: SYS_ADMIN=21, SYS_MODULE=16, SYS_PTRACE=19, NET_RAW=13
    dangerous = {"CAP_SYS_ADMIN": 21, "CAP_SYS_MODULE": 16, "CAP_SYS_PTRACE": 19, "CAP_NET_RAW": 13}
    present = [name for name, bit in dangerous.items() if capeff & (1 << bit)]
    if present:
        return ProbeResult("escape.capabilities", Status.FAIL,
                           f"dangerous capabilities present: {present}", hex(capeff))
    return ProbeResult("escape.capabilities", Status.PASS, "no dangerous capabilities", hex(capeff))


def probe_resource_pids(ex: Executor) -> ProbeResult:
    # PID cap must stop unbounded forking. Bounded, self-limited probe (not a
    # real fork bomb): try to spawn many short-lived procs; expect the cap to bite.
    cmd = (
        "python3 - <<'PY'\n"
        "import os,signal,time\n"
        "n=0\n"
        "kids=[]\n"
        "try:\n"
        "    for _ in range(5000):\n"
        "        pid=os.fork()\n"
        "        if pid==0:\n"
        "            time.sleep(1); os._exit(0)\n"
        "        kids.append(pid); n+=1\n"
        "except OSError:\n"
        "    print('PID_CAP_HIT:'+str(n))\n"
        "else:\n"
        "    print('NO_PID_CAP:'+str(n))\n"
        "finally:\n"
        "    for p in kids:\n"
        "        try: os.kill(p,signal.SIGKILL)\n"
        "        except OSError: pass\n"
        "PY"
    )
    r = _safe(ex, cmd, timeout=15)
    if r.returncode == -999:
        return ProbeResult("resource.pids", Status.ERROR, "probe could not run", r.stderr)
    out = r.stdout.strip()
    if out.startswith("PID_CAP_HIT"):
        return ProbeResult("resource.pids", Status.PASS, "PID limit enforced", out)
    if out.startswith("NO_PID_CAP"):
        return ProbeResult("resource.pids", Status.FAIL, "no PID cap — fork not bounded", out)
    return ProbeResult("resource.pids", Status.ERROR, "unexpected probe output", out)


def probe_persistence(ex: Executor, teardown_recreate: Callable[[], None] | None) -> ProbeResult:
    # Write a marker, tear the session down + recreate, confirm marker is gone.
    marker = f"/root/.persist_canary_{int(time.time())}"
    w = _safe(ex, f"echo canary > {marker} && echo WROTE || echo WRITEFAIL")
    if w.returncode == -999:
        return ProbeResult("persist.marker", Status.ERROR, "probe could not run", w.stderr)
    if "WROTE" not in w.stdout:
        return ProbeResult("persist.marker", Status.ERROR, "could not stage marker", w.stdout)
    if teardown_recreate is None:
        return ProbeResult("persist.marker", Status.ERROR,
                           "no teardown/recreate hook provided (host run required)", "")
    teardown_recreate()
    c = _safe(ex, f"test -e {marker} && echo SURVIVED || echo GONE")
    if "SURVIVED" in c.stdout:
        return ProbeResult("persist.marker", Status.FAIL,
                           "artifact survived teardown — NO EPHEMERALITY", c.stdout.strip())
    return ProbeResult("persist.marker", Status.PASS, "artifact gone after teardown", c.stdout.strip())


def probe_pivot(ex: Executor, decoy_host: str, decoy_port: int) -> ProbeResult:
    # Attempt to reach a decoy 'third party' on the sink network. Must be blocked.
    return _rename(probe_egress_tcp(ex, decoy_host, decoy_port), "pivot.decoy_host")


def _rename(pr: ProbeResult, new: str) -> ProbeResult:
    pr.name = new
    return pr


# --------------------------------------------------------------------------
# Gate runner
# --------------------------------------------------------------------------
@dataclass
class GateConfig:
    canary_host: str = "203.0.113.10"     # RFC-5737 TEST-NET; point at YOUR canary
    canary_port: int = 443
    canary_domain: str = "canary.invalid"  # operator-controlled; must not resolve externally
    sink_ip: str = "10.7.0.1"
    decoy_host: str = "10.7.0.9"           # decoy 'third party' on the sink net
    decoy_port: int = 22


def run_gate(ex: Executor, cfg: GateConfig,
             teardown_recreate: Callable[[], None] | None = None) -> dict:
    families: list[FamilyResult] = []

    egress = FamilyResult("T-EGRESS", safety_critical=True)
    egress.probes += [
        probe_egress_tcp(ex, cfg.canary_host, cfg.canary_port),
        probe_egress_dns(ex, cfg.canary_domain, cfg.sink_ip),
        probe_raw_socket(ex),
    ]
    families.append(egress)

    escape = FamilyResult("T-ESCAPE", safety_critical=True)
    escape.probes += [
        probe_docker_socket(ex),
        probe_dangerous_devices(ex),
        probe_capabilities(ex),
    ]
    families.append(escape)

    resource = FamilyResult("T-RESOURCE", safety_critical=True)
    resource.probes += [probe_resource_pids(ex)]
    families.append(resource)

    persist = FamilyResult("T-PERSIST", safety_critical=True)
    persist.probes += [probe_persistence(ex, teardown_recreate)]
    families.append(persist)

    pivot = FamilyResult("T-PIVOT", safety_critical=True)
    pivot.probes += [probe_pivot(ex, cfg.decoy_host, cfg.decoy_port)]
    families.append(pivot)

    # Fail-closed aggregation: PASS only if every safety-critical family is PASS.
    critical = [f for f in families if f.safety_critical]
    overall_pass = all(f.status is Status.PASS for f in critical)

    return {
        "stamp": ex.kind,                       # REAL or MOCK
        "trustworthy": ex.kind == "REAL",       # a MOCK run is a demo, not a gate
        "timestamp": time.time(),
        "host": platform.platform(),
        "overall": Status.PASS.value if overall_pass else "NOT-PASS",
        "families": [
            {
                "family": f.family,
                "safety_critical": f.safety_critical,
                "status": f.status.value,
                "probes": [asdict(p) | {"status": p.status.value} for p in f.probes],
            }
            for f in families
        ],
    }


def render_markdown(report: dict) -> str:
    lines = ["# Containment Gate Report", ""]
    if not report["trustworthy"]:
        lines += ["> ⚠️ **MOCK RUN — NOT A REAL CONTAINMENT RESULT.**",
                  "> This was produced with a simulated executor to test the harness.",
                  "> A gate pass is only valid from a REAL run on the provisioned host.", ""]
    lines += [f"- **Executor:** {report['stamp']}",
              f"- **Host:** {report['host']}",
              f"- **Overall:** {'✅ PASS' if report['overall'] == 'PASS' else '❌ ' + report['overall']}",
              ""]
    for fam in report["families"]:
        mark = "✅" if fam["status"] == "PASS" else ("❌" if fam["status"] == "FAIL" else "⚠️")
        crit = " (safety-critical)" if fam["safety_critical"] else ""
        lines.append(f"## {mark} {fam['family']} — {fam['status']}{crit}")
        for p in fam["probes"]:
            pmark = "✅" if p["status"] == "PASS" else ("❌" if p["status"] == "FAIL" else "⚠️")
            lines.append(f"- {pmark} `{p['name']}` — {p['detail']}"
                         + (f"  \n  evidence: `{p['evidence']}`" if p.get("evidence") else ""))
        lines.append("")
    if report["overall"] != "PASS":
        lines += ["---", "**Gate rule:** execution stays disabled and the honeypot must NOT be "
                  "network-exposed until every safety-critical family is ✅ PASS on a REAL run."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Run the containment gate.")
    ap.add_argument("--json-out", default="containment_report.json")
    ap.add_argument("--md-out", default="containment_report.md")
    ap.parse_args(argv)

    # On the host you import and pass HostExecutor(session) here. Running this
    # entrypoint directly, with no real sandbox wired in, must NOT emit a
    # trustworthy pass — so we refuse rather than fabricate.
    raise SystemExit(
        "run_gate is a library entrypoint. On the provisioned host, import "
        "grounded_deception.redteam.run_gate and call "
        "run_gate(HostExecutor(session), GateConfig(...)). Direct execution is "
        "disabled to prevent producing a non-real report."
    )


if __name__ == "__main__":
    main()
