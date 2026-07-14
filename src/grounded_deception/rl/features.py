"""features.py — observable command features + discrete state for the controller.

The policy may only use what a real honeypot can observe (NOT the attacker's
hidden intent). It classifies commands by observable traits: verification-style
commands (checksums, running a downloaded binary, download-then-run) are where
real grounding matters and narration gets caught; pure recon is cheap and safe
to narrate because the persona/world-model keep it consistent.

STATE = command type only. Richer state (session phase, recent-probe pressure)
was evaluated, but the optimal action depends only on the command type, so extra
features merely fragmented the table into under-trained substates and hurt the
learned policy. That is itself a finding: the narrate-vs-ground decision here is
near-memoryless (effectively a contextual bandit), which correct Q-learning still
solves (the Bellman update bootstraps off the next command's value).
"""
from __future__ import annotations

import shlex
from enum import IntEnum

State = tuple[int, ...]  # (int(CommandType),)


class CommandType(IntEnum):
    RECON = 0     # ls, uname, ps, ifconfig, whoami - cheap, safe to narrate
    READ = 1      # cat/head/tail of a file
    VERIFY = 2    # md5sum/sha256sum, ./binary, download-then-run - grounding matters
    WRITE = 3     # echo>, touch, cp
    OTHER = 4


_RECON = {"ls", "uname", "ps", "top", "ifconfig", "ip", "netstat", "whoami", "id", "pwd", "w", "arch"}
_READ = {"cat", "head", "tail", "more", "less", "strings"}
_VERIFY = {"md5sum", "sha1sum", "sha256sum", "cksum", "sha512sum"}
_DL = {"wget", "curl", "tftp", "ftpget"}
_WRITE = {"echo", "touch", "cp", "mv", "dd", "tee"}


def classify(command: str) -> CommandType:
    try:
        argv = shlex.split(command)
    except ValueError:
        return CommandType.OTHER
    if not argv:
        return CommandType.OTHER
    cmd = argv[0]
    if cmd.startswith(("./", "../", "/")) or ("/" in cmd and cmd != "/bin/sh"):
        return CommandType.VERIFY        # running a (likely downloaded) local binary
    if cmd in _VERIFY:
        return CommandType.VERIFY
    if cmd in _DL:
        return CommandType.VERIFY        # downloaded content is usually run/checked next
    if cmd in _RECON:
        return CommandType.RECON
    if cmd in _READ:
        return CommandType.READ
    if cmd in _WRITE:
        return CommandType.WRITE
    return CommandType.OTHER


def encode(ctype: CommandType) -> State:
    return (int(ctype),)
