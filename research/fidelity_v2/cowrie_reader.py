"""Exercise the real Cowrie virtual filesystem and cat command entirely in memory."""

from importlib.metadata import version

from cowrie.commands.cat import Command_cat
from cowrie.shell.fs import A_CONTENTS, A_SIZE, HoneyPotFilesystem


class Capture(Command_cat):
    """Substitute output sinks for a protocol. Inherit start and output unchanged."""

    def __init__(self, fs):
        self.args = ["/record.txt"]
        self.fs = fs
        self.cwd = "/"
        self.exit_code = 0
        self.chunks = []
        self.finished = False

    def writeBytes(self, chunk):
        self.chunks.append(chunk)

    def errorWrite(self, message):
        raise RuntimeError(message)

    def exit(self):
        self.finished = True


class CowrieReader:
    def __init__(self):
        if version("cowrie") != "3.1.12":
            raise RuntimeError("Use cowrie 3.1.12")
        self.fs = HoneyPotFilesystem("x86_64", "/")
        if not self.fs.mkfile("/record.txt", 0, 0, 0, 0o100644):
            raise RuntimeError("Cannot allocate regular fixture")
        self.node = self.fs.getfile("/record.txt")

    def read(self, raw):
        self.node[A_CONTENTS] = raw
        self.node[A_SIZE] = len(raw)
        cmd = Capture(self.fs)
        cmd.start()
        if not cmd.finished or cmd.exit_code:
            raise RuntimeError("Read did not succeed")
        return b"".join(cmd.chunks)
