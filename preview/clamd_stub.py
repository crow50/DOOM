"""A stand-in for clamd, for make preview only (#218).

Speaks just enough of the clamd protocol for doom.security.uploads: PING and
INSTREAM, in their z (NUL-terminated) and n (newline) forms. A stream holding
the EICAR test string is reported as found, so the refusal path can still be
clicked through. Everything else is reported clean. It is not a scanner and
must never run beside real data.
"""

from __future__ import annotations

import socketserver
import struct

EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


class Handler(socketserver.BaseRequestHandler):
    def _read_command(self) -> tuple[bytes, bytes]:
        command = b""
        while True:
            byte = self.request.recv(1)
            if not byte:
                return command, b"\n"
            if command == b"" and byte in b"zn":
                end = b"\0" if byte == b"z" else b"\n"
                continue
            if byte in (b"\0", b"\n"):
                return command, byte
            command += byte

    def _read_exact(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = self.request.recv(size - len(data))
            if not chunk:
                break
            data += chunk
        return data

    def handle(self) -> None:
        command, end = self._read_command()
        if command == b"PING":
            self.request.sendall(b"PONG" + end)
            return
        if command == b"INSTREAM":
            found = False
            tail = b""
            while True:
                (size,) = struct.unpack("!I", self._read_exact(4) or b"\0\0\0\0")
                if size == 0:
                    break
                chunk = tail + self._read_exact(size)
                found = found or EICAR in chunk
                tail = chunk[-len(EICAR):]
            verdict = b"stream: Eicar-Signature FOUND" if found else b"stream: OK"
            self.request.sendall(verdict + end)
            return
        self.request.sendall(b"UNKNOWN COMMAND" + end)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", 3310), Handler) as server:
        server.serve_forever()
