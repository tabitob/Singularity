#!/usr/bin/env python3
"""Regression test: interactive c2_session relay must use a raw-ish TTY.

Without termios handling, the local terminal echoes input a second time and
Ctrl-C is delivered as SIGINT to the relay (killing the session) instead of
being forwarded to the remote PTY.  This test drives a real PTY with a fake
target peer and asserts both behaviours.
"""
import hmac
import importlib.util
import os
import pty
import select
import signal
import socket
import struct
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "c2_session", os.path.join(ROOT, "server", "c2_session.py"))
c2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(c2)

SECRET = "0123456789abcdef0123456789abcdef"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Peer:
    def __init__(self, port):
        self.sock = self._connect(port)
        self.key = None
        self.tx = 0
        self.rx = 0
        self._handshake()

    @staticmethod
    def _connect(port):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            try:
                return socket.create_connection(("127.0.0.1", port), 0.5)
            except OSError as e:
                last = e
                time.sleep(0.05)
        raise last

    def _handshake(self):
        s = self.sock
        s.sendall(b"\x16\x03\x01\x00\x18" + b"\x00" * 24)
        cn = os.urandom(16)
        s.sendall(cn)
        sn = c2.recv_exact(s, 16, time.monotonic() + 5)
        self.key = c2.chacha20_xor(cn + sn, SECRET.encode(),
                                   cn[:12], 1)[:32]
        self.send(b"NCH1")      # client ctr 0
        self.tx = 1
        self.rx = 0
        assert self.recv() == b"NCH2"   # server ctr 0; rx becomes 1

    def send(self, data):
        ct = c2.chacha20_xor(data, self.key,
                             c2.frame_nonce(0, self.tx), 0)
        self.sock.sendall(struct.pack(">II", len(ct), self.tx) + ct +
                          c2.mac(self.key, 0, self.tx, ct))
        self.tx += 1

    def recv(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        ln, ctr = struct.unpack(">II", c2.recv_exact(self.sock, 8, deadline))
        self.assert_ctr(ctr)
        ct = c2.recv_exact(self.sock, ln, deadline)
        tag = c2.recv_exact(self.sock, 16, deadline)
        if not hmac.compare_digest(tag, c2.mac(self.key, 1, ctr, ct)):
            raise AssertionError("bad frame tag")
        self.rx += 1
        return c2.chacha20_xor(ct, self.key, c2.frame_nonce(1, ctr), 0)

    def assert_ctr(self, ctr):
        if ctr != self.rx:
            raise AssertionError("unexpected server counter %d != %d"
                                 % (ctr, self.rx))


def read_master(master, timeout=0.5, until=None):
    buf = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if until is not None and until in buf:
            break
        r, _, _ = select.select([master], [], [], 0.05)
        if not r:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    return buf


class TtyRelayTest(unittest.TestCase):
    def test_ctrl_c_forwarded_and_no_local_echo(self):
        port = free_port()
        env = dict(os.environ, TRIGGER_SECRET=SECRET)
        pid, master = pty.fork()
        if pid == 0:
            os.execve(sys.executable, [
                sys.executable, "-u",
                os.path.join(ROOT, "server", "c2_session.py"),
                "--listen", str(port), "--bind", "127.0.0.1",
            ], env)

        peer = None
        try:
            peer = Peer(port)
            # Drain the server's connection/established log lines.
            read_master(master, 0.3)
            peer.send(b"# ")
            self.assertIn(b"# ", read_master(master, 2.0, until=b"# "))

            # Typing must reach the peer exactly once (no local ECHO).
            os.write(master, b"id\n")
            self.assertEqual(peer.recv(), b"id\n")
            echo = read_master(master, 0.2)
            self.assertNotIn(b"id", echo)

            # Ctrl-C is a byte for the remote PTY, not a local SIGINT.
            os.write(master, b"\x03")
            self.assertEqual(peer.recv(), b"\x03")
            wpid, _ = os.waitpid(pid, os.WNOHANG)
            self.assertEqual(wpid, 0, "relay exited on Ctrl-C")

            # The session must still carry commands after Ctrl-C.
            os.write(master, b"echo ok\n")
            self.assertEqual(peer.recv(), b"echo ok\n")
            peer.send(b"ok\r\n")
            self.assertIn(b"ok", read_master(master, 1.0, until=b"ok"))
        finally:
            if peer is not None:
                peer.sock.close()
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
            os.close(master)


if __name__ == "__main__":
    unittest.main()
