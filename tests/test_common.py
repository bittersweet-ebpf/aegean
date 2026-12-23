#!/usr/bin/env python3
"""Shared helpers for modular Aegean domain tests."""
import ctypes
import fcntl
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORE_DIR = os.path.join(ROOT, "build", "core")
TEST_DIR = os.path.join(ROOT, "build", "tests")
CTL_CLI = os.path.join(ROOT, "tools", "aegeanctl.py")

sys.path.insert(0, os.path.join(ROOT, "tools"))
import aegeanctl as ctl  # noqa: E402


def ensure_root():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)


def run(cmd, check=True, capture=True):
    try:
        return subprocess.run(
            cmd,
            shell=isinstance(cmd, str),
            check=check,
            universal_newlines=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
        )
    except subprocess.CalledProcessError as e:
        if e.output:
            print(f"--- FAILED CMD ({cmd}) ---\n{e.output}\n--- END ---")
        raise


def lsmod_has(name):
    out = run("lsmod").stdout
    return any(line.split()[0] == name for line in out.splitlines()[1:])


def rmmod_if_loaded(name):
    if lsmod_has(name):
        run(f"rmmod {name}")


def unload_all():
    for m in (
        "test_sec",
        "test_trace",
        "test_net",
        "test_core",
        "aegean_sec",
        "aegean_trace",
        "aegean_net",
        "aegean",
    ):
        rmmod_if_loaded(m)


def check_dmesg_clean():
    log = run("dmesg").stdout
    for bad in ("BUG:", "WARNING:", "Call Trace:", "KASAN:", "general protection fault"):
        assert bad not in log, f"kernel issue detected ({bad}):\n{log[-4000:]}"


def ctl_call(ctl_fd, handler, payload=b"", out_cap=1024):
    in_buf = ctypes.create_string_buffer(payload, max(1, len(payload)))
    out_buf = ctypes.create_string_buffer(out_cap)
    req = ctl.AegeanCtlCall()
    req.name = handler.encode()[: ctl.NAME_MAX - 1]
    req.in_ptr = ctypes.addressof(in_buf) if payload else 0
    req.in_len = len(payload)
    req.out_ptr = ctypes.addressof(out_buf)
    req.out_len = out_cap
    fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_CALL, req)
    assert req.retval == 0, f"ctl_call({handler}) retval={req.retval}"
    return out_buf.raw[: req.out_len].decode("utf-8")


class DummyUDPServer:
    def __init__(self, port):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.settimeout(0.2)
        self.stop_evt = threading.Event()
        self.received = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.received.append(data)
            self.sock.sendto(b"SLOW:" + data, addr)

    def close(self):
        self.stop_evt.set()
        self.sock.close()
        self.thread.join(timeout=2)


class DummyTCPServer:
    def __init__(self, port):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stop_evt = threading.Event()
        self.accepted_evt = threading.Event()
        self.received_lines = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _handle(self, conn):
        buf = b""
        conn.settimeout(0.5)
        try:
            while not self.stop_evt.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    self.received_lines.append(line.decode())
                    conn.sendall(b"SLOW:" + line + b"\n")
        except OSError:
            pass
        finally:
            conn.close()

    def _serve(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.accepted_evt.set()
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        self.sock.close()
        self.thread.join(timeout=2)


def recv_exact_lines(sock, count, timeout=3.0):
    sock.settimeout(timeout)
    buf = b""
    lines = []
    while len(lines) < count:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf and len(lines) < count:
            line, buf = buf.split(b"\n", 1)
            lines.append(line.decode())
    return lines


def udp_exchange(port, payload, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(payload, ("127.0.0.1", port))
    data, _ = s.recvfrom(4096)
    s.close()
    return data


def udp_recv_n(port, payload, n, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(payload, ("127.0.0.1", port))
    got = []
    deadline = time.time() + timeout
    while len(got) < n and time.time() < deadline:
        try:
            data, _ = s.recvfrom(4096)
            got.append(data)
        except socket.timeout:
            break
    s.close()
    return got
