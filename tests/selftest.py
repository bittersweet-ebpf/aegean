#!/usr/bin/env python3
"""End-to-end mechanism-layer selftest for aegean.ko."""
import os
import re
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORE_KO = os.path.join(ROOT, "build", "core", "aegean.ko")
TEST_KO = os.path.join(ROOT, "build", "tests", "selftest.ko")
DGRAM_PORT = 19998
STREAM_PORT = 19999


def run(cmd, check=True, capture=True):
    return subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        universal_newlines=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )


def dmesg_tail():
    return run("dmesg | tail -n 120").stdout


def lsmod_has(name):
    out = run("lsmod").stdout
    return any(line.split()[0] == name for line in out.splitlines()[1:])


def rmmod_if_loaded(name):
    if lsmod_has(name):
        run(f"rmmod {name}")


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


def udp_exchange(payload, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(payload, ("127.0.0.1", DGRAM_PORT))
    data, _ = s.recvfrom(4096)
    s.close()
    return data


def udp_recv_n(payload, n, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(payload, ("127.0.0.1", DGRAM_PORT))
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


def main():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    udp_srv = None
    tcp_srv = None
    try:
        rmmod_if_loaded("selftest")
        rmmod_if_loaded("aegean")
        run("dmesg -C", check=False)

        print("[1/8] Loading aegean.ko ...")
        run(f"insmod {CORE_KO}")
        assert lsmod_has("aegean")
        status = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "SOCK_DGRAM + SOCK_STREAM" in status, status

        print("[2/8] Starting dummy UDP/TCP servers bound before plugin load ...")
        udp_srv = DummyUDPServer(DGRAM_PORT)
        tcp_srv = DummyTCPServer(STREAM_PORT)

        print("[3/8] Loading selftest.ko (v1) ...")
        run(f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT}")

        print("      Testing SOCK_DGRAM PASS / REPLY / DROP / 1-to-N emit ...")
        assert udp_exchange(b"PING") == b"PONG"
        parts = udp_recv_n(b"MULTI", 3)
        assert parts == [b"PART1", b"PART2", b"PART3"], f"1-to-N emit failed: {parts}"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.4)
        s.sendto(b"DROPME", ("127.0.0.1", DGRAM_PORT))
        dropped = False
        try:
            s.recvfrom(4096)
        except socket.timeout:
            dropped = True
        s.close()
        assert dropped, "DROPME should not produce a reply"
        assert udp_exchange(b"PASSME") == b"SLOW:PASSME"
        assert udp_srv.received == [b"PASSME"], f"userspace leaked fast UDP: {udp_srv.received}"
        print("      OK: dgram verdicts and 1-to-N emit passed")

        print("      Testing SOCK_STREAM verdicts and pipelining ...")
        tcp_srv.accepted_evt.clear()
        c = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        assert tcp_srv.accepted_evt.wait(timeout=2.0), "TCP server did not accept"
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        c.sendall(b"FAST\n")
        assert recv_exact_lines(c, 1) == ["FAST_OK"]

        c.sendall(b"FA")
        time.sleep(0.03)
        c.sendall(b"ST\n")
        assert recv_exact_lines(c, 1) == ["FAST_OK"]

        c.sendall(b"SILENT\nFAST\n")
        assert recv_exact_lines(c, 1) == ["FAST_OK"]

        c.sendall(b"HELLO\n")
        assert recv_exact_lines(c, 1) == ["SLOW:HELLO"]

        c.sendall(b"FAST\nFAST\nWORLD\n")
        lines = recv_exact_lines(c, 3)
        assert lines == ["FAST_OK", "FAST_OK", "SLOW:WORLD"], f"pipeline order: {lines}"
        assert tcp_srv.received_lines == ["HELLO", "WORLD"], (
            f"userspace leaked fast cmds: {tcp_srv.received_lines}"
        )

        c.sendall(b"WORLD2\nFAST\n")
        lines = recv_exact_lines(c, 2)
        assert lines == ["SLOW:WORLD2", "SLOW:FAST"], f"slow-ordered pipeline: {lines}"

        c.sendall(b"FAST\n")
        assert recv_exact_lines(c, 1) == ["FAST_OK"]
        print("      OK: stream verdicts and pipelining passed")

        print("[4/8] Unloading selftest while UDP socket and TCP connection stay open ...")
        run("rmmod selftest")
        assert udp_exchange(b"PING") == b"SLOW:PING"
        c.sendall(b"AFTER_UNLOAD\n")
        assert recv_exact_lines(c, 1) == ["SLOW:AFTER_UNLOAD"]
        c.close()
        print("      OK: live sockets restored to the native stack")

        dbg = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "selftest_state" in dbg, f"persistent mem missing:\n{dbg}"

        print("[5/8] Reloading selftest (mem reuse + hot-swap + stress) ...")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_hotswap=1 stress_iters=100 destroy_mem_on_exit=1"
        )
        assert udp_exchange(b"PING") == b"PONG_V2"

        tcp_srv.accepted_evt.clear()
        c2 = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        assert tcp_srv.accepted_evt.wait(timeout=2.0), "TCP server did not accept c2"
        c2.sendall(b"FAST\n")
        assert recv_exact_lines(c2, 1) == ["FAST_V2"]
        c2.close()
        print("      OK: hot-replaced callbacks served PONG_V2 / FAST_V2")

        print("\n--- /sys/kernel/debug/aegean/status ---")
        print(run("cat /sys/kernel/debug/aegean/status").stdout)

        run("rmmod selftest")
        log = dmesg_tail()
        assert "reused=1 load_count=2" in log, f"persistent memory was not reused:\n{log}"
        assert "stress loop passed (100 iterations)" in log, f"stress loop failed:\n{log}"
        m = re.search(
            r"stats:.*dgram_reply=(\d+).*multi=(\d+).*dgram_tx=(\d+).*dgram_v2=(\d+).*"
            r"stream_tx=(\d+).*stream_v2=(\d+)",
            log,
        )
        assert m, f"missing stats line in dmesg:\n{log}"
        dgram_reply, multi, dgram_tx, dgram_v2, stream_tx, stream_v2 = map(int, m.groups())
        assert dgram_reply >= 1 and multi >= 1 and dgram_tx >= 1 and dgram_v2 >= 1, (
            f"unexpected dgram counters: reply={dgram_reply} multi={multi} "
            f"tx={dgram_tx} v2={dgram_v2}"
        )
        assert stream_tx >= 2 and stream_v2 >= 1, (
            f"unexpected stream counters: tx={stream_tx} v2={stream_v2}"
        )

        print("[6/8] Binding a fresh UDP socket after plugin load (kretprobe path) ...")
        run(f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT}")
        late = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        late.bind(("127.0.0.1", DGRAM_PORT + 10))
        late.close()
        # Re-bind the service port after the original dummy server is closed.
        udp_srv.close()
        udp_srv = DummyUDPServer(DGRAM_PORT)
        time.sleep(0.05)
        assert udp_exchange(b"PING") == b"PONG"
        print("      OK: late UDP bind intercepted")
        run("rmmod selftest")

        print("[7/8] Testing Phase 0: multi-policy chains, EXCL, scope filter & managed timer/wq drain ...")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_phase0=1 destroy_mem_on_exit=1"
        )
        # UDP chain: wrong_ns(5, skipped) -> match_ns(8, SCOPED) -> high(10, HI_HIGH_V2) -> low(20, PING)
        assert udp_exchange(b"HI") == b"HI_HIGH_V2", "dgram high-priority hot-replaced entry failed"
        assert udp_exchange(b"SCOPED") == b"SCOPED_OK", "dgram matching netns scope failed"
        assert udp_exchange(b"PING") == b"PONG", "dgram pass-through to low-priority entry failed"
        assert udp_exchange(b"FALLBACK") == b"SLOW:FALLBACK", "dgram chain fallback to userspace failed"

        # TCP chain: high(10, CHAIN\n) -> low(20, FAST\n) -> userspace
        tcp_srv.accepted_evt.clear()
        c3 = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        assert tcp_srv.accepted_evt.wait(timeout=2.0), "TCP server did not accept c3"
        c3.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c3.sendall(b"CHAIN\nFAST\nFALLBACK\n")
        lines3 = recv_exact_lines(c3, 3)
        assert lines3 == ["CHAIN_HIGH", "FAST_OK", "SLOW:FALLBACK"], f"stream chain order: {lines3}"
        c3.close()

        status_p0 = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "chain=4" in status_p0 and "entry=high" in status_p0 and "entry=low" in status_p0, (
            f"unexpected Phase 0 status dump:\n{status_p0}"
        )
        assert "[Managed Async]" in status_p0, f"missing Managed Async section:\n{status_p0}"

        p0_log = dmesg_tail()
        assert "phase0 async+excl passed" in p0_log, f"phase0 async+excl check missing:\n{p0_log}"
        print("      OK: multi-policy chains, scope filter, EXCL, and timer/wq drain passed")

        print("[8/8] Unloading aegean.ko and checking dmesg ...")
        run("rmmod selftest")
        status_after = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "active_timers=0" in status_after and "active_works=0" in status_after, (
            f"async leak detected:\n{status_after}"
        )
        run("rmmod aegean")
        full_log = run("dmesg").stdout
        for bad in ("BUG:", "WARNING:", "Call Trace:", "KASAN:", "general protection fault"):
            assert bad not in full_log, f"kernel issue detected ({bad}):\n{full_log}"

        print("\nALL AEGEAN MECHANISM-LAYER SELFTESTS PASSED!")
    finally:
        if udp_srv is not None:
            udp_srv.close()
        if tcp_srv is not None:
            tcp_srv.close()
        rmmod_if_loaded("selftest")
        rmmod_if_loaded("aegean")


if __name__ == "__main__":
    main()
