#!/usr/bin/env python3
"""End-to-end mechanism-layer selftest for aegean.ko."""
import ctypes
import fcntl
import mmap
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORE_KO = os.path.join(ROOT, "build", "core", "aegean.ko")
TEST_KO = os.path.join(ROOT, "build", "tests", "selftest.ko")
CTL_CLI = os.path.join(ROOT, "tools", "aegeanctl.py")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import aegeanctl as ctl  # noqa: E402
DGRAM_PORT = 19998
STREAM_PORT = 19999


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
            print(f"--- FAILED CMD OUTPUT ({cmd}) ---\n{e.output}\n--- END ---")
        raise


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


def run_phase1_userspace_tests():
    ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
    try:
        # 1. Zero-copy mem mmap (read magic & write sentinel visible in kernel)
        mreq = ctl.AegeanCtlOpenMem()
        mreq.name = b"selftest_state"
        fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_MEM, mreq)
        assert mreq.fd >= 0 and mreq.map_size >= 4096
        try:
            with mmap.mmap(mreq.fd, mreq.map_size, mmap.MAP_SHARED,
                           mmap.PROT_READ | mmap.PROT_WRITE) as mm:
                magic, load_cnt, sentinel = struct.unpack_from("<QQQ", mm, 0)
                assert magic == 0xAE6EA400CAFEBABE, f"bad mmap magic: {magic:#x}"
                struct.pack_into("<Q", mm, 16, 0x1122334455667788)
        finally:
            os.close(mreq.fd)

        # 2. K2U RingBuf: epoll wakeup + multi-wrap throughput (2500 records across 64KB ring)
        rreq = ctl.AegeanCtlOpenRb()
        rreq.name = b"selftest_rb_k2u"
        fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, rreq)
        rb_fd = rreq.fd
        assert rb_fd >= 0 and rreq.direction == 1 and rreq.data_size == 65536
        data_size = rreq.data_size
        mask = data_size - 1
        page_sz = mmap.PAGESIZE
        try:
            with mmap.mmap(rb_fd, rreq.map_size, mmap.MAP_SHARED,
                           mmap.PROT_READ | mmap.PROT_WRITE) as rmm:
                rb_magic, rb_ver = struct.unpack_from("<II", rmm, 0)
                assert rb_magic == 0xAE6E0101 and rb_ver == 1

                ep = select.epoll()
                ep.register(rb_fd, select.EPOLLIN)

                got_seqs = []
                total_records = 2500
                batch = 250
                t0 = time.monotonic()
                for start in range(0, total_records, batch):
                    res = ctl_call(ctl_fd, "selftest_rb_ctl",
                                   f"BURST:{start}:{batch}".encode())
                    assert res == f"sent={batch}", f"burst failed: {res}"

                    evts = ep.poll(1.0)
                    assert evts and (evts[0][1] & select.EPOLLIN), "epoll did not wake up"

                    prod_pos = struct.unpack_from("<Q", rmm, 64)[0]
                    cons_pos = struct.unpack_from("<Q", rmm, 128)[0]
                    while cons_pos < prod_pos:
                        off = cons_pos & mask
                        rec_len, rec_flags = struct.unpack_from("<II", rmm, page_sz + off)
                        rec_sz = (8 + rec_len + 7) & ~7
                        if not (rec_flags & 1):
                            seq, pad = struct.unpack_from("<II", rmm, page_sz + off + 8)
                            assert pad == 0x5A5A5A5A
                            got_seqs.append(seq)
                        cons_pos += rec_sz
                    struct.pack_into("<Q", rmm, 128, cons_pos)
                dt = time.monotonic() - t0
                ep.close()

                drops = struct.unpack_from("<Q", rmm, 72)[0]
                assert drops == 0, f"unexpected K2U drops: {drops}"
                assert got_seqs == list(range(total_records)), (
                    f"K2U sequence mismatch: len={len(got_seqs)}"
                )
                print(
                    f"      OK: K2U ringbuf epoll+wrap ({total_records} recs, "
                    f"0 drops, {total_records / max(dt, 1e-6):.0f} rec/s)"
                )
        finally:
            os.close(rb_fd)

        # 3. U2K RingBuf: userspace writes 500 records -> kernel drains & checksums
        ureq = ctl.AegeanCtlOpenRb()
        ureq.name = b"selftest_rb_u2k"
        fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, ureq)
        ufd = ureq.fd
        assert ufd >= 0 and ureq.direction == 2 and ureq.data_size == 65536
        try:
            with mmap.mmap(ufd, ureq.map_size, mmap.MAP_SHARED,
                           mmap.PROT_READ | mmap.PROT_WRITE) as umm:
                prod_pos = struct.unpack_from("<Q", umm, 64)[0]
                u_mask = ureq.data_size - 1
                expected_sum = 0
                for v in range(1, 501):
                    rec_sz = 16  # 8B hdr + 4B payload aligned to 8
                    off = prod_pos & u_mask
                    rem = ureq.data_size - off
                    if rem < rec_sz:
                        struct.pack_into("<II", umm, page_sz + off, rem - 8, 1)
                        prod_pos += rem
                        off = 0
                    struct.pack_into("<III", umm, page_sz + off, 4, 0, v)
                    prod_pos += rec_sz
                    expected_sum += v
                struct.pack_into("<Q", umm, 64, prod_pos)
                fcntl.ioctl(ufd, ctl.AEGEAN_RB_NOTIFY)

            ures = ctl_call(ctl_fd, "selftest_rb_ctl", b"DRAIN_U2K")
            assert ures == f"consumed=500 sum={expected_sum}", f"U2K mismatch: {ures}"
            print(f"      OK: U2K ringbuf drained ({ures})")
        finally:
            os.close(ufd)

        # 4. Object local storage automatic destructor on task exit (anti-leak)
        child_script = (
            f"import sys, os; sys.path.insert(0, {os.path.join(ROOT, 'tools')!r}); "
            "import aegeanctl as c, ctypes, fcntl; "
            "fd = os.open('/dev/aegean_ctl', os.O_RDWR); "
            "ib = ctypes.create_string_buffer(b'TAG_TASK'); "
            "ob = ctypes.create_string_buffer(128); "
            "r = c.AegeanCtlCall(name=b'selftest_rb_ctl', in_ptr=ctypes.addressof(ib), "
            "in_len=8, out_ptr=ctypes.addressof(ob), out_len=128); "
            "fcntl.ioctl(fd, c.AEGEAN_CTL_CALL, r); "
            "assert r.retval == 0; os.close(fd)"
        )
        run([sys.executable, "-c", child_script])
        time.sleep(0.08)  # allow sched_process_free + RCU callback

        chk = ctl_call(ctl_fd, "selftest_rb_ctl", b"CHECK_ALL")
        m = re.match(r"sentinel=([0-9a-f]+) task_dtors=(\d+) kstack=(\d+) ustack=(\d+)", chk)
        assert m, f"bad CHECK_ALL output: {chk}"
        assert m.group(1) == "1122334455667788", f"mmap sentinel not seen by kernel: {chk}"
        assert int(m.group(2)) >= 1, f"task obj_storage dtor did not fire on exit: {chk}"
        assert int(m.group(3)) >= 2, f"kernel stack trace empty: {chk}"
        print(f"      OK: mem mmap + obj_storage auto-purge + stack_trace ({chk})")

        # 5. aegean_iter (/proc/aegean/iter) + aegeanctl CLI verification
        for builtin in ("slots", "tasks", "selftest_custom"):
            p = os.path.join("/proc/aegean/iter", builtin)
            assert os.path.exists(p), f"missing iterator {p}"
        custom_txt = open("/proc/aegean/iter/selftest_custom", encoding="utf-8").read()
        assert "AEGEAN_ITER_OK" in custom_txt, custom_txt
        cli_status = run([sys.executable, CTL_CLI, "status"]).stdout
        assert "Aegean UAPI v1:" in cli_status and "ringbufs=2" in cli_status, cli_status
        cli_echo = run([sys.executable, CTL_CLI, "call", "selftest_echo", "hi_aegean"]).stdout
        assert "ECHO:hi_aegean" in cli_echo, cli_echo
        cli_slots = run([sys.executable, CTL_CLI, "slots"]).stdout
        assert "selftest_dgram" in cli_slots, cli_slots
        print("      OK: /proc/aegean/iter + aegeanctl CLI passed")

        # 6. FD-bound auto-detach on kill -9 (bpf_link FD equivalent)
        assert udp_exchange(b"PING") == b"PONG"
        proc = subprocess.Popen(
            [sys.executable, CTL_CLI, "link", "selftest_dgram"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        ready_line = proc.stdout.readline().strip()
        assert ready_line.startswith("LINK_READY"), f"link helper failed: {ready_line}"
        assert udp_exchange(b"PING") == b"PONG"
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=3)
        # Immediately after kill -9, kernel must have detached selftest_dgram
        assert udp_exchange(b"PING") == b"SLOW:PING", "kill -9 did not auto-detach slot!"
        print("      OK: kill -9 FD-bound auto-detach verified")
    finally:
        os.close(ctl_fd)


def run_phase2_userspace_tests(tcp_srv):
    ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
    flt_srv = None
    rw_srv = None
    rp_socks = []
    ns_name = "aegean_p2_ns"
    try:
        # 1. TCP cross-connection send/mirror + on_close + kernel active connect
        c_dst = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        c_dst.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c_dst.sendall(b"REG_DST\n")
        assert recv_exact_lines(c_dst, 1) == ["DST_OK"]

        c_src = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        c_src.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c_src.sendall(b"MIRROR:HELLO\n")
        assert recv_exact_lines(c_src, 1) == ["SRC_OK"]
        assert recv_exact_lines(c_dst, 1) == ["MIRRORED:HELLO"]
        c_src.close()
        c_dst.close()
        time.sleep(0.05)

        tcp_srv.received_lines.clear()
        cres = ctl_call(ctl_fd, "selftest_p2_ctl", b"CONNECT")
        assert cres.startswith("connected="), f"active connect failed: {cres}"
        time.sleep(0.05)
        assert "BACKEND_PING" in tcp_srv.received_lines, (
            f"kernel active connect payload not seen: {tcp_srv.received_lines}"
        )
        print(f"      OK: TCP cross-conn mirror, on_close & active connect ({cres})")

        # 2. SOCK_FILTER (UDP allow vs drop)
        flt_port = DGRAM_PORT + 5
        flt_srv = DummyUDPServer(flt_port)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.sendto(b"ALLOW", ("127.0.0.1", flt_port))
        assert s.recvfrom(4096)[0] == b"SLOW:ALLOW"
        s.sendto(b"BLOCK_ME", ("127.0.0.1", flt_port))
        blocked = False
        try:
            s.recvfrom(4096)
        except socket.timeout:
            blocked = True
        s.close()
        assert blocked, "SOCK_FILTER failed to drop BLOCK_ME"
        print("      OK: SOCK_FILTER allow/drop passed")

        # 3. REUSEPORT custom steering between 2 SO_REUSEPORT UDP sockets
        rp_port = DGRAM_PORT + 6
        for _ in range(2):
            rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            rs.bind(("127.0.0.1", rp_port))
            rs.settimeout(0.5)
            rp_socks.append(rs)

        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for idx, tag in ((0, b"TO0_pkt"), (1, b"TO1_pkt")):
            for _ in range(5):
                tx.sendto(tag, ("127.0.0.1", rp_port))
            for _ in range(5):
                data, _ = rp_socks[idx].recvfrom(1024)
                assert data == tag, f"reuseport steered wrong data: {data}"
        tx.close()
        print("      OK: REUSEPORT deterministic steering passed (5+5 pkts)")

        # 4. L3 PKT flow_dissect + in-place rewrite + csum update + LWT encap_ip4
        rw_port = DGRAM_PORT + 7
        rw_srv = DummyUDPServer(rw_port)
        s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s2.settimeout(1.0)
        s2.sendto(b"REWRITE_ME", ("127.0.0.1", rw_port))
        got = s2.recvfrom(4096)[0]
        s2.close()
        assert got == b"SLOW:REWRITTEN!", f"L3 rewrite failed: {got}"
        eres = ctl_call(ctl_fd, "selftest_p2_ctl", b"ENCAP_TEST")
        assert eres == "encap_ok", f"LWT encap_ip4 failed: {eres}"
        print("      OK: L3 PKT flow_dissect + rewrite + csum + LWT encap passed")

        # 5. Multi-netns isolation: init_net gets INIT_NS, new ip netns gets OTHER_NS
        assert udp_exchange(b"NSCHECK") == b"INIT_NS"
        run(f"ip netns del {ns_name} 2>/dev/null || true")
        run(f"ip netns add {ns_name}")
        run(f"ip netns exec {ns_name} ip link set lo up")
        ns_py = (
            "import socket; "
            f"srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            f"srv.bind(('127.0.0.1', {DGRAM_PORT})); "
            f"cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            "cli.settimeout(1.5); "
            f"cli.sendto(b'NSCHECK', ('127.0.0.1', {DGRAM_PORT})); "
            "print(cli.recvfrom(1024)[0].decode()); "
            "cli.close(); srv.close()"
        )
        ns_out = run(["ip", "netns", "exec", ns_name, sys.executable, "-c", ns_py]).stdout.strip()
        assert ns_out == "OTHER_NS", f"multi-netns isolation failed: {ns_out!r}"

        st = ctl_call(ctl_fd, "selftest_p2_ctl", b"STATS")
        m = re.match(
            r"closes=(\d+) sock_ops=(\d+) l3_rw=(\d+) l2=(\d+) initns=(\d+) otherns=(\d+)",
            st,
        )
        assert m, f"bad phase2 stats: {st}"
        closes, sock_ops, l3_rw, l2_hits, initns, otherns = map(int, m.groups())
        assert closes >= 2 and sock_ops >= 2 and l3_rw >= 1 and l2_hits >= 1, st
        assert initns >= 1 and otherns >= 1, st
        print(f"      OK: multi-netns + L2/L3 + SOCK_OPS verified ({st})")
    finally:
        run(f"ip netns del {ns_name} 2>/dev/null || true", check=False)
        for rs in rp_socks:
            rs.close()
        if rw_srv is not None:
            rw_srv.close()
        if flt_srv is not None:
            flt_srv.close()
        os.close(ctl_fd)


def run_phase3_userspace_tests():
    ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
    bin_c = "/tmp/aegean_uprobe_test.c"
    bin_exe = "/tmp/aegean_uprobe_test"
    try:
        # 1. Read PMU / software perf_event samples from K2U ringbuf via epoll
        rreq = ctl.AegeanCtlOpenRb()
        rreq.name = b"selftest_p3_perf_rb"
        fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, rreq)
        rb_fd = rreq.fd
        assert rb_fd >= 0 and rreq.data_size == 65536
        mask = rreq.data_size - 1
        page_sz = mmap.PAGESIZE
        perf_ips = []
        try:
            with mmap.mmap(rb_fd, rreq.map_size, mmap.MAP_SHARED,
                           mmap.PROT_READ | mmap.PROT_WRITE) as rmm:
                # Burn CPU briefly (~30ms) to guarantee SW_CPU_CLOCK overflow samples
                t_end = time.monotonic() + 0.04
                x = 0
                while time.monotonic() < t_end:
                    x += 1

                ep = select.epoll()
                ep.register(rb_fd, select.EPOLLIN)
                evts = ep.poll(1.0)
                ep.close()
                assert evts and (evts[0][1] & select.EPOLLIN), "perf ringbuf did not wake epoll"

                prod_pos = struct.unpack_from("<Q", rmm, 64)[0]
                cons_pos = struct.unpack_from("<Q", rmm, 128)[0]
                while cons_pos < prod_pos:
                    off = cons_pos & mask
                    rec_len, rec_flags = struct.unpack_from("<II", rmm, page_sz + off)
                    rec_sz = (8 + rec_len + 7) & ~7
                    if not (rec_flags & 1) and rec_len >= 16:
                        ip, cpu, pid = struct.unpack_from("<QII", rmm, page_sz + off + 8)
                        perf_ips.append(ip)
                    cons_pos += rec_sz
                struct.pack_into("<Q", rmm, 128, cons_pos)
        finally:
            os.close(rb_fd)
        assert len(perf_ips) >= 5 and any(ip != 0 for ip in perf_ips), (
            f"too few perf samples from ringbuf: {len(perf_ips)}"
        )
        print(f"      OK: PERF -> K2U ringbuf delivered {len(perf_ips)} samples")

        # 2. Build tiny ELF binary and test kernel uprobe/uretprobe + zero-copy aegean_utrace.h
        utrace_inc = os.path.join(ROOT, "tools")
        with open(bin_c, "w", encoding="utf-8") as f:
            f.write(
                '#include <stdio.h>\n'
                '#include <stdint.h>\n'
                '#include "aegean_utrace.h"\n'
                '__attribute__((noinline)) long aegean_test_target(long v) {\n'
                '    asm volatile("" : "+r"(v));\n'
                '    return v * 2;\n'
                '}\n'
                'int main(void) {\n'
                '    struct aegean_utrace_ring r;\n'
                '    long sum = 0;\n'
                '    for (int i = 0; i < 5; i++) sum += aegean_test_target(42);\n'
                '    if (aegean_utrace_open(&r, "selftest_p3_utrace_rb") != 0) return 2;\n'
                '    for (uint32_t i = 0; i < 100; i++) {\n'
                '        if (aegean_utrace_emit(&r, &i, sizeof(i)) != 0) return 3;\n'
                '    }\n'
                '    aegean_utrace_close(&r);\n'
                '    return (sum == 420) ? 0 : 1;\n'
                '}\n'
            )
        run(["gcc", "-O2", f"-I{utrace_inc}", bin_c, "-o", bin_exe])
        # Compute exact file offset of aegean_test_target via readelf
        syms = run(["readelf", "-sW", bin_exe]).stdout
        sym_vaddr = None
        for line in syms.splitlines():
            parts = line.split()
            if parts and parts[-1] == "aegean_test_target":
                sym_vaddr = int(parts[1], 16)
                break
        assert sym_vaddr is not None, f"symbol not found in {bin_exe}"
        # Map virtual address -> file offset via PT_LOAD program headers
        phdrs = run(["readelf", "-lW", bin_exe]).stdout
        file_off = None
        for line in phdrs.splitlines():
            parts = line.split()
            if parts and parts[0] == "LOAD":
                p_off = int(parts[1], 16)
                p_vaddr = int(parts[2], 16)
                p_filesz = int(parts[4], 16)
                if p_vaddr <= sym_vaddr < p_vaddr + p_filesz:
                    file_off = sym_vaddr - p_vaddr + p_off
                    break
        assert file_off is not None, "could not map symbol vaddr to ELF file offset"

        ares = ctl_call(ctl_fd, "selftest_p3_ctl",
                        f"UPROBE_ATTACH:{bin_exe}:{file_off:x}".encode())
        assert ares == "uprobe_ok", ares
        run([bin_exe])
        dres = ctl_call(ctl_fd, "selftest_p3_ctl", b"DRAIN_UTRACE")
        assert dres == "utrace=100", f"utrace drain mismatch: {dres}"
        ctl_call(ctl_fd, "selftest_p3_ctl", b"UPROBE_DETACH")

        # 3. Verify all Phase 3 tracing counters + fmod_ret log
        st = ctl_call(ctl_fd, "selftest_p3_ctl", b"STATS")
        m = re.match(
            r"tp=(\d+) ft=(\d+) kpe=(\d+) kpr=(\d+) perf=(\d+) "
            r"upe=(\d+) upr=(\d+) upl=(-?\d+) ut=(\d+)",
            st,
        )
        assert m, f"bad phase3 stats: {st}"
        tp, ft, kpe, kpr, perf, upe, upr, upl, ut = map(int, m.groups())
        assert tp >= 5 and ft >= 5 and kpe >= 1 and kpr >= 1 and perf >= 5, st
        assert upe == 5 and upr == 5 and upl == 84 and ut == 100, st
        log = dmesg_tail()
        assert "phase3 fmod_ret+klp check passed" in log, log
        print(f"      OK: TP/FTRACE/KPROBE/UPROBE/UTRACE/FMOD_RET verified ({st})")
    finally:
        for p in (bin_c, bin_exe):
            if os.path.exists(p):
                os.remove(p)
        os.close(ctl_fd)


def run_phase4_userspace_tests():
    ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
    cgrp_dir = "/sys/fs/cgroup/aegean_p4_test"
    cgrp_sub = "/sys/fs/cgroup/aegean_p4_test/sub"
    ns_name = "aegean_p4_ns"
    secret_path = "/tmp/aegean_p4_secret"
    try:
        with open(secret_path, "w", encoding="utf-8") as f:
            f.write("TOP_SECRET\n")

        if os.path.isdir(cgrp_sub):
            os.rmdir(cgrp_sub)
        if os.path.isdir(cgrp_dir):
            os.rmdir(cgrp_dir)
        os.mkdir(cgrp_dir)
        os.mkdir(cgrp_sub)
        cgrp_id = os.stat(cgrp_dir).st_ino

        run(f"ip netns del {ns_name} 2>/dev/null || true")
        run(f"ip netns add {ns_name}")
        run(f"ip netns exec {ns_name} ip link set lo up")

        ares = ctl_call(ctl_fd, "selftest_p4_ctl",
                        f"ATTACH:{cgrp_id}:{secret_path}".encode())
        assert ares == "p4_attached", ares

        # Host process (outside cgroup) must remain completely unaffected!
        with open("/dev/null", "r") as f:
            assert f.read() == ""
        with open(secret_path, "r") as f:
            assert f.read().strip() == "TOP_SECRET"
        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        ts.close()

        # Run container probe inside child cgroup (verifies SUBTREE match!) + netns
        drop_port = DGRAM_PORT + 11
        orig_port = DGRAM_PORT + 12
        redir_port = DGRAM_PORT + 13
        container_py = (
            "import errno, os, socket, threading\n"
            # 1. CGRP_SKB EGRESS drop on drop_port
            f"us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.bind(('127.0.0.1', {drop_port})); us.settimeout(0.2)\n"
            f"uc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            f"try:\n"
            f"    uc.sendto(b'DROP', ('127.0.0.1', {drop_port}))\n"
            f"except PermissionError:\n"
            f"    pass\n"
            "got_drop = False\n"
            "try:\n"
            "    us.recvfrom(64)\n"
            "except socket.timeout:\n"
            "    got_drop = True\n"
            "assert got_drop, 'CGRP_SKB failed to block egress UDP'\n"
            "uc.close(); us.close()\n"
            # 2. CGRP_SOCK CONNECT port rewrite (orig_port -> redir_port)
            f"srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            f"srv.bind(('127.0.0.1', {redir_port})); srv.listen(4)\n"
            "def _accept():\n"
            "    c, _ = srv.accept(); c.sendall(b'HIJACKED_OK\\n'); c.close()\n"
            "th = threading.Thread(target=_accept, daemon=True); th.start()\n"
            f"cli = socket.create_connection(('127.0.0.1', {orig_port}), timeout=2.0)\n"
            "assert cli.recv(64) == b'HIJACKED_OK\\n', 'CGRP_SOCK connect rewrite failed'\n"
            "cli.close(); th.join(timeout=2); srv.close()\n"
            # 3. CGRP_SOCK SETSOCKOPT EPERM
            "sopt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "opt_denied = False\n"
            "try:\n"
            "    sopt.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)\n"
            "except PermissionError:\n"
            "    opt_denied = True\n"
            "sopt.close()\n"
            "assert opt_denied, 'CGRP_SOCK setsockopt EPERM failed'\n"
            # 4. SEC_FS EPERM on /dev/null, secret_path, and /proc/sys/kernel/hostname
            f"for target in ('/dev/null', {secret_path!r}, '/proc/sys/kernel/hostname'):\n"
            "    denied = False\n"
            "    try:\n"
            "        open(target, 'r').close()\n"
            "    except PermissionError:\n"
            "        denied = True\n"
            "    assert denied, f'SEC_FS failed to deny {target}'\n"
            "print('CONTAINER_OK')\n"
        )
        cgrp_procs = os.path.join(cgrp_sub, "cgroup.procs")
        cout = run([
            "bash", "-c",
            'echo $$ > "$1" && exec ip netns exec "$2" "$3" -c "$4"',
            "_", cgrp_procs, ns_name, sys.executable, container_py,
        ]).stdout.strip()
        assert cout == "CONTAINER_OK", f"container test failed: {cout!r}"

        # 5. Bind FD link to /dev/null SEC_FS slot, kill -9 controller -> verify auto-recovery!
        link_proc = subprocess.Popen(
            [sys.executable, CTL_CLI, "link", "selftest_p4_sec_dev"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        rline = link_proc.stdout.readline().strip()
        assert rline.startswith("LINK_READY"), f"p4 link failed: {rline}"
        os.kill(link_proc.pid, signal.SIGKILL)
        link_proc.wait(timeout=3)

        recover_py = "open('/dev/null', 'r').close(); print('RECOVERED_OK')\n"
        rout = run([
            "bash", "-c",
            'echo $$ > "$1" && exec ip netns exec "$2" "$3" -c "$4"',
            "_", cgrp_procs, ns_name, sys.executable, recover_py,
        ]).stdout.strip()
        assert rout == "RECOVERED_OK", f"auto-recovery after kill -9 failed: {rout!r}"

        st = ctl_call(ctl_fd, "selftest_p4_ctl", b"STATS")
        m = re.match(r"skb_drops=(\d+) conn_rw=(\d+) opt_denies=(\d+) fs_denies=(\d+)", st)
        assert m, f"bad phase4 stats: {st}"
        skb_d, conn_rw, opt_d, fs_d = map(int, m.groups())
        assert skb_d >= 1 and conn_rw >= 1 and opt_d >= 1 and fs_d >= 3, st
        print(f"      OK: cgroup v2 + netns container isolation & kill -9 auto-recovery passed ({st})")
    finally:
        run(f"ip netns del {ns_name} 2>/dev/null || true", check=False)
        for d in (cgrp_sub, cgrp_dir):
            if os.path.isdir(d):
                try:
                    os.rmdir(d)
                except OSError:
                    pass
        if os.path.exists(secret_path):
            os.remove(secret_path)
        os.close(ctl_fd)


def main():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    udp_srv = None
    tcp_srv = None
    try:
        rmmod_if_loaded("selftest")
        rmmod_if_loaded("aegean")
        run("dmesg -C", check=False)

        print("[1/12] Loading aegean.ko ...")
        run(f"insmod {CORE_KO}")
        assert lsmod_has("aegean")
        status = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "SOCK_DGRAM + SOCK_STREAM" in status, status

        print("[2/12] Starting dummy UDP/TCP servers bound before plugin load ...")
        udp_srv = DummyUDPServer(DGRAM_PORT)
        tcp_srv = DummyTCPServer(STREAM_PORT)

        print("[3/12] Loading selftest.ko (v1) ...")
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

        print("[4/12] Unloading selftest while UDP socket and TCP connection stay open ...")
        run("rmmod selftest")
        assert udp_exchange(b"PING") == b"SLOW:PING"
        c.sendall(b"AFTER_UNLOAD\n")
        assert recv_exact_lines(c, 1) == ["SLOW:AFTER_UNLOAD"]
        c.close()
        print("      OK: live sockets restored to the native stack")

        dbg = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "selftest_state" in dbg, f"persistent mem missing:\n{dbg}"

        print("[5/12] Reloading selftest (mem reuse + hot-swap + stress) ...")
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

        print("[6/12] Binding a fresh UDP socket after plugin load (kretprobe path) ...")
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

        print("[7/12] Testing Phase 0: multi-policy chains, EXCL, scope filter & managed timer/wq drain ...")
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

        print("[8/12] Testing Phase 1: mem mmap, slab, bidirectional ringbuf, obj_storage, iter & kill -9 FD link ...")
        run("rmmod selftest")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_phase1=1 destroy_mem_on_exit=1"
        )
        run_phase1_userspace_tests()

        print("[9/12] Testing Phase 2: net_sock (mirror/connect/ops/filter/reuseport) & net_pkt (L2/L3/LWT/netns) ...")
        run("rmmod selftest")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_phase2=1 destroy_mem_on_exit=1"
        )
        run_phase2_userspace_tests(tcp_srv)

        print("[10/12] Testing Phase 3: tracepoint, multi-ftrace, kprobe/kretprobe, perf->ringbuf, uprobe, utrace & fmod_ret ...")
        run("rmmod selftest")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_phase3=1 destroy_mem_on_exit=1"
        )
        run_phase3_userspace_tests()

        print("[11/12] Testing Phase 4: cgroup v2 + netns container (CGRP_SKB/SOCK/SOCKOPT + SEC_FS -EPERM + kill -9 recovery) ...")
        run("rmmod selftest")
        run(
            f"insmod {TEST_KO} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT} "
            f"test_phase4=1 destroy_mem_on_exit=1"
        )
        run_phase4_userspace_tests()

        print("[12/12] Unloading aegean.ko and checking dmesg ...")
        run("rmmod selftest")
        status_after = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "active_timers=0" in status_after and "active_works=0" in status_after, (
            f"async leak detected:\n{status_after}"
        )
        assert "active_fd_links=0" in status_after, f"fd link leak:\n{status_after}"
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
