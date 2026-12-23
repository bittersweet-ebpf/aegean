#!/usr/bin/env python3
"""Domain test: network (loads aegean.ko + aegean_net.ko + test_net.ko)."""
import os
import re
import signal
import socket
import subprocess
import sys
import time

from test_common import (
    CORE_DIR,
    CTL_CLI,
    DummyTCPServer,
    DummyUDPServer,
    TEST_DIR,
    check_dmesg_clean,
    ctl,
    ctl_call,
    ensure_root,
    recv_exact_lines,
    run,
    udp_exchange,
    udp_recv_n,
    unload_all,
)

DGRAM_PORT = 19998
STREAM_PORT = 19999


def main():
    ensure_root()
    udp_srv = None
    tcp_srv = None
    flt_srv = None
    rw_srv = None
    rp_socks = []
    ns_name = "aegean_test_net_ns"
    try:
        unload_all()
        run("dmesg -C", check=False)

        print("[test_net] Loading aegean.ko + aegean_net.ko ...")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean.ko')}")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean_net.ko')}")

        udp_srv = DummyUDPServer(DGRAM_PORT)
        tcp_srv = DummyTCPServer(STREAM_PORT)
        run(f"insmod {os.path.join(TEST_DIR, 'test_net.ko')} dgram_port={DGRAM_PORT} stream_port={STREAM_PORT}")

        # Verify module refcount blocks rmmod aegean_net while slots are active
        res = run("rmmod aegean_net", check=False)
        assert res.returncode != 0, "rmmod aegean_net should fail while slots are active!"

        # 1. Dgram multi-policy chain + hot-replaced high + scope + 1-to-N emit
        assert udp_exchange(DGRAM_PORT, b"HI") == b"HI_V2"
        assert udp_exchange(DGRAM_PORT, b"PING") == b"PONG"
        assert udp_recv_n(DGRAM_PORT, b"MULTI", 3) == [b"PART1", b"PART2", b"PART3"]
        assert udp_exchange(DGRAM_PORT, b"PASSME") == b"SLOW:PASSME"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.sendto(b"DROPME", ("127.0.0.1", DGRAM_PORT))
        dropped = False
        try:
            s.recvfrom(64)
        except socket.timeout:
            dropped = True
        s.close()
        assert dropped

        # 2. Stream chain + pipelining + cross-conn mirror + active connect + on_close
        c_dst = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        c_dst.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c_dst.sendall(b"REG_DST\n")
        assert recv_exact_lines(c_dst, 1) == ["DST_OK"]

        c_src = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        c_src.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c_src.sendall(b"CHAIN\nFA")
        time.sleep(0.02)
        c_src.sendall(b"ST\nSILENT\nMIRROR:HELLO\nWORLD\n")
        assert recv_exact_lines(c_src, 4) == ["CHAIN_OK", "FAST_OK", "SRC_OK", "SLOW:WORLD"]
        assert recv_exact_lines(c_dst, 1) == ["MIRRORED:HELLO"]
        c_src.close()
        c_dst.close()

        ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
        try:
            tcp_srv.received_lines.clear()
            assert ctl_call(ctl_fd, "test_net_ctl", b"CONNECT").startswith("connected=")
            time.sleep(0.05)
            assert "BACKEND_PING" in tcp_srv.received_lines

            # 3. SOCK_FILTER
            flt_srv = DummyUDPServer(DGRAM_PORT + 5)
            assert udp_exchange(DGRAM_PORT + 5, b"ALLOW") == b"SLOW:ALLOW"
            sf = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sf.settimeout(0.3)
            sf.sendto(b"BLOCK_ME", ("127.0.0.1", DGRAM_PORT + 5))
            blocked = False
            try:
                sf.recvfrom(64)
            except socket.timeout:
                blocked = True
            sf.close()
            assert blocked

            # 4. REUSEPORT steering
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
                for _ in range(4):
                    tx.sendto(tag, ("127.0.0.1", rp_port))
                for _ in range(4):
                    assert rp_socks[idx].recvfrom(64)[0] == tag
            tx.close()

            # 5. L3 rewrite + flow_dissect + csum + LWT encap
            rw_srv = DummyUDPServer(DGRAM_PORT + 7)
            assert udp_exchange(DGRAM_PORT + 7, b"REWRITE_ME") == b"SLOW:REWRITTEN!"
            assert ctl_call(ctl_fd, "test_net_ctl", b"ENCAP") == "encap_ok"

            # 6. Multi-netns isolation
            assert udp_exchange(DGRAM_PORT, b"NSCHECK") == b"INIT_NS"
            run(f"ip netns del {ns_name} 2>/dev/null || true")
            run(f"ip netns add {ns_name}")
            run(f"ip netns exec {ns_name} ip link set lo up")
            ns_py = (
                "import socket; "
                f"srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(('127.0.0.1', {DGRAM_PORT})); "
                f"cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.settimeout(1.5); "
                f"cli.sendto(b'NSCHECK', ('127.0.0.1', {DGRAM_PORT})); "
                "print(cli.recvfrom(1024)[0].decode()); cli.close(); srv.close()"
            )
            assert run(["ip", "netns", "exec", ns_name, sys.executable, "-c", ns_py]).stdout.strip() == "OTHER_NS"

            # 7. kill -9 FD-bound link auto-detach on entry 'high' while 'low' stays alive!
            lp = subprocess.Popen(
                [sys.executable, CTL_CLI, "link", "test_net_dgram", "high"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )
            assert lp.stdout.readline().startswith("LINK_READY")
            os.kill(lp.pid, signal.SIGKILL)
            lp.wait(timeout=3)
            assert udp_exchange(DGRAM_PORT, b"HI") == b"SLOW:HI"
            assert udp_exchange(DGRAM_PORT, b"PING") == b"PONG"

            st = ctl_call(ctl_fd, "test_net_ctl", b"STATS")
            m = re.match(
                r"closes=(\d+) sock_ops=(\d+) l3_rw=(\d+) l2=(\d+) initns=(\d+) otherns=(\d+) dtx=(\d+) stx=(\d+)",
                st,
            )
            assert m, st
            vals = list(map(int, m.groups()))
            assert vals[0] >= 3 and vals[1] >= 2 and vals[2] >= 1 and vals[3] >= 1, st
            assert vals[4] >= 1 and vals[5] >= 1 and vals[6] >= 1 and vals[7] >= 1, st
            print(f"[test_net] Stats: {st}")
        finally:
            os.close(ctl_fd)

        # Live unload restores native sockets
        c_live = socket.create_connection(("127.0.0.1", STREAM_PORT), timeout=2.0)
        run("rmmod test_net")
        assert udp_exchange(DGRAM_PORT, b"PING") == b"SLOW:PING"
        c_live.sendall(b"AFTER_UNLOAD\n")
        assert recv_exact_lines(c_live, 1) == ["SLOW:AFTER_UNLOAD"]
        c_live.close()

        run("rmmod aegean_net")
        run("rmmod aegean")
        check_dmesg_clean()
        print("[test_net] PASSED!")
    finally:
        run(f"ip netns del {ns_name} 2>/dev/null || true", check=False)
        for rs in rp_socks:
            rs.close()
        for srv in (rw_srv, flt_srv, tcp_srv, udp_srv):
            if srv is not None:
                srv.close()
        unload_all()


if __name__ == "__main__":
    main()
