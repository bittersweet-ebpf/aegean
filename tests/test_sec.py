#!/usr/bin/env python3
"""Domain test: container cgroup v2 & security (loads aegean.ko + aegean_sec.ko + test_sec.ko)."""
import os
import re
import signal
import socket
import subprocess
import sys

from test_common import (
    CORE_DIR,
    CTL_CLI,
    TEST_DIR,
    check_dmesg_clean,
    ctl,
    ctl_call,
    ensure_root,
    run,
    unload_all,
)

BASE_PORT = 20010


def main():
    ensure_root()
    cgrp_dir = "/sys/fs/cgroup/aegean_sec_test"
    cgrp_sub = "/sys/fs/cgroup/aegean_sec_test/sub"
    ns_name = "aegean_sec_ns"
    secret = "/tmp/aegean_sec_secret"
    try:
        unload_all()
        run("dmesg -C", check=False)

        with open(secret, "w", encoding="utf-8") as f:
            f.write("SECRET\n")
        for d in (cgrp_sub, cgrp_dir):
            if os.path.isdir(d):
                os.rmdir(d)
        os.mkdir(cgrp_dir)
        os.mkdir(cgrp_sub)
        cid = os.stat(cgrp_dir).st_ino

        run(f"ip netns del {ns_name} 2>/dev/null || true")
        run(f"ip netns add {ns_name}")
        run(f"ip netns exec {ns_name} ip link set lo up")

        print("[test_sec] Loading aegean.ko + aegean_sec.ko + test_sec.ko ...")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean.ko')}")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean_sec.ko')}")
        run(f"insmod {os.path.join(TEST_DIR, 'test_sec.ko')} base_port={BASE_PORT}")

        ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
        try:
            assert ctl_call(ctl_fd, "test_sec_ctl", f"ATTACH:{cid}:{secret}".encode()) == "sec_attached"

            # Host unaffected
            open("/dev/null", "r").close()
            open(secret, "r").close()
            hs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            hs.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
            hs.close()

            container_py = (
                "import socket, threading\n"
                f"us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.bind(('127.0.0.1', {BASE_PORT})); us.settimeout(0.2)\n"
                "uc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                f"try:\n    uc.sendto(b'DROP', ('127.0.0.1', {BASE_PORT}))\nexcept PermissionError:\n    pass\n"
                "dropped = False\n"
                "try:\n    us.recvfrom(64)\nexcept socket.timeout:\n    dropped = True\n"
                "assert dropped; uc.close(); us.close()\n"
                f"srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                f"srv.bind(('127.0.0.1', {BASE_PORT + 2})); srv.listen(4)\n"
                "def _acc():\n    c, _ = srv.accept(); c.sendall(b'HIJACKED\\n'); c.close()\n"
                "th = threading.Thread(target=_acc, daemon=True); th.start()\n"
                f"cli = socket.create_connection(('127.0.0.1', {BASE_PORT + 1}), timeout=2.0)\n"
                "assert cli.recv(64) == b'HIJACKED\\n'; cli.close(); th.join(timeout=2); srv.close()\n"
                "sopt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "opt_denied = False\n"
                "try:\n    sopt.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)\nexcept PermissionError:\n    opt_denied = True\n"
                "sopt.close(); assert opt_denied\n"
                f"for t in ('/dev/null', {secret!r}, '/proc/sys/kernel/hostname'):\n"
                "    denied = False\n"
                "    try:\n        open(t, 'r').close()\n    except PermissionError:\n        denied = True\n"
                "    assert denied, t\n"
                "print('CONTAINER_OK')\n"
            )
            cgrp_procs = os.path.join(cgrp_sub, "cgroup.procs")
            out = run([
                "bash", "-c",
                'echo $$ > "$1" && exec ip netns exec "$2" "$3" -c "$4"',
                "_", cgrp_procs, ns_name, sys.executable, container_py,
            ]).stdout.strip()
            assert out == "CONTAINER_OK", out

            # kill -9 controller auto-recovers /dev/null
            lp = subprocess.Popen(
                [sys.executable, CTL_CLI, "link", "test_sec_dev"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )
            assert lp.stdout.readline().startswith("LINK_READY")
            os.kill(lp.pid, signal.SIGKILL)
            lp.wait(timeout=3)

            rout = run([
                "bash", "-c",
                'echo $$ > "$1" && exec ip netns exec "$2" "$3" -c "$4"',
                "_", cgrp_procs, ns_name, sys.executable,
                "open('/dev/null', 'r').close(); print('RECOVERED')",
            ]).stdout.strip()
            assert rout == "RECOVERED", rout

            st = ctl_call(ctl_fd, "test_sec_ctl", b"STATS")
            m = re.match(r"skb_drops=(\d+) conn_rw=(\d+) opt_denies=(\d+) fs_denies=(\d+)", st)
            assert m and all(int(x) >= 1 for x in m.groups()) and int(m.group(4)) >= 3, st
            print(f"[test_sec] Stats: {st}")
        finally:
            os.close(ctl_fd)

        run("rmmod test_sec")
        run("rmmod aegean_sec")
        run("rmmod aegean")
        check_dmesg_clean()
        print("[test_sec] PASSED!")
    finally:
        run(f"ip netns del {ns_name} 2>/dev/null || true", check=False)
        for d in (cgrp_sub, cgrp_dir):
            if os.path.isdir(d):
                try:
                    os.rmdir(d)
                except OSError:
                    pass
        if os.path.exists(secret):
            os.remove(secret)
        unload_all()


if __name__ == "__main__":
    main()
