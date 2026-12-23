#!/usr/bin/env python3
"""Domain test: core + state + ctl (loads ONLY aegean.ko + test_core.ko)."""
import fcntl
import mmap
import os
import re
import select
import struct
import sys
import time

from test_common import (
    CORE_DIR,
    CTL_CLI,
    ROOT,
    TEST_DIR,
    check_dmesg_clean,
    ctl,
    ctl_call,
    ensure_root,
    lsmod_has,
    run,
    unload_all,
)


def main():
    ensure_root()
    try:
        unload_all()
        run("dmesg -C", check=False)

        print("[test_core] Loading standalone aegean.ko (no domain modules) ...")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean.ko')}")
        assert lsmod_has("aegean")
        assert not lsmod_has("aegean_net")
        status = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "ABI v1" in status, status

        # Reload test_core twice to verify persistent mem reuse across reloads
        run(f"insmod {os.path.join(TEST_DIR, 'test_core.ko')}")
        run("rmmod test_core")
        run(f"insmod {os.path.join(TEST_DIR, 'test_core.ko')} destroy_mem_on_exit=1")

        ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
        try:
            # 1. Zero-copy mem mmap
            mreq = ctl.AegeanCtlOpenMem()
            mreq.name = b"test_core_state"
            fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_MEM, mreq)
            try:
                with mmap.mmap(mreq.fd, mreq.map_size, mmap.MAP_SHARED,
                               mmap.PROT_READ | mmap.PROT_WRITE) as mm:
                    magic, load_cnt, _ = struct.unpack_from("<QQQ", mm, 0)
                    assert magic == 0xAE6EA400CAFEBABE and load_cnt == 2, (magic, load_cnt)
                    struct.pack_into("<Q", mm, 16, 0x1122334455667788)
            finally:
                os.close(mreq.fd)

            # 2. K2U RingBuf epoll + wrap-around (600 records across 64KB ring)
            rreq = ctl.AegeanCtlOpenRb()
            rreq.name = b"test_core_rb_k2u"
            fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, rreq)
            mask = rreq.data_size - 1
            page_sz = mmap.PAGESIZE
            got = []
            try:
                with mmap.mmap(rreq.fd, rreq.map_size, mmap.MAP_SHARED,
                               mmap.PROT_READ | mmap.PROT_WRITE) as rmm:
                    ep = select.epoll()
                    ep.register(rreq.fd, select.EPOLLIN)
                    for start in (0, 300):
                        assert ctl_call(ctl_fd, "test_core_cmd",
                                        f"BURST:{start}:300".encode()) == "sent=300"
                        evts = ep.poll(1.0)
                        assert evts and (evts[0][1] & select.EPOLLIN)
                        prod = struct.unpack_from("<Q", rmm, 64)[0]
                        cons = struct.unpack_from("<Q", rmm, 128)[0]
                        while cons < prod:
                            off = cons & mask
                            rl, rf = struct.unpack_from("<II", rmm, page_sz + off)
                            rsz = (8 + rl + 7) & ~7
                            if not (rf & 1):
                                got.append(struct.unpack_from("<I", rmm, page_sz + off + 8)[0])
                            cons += rsz
                        struct.pack_into("<Q", rmm, 128, cons)
                    ep.close()
            finally:
                os.close(rreq.fd)
            assert got == list(range(600)), f"K2U mismatch len={len(got)}"

            # 3. U2K RingBuf (100 records)
            ureq = ctl.AegeanCtlOpenRb()
            ureq.name = b"test_core_rb_u2k"
            fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, ureq)
            try:
                with mmap.mmap(ureq.fd, ureq.map_size, mmap.MAP_SHARED,
                               mmap.PROT_READ | mmap.PROT_WRITE) as umm:
                    prod = struct.unpack_from("<Q", umm, 64)[0]
                    umask = ureq.data_size - 1
                    for v in range(1, 101):
                        off = prod & umask
                        if ureq.data_size - off < 16:
                            struct.pack_into("<II", umm, page_sz + off, ureq.data_size - off - 8, 1)
                            prod += ureq.data_size - off
                            off = 0
                        struct.pack_into("<III", umm, page_sz + off, 4, 0, v)
                        prod += 16
                    struct.pack_into("<Q", umm, 64, prod)
                    fcntl.ioctl(ureq.fd, ctl.AEGEAN_RB_NOTIFY)
                assert ctl_call(ctl_fd, "test_core_cmd", b"DRAIN_U2K") == "consumed=100 sum=5050"
            finally:
                os.close(ureq.fd)

            # 4. Task obj_storage auto-purge on process exit
            child = (
                f"import sys, os; sys.path.insert(0, {os.path.join(ROOT, 'tools')!r}); "
                "import aegeanctl as c, ctypes, fcntl; "
                "fd = os.open('/dev/aegean_ctl', os.O_RDWR); "
                "ib = ctypes.create_string_buffer(b'TAG_TASK'); "
                "ob = ctypes.create_string_buffer(64); "
                "r = c.AegeanCtlCall(name=b'test_core_cmd', in_ptr=ctypes.addressof(ib), "
                "in_len=8, out_ptr=ctypes.addressof(ob), out_len=64); "
                "fcntl.ioctl(fd, c.AEGEAN_CTL_CALL, r); assert r.retval == 0; os.close(fd)"
            )
            run([sys.executable, "-c", child])
            time.sleep(0.08)

            chk = ctl_call(ctl_fd, "test_core_cmd", b"CHECK")
            m = re.match(r"load=(\d+) sentinel=([0-9a-f]+) dtors=(\d+) kstack=(\d+) ustack=(\d+)", chk)
            assert m and m.group(1) == "2" and m.group(2) == "1122334455667788", chk
            assert int(m.group(3)) >= 1 and int(m.group(4)) >= 2, chk

            # 5. /proc/aegean/iter + aegeanctl CLI
            assert "TEST_CORE_ITER_OK" in open("/proc/aegean/iter/test_core_iter", encoding="utf-8").read()
            assert "ECHO:hi" in run([sys.executable, CTL_CLI, "call", "test_core_echo", "hi"]).stdout
            assert "ringbufs=2" in run([sys.executable, CTL_CLI, "status"]).stdout
        finally:
            os.close(ctl_fd)

        run("rmmod test_core")
        st_after = run("cat /sys/kernel/debug/aegean/status").stdout
        assert "active_timers=0" in st_after and "active_works=0" in st_after
        run("rmmod aegean")
        check_dmesg_clean()
        print("[test_core] PASSED!")
    finally:
        unload_all()


if __name__ == "__main__":
    main()
