#!/usr/bin/env python3
"""Domain test: tracing & fmod_ret (loads aegean.ko + aegean_trace.ko + test_trace.ko)."""
import fcntl
import mmap
import os
import re
import select
import struct
import time

from test_common import (
    CORE_DIR,
    ROOT,
    TEST_DIR,
    check_dmesg_clean,
    ctl,
    ctl_call,
    ensure_root,
    run,
    unload_all,
)


def main():
    ensure_root()
    bin_c = "/tmp/aegean_uprobe_test.c"
    bin_exe = "/tmp/aegean_uprobe_test"
    try:
        unload_all()
        run("dmesg -C", check=False)

        print("[test_trace] Loading aegean.ko + aegean_trace.ko + test_trace.ko ...")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean.ko')}")
        run(f"insmod {os.path.join(CORE_DIR, 'aegean_trace.ko')}")
        run(f"insmod {os.path.join(TEST_DIR, 'test_trace.ko')}")

        ctl_fd = os.open(ctl.DEV_PATH, os.O_RDWR)
        try:
            # 1. PERF -> K2U ringbuf via epoll
            rreq = ctl.AegeanCtlOpenRb()
            rreq.name = b"test_trace_perf_rb"
            fcntl.ioctl(ctl_fd, ctl.AEGEAN_CTL_OPEN_RINGBUF, rreq)
            mask = rreq.data_size - 1
            page_sz = mmap.PAGESIZE
            ips = []
            try:
                with mmap.mmap(rreq.fd, rreq.map_size, mmap.MAP_SHARED,
                               mmap.PROT_READ | mmap.PROT_WRITE) as rmm:
                    t_end = time.monotonic() + 0.04
                    x = 0
                    while time.monotonic() < t_end:
                        x += 1
                    ep = select.epoll()
                    ep.register(rreq.fd, select.EPOLLIN)
                    evts = ep.poll(1.0)
                    ep.close()
                    assert evts and (evts[0][1] & select.EPOLLIN)
                    prod = struct.unpack_from("<Q", rmm, 64)[0]
                    cons = struct.unpack_from("<Q", rmm, 128)[0]
                    while cons < prod:
                        off = cons & mask
                        rl, rf = struct.unpack_from("<II", rmm, page_sz + off)
                        rsz = (8 + rl + 7) & ~7
                        if not (rf & 1) and rl >= 16:
                            ips.append(struct.unpack_from("<Q", rmm, page_sz + off + 8)[0])
                        cons += rsz
                    struct.pack_into("<Q", rmm, 128, cons)
            finally:
                os.close(rreq.fd)
            assert len(ips) >= 5 and any(ip != 0 for ip in ips)

            # 2. Uprobe/uretprobe + zero-copy tools/aegean_utrace.h
            with open(bin_c, "w", encoding="utf-8") as f:
                f.write(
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
                    '    if (aegean_utrace_open(&r, "test_trace_utrace_rb") != 0) return 2;\n'
                    '    for (uint32_t i = 0; i < 100; i++) {\n'
                    '        if (aegean_utrace_emit(&r, &i, sizeof(i)) != 0) return 3;\n'
                    '    }\n'
                    '    aegean_utrace_close(&r);\n'
                    '    return (sum == 420) ? 0 : 1;\n'
                    '}\n'
                )
            run(["gcc", "-O2", f"-I{os.path.join(ROOT, 'tools')}", bin_c, "-o", bin_exe])
            sym_vaddr = None
            for line in run(["readelf", "-sW", bin_exe]).stdout.splitlines():
                parts = line.split()
                if parts and parts[-1] == "aegean_test_target":
                    sym_vaddr = int(parts[1], 16)
                    break
            file_off = None
            for line in run(["readelf", "-lW", bin_exe]).stdout.splitlines():
                parts = line.split()
                if parts and parts[0] == "LOAD":
                    p_off, p_vaddr, p_filesz = int(parts[1], 16), int(parts[2], 16), int(parts[4], 16)
                    if p_vaddr <= sym_vaddr < p_vaddr + p_filesz:
                        file_off = sym_vaddr - p_vaddr + p_off
                        break
            assert file_off is not None

            assert ctl_call(ctl_fd, "test_trace_ctl",
                            f"UPROBE_ATTACH:{bin_exe}:{file_off:x}".encode()) == "uprobe_ok"
            run([bin_exe])
            assert ctl_call(ctl_fd, "test_trace_ctl", b"DRAIN_UTRACE") == "utrace=100"
            ctl_call(ctl_fd, "test_trace_ctl", b"UPROBE_DETACH")

            st = ctl_call(ctl_fd, "test_trace_ctl", b"STATS")
            m = re.match(
                r"tp=(\d+) ft=(\d+) kpe=(\d+) kpr=(\d+) perf=(\d+) upe=(\d+) upr=(\d+) upl=(-?\d+) ut=(\d+)",
                st,
            )
            assert m, st
            tp, ft, kpe, kpr, perf, upe, upr, upl, ut = map(int, m.groups())
            assert tp >= 5 and ft >= 5 and kpe >= 1 and kpr >= 1 and perf >= 5, st
            assert upe == 5 and upr == 5 and upl == 84 and ut == 100, st
            print(f"[test_trace] Stats: {st} (perf_rb={len(ips)})")
        finally:
            os.close(ctl_fd)

        run("rmmod test_trace")
        run("rmmod aegean_trace")
        run("rmmod aegean")
        check_dmesg_clean()
        print("[test_trace] PASSED!")
    finally:
        for p in (bin_c, bin_exe):
            if os.path.exists(p):
                os.remove(p)
        unload_all()


if __name__ == "__main__":
    main()
