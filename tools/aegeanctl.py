#!/usr/bin/env python3
"""aegeanctl - Userspace control CLI for aegean.ko (/dev/aegean_ctl)."""
import argparse
import ctypes
import fcntl
import mmap
import os
import signal
import sys
import time

DEV_PATH = "/dev/aegean_ctl"
ITER_DIR = "/proc/aegean/iter"
STATUS_PATH = "/sys/kernel/debug/aegean/status"
NAME_MAX = 64

# Linux generic _IO / _IOR / _IOW / _IOWR encoding (x86_64 / arm64)
_IOC_NRBITS = 8
_IOC_TYPEBITS = 8
_IOC_SIZEBITS = 14
_IOC_DIRBITS = 2
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_NONE, _IOC_WRITE, _IOC_READ = 0, 1, 2


def _IOC(d, t, nr, size):
    return (
        (d << _IOC_DIRSHIFT)
        | (ord(t) << _IOC_TYPESHIFT)
        | (nr << _IOC_NRSHIFT)
        | (size << _IOC_SIZESHIFT)
    )


def _IO(t, nr):
    return _IOC(_IOC_NONE, t, nr, 0)


def _IOR(t, nr, st):
    return _IOC(_IOC_READ, t, nr, ctypes.sizeof(st))


def _IOW(t, nr, st):
    return _IOC(_IOC_WRITE, t, nr, ctypes.sizeof(st))


def _IOWR(t, nr, st):
    return _IOC(_IOC_READ | _IOC_WRITE, t, nr, ctypes.sizeof(st))


class AegeanCtlInfo(ctypes.Structure):
    _fields_ = [
        ("api_version", ctypes.c_uint32),
        ("active_slots", ctypes.c_uint32),
        ("active_mems", ctypes.c_uint32),
        ("active_slabs", ctypes.c_uint32),
        ("active_ringbufs", ctypes.c_uint32),
        ("active_obj_storages", ctypes.c_uint32),
        ("active_links", ctypes.c_uint32),
        ("active_ctl_handlers", ctypes.c_uint32),
        ("active_iters", ctypes.c_uint32),
        ("_reserved", ctypes.c_uint32),
    ]


class AegeanCtlSlotInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * NAME_MAX),
        ("type", ctypes.c_uint32),
        ("port", ctypes.c_uint16),
        ("chain_len", ctypes.c_uint16),
        ("calls", ctypes.c_uint64),
        ("swaps", ctypes.c_uint64),
    ]


class AegeanCtlListSlots(ctypes.Structure):
    _fields_ = [
        ("max_slots", ctypes.c_uint32),
        ("count", ctypes.c_uint32),
        ("slots_ptr", ctypes.c_uint64),
    ]


class AegeanCtlSlotTarget(ctypes.Structure):
    _fields_ = [
        ("slot_name", ctypes.c_char * NAME_MAX),
        ("entry_name", ctypes.c_char * NAME_MAX),
        ("fd", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


class AegeanCtlOpenMem(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * NAME_MAX),
        ("fd", ctypes.c_int32),
        ("layout_ver", ctypes.c_uint32),
        ("size", ctypes.c_uint64),
        ("map_size", ctypes.c_uint64),
    ]


class AegeanCtlOpenRb(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * NAME_MAX),
        ("fd", ctypes.c_int32),
        ("direction", ctypes.c_uint32),
        ("data_size", ctypes.c_uint64),
        ("map_size", ctypes.c_uint64),
    ]


class AegeanCtlCall(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * NAME_MAX),
        ("in_ptr", ctypes.c_uint64),
        ("in_len", ctypes.c_uint32),
        ("out_len", ctypes.c_uint32),
        ("out_ptr", ctypes.c_uint64),
        ("retval", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


AEGEAN_CTL_GET_INFO = _IOR("A", 0x01, AegeanCtlInfo)
AEGEAN_CTL_LIST_SLOTS = _IOWR("A", 0x02, AegeanCtlListSlots)
AEGEAN_CTL_DETACH_SLOT = _IOW("A", 0x03, AegeanCtlSlotTarget)
AEGEAN_CTL_BIND_LINK = _IOWR("A", 0x04, AegeanCtlSlotTarget)
AEGEAN_CTL_OPEN_MEM = _IOWR("A", 0x05, AegeanCtlOpenMem)
AEGEAN_CTL_OPEN_RINGBUF = _IOWR("A", 0x06, AegeanCtlOpenRb)
AEGEAN_CTL_CALL = _IOWR("A", 0x07, AegeanCtlCall)
AEGEAN_RB_NOTIFY = _IO("A", 0x20)

HOOK_TYPE_NAMES = {
    1: "SOCK_DGRAM",
    2: "SOCK_STREAM",
    3: "SOCK_OPS",
    4: "SOCK_FILTER",
    5: "REUSEPORT",
    6: "PKT",
    7: "LWT",
    8: "RX_HANDLER",
    9: "TRACEPOINT",
    10: "FTRACE",
    11: "KPROBE",
    12: "PERF",
    13: "UPROBE",
    14: "FMOD_RET",
    15: "CGRP_SKB",
    16: "CGRP_SOCK",
    17: "SEC_FS",
}


def open_ctl():
    try:
        return os.open(DEV_PATH, os.O_RDWR)
    except OSError as e:
        sys.exit(f"aegeanctl: failed to open {DEV_PATH}: {e}")


def cmd_status(args):
    fd = open_ctl()
    try:
        info = AegeanCtlInfo()
        fcntl.ioctl(fd, AEGEAN_CTL_GET_INFO, info)
    finally:
        os.close(fd)

    print(
        f"Aegean UAPI v{info.api_version}: "
        f"slots={info.active_slots} mems={info.active_mems} "
        f"slabs={info.active_slabs} ringbufs={info.active_ringbufs} "
        f"obj_storages={info.active_obj_storages} links={info.active_links} "
        f"ctl_handlers={info.active_ctl_handlers} iters={info.active_iters}"
    )
    if args.verbose and os.path.exists(STATUS_PATH):
        print()
        with open(STATUS_PATH, "r", encoding="utf-8") as f:
            sys.stdout.write(f.read())


def cmd_slots(_args):
    fd = open_ctl()
    try:
        arr = (AegeanCtlSlotInfo * 256)()
        req = AegeanCtlListSlots(
            max_slots=256,
            count=0,
            slots_ptr=ctypes.addressof(arr),
        )
        fcntl.ioctl(fd, AEGEAN_CTL_LIST_SLOTS, req)
    finally:
        os.close(fd)

    if req.count == 0:
        print("(no active slots)")
        return
    print(f"{'NAME':<24} {'TYPE':<12} {'PORT':<7} {'CHAIN':<6} {'CALLS':<12} {'SWAPS'}")
    for i in range(req.count):
        s = arr[i]
        tname = HOOK_TYPE_NAMES.get(s.type, str(s.type))
        print(
            f"{s.name.decode():<24} {tname:<12} {s.port:<7} "
            f"{s.chain_len:<6} {s.calls:<12} {s.swaps}"
        )


def cmd_detach(args):
    fd = open_ctl()
    try:
        req = AegeanCtlSlotTarget()
        req.slot_name = args.slot.encode()[: NAME_MAX - 1]
        if args.entry:
            req.entry_name = args.entry.encode()[: NAME_MAX - 1]
        fcntl.ioctl(fd, AEGEAN_CTL_DETACH_SLOT, req)
    finally:
        os.close(fd)
    print(f"detached slot='{args.slot}' entry='{args.entry or args.slot}'")


def cmd_link(args):
    fd = open_ctl()
    try:
        req = AegeanCtlSlotTarget()
        req.slot_name = args.slot.encode()[: NAME_MAX - 1]
        if args.entry:
            req.entry_name = args.entry.encode()[: NAME_MAX - 1]
        fcntl.ioctl(fd, AEGEAN_CTL_BIND_LINK, req)
        link_fd = req.fd
    finally:
        os.close(fd)

    stop = False

    def _on_sig(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)
    print(f"LINK_READY fd={link_fd} slot={args.slot} entry={args.entry or args.slot}", flush=True)
    try:
        while not stop:
            time.sleep(0.2)
    finally:
        os.close(link_fd)


def cmd_call(args):
    fd = open_ctl()
    try:
        in_bytes = args.payload.encode() if args.payload else b""
        in_buf = ctypes.create_string_buffer(in_bytes, max(1, len(in_bytes)))
        out_cap = args.out_cap
        out_buf = ctypes.create_string_buffer(out_cap)

        req = AegeanCtlCall()
        req.name = args.handler.encode()[: NAME_MAX - 1]
        req.in_ptr = ctypes.addressof(in_buf) if in_bytes else 0
        req.in_len = len(in_bytes)
        req.out_ptr = ctypes.addressof(out_buf)
        req.out_len = out_cap

        fcntl.ioctl(fd, AEGEAN_CTL_CALL, req)
        out_data = out_buf.raw[: req.out_len]
    finally:
        os.close(fd)

    print(f"retval={req.retval} out_len={req.out_len}")
    if out_data:
        try:
            print(out_data.decode("utf-8"))
        except UnicodeDecodeError:
            print(out_data.hex())


def cmd_iter(args):
    if args.action == "list":
        if not os.path.isdir(ITER_DIR):
            sys.exit(f"aegeanctl: {ITER_DIR} not found (is aegean loaded?)")
        for name in sorted(os.listdir(ITER_DIR)):
            print(name)
    elif args.action == "read":
        if not args.name:
            sys.exit("aegeanctl: iter read requires <name>")
        path = os.path.join(ITER_DIR, args.name)
        with open(path, "r", encoding="utf-8") as f:
            sys.stdout.write(f.read())


def cmd_mem(args):
    fd = open_ctl()
    try:
        req = AegeanCtlOpenMem()
        req.name = args.name.encode()[: NAME_MAX - 1]
        fcntl.ioctl(fd, AEGEAN_CTL_OPEN_MEM, req)
        mem_fd = req.fd
    finally:
        os.close(fd)

    try:
        with mmap.mmap(mem_fd, req.map_size, mmap.MAP_SHARED, mmap.PROT_READ) as mm:
            n = min(args.length, req.size)
            data = mm[:n]
            print(
                f"mem='{args.name}' ver={req.layout_ver} "
                f"size={req.size} map_size={req.map_size}"
            )
            print(data.hex())
    finally:
        os.close(mem_fd)


def main():
    p = argparse.ArgumentParser(prog="aegeanctl", description="Aegean control CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("status", help="Show global mechanism counts")
    ps.add_argument("-v", "--verbose", action="store_true", help="Also print debugfs status")
    ps.set_defaults(func=cmd_status)

    pl = sub.add_parser("slots", help="List active slots via ioctl")
    pl.set_defaults(func=cmd_slots)

    pd = sub.add_parser("detach", help="Detach an active slot entry")
    pd.add_argument("slot")
    pd.add_argument("entry", nargs="?", default="")
    pd.set_defaults(func=cmd_detach)

    pk = sub.add_parser("link", help="Bind FD-bound auto-detach link and hold")
    pk.add_argument("slot")
    pk.add_argument("entry", nargs="?", default="")
    pk.set_defaults(func=cmd_link)

    pc = sub.add_parser("call", help="Invoke a registered aegean_ctl handler")
    pc.add_argument("handler")
    pc.add_argument("payload", nargs="?", default="")
    pc.add_argument("--out-cap", type=int, default=4096)
    pc.set_defaults(func=cmd_call)

    pi = sub.add_parser("iter", help="List or read /proc/aegean/iter entries")
    pi.add_argument("action", choices=["list", "read"])
    pi.add_argument("name", nargs="?", default="")
    pi.set_defaults(func=cmd_iter)

    pm = sub.add_parser("mem", help="Zero-copy mmap dump of a named aegean_mem")
    pm.add_argument("name")
    pm.add_argument("--length", type=int, default=64)
    pm.set_defaults(func=cmd_mem)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
