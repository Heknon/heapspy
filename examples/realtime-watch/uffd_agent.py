"""In-process helper for the `uffdwp` detector of heapspy-watch (Linux 6.7+).

Registers the process's anonymous writable mappings for userfaultfd
asynchronous write-protect tracking (UFFD_FEATURE_WP_ASYNC). The kernel then
records, per page, whether it was written since it was last write-protected;
heapspy-watch reads and re-arms that from outside with the PAGEMAP_SCAN
ioctl on /proc/<pid>/pagemap. A background thread registers mappings that
appear later (new pymalloc arenas, a grown brk heap).

This is the Linux counterpart of allocating the heap with MEM_WRITE_WATCH on
Windows and calling GetWriteWatch; it needs code in the target only to
register memory, never to report.

    import uffd_agent; uffd_agent.start()
"""

import ctypes
import fcntl
import os
import struct
import threading
import time

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
_NR_USERFAULTFD = 323  # x86_64
_UFFD_API = 0xAA
_UFFDIO_API = 0xC018AA3F
_UFFDIO_REGISTER = 0xC020AA00
_UFFDIO_WRITEPROTECT = 0xC018AA06
_FEATURE_WP_UNPOPULATED = 1 << 13
_FEATURE_WP_ASYNC = 1 << 15
_REGISTER_MODE_WP = 1 << 1
_WRITEPROTECT_MODE_WP = 1 << 0


def _heap_ranges():
    out = []
    with open("/proc/self/maps") as f:
        for line in f:
            p = line.split()
            path = p[5] if len(p) > 5 else ""
            if p[1].startswith("rw") and "x" not in p[1] and path in ("", "[heap]"):
                a, b = (int(x, 16) for x in p[0].split("-"))
                out.append((a, b))
    return out


class Agent:
    def __init__(self):
        fd = _libc.syscall(_NR_USERFAULTFD, os.O_CLOEXEC | os.O_NONBLOCK)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "userfaultfd")
        self.fd = fd
        api = bytearray(struct.pack("QQQ", _UFFD_API, _FEATURE_WP_ASYNC | _FEATURE_WP_UNPOPULATED, 0))
        fcntl.ioctl(fd, _UFFDIO_API, api)
        self.done = []  # sorted, merged registered ranges
        self.failed = 0

    def _uncovered(self, a, b):
        """Parts of a..b not in the registered ranges."""
        out, p = [], a
        for s, e in self.done:
            if e <= p:
                continue
            if s >= b:
                break
            if s > p:
                out.append((p, s))
            p = max(p, e)
            if p >= b:
                break
        if p < b:
            out.append((p, b))
        return out

    def register_new(self):
        """Register (and write-protect) only the parts not registered yet, so
        what the kernel recorded for the old parts is kept."""
        n = 0
        for a, b in _heap_ranges():
            for p, q in self._uncovered(a, b):
                try:
                    r = bytearray(struct.pack("QQQQ", p, q - p, _REGISTER_MODE_WP, 0))
                    fcntl.ioctl(self.fd, _UFFDIO_REGISTER, r)
                    w = bytearray(struct.pack("QQQ", p, q - p, _WRITEPROTECT_MODE_WP))
                    fcntl.ioctl(self.fd, _UFFDIO_WRITEPROTECT, w)
                    self.done.append((p, q))
                    n += 1
                except OSError:
                    self.failed += 1
        self.done.sort()
        merged = []
        for s, e in self.done:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self.done = merged
        return n


def start(interval=0.2):
    agent = Agent()
    agent.register_new()

    def loop():
        while True:
            time.sleep(interval)
            agent.register_new()

    threading.Thread(target=loop, daemon=True, name="uffd-agent").start()
    return agent
