"""Test setup_announced: only a real, fresh clean_exit marker pauses the watch-service repair in guard_pass,
for at most 30 s from when it was first seen.

Run: python -X utf8 tools/test-setup-announced.py
"""
import os
import shutil
import sys
import tempfile
import time

import psutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import baitguard as b  # noqa: E402


def mark(text, age):
    with open(b.CLEAN_EXIT, "w") as f:
        f.write(text)
    t = time.time() - age
    os.utime(b.CLEAN_EXIT, (t, t))


def main():
    tmp = tempfile.mkdtemp(prefix="bg_setup_announced_")
    b.CLEAN_EXIT = os.path.join(tmp, "clean_exit")
    try:
        assert not b.setup_announced(), "no marker"
        mark("setup", 5)
        assert b.setup_announced(), "fresh setup marker"
        mark("update", 20)
        assert b.setup_announced(), "fresh update marker"
        mark("setup", 40)
        assert not b.setup_announced(), "marker older than 30 s"
        mark("setup", -3600)
        assert not b.setup_announced(), "marker dated in the future"
        mark("", 5)
        assert not b.setup_announced(), "empty marker"
        mark("hacked", 5)
        assert not b.setup_announced(), "unknown reason"
        # re-touching the marker does not extend the pause: 30 s count from when it was first seen
        mark("setup", 5)
        assert b.setup_announced(), "fresh marker after a gap starts a new pause"
        b._SETUP_SEEN = time.monotonic() - 40  # seen 40 s ago ...
        mark("setup", 1)  # ... and re-touched now
        assert not b.setup_announced(), "re-touched marker extended the pause"
        os.remove(b.CLEAN_EXIT)
        assert not b.setup_announced() and b._SETUP_SEEN is None, "gone marker resets"
        # setting the wall clock back must not stretch the pause (the 30 s run on the monotonic clock)
        real = time.time
        try:
            mark("setup", 1)
            assert b.setup_announced()
            b._SETUP_SEEN = time.monotonic() - 40  # 40 s of real time passed ...
            time.time = lambda: real() - 86400  # ... and the clock was set back a day
            t = time.time()
            os.utime(b.CLEAN_EXIT, (t, t))  # marker kept fresh against the fake clock
            assert not b.setup_announced(), "clock set back stretched the pause"
        finally:
            time.time = real
        # setup killed or power cut: the watch service must not wait for it forever
        boot = time.time() - psutil.boot_time()
        for text, age, died in (("setup", 5, False), ("setup", 700, True), ("update", 700, True),
                                ("setup", boot + 60, True), ("quit", 700, False), ("shutdown", boot + 60, False)):
            mark(text, age)
            assert b.setup_died() is died, (text, age)
            ticks, starts = iter([False, False, True]), []
            b.watch_loop(lambda t: next(ticks), lambda: False, lambda: starts.append(1))
            assert bool(starts) is died, ("watch_loop", text, age)
        os.remove(b.CLEAN_EXIT)
        assert not b.setup_died()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)  # own temp dir only
    print("setup_announced test OK")


if __name__ == "__main__":
    main()
