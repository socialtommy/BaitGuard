"""Test log_summary: the "Ereignisse (10 min)" summary is written once, even if two writers fire together.

log_summary matches on the line start (the key), not the whole line, so counts that differ by a few still
dedup. The time of the last summary per key sits in a stamp file next to the log - so the check does not
depend on how much else was logged - and check+write run under a named mutex, so two processes cannot
both pass the check.

Run: python -X utf8 tools/test-log-summary.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import baitguard as b  # noqa: E402

KEY = "Ereignisse (10 min):"


def reset():
    open(b.LOG, "w").close()
    stamp = os.path.join(os.path.dirname(b.LOG), "summary-stamp.json")
    if os.path.exists(stamp):
        os.remove(stamp)
    return stamp


def count(key=KEY):
    return sum(1 for l in open(b.LOG, encoding="utf-8") if key in l)


def main():
    tmp = tempfile.mkdtemp(prefix="bg_log_summary_")
    b.LOG = os.path.join(tmp, "events.log")
    try:
        # the real race pair: same key, counts differ by one -> second is skipped
        reset()
        b.log_summary(KEY, KEY + " 778 x Auditing 4663, 762 x Sysmon 9")
        b.log_summary(KEY, KEY + " 779 x Auditing 4663, 763 x Sysmon 9")
        assert count() == 1, open(b.LOG, encoding="utf-8").read()

        # a summary older than 15 s must NOT suppress the next one
        stamp = reset()
        json.dump({KEY: time.time() - 16}, open(stamp, "w", encoding="utf-8"))
        b.log_summary(KEY, KEY + " 2 x A")
        assert count() == 1

        # a different key (CPU) is independent
        reset()
        b.log_summary(KEY, KEY + " 5 x A")
        b.log_summary("CPU (10 min):", "CPU (10 min): MainThread 0.1 %")
        assert count() == 1 and count("CPU (10 min):") == 1

        # a burst of other lines in between - more than 8 KB - must not matter
        reset()
        b.log_summary(KEY, KEY + " 5 x A")
        for i in range(60):
            b.log("Info: filler %03d " % i + "x" * 280)
        assert os.path.getsize(b.LOG) > 16384
        b.log_summary(KEY, KEY + " 6 x A")
        assert count() == 1, "burst hid the summary"

        # a broken stamp file must not stop the summary
        stamp = reset()
        open(stamp, "w").write("{not json")
        b.log_summary(KEY, KEY + " 7 x A")
        assert count() == 1

        # processes firing at the same moment: the named mutex lets only one write
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child = ("import sys,time; sys.path.insert(0, sys.argv[1]); import baitguard as b; b.LOG = sys.argv[2]; "
                 "t = float(sys.argv[3]); time.sleep(max(0, t - time.time())); "
                 "b.log_summary('Ereignisse (10 min):', 'Ereignisse (10 min): ' + sys.argv[4])")
        for run in range(10):
            reset()
            start = time.time() + 4  # all import first, then fire together
            procs = [subprocess.Popen([sys.executable, "-X", "utf8", "-c", child, here, b.LOG, str(start), n],
                                      stdin=subprocess.DEVNULL)
                     for n in ("762 x Sysmon 9", "763 x Sysmon 9", "764 x Sysmon 9")]
            for pr in procs:
                pr.wait(timeout=60)
            assert count() == 1, "run %d: %d lines from three processes" % (run, count())

        # B53-1: plain log() from three processes at once must lose no line (named mutex, not only a thread lock)
        many = ("import sys,time; sys.path.insert(0, sys.argv[1]); import baitguard as b; b.LOG = sys.argv[2]; "
                "t = float(sys.argv[3]); time.sleep(max(0, t - time.time())); "
                "[b.log('Zeile %s %d ' % (sys.argv[4], i) + 'x' * 100) for i in range(300)]")
        reset()
        start = time.time() + 4
        procs = [subprocess.Popen([sys.executable, "-X", "utf8", "-c", many, here, b.LOG, str(start), n],
                                  stdin=subprocess.DEVNULL) for n in "abc"]
        for pr in procs:
            pr.wait(timeout=90)
        assert count("Zeile ") == 900, "%d of 900 lines from three processes" % count("Zeile ")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)  # own temp dir only
    print("log_summary test OK")


if __name__ == "__main__":
    main()
