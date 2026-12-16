"""Test Defender warnings: short text, file names with "; " stay whole, a repeated 1121 writes the full list only once.

Run: python -X utf8 tools/test-defender-warning.py
"""
import os
import queue
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import baitguard as b  # noqa: E402


def main():
    logged, reported = [], []
    b.log = logged.append
    w = b.Watcher(queue.Queue())
    w.report = lambda obj, text, **kw: reported.append((text, kw.get("alarm")))

    def event(i, path):
        b.parse_event = lambda _xml: {"provider": b.DEFENDER_PROVIDER, "id": i, "time": None,
                                      "data": {"Path": path, "Threat Name": "X"}}
        w._process("", live=True)

    many = "file:_C:\\a.exe; regkey:_HKLM\\x; CmdLine:_y"
    for _ in range(5):
        event(1121, many)
    assert len(reported) == 1 and logged == ["Info: " + many], (reported, logged)
    event(1116, many)
    assert reported[-1] == ("hat Schadsoftware gefunden: X in C:\\a.exe\n... weitere Stellen im Protokoll", True)
    crafted = 'file:_C:\\a.exe; CmdLine:_powershell -c "x; file:_evil"'
    event(1116, crafted)
    assert reported[-1] == reported[-2] and logged[-1] == "Info: " + crafted  # same text, raw list in the log
    logged.clear()
    event(1116, "file:_C:\\Rechnung; evil.exe")
    assert reported[-1][0].endswith("in C:\\Rechnung; evil.exe") and not logged, (reported[-1], logged)
    print("defender_warning test OK")


if __name__ == "__main__":
    main()
