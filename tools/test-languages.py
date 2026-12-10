"""Language test: checks every built-in language in every window (main window, alert, dialogs, update window, tray,
event texts). Usage:  python tools/test-languages.py   (needs: pip install playwright && playwright install chromium)

Language test: checks every built-in language in every window. Fails (exit 1) on missing keys, untranslated
strings that fell back to English or German, cut-off text, and JavaScript errors."""
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import baitguard as bg  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

LANGS = [l for l in bg.LANGS if l != "auto"]
OTHER = [l for l in LANGS if l not in ("de", "en")]
problems = []


def bad(msg):
    problems.append(msg)


# Words that are the same in several languages (brands, technical terms, numbers) - not a translation error
SAME_OK = re.compile(r"^[^A-Za-zÀ-ÿА-я]*$|^(OK|Sysmon|PID|Info|Defender|Windows|PowerShell|DNS|BaitGuard|Auto|Explorer|Manipulation|Version\s?|\.txt.*)$")


# Words that really are the same in that language as in English (cognates, not a translation error)
COGNATES = {"*": {"fInfo", "cPid", "ok", "sysmon"}, "fr": {"cAct", "action", "active"}, "pl": {"cProg"}, "tr": {"cProg"}}
TRAY_COGNATES = {("fr", 3)}


def same_word(a):
    return len(a.strip()) <= 3 or bool(SAME_OK.match(a.strip()))


# ---------------------------------------------------------------- 1. Python tables
for l in LANGS:
    if l != "de" and l != "en" and set(bg.EVENT_TEXT.get(l, {})) != set(bg.EVENT_KEYS):
        bad(f"{l}: EVENT_TEXT unvollstaendig")
    if l != "de":  # every event/log text has its own translation (no English fallback)
        own = dict(bg.EN) if l == "en" else {**bg.EVENT_TEXT[l], **bg.ACCESS_I18N[l], **bg.MORE_I18N[l]}
        missing = [k for k, _ in bg.EN if k not in own]
        if missing:
            bad(f"{l}: {len(missing)} event/log texts without translation, e.g. {missing[:3]}")
    for name, tab, n in (("TRAY_TEXT", bg.TRAY_TEXT, 8), ("UPDATER_TEXT", bg.UPDATER_TEXT, 8), ("UPDATER_BTN", bg.UPDATER_BTN, 5)):
        if l not in tab:
            bad(f"{l}: {name} missing")
        elif len(tab[l]) != n or not all(isinstance(x, str) and x.strip() for x in tab[l]):
            bad(f"{l}: {name} hat leere oder falsch viele Eintraege")
    # Event texts: really translated? (not German, not empty)
    if l not in ("de",):
        for key in bg.EVENT_KEYS:
            t = bg.translate(key, l)
            if not t.strip():
                bad(f"{l}: Ereignistext leer: {key!r}")
            elif l != "en" and t == key and not same_word(key):
                bad(f"{l}: event text not translated: {key!r}")
            elif l != "en" and t == bg.translate(key, "en") and not same_word(t):
                bad(f"{l}: Ereignistext nur englisch: {key!r}")
for tab, name in ((bg.TRAY_TEXT, "TRAY_TEXT"), (bg.UPDATER_TEXT, "UPDATER_TEXT"), (bg.UPDATER_BTN, "UPDATER_BTN")):
    for l in OTHER:
        for i, (own, en) in enumerate(zip(tab[l], tab["en"])):
            if own == en and not same_word(own) and (l, i) not in TRAY_COGNATES:
                bad(f"{l}: {name}[{i}] is English: {own!r}")

# ---------------------------------------------------------------- 2. UI texts (dashboard.html)
html = open(os.path.join(ROOT, "ui", "dashboard.html"), encoding="utf-8").read()
tmp = os.path.join(tempfile.gettempdir(), "bg_langtest.html")
open(tmp, "w", encoding="utf-8").write(html)
ALERT = os.path.join(tempfile.gettempdir(), "bg_langtest_alert.html")
open(ALERT, "w", encoding="utf-8").write(html.replace("<script>", "<script>window.BG_ALERT=2;", 1))

DE_ROWS = [
    {"id": 1, "time": "14:02:11", "prog": "chrome.exe", "process": "C:\\x\\chrome.exe", "pid": 8812, "obj": "Login Data", "object": "Login Data",
     "what": "liest echte Passwoerter/Cookies von Chrome", "action": "Info", "reaction": None, "frozen": False, "alarm": False},
    {"id": 2, "time": "14:21:57", "prog": "evil.exe", "process": "C:\\x\\evil.exe", "pid": 31337, "obj": "default_wallet", "object": "C:\\x\\default_wallet",
     "what": "gelesen", "action": "EINGEFROREN + Internet gesperrt", "reaction": 0.84, "frozen": True, "alarm": True},
    {"id": 3, "time": "14:24:10", "prog": "game.exe", "process": "C:\\x\\game.exe", "pid": 9044, "obj": "Desktop", "object": "Desktop",
     "what": "verschoben/umbenannt/geloescht", "action": "nur gewarnt (verifizierte App)", "reaction": 0.62, "frozen": False, "alarm": True, "allowable": True},
    # reports without a process: object and text are BaitGuard texts (translated), like tr_row() does it
    {"id": 4, "time": "14:30:00", "prog": "-", "process": "", "pid": 0, "obj": "Windows-Dateiueberwachung", "object": "Windows-Dateiueberwachung",
     "what": "wurde geaendert (evtl. abgeschaltet)", "action": "Manipulation", "reaction": None, "frozen": False, "alarm": True},
    {"id": 5, "time": "14:31:00", "prog": "-", "process": "", "pid": 0, "obj": "Windows Defender", "object": "Windows Defender",
     "what": "konnte Trojan:Win32/Agent in C:\\x\\evil.exe NICHT entfernen - PC neu starten und Offline-Scan", "action": "Manipulation",
     "reaction": None, "frozen": False, "alarm": True},
    {"id": 6, "time": "14:32:00", "prog": "-", "process": "", "pid": 0, "obj": "Wochenbericht", "object": "Wochenbericht",
     "what": "120 harmlose Zugriffe geprueft, 0 Treffer in 7 Tagen - alles ruhig", "action": "Info", "reaction": None, "frozen": False, "alarm": False},
    {"id": 7, "time": "14:33:00", "prog": "evil.exe", "process": "C:\\x\\evil.exe", "pid": 4242, "obj": "Zwischenablage", "object": "Zwischenablage",
     "what": "hat deine kopierte Bitcoin-Adresse gegen eine fremde ausgetauscht (Krypto-Dieb). Zwischenablage geleert - kopiere die Adresse neu und pruefe sie",
     "action": "BEENDET + Starter beendet: loader.exe", "reaction": 0.4, "frozen": False, "alarm": True},
    {"id": 8, "time": "14:34:00", "prog": "-", "process": "", "pid": 0, "obj": "Autostart", "object": "Autostart",
     "what": "neu eingetragen (startet bei jedem PC-Start):\nAutostart-Ordner\\x.lnk = C:\\x\\x.exe\nNicht verifiziert. Hast du gerade nichts installiert, ist das verdaechtig. Defender prueft die Dateien.",
     "action": "Manipulation", "reaction": None, "frozen": False, "alarm": True},
    {"id": 9, "time": "14:35:00", "prog": "-", "process": "", "pid": 0, "obj": "BaitGuard", "object": "BaitGuard",
     "what": "wurde um ca. 14:02 Uhr unerwartet beendet (abgemeldet? sonst hat es jemand abgeschossen)", "action": "Manipulation",
     "reaction": None, "frozen": False, "alarm": True},
]
NAMED = ("Zwischenablage", "PowerShell-Skript")  # objects of process rows that are BaitGuard words, not paths


def mock(lang):
    tr = lambda t, named: bg.translate(t, lang) if named else t
    rows = [dict(r, what=bg.translate(r["what"], lang), action=bg.translate(r["action"], lang),
                 object=tr(r["object"], not r["pid"] or r["object"] in NAMED), obj=tr(r["obj"], not r["pid"] or r["obj"] in NAMED))
            for r in DE_ROWS]
    return """
window.CALLS = [];
const settings = {seen_version:"1.0.0",reaction:"freeze",block_internet:true,guard_stores:true,guard_clipboard:true,guard_autostart:true,guard_dns:true,guard_powershell:true,full_scan:true,full_scan_days:30,log_info:true,weekly_report:false,quarantine:true,guard_ransom:true,language:"auto"};
const rows = %ROWS%;
const ok = v => async () => v;
window.DEMO_API = {
  state: async since => ({lang:"%LANG%", baits:["C:\\\\u\\\\Passwoerter.txt"], sysmon:true, defender:true, version:"1.0.0", update:"", alarm:true, settings, rows: rows.filter(r=>r.id>since), frozen:[31337]}),
  alert: async id => rows.find(r=>r.id===id), close_alert: ok(""), set_language: ok(""), resume: ok(""), kill: ok(""), run_test: ok(), scan_pc: ok(), open_log: ok(),
  reset_alarm: ok(), unblock_all: ok(), remove_all: ok(), run_update: ok(""), save_settings: ok(""), allow: ok(""), allowed: ok(["C:\\\\x\\\\backup.exe"]), unallow: ok(""),
  quarantine: ok([{id:"ab",path:"C:\\\\x\\\\evil.exe",time:"2026-12-05T14:22:03"}]), restore: ok(""), delete_quarantined: ok(""),
  bait_list: ok({kinds:{passwords:"Passwoerter.txt",codes:"2FA.txt",seed:"seed.txt",bank:"!Konto.csv",keepass:"!pw.kdbx",wallet:"wallet.dat"}, baits:[{path:"C:\\\\u\\\\Passwoerter.txt",movable:true}]}),
  mark_seen: ok(""), create_bait: ok("exists"), move_bait: ok("cancel"), delete_bait: ok(""), restore_baits: ok("")
};""".replace("%ROWS%", json.dumps(rows)).replace("%LANG%", lang)


def visible_text(pg):
    return pg.evaluate("""() => { const out = new Set(); const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        for (let n; (n = w.nextNode());) { const t = n.textContent.trim(); const e = n.parentElement;
          if (t && e && e.offsetParent !== null && !['SCRIPT', 'STYLE'].includes(e.tagName)) out.add(t); }
        document.querySelectorAll('.qi .tip').forEach(e => out.add(e.textContent.trim()));
        document.querySelectorAll('[title],[aria-label]').forEach(e => { if (e.offsetParent) { out.add(e.title || ''); out.add(e.getAttribute('aria-label') || ''); } });
        return [...out].filter(Boolean); }""")


def cut_off(pg):
    return pg.evaluate("""() => [...document.querySelectorAll('button, .tab, .stat .v, .stat .k, .stat .d, .pill, h1, h2, h3, .badge, label, .row span, .hint')]
        .filter(e => e.offsetParent && !e.closest('.qi') && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflow !== 'visible' || false)
        .map(e => e.textContent.trim().slice(0, 40))""")


BND = chr(92) + "b"  # word boundary
DE_WORDS = re.compile(BND + "(ist|und|nicht|wenn|oder|keine?|eine?|wird|werden|aber|auch|dein|deine|dem|vom|wurde|hat|Koeder|Köder|"
                      "eingefroren|beendet|fehlgeschlagen|gelesen|Zwischenablage|Wochenbericht|Treffer|geprueft|Uhr)" + BND, re.I)
EN_WORDS = re.compile(BND + "(the|and|your|you|with|from|this|that|when|will)" + BND, re.I)


def leak_check(lang, where, texts, T):
    for t in texts:  # stop words: also catches half-translated or mixed sentences
        if lang != "de" and DE_WORDS.search(t):
            bad(f"{lang}/{where}: deutsche Woerter sichtbar: {t[:70]!r}")
        if lang != "en" and EN_WORDS.search(t):
            bad(f"{lang}/{where}: englische Woerter sichtbar: {t[:70]!r}")

    """Steht Deutsch (in nicht-deutscher Sprache) oder Englisch (in nicht-englischer Sprache) auf dem Bildschirm?"""
    own = {v for v in T[lang].values() if isinstance(v, str)}
    for t in texts:
        if t in own:
            continue
        if lang != "de":
            for k, v in T["de"].items():
                if isinstance(v, str) and len(v) >= 8 and v in t and v not in own and not same_word(v):
                    bad(f"{lang}/{where}: deutscher Text sichtbar: {t[:60]!r}")
                    break
        if lang != "en":
            for k, v in T["en"].items():
                if isinstance(v, str) and len(v) >= 8 and v in t and v not in own and not same_word(v) and T[lang].get(k) is None:
                    bad(f"{lang}/{where}: English fallback visible (translation missing for {k}): {t[:60]!r}")
                    break


with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    probe = b.new_page()
    probe.goto("file:///" + tmp)
    probe.wait_for_timeout(300)
    T = probe.evaluate("JSON.parse(JSON.stringify(T))")
    probe.close()

    # Keys: every language has everything English has; nothing extra
    if sorted(T) != sorted(LANGS):
        bad(f"Languages in HTML {sorted(T)} != {sorted(LANGS)}")
    en_keys = set(T["en"])
    for l in LANGS:
        ok_same = COGNATES["*"] | COGNATES.get(l, set())
        miss, extra = {k for k in en_keys - set(T[l]) if k not in ok_same}, set(T[l]) - en_keys
        if miss:
            bad(f"{l}: fehlende Texte {sorted(miss)[:8]}")
        if extra:
            bad(f"{l}: unbekannte Schluessel {sorted(extra)[:8]}")
        if l not in ("en",):
            same = [k for k in en_keys & set(T[l]) if isinstance(T[l][k], str) and T[l][k] == T["en"][k]
                    and not same_word(T[l][k]) and k not in ok_same]
            if same:
                bad(f"{l}: {len(same)} Texte noch englisch, z. B. {same[:6]}")

    for lang in LANGS:
        errs = []
        pg = b.new_page(viewport={"width": 900, "height": 600})  # smallest allowed size
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
        pg.on("dialog", lambda d: (errs.append("NATIVER DIALOG: " + d.message), d.dismiss()))
        pg.add_init_script(mock(lang))
        pg.goto("file:///" + tmp)
        pg.wait_for_timeout(1000)
        if pg.evaluate("document.documentElement.lang") != lang:
            bad(f"{lang}: html lang falsch")
        views = [("Zugriffe", None), ("Koeder", 1), ("Quarantaene", 2), ("Einstellungen", 3)]
        for name, idx in views:
            if idx is not None:
                pg.locator(".tab").nth(idx).click()
                pg.wait_for_timeout(350)
            texts = visible_text(pg)
            leak_check(lang, name, texts, T)
            for c in cut_off(pg):
                bad(f"{lang}/{name}: abgeschnitten: {c!r}")
        pg.evaluate("document.querySelector('.view.on').scrollTop = 99999")
        pg.wait_for_timeout(200)
        leak_check(lang, "Einstellungen-unten", visible_text(pg), T)
        # Dialogs: remove baits, update, restore/delete quarantine
        pg.locator(".tab").nth(0).click()
        for sel, label in (("footer button.ghost", "Dialog-Entfernen"), ("footer button.green", "Dialog-Update")):
            pg.locator(sel).click()
            pg.wait_for_timeout(250)
            if pg.locator(".modal").count() == 0:
                bad(f"{lang}/{label}: kein Dialog")
            else:
                leak_check(lang, label, visible_text(pg), T)
                for c in cut_off(pg):
                    bad(f"{lang}/{label}: abgeschnitten: {c!r}")
                pg.keyboard.press("Escape")
                pg.wait_for_timeout(150)
        pg.locator(".tab").nth(2).click()
        pg.wait_for_timeout(300)
        for i in range(2):
            btns = pg.locator(".view.on button")
            if btns.count() > i:
                btns.nth(i).click()
                pg.wait_for_timeout(250)
                if pg.locator(".modal").count():
                    leak_check(lang, f"Dialog-Quarantaene{i}", visible_text(pg), T)
                    pg.keyboard.press("Escape")
                    pg.wait_for_timeout(150)
        if errs:
            bad(f"{lang}: JavaScript-Fehler {errs[:3]}")
        pg.close()

        # Alert window (small, longest text per language)
        a = b.new_page(viewport={"width": 520, "height": 420})
        aerr = []
        a.on("pageerror", lambda e: aerr.append(str(e)))
        a.add_init_script(mock(lang))
        a.goto("file:///" + ALERT)
        a.wait_for_timeout(900)
        leak_check(lang, "Meldung", visible_text(a), T)
        for c in cut_off(a):
            bad(f"{lang}/Meldung: abgeschnitten: {c!r}")
        if a.evaluate("document.documentElement.scrollHeight > innerHeight + 1 && document.documentElement.scrollWidth > innerWidth + 1"):
            bad(f"{lang}/alert: window too small")
        if aerr:
            bad(f"{lang}/Meldung: JavaScript-Fehler {aerr[:3]}")
        a.close()

        # Update window: texts, pause button, nothing cut off
        u = b.new_page(viewport={"width": 460, "height": 470})
        uerr = []
        u.on("pageerror", lambda e: uerr.append(str(e)))
        u.set_content(bg.UPDATER_HTML)
        t, bt = bg.UPDATER_TEXT[lang], bg.UPDATER_BTN[lang]
        u.evaluate("d => { init(d); step(0,'ok'); step(1,'run'); }", {"title": t[0], "labels": [t[1], t[2], t[3], t[4]], "close": t[7], "btn": list(bt)})
        u.evaluate("window.pywebview = {api: {pause_toggle: async () => true, stop_install: async () => 0, close_win: async () => 0}}")
        u.evaluate("document.getElementById('bp').click()")
        u.wait_for_timeout(300)
        shown = " | ".join(visible_text(u))
        for need in (t[0], t[1], t[2], bt[1], bt[2], bt[3]):
            if need not in shown:
                bad(f"{lang}/update window: missing {need!r}")
        if u.evaluate("document.documentElement.scrollHeight > innerHeight + 1 || [...document.querySelectorAll('button,.s span,h1,#msg')].some(e => e.offsetParent && e.scrollWidth > e.clientWidth + 1)"):
            bad(f"{lang}/update window: text cut off")
        u.evaluate("d => fin(false, d)", t[6] + ": robocopy")
        u.wait_for_timeout(200)
        if t[7] not in " | ".join(visible_text(u)):
            bad(f"{lang}/update window: close button missing")
        if uerr:
            bad(f"{lang}/update window: JavaScript error {uerr[:3]}")
        u.close()
        print(f"{lang}: geprueft")
    b.close()

if problems:
    print(f"\n{len(problems)} PROBLEME:")
    for x in problems:
        print(" -", x)
    sys.exit(1)
print(f"\nLANGUAGE TEST OK: {len(LANGS)} languages ({', '.join(LANGS)}), all windows")
