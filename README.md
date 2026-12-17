# BaitGuard

[![Selftest](../../actions/workflows/selftest.yml/badge.svg)](../../actions/workflows/selftest.yml)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4)
![License MIT](https://img.shields.io/badge/license-MIT-green)
![10 languages](https://img.shields.io/badge/languages-10-blueviolet)

**Bait-file antivirus for Windows.** BaitGuard plants fake password lists, crypto wallets, browser profiles and bank statements. No normal program ever opens them. The moment one does, BaitGuard **freezes it instantly** and asks you what to do. It catches info-stealers and ransomware, and it stays silent while you open apps and play games.

**[Download the latest setup](../../releases/latest)** · free · Windows 10/11 · no account · If BaitGuard is useful to you, a ⭐ helps others find it.

<img src="docs/demo-en.gif" alt="15-second demo: a fake cheat reads a bait file and BaitGuard freezes it" width="270">

![Dashboard](docs/dashboard-en.png)

| Settings | Alert |
|---|---|
| ![Settings](docs/settings-en.png) | ![Alert](docs/alert-en.png) |

## Why BaitGuard

- **Quiet.** Harmless warnings (verified apps, system processes) arrive as a small Windows notification, never as a pop-up in your game.
- **Fast.** The suspect program is usually frozen within a few hundredths of a second, in most cases before it can upload anything. Optionally its internet access is cut too.
- **Simple.** Install, done. Baits, monitoring and autostart set themselves up. Every technical word has a small **i** that explains it.
- **Your choice.** Freeze, kill or just warn. "Always allow" works per file (SHA-256), never for unsigned programs.
- **10 languages**, following your Windows language: English, Deutsch, Español, Français, Italiano, Nederlands, Português, Polski, Türkçe, Русский.
- **Open and small.** One Python file, MIT licensed, no telemetry, no account, no cloud.

## Download

Get `BaitGuard-Setup-….exe` from [Releases](../../releases) and run it. The setup can also install Microsoft [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) for you (checkbox; it is downloaded from Microsoft and its signature is checked). Uninstall via Windows Settings → Apps; this also removes all baits.

The .exe is not code-signed yet, so Windows SmartScreen warns on first start ("More info" → "Run anyway"). Free signing via the [SignPath Foundation](https://signpath.org) is planned.

**Updates:** click **Update** in the dashboard. BaitGuard checks once a day, downloads only after your click and verifies the checksum. A small window shows each step; you can pause or stop it (stopping keeps the old version running).

## What it detects

- **Info-stealers** that read, copy or upload passwords, wallets, Discord tokens or browser data
- **Ransomware:** baits in "Documents" are usually touched first. With Sysmon, an unsigned program that deletes 15 documents in 20 seconds (or recreates them as `name.docx.xyz`) is frozen
- **Quarantine:** a killed program is moved to a locked folder and cannot restart. One click restores it. Windows, Program Files and script hosts (Python, PowerShell) are never moved
- Moving, renaming or deleting baits, also via hard links or shadow copies
- Attempts to kill BaitGuard, switch off Windows auditing or clear the log
- New autostart entries, PowerShell scripts that steal passwords, clipboard hijacking, uploads to Telegram/Discord (via Sysmon)
- Accesses that happened while BaitGuard was not running are reported at the next start

## Quiet while gaming

- Harmless warnings come as a Windows notification, not a window. The shield stays green.
- **Always allow:** for a verified app you know, click "Always allow" once. It applies to exactly that file; if it is replaced or updated, BaitGuard warns again.
- A window only appears when a program was frozen or someone attacks BaitGuard.

## How it works

BaitGuard uses Windows event auditing (SACL, event 4663) and optionally [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon). It subscribes to these events live. On a hit it suspends the process, optionally blocks its internet access, and lets you decide: resume or kill.

## Settings

Tab **Baits:** create your own (pick a template such as password list or bank statement, rename, choose a folder), move or delete them. Only folders in your own user profile are allowed (not OneDrive), at most 30 custom baits, and BaitGuard never overwrites an existing file. Baits in program folders (wallets, browsers) stay where they are, because data thieves look exactly there. Deleted default baits can be restored with one click.

Tab **Settings:**

- Reaction on a hit: Freeze (recommended), Kill at once, or Warn only
- Cut internet for frozen programs
- Switch each protection on or off: browser stores, clipboard, autostart, DNS, PowerShell, ransomware behavior
- Idle Defender full scan every 7, 14 or 30 days (never while gaming)
- Weekly summary notification (off until you enable it)
- List of always-allowed programs (remove with one click)
- Log harmless info events on or off

Settings live in `C:\ProgramData\BaitGuard\settings.json`; only administrators can change them.

## FAQ

**Will it slow down my games?** No. It reads Windows events and sleeps otherwise. Animations pause while the window is hidden.

**A program of mine got frozen by mistake.** Click "That was me – resume". For verified apps use "Always allow".

**Do I need Sysmon?** No. Baits and auditing work without it. Sysmon adds process, DNS and ransomware-behavior detection. The setup installs it on request.

**Does it replace Microsoft Defender?** No. It complements it. See the limits below.

## Build it yourself

Requirements: Windows 10/11, Python 3.10+, administrator rights.

```powershell
pip install -r requirements.txt
python baitguard.py --selftest
python tools/test-languages.py   # optional: checks all 10 languages (needs playwright)
python -m PyInstaller --noconfirm BaitGuard.spec
```

Then run `Start BaitGuard.bat`. BaitGuard copies itself to `C:\Program Files\BaitGuard` and starts with Windows.

**Sysmon (recommended):** download [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) from Microsoft and unpack it into a `sysmon\` folder. `update-and-sysmon.cmd` installs it with the included `sysmon-config.xml`. Sysmon is not redistributed here (Microsoft license).

## Commands

| Command | Purpose |
|---|---|
| `python baitguard.py` | Start (asks for administrator rights) |
| `python baitguard.py --selftest` | Check the logic, no admin needed |
| `python baitguard.py --uninstall` | Remove baits |

## Limits

- An attacker with administrator rights can kill BaitGuard or read the disk raw.
- Windows reports a file access only after it happened. BaitGuard usually reacts within 0.05 s; a program that reads and sends faster than that can still get data out.
- Ransomware may encrypt a few files before it reaches a bait. Backups stay important.
- Ransomware that only renames files (instead of recreating them) is caught by the baits only.
- Ransomware that overwrites files under the same name and keeps a valid file header counts as a harmless replacement; it is frozen only after about 150 files (baits still catch it).
- A copy of a password database is quarantined only if it is byte-identical; a compressed or converted copy is not. A program that reads it only into memory is frozen while reading, nothing else.
- The setup is not code-signed (see above), so SmartScreen warns on first start.
- BaitGuard complements Microsoft Defender; it does not replace it.

See [SECURITY.md](SECURITY.md) for details and how to report vulnerabilities.

## License

MIT, see [LICENSE](LICENSE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
