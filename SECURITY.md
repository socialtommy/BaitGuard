# Reporting vulnerabilities

Please do **not** open a public issue for security problems. Use **Security → Report a vulnerability**
on GitHub to send a private report. I answer as fast as I can.

Especially interesting:

- Ways to stop, bypass or reconfigure BaitGuard without administrator rights
- Ways to run your own code with administrator rights through BaitGuard (it runs elevated)
- Bait accesses that are not detected

## Known limits

BaitGuard complements Windows Defender; it does not replace it. Honestly stated:

- **Real credential stores (browsers, Discord …) are monitored, not locked.** Windows reports the access only
  *after* the read. Very fast malware can read there before it is frozen. **Baits**, in contrast, are locked by an
  access list: the read fails at once and nothing is stolen.
- **Signed does not mean trusted.** A validly signed program only triggers a warning (so games and browsers are not
  blocked all the time). Abused, signed Windows tools are covered only by script detection, Defender and Sysmon.
- **Clipboard and PowerShell detection are heuristics** and can be fooled.
- **Attackers with administrator rights are outside the protection model.** An admin can switch off any software.
  BaitGuard reports tampering (auditing off, log cleared, settings changed) as far as Windows logs it.
- **Without Sysmon**, process-start, raw-disk and DNS events are missing; the core (baits, auditing) still works.

## Built-in hardening

- The window can only call a fixed list of functions (`expose`), with no access to Python internals.
- Data folder `C:\ProgramData\BaitGuard`: administrators and SYSTEM only. If an existing folder is not owned by the
  administrators, its content is discarded at start.
- Update: SHA-256 check, unsafe ZIP paths are rejected, the new version starts via Explorer (no inherited admin rights).
- `WEBVIEW2_*` environment variables are removed before start (they could redirect the admin browser).
- **Heartbeat against suspension:** if the process is suspended instead of killed, its heartbeat stops. The
  once-a-minute scheduled task detects the hung instance, ends it and takes over protection. This closes the gap where
  an admin attacker silently pauses BaitGuard without triggering a "stopped" alert.
- **No paths from environment variables:** user variables (HKCU\Environment) are inherited by the admin task too.
  `ProgramFiles`, `ProgramData`, `SystemRoot`, `PATH`, `PSModulePath`, `USERPROFILE` and `TEMP` therefore come from the
  kernel or HKLM. Windows programs start with their full System32 path, `cmd` with `/d` (no AutoRun), PowerShell only
  with Windows' own modules. The log always opens in Notepad (no HKCU file association).
- **Local builds never without UAC:** a build in the user folder is not started by BaitGuard (admin) but via Explorer
  with a UAC prompt. Otherwise any user program could swap that `.exe` and gain admin rights.
- **Quarantine against junction tricks:** the file and target folder are held open while moving and their real location
  is checked. Swapping a folder for a junction (for example to `Program Files`) is rejected.
- **Freeze the launcher too:** if a program attacks a bait, the programs that started it are frozen (or killed) as well,
  up to three levels, as long as they are unsigned or script hosts. Explorer, Windows system processes and verified
  apps end the chain. "Resume" thaws everything again.
- **Admin tampering is reported:** if another program changes `settings.json` or `allowed.json`, BaitGuard writes its
  own state back and raises an alert. If someone stops Sysmon, there is an alert and the dashboard shows it.
- Exceptions for `Program Files` apply only to signed programs (some installers leave subfolders writable).
- **Autostart at once:** Windows reports changes to Run keys and startup folders immediately (not only every 30 s), so
  an entry that exists only briefly during shutdown is still caught.
- **Clipboard:** an address swap with no keyboard or mouse input in between counts as theft for up to 60 s.
- Signed Windows tools that attackers abuse (`tar`, `mavinject`, `sudo` …) are frozen.

More known limits: a bait *folder* can be renamed without admin rights (a right of the parent folder); the file inside
stays locked and monitored, and BaitGuard plants the bait again. Windows does not report plain renaming of many files
(ransomware), but the "!" baits in Documents are hit first.

An attacker who already has administrator rights can disable the scheduled task, overwrite the `.exe`, or remove a
bait's audit (SACL) and lock (DACL) within the 15-second self-check window. These are inherent to the Windows privilege
model (`WRITE_DAC`/`SeTakeOwnershipPrivilege` require admin) and documented here, not bugs.
