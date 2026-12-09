# Third-party notices

BaitGuard itself is MIT licensed (see [LICENSE](LICENSE)). The released `.exe` bundles these open-source components
unchanged. Each keeps its own license; their full texts ship in the packages' `dist-info` folders inside the build.

| Component | License | Use |
|---|---|---|
| [psutil](https://github.com/giampaolo/psutil) | BSD-3-Clause | process control |
| [pystray](https://github.com/moses-palmer/pystray) | LGPL-3.0 | tray icon |
| [pywin32](https://github.com/mhammond/pywin32) | PSF | Windows API, event log |
| [Pillow](https://github.com/python-pillow/Pillow) | MIT-CMU (HPND) | icon drawing |
| [pywebview](https://github.com/r0x0r/pywebview) | BSD-3-Clause | window |
| [pythonnet](https://github.com/pythonnet/pythonnet), clr_loader | MIT | .NET bridge for pywebview |
| [bottle](https://github.com/bottlepy/bottle), proxy_tools | MIT | pywebview internals |
| [PyInstaller](https://github.com/pyinstaller/pyinstaller) | GPL-2.0-or-later **with exception** (bundled apps may use any license) | build tool |

**pystray (LGPL-3.0):** it is used as an unmodified, separately shipped library inside the `_internal` folder of the
onedir build, so you can replace it with your own build of pystray. Its source is at the link above.

**Microsoft Sysmon** is *not* included or redistributed. It is a separate download from Microsoft
([license](https://learn.microsoft.com/sysinternals/license-terms)); BaitGuard only reads its event log.

**Microsoft Edge WebView2 runtime** (used by pywebview) is a Windows component and not included.

Development only (not shipped): Playwright (Apache-2.0) for the UI tests.
