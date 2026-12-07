# v1.0.0 Changelog

First tagged release of the TsukiSU fork. Starting point was KOWX712's KernelSU fork
(KowSU), rebuilt and hardened for the Redmi Note 13 Pro (emerald) on HyperOS 3 /
kernel 6.12.30-android16-5, LKM mode.

Fixes
- Root hiding no longer leaked the literal strings `ksu` / `ksu_file` in SELinux
  contexts. Every KSU-related SELinux domain, type and LSM label was renamed off
  those literals, closing a trivial signature that root/banking-app detectors
  (Duck Detector, and apps built on the same kind of checks) scanned for. This is
  the fix that let Ualá stop rejecting the device with its error 01-00 and log in
  normally again.
- The Manager used to report "No instalado" even though the module was loaded: the
  kernel carried a hardcoded hash/size for the Manager APK's signing certificate
  (`CERT_MAX_LENGTH` in `kernel/manager/apk_sign.c`), and it didn't match our own
  release key. Re-signed with a right-sized RSA-2048 key and the cert hash/size
  pinned in `kernel/Kbuild` now match what the kernel expects, so the Manager is
  recognized correctly.

New
- Full rebrand to TsukiSU: app name, launcher icon (vectorized from the project's
  own logo, matching the original 108dp adaptive-icon canvas and safe zone) and
  the About screen's Telegram link now all point at TsukiSU instead of KowSU. The
  Manager package id and `/data/adb` paths were intentionally left unchanged for
  compatibility with existing modules/configs.

Notes
- The separate Mount-propagation hardening (the "7 missing master IDs" Duck
  Detector finding) lives in the `meta-overlayfs` metamodule, not in this repo —
  see that project's own v1.4.2 release for the fix (overlaid system partitions
  are now re-marked `shared` after mounting, same as stock Android). Ualá already
  works without it; it's an extra hardening pass on top.
