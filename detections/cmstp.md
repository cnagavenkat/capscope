# cmstp.exe

**Binary:** `C:\Windows\System32\cmstp.exe`
**BSM prefix:** CM
**ATT&CK:** T1218.003

## Intended Purpose

Cmstp.exe installs and removes Connection Manager service profiles. Connection Manager manages dial-up, VPN, and other remote-access connections. The binary accepts INF-format profile configuration files and is rarely used on modern endpoints where VPN clients manage their own profiles.

*Reference: [Microsoft Docs — cmstp](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmstp)*

## Abuse Surface

**UAC bypass** — `cmstp.exe /s /au {INF_FILE}`. The `/s` (silent) and `/au` (all users) flags, combined with a crafted INF file, trigger an auto-elevated COM object that bypasses UAC restrictions. T1218.003, T1548.002.

*Reference: [LOLBAS — Cmstp](https://lolbas-project.github.io/lolbas/Binaries/Cmstp/), [ATT&CK T1218.003](https://attack.mitre.org/techniques/T1218/003/)*

## BSM Detections

### SUS — Suspicious

**CM-SUS1** — Cmstp.exe invoked. Connection Manager profile installation is uncommon on modern endpoints. Any invocation warrants examination.

### OOB — OutOfBound

**CM-OOB1** — UAC bypass flags (`CmdHasUacBypass`). The command line contains both `/s` and `/au`. This is the documented UAC bypass technique. Legitimate cmstp profile installations do not combine silent mode with all-users elevation.
