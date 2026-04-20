# eventvwr.exe

**Binary:** `C:\Windows\System32\eventvwr.exe`
**BSM prefix:** EV
**ATT&CK:** T1548.002

## Intended Purpose

Eventvwr.exe launches the Windows Event Viewer, an MMC snap-in for viewing event logs. It is an auto-elevated binary — it runs with elevated privileges without displaying a UAC prompt when launched by an administrator. In normal operation, eventvwr.exe launches mmc.exe with the event viewer snap-in.

*Reference: [Microsoft Docs — Event Viewer](https://learn.microsoft.com/en-us/shows/inside/event-viewer)*

## Abuse Surface

**UAC bypass via registry hijack** — Before launching mmc.exe, eventvwr.exe reads the `HKCU\...\mscfile\shell\open\command` registry key. Attackers write a payload path to this key. When eventvwr.exe (auto-elevated) reads the hijacked key, it launches the attacker payload with elevated privileges instead of mmc.exe. T1548.002.

*Reference: [ATT&CK T1548.002](https://attack.mitre.org/techniques/T1548/002/)*

## BSM Detections

### BN — Benign

**EV-BN1** — Standard Event Viewer. Child process is mmc.exe (the expected snap-in host). No registry hijack detected.

### SUS — Suspicious

**EV-SUS1** — Non-mmc child (`HasLolbinChild` where child is not mmc.exe). Event Viewer spawned a child process other than the expected mmc.exe. This may indicate registry hijack has redirected the launch.

### OOB — OutOfBound

**EV-OOB1** — mscfile registry hijack detected (`CmdHasRegistryHijack`). The `mscfile\shell\open\command` registry key has been modified. The UAC bypass setup is in place regardless of whether the payload has executed.

### CAC — ConfirmedAttackChain

**EV-CAC1** — Registry hijack AND non-MMC child execution (`CmdHasRegistryHijack` AND `HasLolbinChild`). The hijacked registry key redirected eventvwr.exe's auto-elevated launch to a non-mmc.exe binary. The UAC bypass chain is complete: registry hijack → auto-elevation → payload execution. T1548.002.
