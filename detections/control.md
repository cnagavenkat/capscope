# control.exe

**Binary:** `C:\Windows\System32\control.exe`
**BSM prefix:** CTL
**ATT&CK:** T1218.002

## Intended Purpose

Control.exe launches Windows Control Panel and its applets. It accepts `.cpl` files as arguments to open specific Control Panel items. In normal operation, control.exe is launched by explorer.exe (the shell) when a user opens Control Panel, and it spawns rundll32.exe to host the selected applet.

*Reference: [Microsoft Docs — control](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/control)*

## Abuse Surface

**CPL proxy execution** — `control.exe {user-path}\payload.cpl`. Loads a Control Panel item (DLL with .cpl extension) from a user-writable path. The CPL file executes arbitrary code via its CPlApplet export. T1218.002.

*Reference: [LOLBAS — Control](https://lolbas-project.github.io/lolbas/Binaries/Control/), [ATT&CK T1218.002](https://attack.mitre.org/techniques/T1218/002/)*

## Behavioral Contrast

Legitimate control.exe is launched by explorer.exe and loads CPL files from System32. The divergences: CPL files from user-writable paths are attacker-supplied; non-explorer parents indicate programmatic invocation; LOLBin children other than rundll32.exe indicate the CPL is acting as an execution proxy.

## BSM Detections

### BN — Benign

**CTL-BN1** — Standard Control Panel launch. Explorer parent, no user-path CPL, child processes are the expected rundll32.exe instances.

### SUS — Suspicious

**CTL-SUS1** — CPL from user-writable path (`IsFromUserPath`). The control.exe argument references a staging directory. Legitimate CPL files reside in System32.

**CTL-SUS2** — Non-explorer parent (`IsNonExplorerParent`). Control.exe was launched by a process other than explorer.exe. Programmatic Control Panel invocation is uncommon in interactive use.

**CTL-SUS3** — LOLBin child other than the expected rundll32 (`HasLolbinChild`, with child not being rundll32). Control Panel applets are hosted by rundll32. A non-rundll32 LOLBin child indicates the CPL is spawning unexpected executables.

### OOB — OutOfBound

**CTL-OOB1** — User-path CPL AND LOLBin child (`IsFromUserPath` AND `HasLolbinChild`). An attacker-supplied CPL that spawns a LOLBin child. The untrusted CPL is acting as a proxy execution stage in a chain.
