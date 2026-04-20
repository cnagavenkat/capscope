# cscript.exe

**Binary:** `C:\Windows\System32\cscript.exe`
**BSM prefix:** CS
**ATT&CK:** T1059.005, T1059.007

## Intended Purpose

Cscript.exe is the Windows Script Host console-mode interpreter. It executes the same script types as wscript.exe (VBScript, JScript, WSF) but directs output to the console rather than GUI dialog boxes. Cscript is the preferred script host for server-side automation, scheduled tasks, and headless script execution.

*Reference: [Microsoft Docs — cscript](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cscript)*

## Abuse Surface

The abuse surface mirrors wscript.exe — script execution from staging paths, engine override, and LOLBin child spawning. Cscript is more commonly seen in attack chains because its console-mode operation produces less visible output than wscript's GUI dialogs.

## Behavioral Contrast

Same as wscript.exe. Scripts from staging paths and LOLBin children are the primary divergence signals.

## BSM Detections

### BN — Benign

**CS-BN1** — Standard console script execution. No staging-path script, no LOLBin child.

### SUS — Suspicious

**CS-SUS1** — Script from staging path (`CmdHasStagingScript`). The script file is in a staging directory.

**CS-SUS2** — LOLBin child spawned (`HasLolbinChild`). The script spawned a monitored LOLBin.

### OOB — OutOfBound

**CS-OOB1** — Staging-path script AND LOLBin child. Convergence of CS-SUS1 and CS-SUS2. An attacker-delivered script (staging origin) spawning a LOLBin chain.
