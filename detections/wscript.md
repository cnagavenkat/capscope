# wscript.exe

**Binary:** `C:\Windows\System32\wscript.exe`
**BSM prefix:** WS
**ATT&CK:** T1059.005, T1059.007

## Intended Purpose

Wscript.exe is the Windows Script Host GUI-mode interpreter. It executes VBScript (.vbs, .vbe) and JScript (.js, .jse) files, as well as Windows Script Files (.wsf, .wsh). Wscript runs scripts with a graphical interface for dialog boxes and user interaction. Administrators use wscript for login scripts, automation tasks, and lightweight utility scripts.

*Reference: [Microsoft Docs — Windows Script Host](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wscript)*

## Abuse Surface

1. **Script execution from staging** — `wscript.exe C:\Users\Public\payload.vbs`. Executes attacker-dropped scripts from user-writable directories.
2. **Engine override** — `wscript.exe //e:jscript C:\path\file.txt`. Forces interpretation of a non-script-extension file as JScript, bypassing extension-based filtering. T1059.007.
3. **Script-to-LOLBin chaining** — A VBScript or JScript creates Shell objects and invokes `WScript.Shell.Run` to spawn LOLBin children for download, execution, or persistence.

*Reference: [LOLBAS — Wscript](https://lolbas-project.github.io/lolbas/Binaries/Wscript/)*

## Behavioral Contrast

Legitimate wscript invocations execute scripts from application or system directories. The divergences: scripts from staging paths indicate attacker-delivered payloads; the `//e:` engine override flag is used to execute disguised script files; LOLBin children spawned from wscript indicate the script is acting as an orchestrator for a multi-stage chain.

## BSM Detections

### BN — Benign

**WS-BN1** — Standard script execution. No staging-path script, no engine override, no LOLBin child.

### SUS — Suspicious

**WS-SUS1** — Script from staging path (`CmdHasStagingScript`). The script file is located in a staging directory. Legitimate login scripts reside in system or network-share directories.

**WS-SUS2** — Engine override (`CmdHasEngineOverride`). The `//e:` flag is present, forcing a specific script engine. This is used to execute files with non-script extensions as scripts, bypassing extension-based controls.

**WS-SUS3** — LOLBin child spawned (`HasLolbinChild`). The script spawned a monitored LOLBin. Login scripts may invoke system utilities, but this is uncommon for GUI-mode wscript.

### OOB — OutOfBound

**WS-OOB1** — Staging-path script AND LOLBin child. Convergence of WS-SUS1 and WS-SUS3. An attacker-delivered script (staging origin) that spawns a LOLBin child. The script acts as a first-stage orchestrator.

**WS-OOB2** — Engine override AND LOLBin child. Convergence of WS-SUS2 and WS-SUS3. A disguised-extension script that spawns a LOLBin child. The engine override hides the script's nature, and the LOLBin child confirms it is executing a chain.
