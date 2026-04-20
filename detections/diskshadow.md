# diskshadow.exe

**Binary:** `C:\Windows\System32\diskshadow.exe`
**BSM prefix:** DS
**ATT&CK:** T1218, T1003.003

## Intended Purpose

Diskshadow.exe is the Windows Volume Shadow Copy Service (VSS) scripting tool. It creates, manages, and exposes shadow copies for backup operations. Diskshadow supports interactive mode and script mode (`/s {SCRIPT}`). It is primarily a server-side tool for backup administrators.

*Reference: [Microsoft Docs — diskshadow](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskshadow)*

## Abuse Surface

1. **Script-mode execution** — `diskshadow /s {SCRIPT}`. Executes a script file containing diskshadow commands. The `exec` command within scripts runs arbitrary executables. T1218.
2. **Credential exposure** — Shadow copy creation followed by `expose` mounts a shadow as a drive letter, providing access to locked files such as ntds.dit and SAM. T1003.003.

*Reference: [ATT&CK T1003.003](https://attack.mitre.org/techniques/T1003/003/)*

## BSM Detections

### BN — Benign

**DS-BN1** — Standard diskshadow operation. No script mode, no exec directive, no expose directive. Interactive shadow copy management.

### OOB — OutOfBound

**DS-OOB1** — Script mode with exec directive (`CmdHasDiskShadowScript` AND `CmdHasDiskShadowExec`). A diskshadow script contains the `exec` command, enabling arbitrary executable launch through the diskshadow scripting engine.

**DS-OOB2** — Script mode with expose directive (`CmdHasDiskShadowScript` AND `CmdHasDiskShadowExpose`). A diskshadow script exposes a shadow copy as a drive letter. This provides access to locked credential files.

**DS-OOB3** — Script mode invocation (`CmdHasDiskShadowScript`). The `/s` parameter is present, indicating non-interactive scripted execution. Diskshadow is rarely used on client endpoints, and script-mode invocation indicates automated operation.

### CAC — ConfirmedAttackChain

**DS-CAC1** — Shadow copy exposure with credential file access (`CmdHasDiskShadowExpose` AND `CmdHasNtdsAccess`). The shadow is exposed and a credential file (ntds.dit, SAM, SECURITY, SYSTEM) is accessed. The complete credential-theft chain: create shadow → expose → extract.
