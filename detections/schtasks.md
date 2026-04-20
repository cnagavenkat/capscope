# schtasks.exe

**Binary:** `C:\Windows\System32\schtasks.exe`
**BSM prefix:** ST
**ATT&CK:** T1053.005

## Intended Purpose

Schtasks.exe manages Windows Task Scheduler tasks. It creates, deletes, queries, changes, and runs scheduled tasks. Administrators use schtasks for automating maintenance jobs, scheduling scripts, and configuring recurring operations. Enterprise deployment tools create scheduled tasks for patch management and software distribution.

*Reference: [Microsoft Docs — schtasks](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)*

## Abuse Surface

1. **Persistence via scheduled task** — `schtasks /create /tn {NAME} /tr {PAYLOAD} /sc onlogon`. Creates a task that executes attacker-supplied payloads at specified triggers. T1053.005.
2. **LOLBin task payload** — `schtasks /create /tr "powershell -enc {BASE64}" /sc minute`. Schedules a LOLBin as the task action.
3. **Remote task creation** — `schtasks /create /s {TARGET} /tr {PAYLOAD}`. Creates a scheduled task on a remote system for lateral movement. T1053.005.

*Reference: [LOLBAS — Schtasks](https://lolbas-project.github.io/lolbas/Binaries/Schtasks/), [ATT&CK T1053.005](https://attack.mitre.org/techniques/T1053/005/)*

## Behavioral Contrast

Legitimate scheduled tasks are created by enterprise tools (SCCM, Intune, GPO) or by administrators from interactive sessions. The divergences: the `/tr` (task run) parameter specifying a LOLBin executable is characteristic of persistence established through LOLBin chaining; remote task creation via `/s` is a lateral movement vector; tasks with binaries from staging paths indicate attacker-deployed payloads.

## BSM Detections

### BN — Benign

**ST-BN1** — Standard task management. No LOLBin in `/tr`, no staging-path payload, no remote target.

### SUS — Suspicious

**ST-SUS1** — LOLBin in task command (`CmdHasLolbinPayload`). The `/tr` parameter specifies a monitored LOLBin as the task action. Legitimate deployment tools may schedule PowerShell tasks.

**ST-SUS2** — Task payload from staging path (`CmdHasStagingPayload`). The `/tr` parameter references an executable in a staging directory. Legitimate software installation may create temporary scheduled tasks.

### OOB — OutOfBound

**ST-OOB1** — Remote task creation (`CmdHasRemoteTarget`). The `/s` parameter targets a remote system. Creating tasks on remote machines is the Task Scheduler lateral movement technique.

**ST-OOB2** — LOLBin in task command AND non-enterprise parent (`CmdHasLolbinPayload` AND `!HasEnterpriseParent`). A scheduled task with a LOLBin payload was created by a process whose parent is not an enterprise deployment tool. Legitimate LOLBin-scheduled tasks originate from SCCM, Intune, or GPO scripts; LOLBin tasks from untrusted parents indicate attacker-established persistence.
