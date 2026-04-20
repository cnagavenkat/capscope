# at.exe

**Binary:** `C:\Windows\System32\at.exe`
**BSM prefix:** AT
**ATT&CK:** T1053.002

## Intended Purpose

At.exe is the legacy Windows task scheduler. It schedules commands to run at a specified time. Microsoft deprecated at.exe in favor of schtasks.exe starting with Windows 8. The binary remains present on modern Windows for backward compatibility but is not used by current administrative workflows.

*Reference: [Microsoft Docs — at](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/at)*

## Abuse Surface

**LOLBin payload scheduling** — `at {TIME} /every:{DAYS} {LOLBIN_COMMAND}`. Schedules a LOLBin for deferred execution. T1053.002.

*Reference: [ATT&CK T1053.002](https://attack.mitre.org/techniques/T1053/002/)*

## BSM Detections

### SUS — Suspicious

**AT-SUS1** — at.exe invoked. Any invocation of the deprecated at.exe scheduler is suspicious on modern endpoints where schtasks.exe is the standard tool.

### OOB — OutOfBound

**AT-OOB1** — LOLBin in scheduled payload (`CmdHasLolbinPayload`). The at.exe command schedules a monitored LOLBin for execution. Combining a deprecated scheduler with a LOLBin payload indicates evasion-motivated scheduling.
