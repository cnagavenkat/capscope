# forfiles.exe

**Binary:** `C:\Windows\System32\forfiles.exe`
**BSM prefix:** FF
**ATT&CK:** T1202

## Intended Purpose

Forfiles.exe selects files based on criteria (date, name pattern) and executes a specified command against each match. Administrators use forfiles for batch file operations such as deleting old log files or processing file sets. The `/c` parameter specifies the command to execute for each matched file.

*Reference: [Microsoft Docs — forfiles](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/forfiles)*

## Abuse Surface

1. **LOLBin proxy execution** — `forfiles /p C:\Windows\System32 /m notepad.exe /c "{LOLBIN}"`. Uses forfiles to indirectly execute a LOLBin. T1202.
2. **ADS proxy execution** — `forfiles /c "cmd /c {PATH}:{STREAM}"`. Executes content from an Alternate Data Stream via forfiles. T1564.004.

*Reference: [LOLBAS — Forfiles](https://lolbas-project.github.io/lolbas/Binaries/Forfiles/), [ATT&CK T1202](https://attack.mitre.org/techniques/T1202/)*

## BSM Detections

### BN — Benign

**FF-BN1** — Standard file management. No LOLBin in `/c`, no ADS path, no LOLBin child.

### SUS — Suspicious

**FF-SUS1** — Indirect LOLBin via `/c` (`CmdHasLolbinPayload`). The `/c` parameter specifies a monitored LOLBin as the command. Forfiles is being used as an indirect execution proxy.

**FF-SUS2** — LOLBin child spawned (`HasLolbinChild`). The forfiles command produced a LOLBin child process.

### OOB — OutOfBound

**FF-OOB1** — ADS proxy execution (`CmdHasAdsPath`). The `/c` parameter references an NTFS Alternate Data Stream. No legitimate forfiles operation targets ADS content.

**FF-OOB2** — LOLBin in `/c` AND LOLBin child (`CmdHasLolbinPayload` AND `HasLolbinChild`). The specified LOLBin command was executed and produced further LOLBin activity. The proxy execution chain is confirmed.
