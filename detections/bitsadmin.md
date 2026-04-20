# bitsadmin.exe

**Binary:** `C:\Windows\System32\bitsadmin.exe`
**BSM prefix:** BA
**ATT&CK:** T1197, T1105

## Intended Purpose

Bitsadmin.exe manages Background Intelligent Transfer Service (BITS) jobs. BITS is the Windows subsystem for asynchronous file transfers, primarily used by Windows Update and WSUS. Bitsadmin creates, monitors, and manages download/upload jobs that transfer files in the background with bandwidth throttling and resume capability.

*Reference: [Microsoft Docs — bitsadmin](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bitsadmin)*

## Abuse Surface

1. **File download** — `bitsadmin /transfer {NAME} /priority HIGH {URL} {LOCAL_PATH}`. Downloads arbitrary files from remote URLs via BITS. T1105.
2. **Execution via SetNotifyCmdLine** — `bitsadmin /setnotifycmdline {JOB} {COMMAND}`. Configures a BITS job to execute a command upon job completion. This turns BITS into a deferred execution mechanism. T1197.
3. **Transfer to staging** — `bitsadmin /addfile {JOB} {URL} {STAGING_PATH}`. Downloads files to user-writable staging directories.

*Reference: [LOLBAS — Bitsadmin](https://lolbas-project.github.io/lolbas/Binaries/Bitsadmin/), [ATT&CK T1197](https://attack.mitre.org/techniques/T1197/)*

## Behavioral Contrast

Legitimate BITS usage is managed by the Windows Update service and enterprise patch management tools. Direct bitsadmin invocation by users or scripts is uncommon in modern environments (PowerShell's `Start-BitsTransfer` has largely replaced it). The divergences: SetNotifyCmdLine is a deferred-execution mechanism with minimal legitimate use; transfers to staging paths indicate payload delivery; transfers that produce executable output indicate payload staging.

## BSM Detections

### BN — Benign

**BA-BN1** — Standard BITS operation. No SetNotifyCmdLine, no transfer to staging path, no executable output.

### SUS — Suspicious

**BA-SUS1** — Transfer to staging path (`CmdHasTransferToStaging`). A BITS transfer targets a staging directory. Legitimate BITS transfers by enterprise tools target application directories, not user-writable staging paths.

### OOB — OutOfBound

**BA-OOB1** — SetNotifyCmdLine (`CmdHasSetNotify`). The command line configures a completion callback command. This enables deferred execution: the attacker creates a BITS job, sets a completion command, and the command executes when the transfer finishes. Minimal legitimate use in modern environments. T1197.

**BA-OOB2** — Transfer to staging AND executable output. Convergence of BA-SUS1 with `HasExecutableOutput`. A BITS transfer to a staging directory produced an executable file. The combination of the delivery mechanism (BITS transfer), the destination (staging path), and the payload type (executable) confirms payload staging.
