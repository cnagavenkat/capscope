# powershell.exe / pwsh.exe

**Binary:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`
**BSM prefix:** P
**ATT&CK:** T1059.001, T1105, T1003.001, T1055, T1071.001, T1027, T1564.003

## Intended Purpose

PowerShell is the primary command shell and scripting language for Windows system administration. It provides cmdlets for managing files, services, registry, Active Directory, and remote systems. Enterprise deployment tools (SCCM, Intune, Group Policy) routinely invoke PowerShell with automation flags for software distribution and configuration management.

PowerShell's intended operations span a wide behavioral range: connecting to external endpoints (downloading packages, querying APIs), writing files (generating reports, extracting archives), spawning child processes (invoking other tools), and modifying registry settings (configuring policy). This broad legitimate behavioral footprint makes PowerShell the most challenging binary for behavioral detection — nearly every individual signal has legitimate overlap.

*Reference: [Microsoft Docs — PowerShell](https://learn.microsoft.com/en-us/powershell/)*

## Abuse Surface

PowerShell is the single most abused LOLBin. The LOLBAS project documents multiple abuse functions, and ATT&CK T1059.001 has over 180 documented procedure examples. Primary abuse vectors include:

1. **Download cradles** — `IEX(New-Object Net.WebClient).DownloadString({URL})`, `Invoke-WebRequest`, `Start-BitsTransfer`. Download and execute remote payloads. T1105.

2. **Encoded commands** — `powershell -EncodedCommand {base64}`. Obfuscates the actual command from process-creation logs. T1027.

3. **Evasion flags** — `-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass`. Conceals the PowerShell window and bypasses execution restrictions. T1564.003.

4. **In-memory compilation** — `Add-Type` / `[DllImport]` / `[Ref].Assembly`. Compiles and loads C# or P/Invoke code directly in memory. T1059.001.

5. **Credential access** — `Get-Process lsass | Out-Minidump`, or opening process handles to LSASS via .NET reflection. T1003.001.

*Reference: [LOLBAS — PowerShell](https://lolbas-project.github.io/lolbas/Binaries/PowerShell/), [ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/)*

## Behavioral Contrast

Unlike most LOLBins, PowerShell's legitimate behavioral range overlaps substantially with its abuse surface. The detection strategy therefore relies on signal tiering and convergence rather than individual zero-FP signals.

**Signal tiers for PowerShell:**

- **Strong discriminators:** `HasExternalNetwork`, `HasExecutableOutput`. Each individually occurs in a small fraction of benign PowerShell invocations (update checks, package managers) but is characteristic of download-and-drop attack patterns.
- **Amplifier signal:** `HasLolbinChild`. PowerShell spawning another LOLBin is common during installation workflows. This signal never triggers a verdict alone — it only amplifies other signals in convergence.
- **Excluded signals:** `HasScriptOutput`, `HasStagingPathWrite`. These occur in a large proportion of both benign and malicious PowerShell, providing insufficient discriminative power.

The BSM uses command-line indicators (stealth flags, encoded commands, download cradles) as the invocation-context layer and behavioral signals as the runtime-evidence layer. SUS verdicts are command-line or single-behavioral signals. OOB requires convergence across both layers, or convergence of two strong behavioral signals.

## BSM Detections

### BN — Benign

**P-BN1** — No command-line evasion indicators and no anomalous behavioral signals. Standard PowerShell operations: system queries, file management, module imports, scripting without external network activity or executable output.

### SUS — Suspicious

**P-SUS1** — External network connection (`HasExternalNetwork`). PowerShell connected to a non-local IP address. Dual-use: admin scripts query APIs, download packages, and check for updates. Suspicious alone; convergence with other signals lifts to OOB.

**P-SUS2** — Executable file output (`HasExecutableOutput`). PowerShell wrote a file with an executable extension. Dual-use: package managers and build scripts produce executables. Suspicious alone.

**P-SUS3** — Multiple evasion flags (`CmdHasStealthFlags`). Three or more of: `-WindowStyle Hidden`, `-NoProfile`, `-NonInteractive`, `-ExecutionPolicy Bypass`, `-NoLogo`. Enterprise deployment tools (SCCM, Intune) routinely use 3+ flags for automated task execution. The enterprise de-escalation rule (see *Enterprise Parents* in DETECTIONS.md) handles this benign case — when the parent is an enterprise tool, SUS reverts to BN.

**P-SUS4** — Encoded command (`CmdHasEncodedCommand`). The `-EncodedCommand` or `-enc` flag is present with a Base64 payload. Dual-use: Intune and SCCM encode complex scripts to avoid escaping issues during deployment.

**P-SUS5** — Download cradle in command line (`CmdHasDownloadFunc`). One of: `DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `IWR`, `WebClient`, `Start-BitsTransfer`, `Invoke-RestMethod`, `IRM`, `Net.WebClient`. These are the standard PowerShell download functions. Dual-use: admin scripts download packages and configurations.

**P-SUS6** — `Add-Type` or P/Invoke reference (`CmdHasAddType`). The command line contains `Add-Type`, `DllImport`, `Marshal::`, `System.CodeDom`, or `[Ref].Assembly`. Indicates inline C# compilation or direct Windows API access. Dual-use: admin scripts use Add-Type for Windows API calls.

### OOB — OutOfBound

**P-OOB1** — Cross-process handle from PowerShell (`HasCrossProcessHandle`). PowerShell opened a handle to another process with write or VM-operation access. This indicates process injection, debugging, or memory manipulation. Benign PowerShell rarely opens handles to other processes. Single zero-FP behavioral signal.

**P-OOB2** — Two or more strong behavioral signals converge: external network, executable output, LOLBin child (count of `HasExternalNetwork` + `HasExecutableOutput` + `HasLolbinChild` ≥ 2). Each individually is dual-use. Two co-occurring in a single PowerShell process indicates download-and-drop, download-and-execute, or compile-and-chain behavior that exceeds typical administrative use. Behavioral convergence without any command-line dependency.

**P-OOB3** — Evasion indicators AND behavioral signal. Stealth flags or encoded command (`CmdHasStealthFlags` or `CmdHasEncodedCommand`) combined with any strong behavioral signal (external network, executable output, or LOLBin child). The command-line evasion intent, confirmed by runtime behavioral evidence, indicates the evasion was purposeful rather than an enterprise deployment artifact.

**P-OOB4** — Download cradle AND payload activity. Download function in command line (`CmdHasDownloadFunc`) combined with executable output or LOLBin child. The download cradle was followed by tangible payload delivery — the downloaded content was either written to disk as an executable or handed off to another LOLBin for execution.

**P-OOB5** — Add-Type compilation AND executable output. `CmdHasAddType` combined with `HasExecutableOutput`. Inline C# compilation produced an executable file. This is the dropper pattern where PowerShell compiles and writes a payload to disk.

### CAC — ConfirmedAttackChain

**P-CAC1** — Credential access via LSASS handle. `HasCrossProcessHandle` AND `HasLsassAccess`. PowerShell opened a handle to the LSASS process. This is the Mimikatz/sekurlsa pattern (T1003.001). No legitimate PowerShell operation opens handles to LSASS. Zero-FP signal pair.
