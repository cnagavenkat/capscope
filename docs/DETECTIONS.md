# CapScope Detection Reference

This document defines the shared vocabulary used across all per-binary detection specifications in the `detections/` directory. It covers the detection ID convention, verdict tiers, evaluation pipeline, signal definitions, path classification, and chain escalation logic.

## Detection ID Convention

Each detection carries an identifier with the format:

```
{BINARY}-{TIER}{NUMBER}
```

**BINARY** is a short prefix for the monitored binary (e.g., `C` for certutil.exe, `CMD` for cmd.exe, `P` for powershell.exe). **TIER** encodes the verdict:

| Tier | Meaning | Enforcement Action |
|------|---------|-------------------|
| BN | Benign — within the binary's documented behavioral envelope | None |
| SUS | Suspicious — a single ambiguous signal that may have legitimate explanations | Alert logged |
| OOB | OutOfBound — convergence of two or more independent signals, or a signal with empirically zero benign occurrence | Process suspended |
| CAC | ConfirmedAttackChain — multi-signal convergence with chain-level evidence, or a single signal with no legitimate use under any context | Process terminated |

**NUMBER** is a sequential index within each tier per binary. For example, `C-SUS1` through `C-SUS5` are the five Suspicious-tier detections for certutil.exe.

Chain-level detections use the prefix `CHAIN-` (e.g., `CHAIN-TAINT`, `CHAIN-CONVERGE`).

## Verdict Tiers and Monotonic Escalation

Verdicts escalate monotonically: once a process reaches a tier, it cannot return to a lower tier. The escalation sequence is:

```
Benign → Suspicious → OutOfBound → ConfirmedAttackChain
```

A single exception exists: enterprise de-escalation. If a process was escalated to Suspicious and its parent is an enterprise deployment tool (see Enterprise Parents below), the verdict reverts to Benign. This accommodates legitimate software deployment workflows that transiently exhibit staging-path signals. De-escalation applies only at the Suspicious tier and only once.

## Evaluation Pipeline

Each monitored LOLBin process is evaluated through three phases, in order:

**Phase 0 — Pre-check (first evaluation only).** Three conditions are tested before binary-specific detection. If the process has an invalid Authenticode signature (`CHAIN-SIG`), was launched by a script host (`CHAIN-SCRHOST`), or inherits taint from an OutOfBound+ parent chain (`CHAIN-TAINT`), the process starts at Suspicious. Pre-checks fire at most once per process lifetime.

**Phase 1 — Binary-specific detection.** The binary's BSM evaluates the current state of the process's ObservableSnap — the aggregate of all behavioral signals and command-line indicators observed so far. The BSM returns a single detection with a verdict tier. Evaluations are first-match: conditions are tested from highest tier (CAC) to lowest (BN), and the first matching condition determines the result.

**Phase 2 — Monotonic escalation.** If the BSM's returned verdict exceeds the process's current verdict, the process escalates. If not, the result is discarded (the process already holds a higher or equal verdict from a previous evaluation). The BSM is re-evaluated each time a new behavioral signal arrives, which is how weak initial signals (SUS) can escalate to OOB when a second signal converges.

## Behavioral Signals

CapScope observes 21 behavioral signals from kernel ETW providers. These signals are set on the process's ObservableSnap by the telemetry pipeline as events arrive. Each signal is a boolean that, once set to true, remains true for the process lifetime.

### File I/O Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasFileWrite | Kernel File I/O | Any file write by the process |
| HasExecutableOutput | Kernel File I/O | File written with executable extension (.exe, .dll, .scr, .com, .sys, .drv) |
| HasScriptOutput | Kernel File I/O | File written with script extension (.ps1, .vbs, .js, .bat, .cmd, .hta, and others) |
| HasStagingPathWrite | Kernel File I/O | File written to a staging path (see Staging Paths below) |
| HasAdsWrite | Kernel File I/O | File written to an NTFS Alternate Data Stream |
| HasLargeFileWrite | Kernel File I/O | File written exceeding 100KB |
| HasNonCertExtension | Kernel File I/O | File written with an extension outside the certificate set (.cer, .crt, .pfx, .pem, .p7b, .p7c, .sst, .der, .p12). Relevant only to certutil.exe. |

### Network Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasExternalNetwork | Kernel TCP/IP | Outbound connection to a non-local IP address |
| HasNonStandardPort | Kernel TCP/IP | Outbound connection to a port other than 80 or 443 |
| HasUrlInArgs | Command line | `http://` or `https://` present in command-line arguments |

Local addresses are defined as: `127.*`, `10.*`, `192.168.*`, `172.16.0.0/12`, `169.254.*`, `0.0.0.0`, `::1`, `fe80:*`.

### Registry Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasRegistryWrite | Kernel Registry | Any registry value set by the process |
| HasPersistenceKeyWrite | Kernel Registry | Write to a persistence-associated key (see Persistence Keys below) |
| HasDefensePolicyWrite | Kernel Registry | Write to a security-policy-associated key (see Defense Policy Keys below) |
| HasSecurityServiceConfig | Kernel Registry | Write to a security service configuration key |

### Process Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasChildProcess | Kernel Process | The process spawned any child |
| HasLolbinChild | Kernel Process | The process spawned a child that is one of the 34 monitored LOLBins |
| ChildCount | Kernel Process | Running count of child processes spawned |

### Cross-Process Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasCrossProcessHandle | Kernel Process Access | The process opened a handle to another process with write/VM-operation access |
| HasLsassAccess | Kernel Process Access | The process opened a handle to lsass.exe |

### Image Load Signals

| Signal | ETW Source | Set When |
|--------|-----------|----------|
| HasStagingDllLoad | Sysmon Image Load | A DLL loaded from a staging path into the process |
| HasClrLoading | .NET Runtime ETW | .NET CLR loaded into the process |

## Command-Line Indicators

In addition to behavioral signals, CapScope extracts indicators from the process command line at startup. These are set by the CommandLineParser and are specific to each binary. They are denoted by `Cmd*` prefix fields on ObservableSnap.

Command-line indicators supplement behavioral signals. They provide invocation-time context (what was the binary asked to do?) while behavioral signals provide runtime evidence (what did the binary actually do?). In many detections, a SUS verdict is based on a command-line indicator alone, while OOB requires convergence with a behavioral signal.

Indicator definitions are documented in each binary's detection specification.

## Shared Path and Context Definitions

### Staging Paths

A path is classified as a staging path if it contains any of the following directory indicators (case-insensitive):

```
\Temp\    \Tmp\    \AppData\    \Desktop\    \Downloads\
\Public\  \ProgramData\    \Users\    \Recycle
```

Staging paths represent user-writable directories where delivered payloads commonly land. Legitimate software may also write to these paths during installation, which is why staging-path signals alone produce SUS rather than OOB verdicts.

### Alternate Data Stream (ADS) Paths

A path is classified as an ADS path if it contains a colon character (`:`) at position 3 or later. The first colon (position 2 in a drive-letter path like `C:\...`) is excluded to avoid false classification of standard drive paths.

ADS operations are treated as OOB across all binaries because no legitimate application workflow routes file content through NTFS alternate data streams during normal operation.

### Enterprise Parents

The following processes are recognized as enterprise deployment and management tools:

```
ccmexec.exe    scclient.exe    gpscript.exe    svchost.exe
services.exe   wmiprvse.exe    taskeng.exe     taskhostw.exe
mmc.exe        wsmprovhost.exe
```

When a LOLBin's parent process is one of these, the enterprise de-escalation rule applies: a Suspicious verdict may revert to Benign.

### Build Tools

The following processes are recognized as legitimate build and development tools:

```
msbuild.exe    devenv.exe    dotnet.exe    powershell.exe
pwsh.exe       csc.exe       vbc.exe
```

When a compilation binary's parent (csc.exe, vbc.exe) is a build tool, certain detections do not fire. When the parent is not a build tool (e.g., cmd.exe directly invoking csc.exe), the non-build-parent indicator is set.

### Security and Backup Services

Operations targeting the following services receive elevated detection weight:

**Security services:** WinDefend, MpsSvc, WscSvc, SecurityHealthService, Sense, DiagTrack, WdFilter, WdNisSvc

**Backup services:** VSS, WbEngine, SWPRV, SRService, Veeam, SQL, Oracle, MySQL, MSSQL

Stopping, disabling, or deleting a security service is treated as defense impairment. Stopping a backup service is treated as a precursor to data destruction.

### Persistence Registry Keys

Registry writes are classified as persistence-related if the key path contains:

```
\Run\    \RunOnce\    \Winlogon\    \AppInit_DLLs
\Image File Execution Options\    \Shell\Open\Command
```

### Defense Policy Registry Keys

Registry writes are classified as defense-policy-related if the key path contains:

```
Windows Defender    DisableAntiSpyware    DisableRealtimeMonitoring
DisableBehaviorMonitoring    DisableIOAVProtection    AMSI
MpsSvc    EnableLUA    ConsentPromptBehaviorAdmin
LocalAccountTokenFilterPolicy
```

### Credential Files

File operations are classified as credential-related if the target filename is one of:

```
ntds.dit    SAM    SECURITY    SYSTEM    (and .dat/.hiv variants)
```

## Convergence Principle

The central design principle of CapScope's detection logic is signal convergence. Individual signals are often ambiguous in isolation:

- A LOLBin writing to a staging path is common during software installation.
- A LOLBin spawning another LOLBin is common in batch scripts.
- A LOLBin connecting to an external network is common in update checks.

Each of these alone is Suspicious at most. When two or more independent signals converge on the same process, the combined pattern exceeds the behavioral envelope of legitimate use. OOB detections require this convergence: two independent SUS-level signals whose simultaneous presence on a single process is empirically absent from benign workloads.

For example, PowerShell connecting externally (SUS alone — update checks do this) AND producing executable file output (SUS alone — compilation does this) together indicate download-and-drop behavior (OOB). Neither signal alone is sufficient; their convergence is.

The specific convergence patterns for each binary are documented in the per-binary detection specifications.

## Chain Escalation Rules

Beyond per-process BSM evaluation, CapScope tracks parent-child relationships across monitored LOLBin processes. Three chain escalation rules operate on this process tree:

**CHAIN-DEPTH** — When a chain of monitored LOLBins reaches depth 3 or more (grandchild or deeper), the chain root is escalated to Suspicious. Deep LOLBin nesting is structurally unusual in benign workflows.

**CHAIN-CONVERGE** — When a parent process is at Suspicious and a child process is also at Suspicious or higher, the parent escalates to OutOfBound. This captures orchestrator processes (e.g., cmd.exe running a batch script) whose individual verdict was ambiguous, but whose children's verdicts confirm the chain is anomalous.

**CHAIN-PROPAGATE** — When a process reaches OutOfBound, all its descendants in the chain tree are marked as tainted. Tainted processes start their next evaluation with the `CHAIN-TAINT` pre-check, ensuring that children of a confirmed-anomalous parent begin at Suspicious rather than Benign.

Chain alerts are emitted when a chain root reaches OutOfBound (enforcement: suspend) or ConfirmedAttackChain (enforcement: terminate). Multiple per-process verdicts within the same chain consolidate into a single chain alert, reducing alert volume.

## Detection Summary

CapScope implements 186 detections: 180 binary-specific detections across 32 BSMs (34 binaries, with powershell.exe/pwsh.exe sharing one BSM and net.exe/net1.exe sharing another), 3 chain-level pre-checks, and 3 chain escalation rules.

| Tier | Count | Description |
|------|-------|-------------|
| BN | 30 | Benign baselines (one or two per binary) |
| SUS | 64 | Single-signal ambiguous indicators |
| OOB | 73 | Converged or zero-FP indicators |
| CAC | 13 | Multi-signal confirmed chains or unconditionally malicious signals |
| CHAIN | 6 | Pre-checks (SIG, SCRHOST, TAINT) and escalation rules (DEPTH, CONVERGE, PROPAGATE) |

The complete per-binary detection tables, with conditions, rationale, and source citations, are in the `detections/` directory.
