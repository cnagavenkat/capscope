# CapScope

Runtime detection and containment of Living Off the Land Binary (LOLBin) abuse through behavioral capability modeling.

CapScope monitors 34 Windows system binaries using kernel ETW behavioral signals, not command-line text, to detect and contain abuse. Each monitored binary has a per-process Behavioral State Machine (BSM) that evaluates 21 OS-level signals (file writes, network connections, registry modifications, process creation, cross-process access, DLL loads) against a Behavioral Contrast Table (BCT) derived from documented legitimate use. When observed behavior diverges from the binary's intended operational envelope, CapScope escalates through four verdict tiers: Benign, Suspicious, OutOfBound, and ConfirmedAttackChain.

## Key Properties

**Behavioral signals over command-line parsing.** Command-line arguments are trivially obfuscated. CapScope's detection conditions reference kernel ETW signals that reflect what a process actually did, not what it was asked to do. Command-line indicators supplement behavioral signals for invocation context but are never the sole basis for enforcement-tier verdicts.

**Monotonic verdict escalation.** Once a process reaches a verdict tier, it cannot return to a lower tier. This is a design constraint, not a limitation, and prevents oscillation while ensuring converged signals are not lost when subsequent evaluations see partial state.

**Signal convergence.** Individual behavioral signals are often ambiguous. OOB verdicts require convergence of two or more independent signals whose simultaneous presence on a single process is empirically absent from benign workloads.

**Chain tracking.** CapScope tracks parent-child relationships across monitored LOLBin processes. Chain escalation rules detect deep LOLBin nesting, cross-process verdict convergence, and taint propagation from confirmed-anomalous parents.

**Graded containment.** Suspicious processes are logged and alerted. OutOfBound processes are suspended, pausing the orchestrating parent to prevent subsequent chain stages. ConfirmedAttackChain processes are terminated.

## Prerequisites

- **Operating system**: Windows 10 (build 19041 or later) or Windows 11, x64.
- **Runtime**: [.NET 8.0 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/8.0).
- **Privileges**: Administrator. Required for kernel ETW session creation.
- **Sysmon** (optional but recommended): [Sysmon from Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), version 15.0 or later. Enables cross-process handle detection signals. CapScope functions without Sysmon, but signals that depend on cross-process handle observation are unavailable.

If an ETW session fails to start on launch due to a stale session from a prior crashed instance, clear it with:

```
logman stop CapScope-Kernel -ets
logman stop CapScope-Sysmon -ets
logman stop CapScope-DotNet -ets
```

## Build

```
cd src
dotnet build -c Release
```

The output binary is `bin/Release/net8.0-windows/win-x64/CapScope.exe`.

## Usage

```
CapScope.exe                Interactive mode selection
CapScope.exe --detect       Log and alert only
CapScope.exe --enforce      Log, alert, suspend, and kill
```

In detect mode all verdicts are logged but no containment actions are taken. In enforce mode OutOfBound verdicts suspend the chain root and ConfirmedAttackChain verdicts terminate the triggering process.

JSONL output is written to `C:\CapScope\logs\`. The interactive console supports process inspection (`info {PID}`), chain tree display (`chains`), statistics (`stats`), and verdict audit (`audit`). Press Ctrl+C or type `quit` to stop the engine.

## Detection Coverage

- **34** monitored Windows binaries
- **186** detection rules (30 Benign, 64 Suspicious, 73 OutOfBound, 13 ConfirmedAttackChain, 6 Chain-level)
- **21** behavioral signal categories from kernel ETW
- **32** per-binary BSMs (powershell.exe and pwsh.exe share one; net.exe and net1.exe share one)

## Repository Structure

```
capscope/
├── src/                    Source code (11 .cs files + .csproj)
│   ├── CapScope.csproj
│   ├── BsmEngine.cs        BSM evaluation + per-binary detection functions
│   ├── Models.cs           ObservableSnap, ProcessState, verdict definitions
│   ├── TelemetryHub.cs     ETW signal to ObservableSnap translation
│   ├── ChainTracker.cs     Parent-child chain tracking + escalation rules
│   ├── EnforcementEngine.cs  Verdict to containment action mapping
│   ├── CommandLineParser.cs  Per-binary command-line indicator extraction
│   ├── PathUtil.cs         Path canonicalization + shared definitions
│   ├── EtwConsumers.cs     Kernel / Sysmon / DotNet ETW session management
│   ├── Logger.cs           JSONL and console output
│   ├── Program.cs          Entry point + interactive console
│   └── TimingLogger.cs     Per-process timing
├── detections/             Per-binary detection specifications (32 .md files + summary.json)
├── docs/
│   ├── DETECTIONS.md       Detection reference: shared vocabulary, signal definitions, tiers, chain logic
│   └── ARCHITECTURE.md     System design: ETW pipeline, TelemetryHub, BSM evaluation, chain tracking, enforcement
├── evaluation/
│   ├── evaluation_results.csv  Per-sample verdicts from the live malware corpus evaluation
│   ├── atomic_red_team.md      Atomic Red Team test commands used for the ART evaluation
│   └── benign_installers.md    Benign software installers used for the false-positive evaluation
├── LICENSE                 MIT
└── README.md               This file
```

## Testing Environment

The evaluation described in the accompanying paper was conducted on an isolated two-VM setup.

- **Target VM**: Windows 11 (22H2) running CapScope in detect mode. Network-isolated with no external gateway. Administrator account used throughout.
- **Network sink VM**: Kali Linux with [INetSim](https://www.inetsim.org/) bound to the isolated network, simulating HTTP, HTTPS, DNS, FTP, and SMB responders. Standard INetSim installation per the Kali documentation, default service bindings, no custom configuration beyond enabling listeners for the protocols named above. Detailed INetSim setup is out of scope for this repository; reviewers reproducing the evaluation should follow the [INetSim documentation](https://www.inetsim.org/documentation.html).
- **Atomic Red Team**: Tests were driven with [`invoke-atomicredteam`](https://github.com/redcanaryco/invoke-atomicredteam) on the target VM. The exact commands executed are listed in `evaluation/atomic_red_team.md`.
- **Benign workload**: Installers and routine administrative operations listed in `evaluation/benign_installers.md`.
- **Live malware corpus**: Per-sample detection outcomes are recorded in `evaluation/evaluation_results.csv`.

## Documentation

- [docs/DETECTIONS.md](docs/DETECTIONS.md): Detection reference, shared vocabulary, signal definitions, verdict tiers, chain escalation logic.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): System design, ETW pipeline, TelemetryHub, BSM evaluation, chain tracking, and enforcement.
- [detections/](detections/): Per-binary BCT and BSM specifications. Each file documents the binary's intended purpose (Microsoft documentation), abuse surface (LOLBAS, MITRE ATT&CK), behavioral contrast, and detection conditions with convergence rationale.

## Citation

This work is currently under submission at ESORICS 2026 (Spring cycle). If you use CapScope in academic work prior to acceptance, please cite as:

```
@unpublished{capscope2026,
  title  = {Revealing Capabilities: Runtime Detection and Containment of Dual-Use Windows Binary Abuse via Behavioral State Machines},
  author = {Chunduri, Hrushikesh and Mohan Anand, P. and Sai Charan, P. V. and Lakshmi Prasanna, R. and Shukla, Sandeep Kumar},
  note   = {In submission, ESORICS 2026 (Spring cycle)},
  year   = {2026}
}
```

Corresponding Author affiliation:

1. Hrushikesh Chunduri, Department of Computer Science and Engineering, Indian Institute of Technology Kanpur, India. <hrushicnv@cse.iitk.ac.in>

## License

MIT License. See [LICENSE](LICENSE).
