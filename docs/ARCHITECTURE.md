# CapScope Architecture

This document describes the internal design of CapScope: how behavioral signals flow from kernel ETW providers through the telemetry pipeline to per-process BSM evaluation, chain tracking, and enforcement.

## System Overview

CapScope monitors 34 Windows LOLBins at runtime by consuming kernel-level Event Tracing for Windows (ETW) events. It does not parse command lines for detection decisions. Instead, it observes what each process actually does at the OS level — which files it writes, which network connections it makes, which registry keys it modifies, which processes it spawns or accesses — and evaluates these behavioral signals against per-binary state machines.

The pipeline has five stages:

```
ETW Providers → TelemetryHub → ObservableSnap → BSM Evaluation → Chain Tracking → Enforcement
```

## ETW Providers

CapScope consumes three ETW sessions:

**CapScope-Kernel** — The Windows kernel trace session. Provides process creation and exit, TCP/IP connections, file I/O (writes), registry value sets, and image loads. This is the primary telemetry source. Keywords enabled: `Process`, `ImageLoad`, `NetworkTCPIP`, `Registry`, `FileIO`, `FileIOInit`.

**CapScope-Sysmon** — The Sysmon ETW provider (`5770385f-c22a-43e0-bf4c-06f5698ffbd9`). Provides process access events (cross-process handle operations). This is an optional provider — if Sysmon is not installed, cross-process signals (S15/S16) are unavailable but all other detections function normally.

**CapScope-DotNet** — The .NET Runtime ETW provider. Provides CLR module load events for detecting .NET assembly loading into monitored processes. Keyword `0x8` (Loader events).

All event handlers include error isolation: if an individual event callback fails, the error is counted and rate-limited rather than propagating to the ETW session. The `_hub.IncrementDropped()` counter tracks event processing failures separately from ETW-level event loss (`session.EventsLost`).

## TelemetryHub

TelemetryHub is the central coordinator. It receives raw ETW events from the three consumers and translates them into behavioral signal updates on per-process ObservableSnap objects.

When a process starts, TelemetryHub checks whether the process image is one of the 34 monitored LOLBins (via `PathUtil.IsMonitoredBinary`). If not, the event is discarded. If yes, a `ProcessState` object is created and its `ObservableSnap` is initialized with process identity (binary name, image path, PID, parent PID, arguments) and parent context (script-host parent, enterprise parent, LOLBin parent, taint status).

The `CommandLineParser.Parse` method runs once at process creation to set command-line indicator fields on the snap. These indicators provide invocation-time context but are not the basis for detection.

Subsequent ETW events (file writes, network connections, registry sets, image loads, process access) arrive asynchronously and update the snap's behavioral signal fields. Each update triggers a BSM re-evaluation via `BsmEngine.Evaluate`.

### Path Canonicalization

All file paths from ETW events pass through `PathUtil.CanonicalizePath`, which resolves NT device paths to drive letters (via `QueryDosDevice` volume mapping), expands environment variables (`%SystemRoot%`, `%windir%`, `%TEMP%`), and resolves 8.3 short paths (via `GetLongPathName`). This ensures consistent path classification regardless of how the path was reported by the kernel.

## ObservableSnap

ObservableSnap is the per-process behavioral state. It accumulates signals over the process lifetime. All signal fields are booleans that, once set to true, remain true (monotonic). The snap contains:

- 21 behavioral signals from kernel ETW (file I/O, network, registry, process, cross-process, image load)
- Per-binary command-line indicators (set once at process creation)
- Parent context (enterprise parent, script-host parent, LOLBin parent, taint status)
- Counters (child process count, files written count)

The complete signal definitions are in `docs/DETECTIONS.md`.

## BSM Evaluation

`BsmEngine.Evaluate` runs each time a new behavioral signal arrives for a monitored process. It executes three phases:

**Phase 0 — Pre-check.** On the first evaluation only, three chain-level conditions are tested: invalid Authenticode signature (`CHAIN-SIG`), script-host parent (`CHAIN-SCRHOST`), and parent-chain taint (`CHAIN-TAINT`). If any matches, the process starts at Suspicious.

**Phase 1 — Binary-specific detection.** `BinaryBsm.EvalBinary` dispatches to the appropriate per-binary evaluation function based on the process name. Each function tests conditions from highest severity to lowest (CAC → OOB → SUS → BN) and returns the first match. The conditions reference ObservableSnap fields only — no external state.

**Phase 2 — Enterprise de-escalation.** If the result is Suspicious and the parent is an enterprise deployment tool (see `PathUtil.EnterpriseParents`), the verdict reverts to Benign. This accommodates SCCM, Intune, and GPO-driven PowerShell invocations that carry stealth flags for automation.

**Phase 3 — Monotonic escalation.** If the BSM result exceeds the process's current verdict, the process escalates. If not, the result is discarded. This means a process that reaches OutOfBound from convergence of two signals cannot be demoted if a subsequent evaluation sees only one signal.

The re-evaluation model is what enables convergence detection. When the first signal arrives (e.g., external network connection), the BSM returns SUS. When the second signal arrives (e.g., executable output), the BSM is re-evaluated with both signals present and returns OOB. The escalation from SUS to OOB happens automatically.

## Chain Tracking

ChainTracker maintains a tree of parent-child relationships across all monitored LOLBin processes. Each monitored process is a node in its chain tree. Non-monitored processes are transparent — if cmd.exe spawns notepad.exe (not monitored) which spawns certutil.exe (monitored), the chain links cmd.exe directly to certutil.exe.

Three escalation rules operate on the chain tree:

**CHAIN-DEPTH** — When a LOLBin chain reaches depth 3+ (grandchild or deeper), the chain root escalates to Suspicious. Deep LOLBin nesting is structurally rare in benign workflows.

**CHAIN-CONVERGE** — When a parent node is Suspicious and a child node reaches Suspicious or higher, the parent escalates to OutOfBound. This captures orchestrator processes whose individual behavior was ambiguous but whose children confirm the chain is anomalous.

**CHAIN-PROPAGATE** — When a node reaches OutOfBound, all descendants are marked as tainted. Tainted processes receive the `CHAIN-TAINT` pre-check on their next evaluation, starting at Suspicious.

Chain alerts consolidate multiple per-process verdicts into a single alert per chain root. When a chain root reaches OutOfBound (enforcement: suspend) or ConfirmedAttackChain (enforcement: terminate), one chain alert is emitted containing the root, trigger, and all evidence accumulated across the chain.

## Enforcement

EnforcementEngine translates chain alerts into OS-level containment actions. Two operating modes are available:

**Detect mode** — All verdicts are logged and alerts are emitted, but no containment actions are taken. Processes are never suspended or terminated.

**Enforce mode** — Containment actions are applied based on the verdict tier:

| Verdict | Actions |
|---------|---------|
| Benign | Log |
| Suspicious | Log, Alert |
| OutOfBound | Log, Alert, Suspend (parent process) |
| ConfirmedAttackChain | Log, Alert, Terminate (process tree) |

Process suspension targets the chain root (the orchestrating parent), not the individual triggering process. This prevents subsequent stages of the attack chain from executing while preserving forensic state. Suspended processes can be resumed via the interactive console.

Process termination targets the triggering process on ConfirmedAttackChain verdicts.

Enforcement includes idempotency checks: a process that is already suspended is not re-suspended, and a process that is already terminated is not re-targeted.

## Logging

Logger produces two output streams:

**JSONL** — Structured JSON lines written to `C:\CapScope\logs\capscope_{mode}_{timestamp}.jsonl`. Each line is a self-contained event: verdict, chain alert, enforcement action, or system event. Fields include timestamps, PIDs, binary names, detection IDs, verdict levels, reason strings, and chain evidence.

**Console** — Color-coded real-time output to stderr. Verdicts, chain alerts, enforcement actions, and signal observations are displayed with severity-appropriate coloring. An interactive command interface supports process inspection (`info {PID}`), chain tree display (`chains`), statistics (`stats`), and verdict audit (`audit`).

## Source Files

| File | Responsibility |
|------|---------------|
| `BsmEngine.cs` | DetectionResult struct, BsmEngine evaluator, BinaryBsm per-binary functions |
| `Models.cs` | ObservableSnap, ProcessState, Verdict enum, SignatureState enum |
| `TelemetryHub.cs` | ETW event → ObservableSnap signal translation, BSM invocation |
| `ChainTracker.cs` | Parent-child tree, chain escalation rules, alert emission |
| `EnforcementEngine.cs` | Verdict → containment action mapping, process suspend/kill |
| `CommandLineParser.cs` | Per-binary command-line indicator extraction |
| `PathUtil.cs` | Path canonicalization, shared definitions (staging, enterprise, security services) |
| `EtwConsumers.cs` | KernelConsumer, SysmonConsumer, DotNetConsumer ETW sessions |
| `Logger.cs` | JSONL and console output |
| `Program.cs` | Entry point, mode selection, interactive console |
| `TimingLogger.cs` | Per-process timing measurements |
