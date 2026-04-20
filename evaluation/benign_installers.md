# Benign Workload

This document lists the software installations and administrative scripts used in
the paper's benign workload evaluation (Section 4, `Benign Workload Evaluation`).
The evaluation observed 242 monitored LOLBin process starts across this workload,
with 0 enforcement-tier false positives (no process reached OutOfBound or
ConfirmedAttackChain) and 31 Suspicious alerts from single ambiguous signals that
did not converge to enforcement.

All installers and scripts were executed on the same Windows 11 VM used for the
Atomic Red Team and live malware evaluations, with CapScope running in `--detect`
mode.

## Software installations (33)

Installers were obtained from each vendor's official distribution site and
installed with default options. No custom configuration was applied during or
after installation.

| Category | Components |
|---|---|
| Browsers | Firefox, Brave |
| Development | Visual Studio Code, Python 3.12, .NET SDK 8.0, JDK 21, Node.js, Go 1.22, Git, NuGet CLI |
| Network | Wireshark, WinPcap |
| Media | VLC, GIMP, Audacity |
| Utilities | 7-Zip, KeePass, AutoHotkey, Process Explorer, Process Monitor, Zoom |
| System and Backup | Docker Desktop, Veeam Agent, Macrium Reflect, EaseUS Todo |
| Database | PostgreSQL 18 |
| Runtime | Visual C++ Redistributable 2015 through 2022 |

## Administrative scripts (19)

### PowerShell scripts (10)

Each script exercises a common Windows administration task using built-in
cmdlets. No external modules or downloaded components are required.

| Purpose |
|---|
| System information collection |
| Local user and group audit |
| Network diagnostics (ipconfig, route, adapter status) |
| Disk health check |
| Registry audit (Run keys, startup entries) |
| Windows Update status query |
| Service enumeration and state |
| Scheduled task audit |
| Temporary file cleanup |
| .NET build verification |

### Batch scripts (9)

Each batch script invokes one or more monitored LOLBins in a routine
administrative pattern.

| Purpose | LOLBins exercised |
|---|---|
| BITS transfer queries | `bitsadmin` |
| COM DLL registration | `regsvr32` |
| Service lifecycle (start, stop, query) | `sc`, `net` |
| Registry query and export | `reg` |
| Network configuration view | `netsh` |
| User and group enumeration | `net`, `net1` |
| Shadow copy listing | `vssadmin` |
| Boot configuration query | `bcdedit` |
| Scheduled job inspection and file enumeration | `at`, `schtasks`, `forfiles`, `eventvwr` |

## Observed outcomes

Of the 33 software installers, 29 produced zero verdicts of any kind. All 10
PowerShell scripts produced zero verdicts. The 31 Suspicious alerts trace to:

| Source | Alerts |
|---|---|
| Batch admin scripts | 17 |
| PostgreSQL installer | 5 |
| VS Code installer | 4 |
| Git installer | 3 |
| Veeam Agent installer | 2 |

Each alert corresponds to a single ambiguous behavioral signal that a benign
administrative workflow legitimately produces (for example, staging-path batch
execution during installation, or hidden-flag PowerShell invocation for silent
automation). None converged with a second independent signal on the same
process, so none crossed the OutOfBound boundary. Paper Section 4 discusses the
alert origins in detail.
