# mshta.exe

**Binary:** `C:\Windows\System32\mshta.exe`
**BSM prefix:** M
**ATT&CK:** T1218.005

## Intended Purpose

Mshta.exe is the Microsoft HTML Application Host. It executes HTML Application (.hta) files, which are HTML documents that run outside the browser security sandbox with full local-system scripting capabilities. HTA files were designed for building lightweight internal tools and administrative interfaces using HTML and VBScript or JScript. Enterprise environments use HTA files for internal applications, help systems, and configuration wizards.

In legitimate use, mshta.exe opens a local `.hta` file, renders its HTML content, and executes its embedded scripts. The HTA file resides on the local filesystem or an internal network share. Legitimate HTA applications may spawn child processes (launching other tools from the HTA interface) and write files (generating reports or saving configuration).

*Reference: [Microsoft Docs — HTML Applications](https://learn.microsoft.com/en-us/previous-versions/ms536471(v=vs.85))*

## Abuse Surface

The LOLBAS project documents multiple abuse functions for mshta.exe:

1. **Remote HTA execution** — `mshta.exe http://{URL}/payload.hta`. Downloads and executes an HTA file from a remote URL. The HTA runs with full local scripting privileges. T1218.005.

2. **Inline script execution** — `mshta.exe vbscript:Execute("...")` or `mshta.exe javascript:...`. Executes script code directly from the command line without any HTA file on disk. T1218.005.

3. **COM-based execution** — Mshta.exe launched with no arguments via COM activation, then used as a script host by a calling process. The mshta instance appears with an empty command line.

4. **ADS-hosted HTA** — `mshta.exe C:\path\file.txt:{stream}.hta`. Executes an HTA file stored in an NTFS Alternate Data Stream. T1564.004.

*Reference: [LOLBAS — Mshta](https://lolbas-project.github.io/lolbas/Binaries/Mshta/), [ATT&CK T1218.005](https://attack.mitre.org/techniques/T1218/005/)*

## Behavioral Contrast

Legitimate HTA use involves opening local `.hta` files from application directories. The key behavioral divergences in abuse are:

- **Remote URL in arguments.** Legitimate HTA applications are local files. Fetching and executing an HTA from a remote URL is a payload delivery mechanism — the HTA acts as a first-stage downloader with full scripting capabilities.
- **Inline script protocol.** No legitimate HTA use passes `vbscript:` or `javascript:` on the command line. This syntax bypasses the need for a file entirely and is exclusively an abuse vector.
- **ADS-hosted HTA.** Legitimate HTA files are not stored in NTFS Alternate Data Streams. ADS hosting hides the HTA from directory listings.
- **Empty command line.** Mshta invoked without arguments indicates COM-based activation, where another process programmatically instantiates mshta as a scripting host. When combined with LOLBin children, this indicates the calling process is using mshta as an execution proxy.
- **Multi-child LOLBin spawning.** A single HTA spawning two or more LOLBin children indicates a multi-stage execution chain — the HTA is acting as an orchestrator rather than a standalone application.

## BSM Detections

### BN — Benign

**M-BN1** — Local HTA file executed with no anomalous indicators. No remote URL, no inline script protocol, no ADS path, and no LOLBin children spawned. The HTA operated within its documented application envelope.

### SUS — Suspicious

**M-SUS1** — Inline script protocol in command line (`CmdHasInlineScript`). The command line contains `vbscript:` or `javascript:`. This is the fileless execution path. Alone it is treated as SUS rather than OOB because the inline script may not produce further execution without child spawning.

**M-SUS2** — No-argument invocation (`CmdIsEmpty`). Mshta was launched without specifying an HTA file. This is the COM activation pattern where mshta serves as a scripting proxy for a calling process. Ambiguous alone because some legitimate COM interactions produce this pattern.

**M-SUS3** — LOLBin child spawned (`HasLolbinChild`). The HTA application spawned a monitored LOLBin. HTA interfaces designed for administrative tasks may invoke system tools. Ambiguous alone.

### OOB — OutOfBound

**M-OOB1** — Remote URL in command line (`CmdHasRemoteUrl`). The mshta.exe command line contains `http://` or `https://`. Mshta is being used to download and execute a remote HTA file. No legitimate workflow fetches HTA files from remote URLs — internal HTA applications are deployed locally or via network shares accessed by UNC path, not HTTP. Zero-FP signal for mshta.

**M-OOB2** — ADS-hosted HTA (`CmdHasAdsPath`). The command line references a path containing an ADS indicator (colon at position ≥ 3). The HTA file is stored in an NTFS Alternate Data Stream, hiding it from standard directory listings. No legitimate HTA deployment uses ADS storage.

**M-OOB3** — Inline script AND LOLBin child. Convergence of M-SUS1 and M-SUS3. The fileless script execution path produced a downstream LOLBin invocation. The inline script is acting as an execution cradle — it downloads or stages a payload and hands off to another LOLBin.

**M-OOB4** — No-argument invocation AND LOLBin child. Convergence of M-SUS2 and M-SUS3. The COM-activated mshta instance spawned a LOLBin child. The calling process used mshta as a proxy to launch the child, a pattern characteristic of COM-based execution frameworks.

### CAC — ConfirmedAttackChain

**M-CAC1** — Remote URL or inline script AND LOLBin child AND two or more total children (`CmdHasRemoteUrl` or `CmdHasInlineScript`, AND `HasLolbinChild`, AND `ChildCount >= 2`). A remote HTA or inline script produced a multi-child execution chain. The delivery mechanism (remote fetch or fileless script) combined with multi-stage propagation (two or more children including LOLBins) confirms a coordinated attack chain using mshta as the initial execution host.
