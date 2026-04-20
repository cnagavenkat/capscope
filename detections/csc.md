# csc.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\csc.exe`
**BSM prefix:** CSC
**ATT&CK:** T1127.001

## Intended Purpose

Csc.exe is the C# command-line compiler. It compiles C# source code into assemblies (.exe, .dll). It is invoked by MSBuild, Visual Studio, and `dotnet build` during software development. Legitimate csc.exe invocations originate from build tools (see *Build Tools* in DETECTIONS.md).

*Reference: [Microsoft Docs — csc](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/)*

## Abuse Surface

**Compile-and-execute** — Attackers invoke csc.exe directly (bypassing build tools) to compile malicious C# source dropped to disk. The compiled output is then executed. T1127.001.

## BSM Detections

### BN — Benign

**CSC-BN1** — Standard compilation. Parent is a recognized build tool (see *Build Tools* in DETECTIONS.md). Normal development workflow.

### SUS — Suspicious

**CSC-SUS1** — Non-build parent (`IsNonBuildParent`). Csc.exe was invoked by a process that is not a recognized build tool. PowerShell's `Add-Type` calls csc.exe internally, so P-SUS6 may co-occur.

### OOB — OutOfBound

**CSC-OOB1** — Non-build parent AND executable output (`IsNonBuildParent` AND `HasExecutableOutput`). Csc.exe was invoked outside a build-tool context and produced an executable file. The compilation was not part of a development workflow and produced a runnable payload.
