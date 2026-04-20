# vbc.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\vbc.exe`
**BSM prefix:** VBC
**ATT&CK:** T1127.001

## Intended Purpose

Vbc.exe is the Visual Basic .NET command-line compiler. It compiles VB.NET source code into assemblies. Like csc.exe, legitimate invocations originate from build tools during software development.

*Reference: [Microsoft Docs — vbc](https://learn.microsoft.com/en-us/dotnet/visual-basic/reference/command-line-compiler/)*

## Abuse Surface

Same pattern as csc.exe — direct invocation outside build-tool contexts to compile attacker-supplied VB.NET source. T1127.001.

## BSM Detections

### BN — Benign

**VBC-BN1** — Standard compilation. Parent is a recognized build tool.

### SUS — Suspicious

**VBC-SUS1** — Non-build parent (`IsNonBuildParent`). Vbc.exe invoked outside a build-tool context.

### OOB — OutOfBound

**VBC-OOB1** — Non-build parent AND executable output (`IsNonBuildParent` AND `HasExecutableOutput`). Compilation outside a development workflow that produced a runnable payload.
