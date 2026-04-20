# msbuild.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\MSBuild.exe`
**BSM prefix:** MSB
**ATT&CK:** T1127.001

## Intended Purpose

MSBuild.exe is the Microsoft Build Engine. It compiles projects defined by `.csproj`, `.vbproj`, and `.proj` files. MSBuild is invoked by Visual Studio, `dotnet build`, and CI/CD pipelines. It orchestrates compilation, resource embedding, and post-build tasks defined in project files.

*Reference: [Microsoft Docs — MSBuild](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild)*

## Abuse Surface

1. **Inline task execution** — MSBuild project files can contain `<UsingTask>` elements with inline C# code that executes during the build. Attackers craft `.csproj` files with embedded payloads. T1127.001.
2. **Staging-path project** — `msbuild.exe C:\Users\Public\payload.csproj`. Building a project file from a staging directory indicates the project was attacker-deployed.

*Reference: [LOLBAS — MSBuild](https://lolbas-project.github.io/lolbas/Binaries/Msbuild/), [ATT&CK T1127.001](https://attack.mitre.org/techniques/T1127/001/)*

## BSM Detections

### BN — Benign

**MSB-BN1** — Standard build. Parent is a build tool, project file is not in a staging directory. Normal development or CI/CD workflow.

### SUS — Suspicious

**MSB-SUS1** — Non-developer parent (`IsNonBuildParent`). MSBuild invoked by a process that is not a recognized build tool. Legitimate in some CI/CD configurations but unusual for interactive use.

### OOB — OutOfBound

**MSB-OOB1** — Build with LOLBin child and executable output (`HasLolbinChild` AND `HasExecutableOutput`). The build produced an executable and spawned a LOLBin. Inline task abuse: the project file contains code that compiles a payload and then executes it.

**MSB-OOB2** — Untrusted parent AND staging-path project (`IsNonBuildParent` AND `CmdHasStagingPayload`). MSBuild was invoked from an untrusted parent with a project file in a staging directory. The project was attacker-delivered and built outside a development context.
