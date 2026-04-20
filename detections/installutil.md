# installutil.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\InstallUtil.exe`
**BSM prefix:** IU
**ATT&CK:** T1218.004

## Intended Purpose

InstallUtil.exe installs and uninstalls .NET assemblies that implement the `System.Configuration.Install.Installer` class. It is used during .NET application deployment to register services, create event logs, and perform other installation tasks. Legitimate invocations originate from build tools or deployment scripts.

*Reference: [Microsoft Docs — InstallUtil](https://learn.microsoft.com/en-us/dotnet/framework/tools/installutil-exe-installer-tool)*

## Abuse Surface

**Assembly proxy execution** — `installutil /logfile= /LogToConsole=false /U {ASSEMBLY}`. Loads a .NET assembly and executes its `Uninstall` method, which can contain arbitrary code. The `/U` (uninstall) path is preferred by attackers because it executes without requiring administrator privileges. T1218.004.

*Reference: [LOLBAS — InstallUtil](https://lolbas-project.github.io/lolbas/Binaries/Installutil/), [ATT&CK T1218.004](https://attack.mitre.org/techniques/T1218/004/)*

## BSM Detections

### BN — Benign

**IU-BN1** — Standard .NET installation. Parent is a build or deployment tool.

### SUS — Suspicious

**IU-SUS1** — Non-deployment parent (`IsNonBuildParent`). InstallUtil invoked by a process outside the build/deployment tool set.

### OOB — OutOfBound

**IU-OOB1** — Staging assembly from non-build parent (`IsFromUserPath` AND `IsNonBuildParent`). The assembly is loaded from a staging path by a non-deployment parent. The assembly was attacker-delivered and loaded outside a legitimate deployment context.
