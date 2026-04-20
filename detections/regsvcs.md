# regsvcs.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\RegSvcs.exe`
**BSM prefix:** RS
**ATT&CK:** T1218.009

## Intended Purpose

RegSvcs.exe registers .NET assemblies as COM+ components in the Component Services catalog. It is the COM+ counterpart to RegAsm's standard COM registration. Legitimate use is limited to enterprise application deployment scenarios requiring COM+ services.

*Reference: [Microsoft Docs — RegSvcs](https://learn.microsoft.com/en-us/dotnet/framework/tools/regsvcs-exe-com-services-installation-tool)*

## Abuse Surface

Same as regasm.exe — assembly proxy execution from staging paths. T1218.009.

## BSM Detections

### BN — Benign

**RS-BN1** — Standard COM+ registration. Assembly from a non-staging path.

### SUS — Suspicious

**RS-SUS1** — Assembly from staging path (`IsFromUserPath`).

### OOB — OutOfBound

**RS-OOB1** — Staging assembly from untrusted parent (`IsFromUserPath` AND `IsNonBuildParent`). The staged assembly was loaded by a non-build parent, indicating attacker-initiated registration rather than deployment-tool-initiated registration.
