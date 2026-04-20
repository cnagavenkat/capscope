# regasm.exe

**Binary:** `C:\Windows\Microsoft.NET\Framework[64]\{version}\RegAsm.exe`
**BSM prefix:** RA
**ATT&CK:** T1218.009

## Intended Purpose

RegAsm.exe registers .NET assemblies as COM components in the Windows registry. It reads the assembly's metadata and creates the necessary registry entries for COM interop. Legitimate use occurs during .NET application deployment when assemblies need to be accessible via COM.

*Reference: [Microsoft Docs — RegAsm](https://learn.microsoft.com/en-us/dotnet/framework/tools/regasm-exe-assembly-registration-tool)*

## Abuse Surface

**Assembly proxy execution** — `regasm.exe {STAGING_PATH}\payload.dll`. Loads a .NET assembly from a staging path. The assembly's registration code executes during the RegAsm process. T1218.009.

## BSM Detections

### BN — Benign

**RA-BN1** — Standard COM registration. Assembly from a non-staging path.

### SUS — Suspicious

**RA-SUS1** — Assembly from staging path (`IsFromUserPath`). The assembly is loaded from a user-writable directory.

### OOB — OutOfBound

**RA-OOB1** — Staging assembly AND executable output (`IsFromUserPath` AND `HasExecutableOutput`). The staged assembly produced executable file output during registration, indicating the assembly's code is acting as a dropper.
