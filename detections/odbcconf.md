# odbcconf.exe

**Binary:** `C:\Windows\System32\odbcconf.exe`
**BSM prefix:** ODB
**ATT&CK:** T1218.008

## Intended Purpose

Odbcconf.exe configures Open Database Connectivity (ODBC) data sources and drivers. It processes ODBC configuration commands, including registering DLLs as ODBC drivers. The binary is rarely invoked on modern endpoints where ODBC configuration is managed through GUI tools or PowerShell.

*Reference: [Microsoft Docs — odbcconf](https://learn.microsoft.com/en-us/sql/odbc/reference/syntax/odbcconf-exe)*

## Abuse Surface

**DLL registration proxy** — `odbcconf /a {REGSVR {STAGING_PATH}\payload.dll}`. Uses the REGSVR action to register a DLL, executing its entry point. T1218.008.

*Reference: [LOLBAS — Odbcconf](https://lolbas-project.github.io/lolbas/Binaries/Odbcconf/), [ATT&CK T1218.008](https://attack.mitre.org/techniques/T1218/008/)*

## BSM Detections

### SUS — Suspicious

**ODB-SUS1** — Odbcconf.exe invoked. ODBC configuration utility invocation is uncommon on modern endpoints.

### OOB — OutOfBound

**ODB-OOB1** — REGSVR action with staging-path DLL (`IsFromUserPath`, where command contains `regsvr` AND the path is a staging directory). The REGSVR action loads a DLL from a user-writable directory, indicating the DLL was attacker-deployed.
