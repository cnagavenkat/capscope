# sc.exe

**Binary:** `C:\Windows\System32\sc.exe`
**BSM prefix:** SC
**ATT&CK:** T1543.003, T1489, T1562.001

## Intended Purpose

Sc.exe is the Service Control manager command-line interface. It creates, starts, stops, queries, configures, and deletes Windows services. Administrators use sc for service lifecycle management during system configuration, troubleshooting, and deployment.

*Reference: [Microsoft Docs — sc](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config)*

## Abuse Surface

1. **Service creation for persistence** — `sc create {NAME} binPath= {PAYLOAD}`. Creates a service that executes attacker-supplied code. T1543.003.
2. **Security service impairment** — `sc stop windefend && sc config windefend start= disabled`. Stops and disables security services. T1562.001.
3. **Service deletion** — `sc delete {SECURITY_SERVICE}`. Removes security services entirely. T1562.001.
4. **Backup service disruption** — `sc stop vss`. Stops backup and shadow copy services as a precursor to data destruction. T1489.

*Reference: [LOLBAS — Sc](https://lolbas-project.github.io/lolbas/Binaries/Sc/), [ATT&CK T1543.003](https://attack.mitre.org/techniques/T1543/003/)*

## Behavioral Contrast

Legitimate sc operations query service status, start standard services, and configure service parameters during authorized maintenance windows. The divergences: creating services with binPaths pointing to staging directories, stopping or disabling security-critical services (see *Security Services* and *Backup Services* in DETECTIONS.md), and deleting security services are outside normal administrative patterns.

## BSM Detections

### BN — Benign

**SC-BN1** — Standard service management. No service creation with staging binPath, no security/backup service stop, no security service disable or delete.

### SUS — Suspicious

**SC-SUS1** — Service create with staging binPath (`CmdHasServiceCreate` AND `CmdHasStagingPayload`). The `create` subcommand specifies a binPath in a staging directory. Ambiguous alone because software installers may temporarily create services from staging paths.

**SC-SUS2** — Stop a security or backup service (`CmdHasServiceStop`). The `stop` subcommand targets a recognized security or backup service name. Service restarts during updates produce this signal.

**SC-SUS3** — Service creation without staging binPath (`CmdHasServiceCreate`). A service is being created. Alone this is routine administration.

### OOB — OutOfBound

**SC-OOB1** — Service stop AND service disable. Convergence of `CmdHasServiceStop` and `CmdHasServiceDisable`. A security service was stopped and then disabled (or the same sc instance carries both operations). The two-step pattern — stop the running service, then prevent it from restarting — is the standard defense impairment sequence.

**SC-OOB2** — Disable a security service (`CmdHasServiceDisable`). The `config` subcommand sets `start= disabled` for a recognized security service. Disabling a security service is a high-confidence impairment indicator regardless of whether the service was also stopped.

**SC-OOB3** — Delete a security service (`CmdHasServiceDelete`). The `delete` subcommand targets a recognized security service. Service deletion is irreversible and is the most aggressive form of defense impairment.
