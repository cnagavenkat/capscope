# bcdedit.exe

**Binary:** `C:\Windows\System32\bcdedit.exe`
**BSM prefix:** BC
**ATT&CK:** T1490

## Intended Purpose

Bcdedit.exe manages the Boot Configuration Data (BCD) store. It configures boot options, recovery settings, and boot policies. Administrators use bcdedit for dual-boot configuration, recovery environment setup, and boot troubleshooting.

*Reference: [Microsoft Docs — bcdedit](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit)*

## Abuse Surface

1. **Recovery disable** — `bcdedit /set {default} recoveryenabled no`. Disables Windows Recovery Environment. Without recovery, the system cannot self-repair after destructive operations. T1490.
2. **Boot policy ignore failures** — `bcdedit /set {default} bootstatuspolicy ignoreallfailures`. Prevents the system from entering repair mode after boot failures. Conceals damage from destructive operations. T1490.
3. **Safeboot manipulation** — `bcdedit /set {default} safeboot minimal`. Forces the system into Safe Mode on next boot, which loads minimal drivers and disables most security software.

*Reference: [ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)*

## BSM Detections

### BN — Benign

**BC-BN1** — Standard boot configuration query. No recovery disable, no boot policy modification, no safeboot manipulation.

### SUS — Suspicious

**BC-SUS1** — Safeboot manipulation (`CmdHasSafebootManip`). The command line modifies safeboot settings. Legitimate in troubleshooting scenarios but also used to disable security software by forcing Safe Mode.

### OOB — OutOfBound

**BC-OOB1** — Boot recovery disabled (`CmdHasRecoveryDisable`). The command sets `recoveryenabled no`. Disabling recovery removes the system's self-repair capability. This is a standard pre-encryption preparation step — it ensures the victim cannot recover through Windows Recovery. T1490.

**BC-OOB2** — Boot policy set to ignore failures (`CmdHasBootPolicyIgnore`). The command sets `bootstatuspolicy ignoreallfailures`. This prevents the system from entering repair mode after boot failures, concealing the effects of destructive operations from automated recovery.
