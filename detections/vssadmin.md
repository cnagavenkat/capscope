# vssadmin.exe

**Binary:** `C:\Windows\System32\vssadmin.exe`
**BSM prefix:** VS
**ATT&CK:** T1490

## Intended Purpose

Vssadmin.exe manages the Volume Shadow Copy Service. It creates, lists, deletes, and resizes shadow copies and shadow storage areas. Backup administrators use vssadmin to manage VSS for system restore points and backup infrastructure.

*Reference: [Microsoft Docs — vssadmin](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin)*

## Abuse Surface

1. **Shadow copy deletion** — `vssadmin delete shadows /all /quiet`. Deletes all shadow copies, removing backup and restore points. Standard pre-encryption preparation. T1490.
2. **Shadow storage resize** — `vssadmin resize shadowstorage /for=C: /on=C: /maxsize=1MB`. Reduces shadow storage to a minimal size, effectively forcing deletion of existing shadow copies. T1490.

*Reference: [ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)*

## BSM Detections

### BN — Benign

**VS-BN1** — Standard VSS admin operation. Shadow copy listing, creation, or storage queries. No deletion or minimum-size resize.

### OOB — OutOfBound

**VS-OOB1** — Shadow copy deletion (`CmdHasShadowDelete`). The command line contains `delete shadows`. Deleting shadow copies removes the ability to restore data from previous points in time. T1490.

**VS-OOB2** — Shadow storage resize to minimum (`CmdHasShadowResizeMin`). The `resize shadowstorage` command sets `maxsize` below 1GB. This forces the system to purge existing shadow copies to fit within the reduced allocation.

### CAC — ConfirmedAttackChain

**VS-CAC1** — Shadow deletion AND defense impairment (`CmdHasShadowDelete` AND `HasDefensePolicyWrite`). Shadow copies are being deleted concurrently with defense-policy registry modifications. The convergence of data-destruction preparation (shadow deletion) with defense impairment (policy modification) within the same process confirms coordinated destructive activity.
