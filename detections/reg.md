# reg.exe

**Binary:** `C:\Windows\System32\reg.exe`
**BSM prefix:** REG
**ATT&CK:** T1012, T1112, T1003.002, T1547.001, T1562.001

## Intended Purpose

Reg.exe is the Windows registry command-line tool. It reads, writes, exports, imports, and deletes registry keys and values. Administrators use reg for scripted registry configuration, backup via export, and troubleshooting. Group Policy and deployment tools invoke reg for policy application.

*Reference: [Microsoft Docs — reg](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg)*

## Abuse Surface

1. **Credential hive save** — `reg save HKLM\SAM sam.hiv`. Saves the SAM, SECURITY, or SYSTEM registry hives to disk for offline credential extraction. T1003.002.
2. **Persistence via Run keys** — `reg add HKLM\...\Run /v {NAME} /d {PAYLOAD}`. Adds entries to autostart registry locations. T1547.001.
3. **Defense impairment** — `reg add HKLM\...\Windows Defender /v DisableAntiSpyware /d 1`. Modifies security-product registry policies. T1562.001.
4. **ADS export** — `reg export HKLM\... C:\path\file.txt:{stream}`. Exports registry data to an NTFS Alternate Data Stream.
5. **Hive load/unload** — `reg load HKLM\TEMP C:\offline\SAM`. Loads offline registry hives for access.

*Reference: [LOLBAS — Reg](https://lolbas-project.github.io/lolbas/Binaries/Reg/)*

## Behavioral Contrast

Legitimate reg operations query registry values and configure application settings. The divergences: saving credential-containing hives (SAM, SECURITY, SYSTEM) is a credential-theft preparation step with no routine administrative use outside disaster recovery; writing to autostart keys from a non-enterprise parent indicates attacker persistence; modifying defender/security policies indicates defense impairment.

## BSM Detections

### BN — Benign

**REG-BN1** — Standard registry operation. No credential hive save, no persistence key write, no defense policy modification, no ADS export, no hive load.

### SUS — Suspicious

**REG-SUS1** — Persistence key write (`CmdHasPersistenceReg`). The `add` subcommand targets a persistence-associated key (see *Persistence Registry Keys* in DETECTIONS.md). Legitimate installers write Run keys during setup.

**REG-SUS2** — Defense policy modification (`CmdHasDefenseReg`). The `add` subcommand targets a defense-policy-associated key (see *Defense Policy Keys* in DETECTIONS.md). Legitimate Group Policy application can modify these keys.

**REG-SUS3** — ADS export (`CmdHasAdsExport`). The `export` subcommand writes to an NTFS Alternate Data Stream. Rare in both legitimate and malicious use; SUS due to the inherent anomaly of ADS targeting.

**REG-SUS4** — Hive load or unload (`CmdHasHiveLoad`). The `load` or `unload` subcommand manipulates offline registry hives. Legitimate for forensic analysis and disaster recovery, but also used to access credential data from offline hive files.

### OOB — OutOfBound

**REG-OOB1** — Credential hive save (`CmdHasCredHive`). The `save` subcommand targets the SAM, SECURITY, or SYSTEM hive. This is the offline credential extraction preparation step (T1003.002). Routine administration does not save these hives; domain controllers use ntdsutil for authorized backup, not reg.exe.

**REG-OOB2** — Persistence key write AND non-enterprise parent. Convergence of REG-SUS1 with `!HasEnterpriseParent`. A persistence registry key was written by a process whose parent is not a recognized enterprise deployment tool. Legitimate persistence writes originate from installers launched by deployment tools; writes from untrusted parent chains indicate attacker-established persistence.

**REG-OOB3** — Defense policy modification AND shadow copy deletion (`CmdHasDefenseReg` AND `CmdHasShadowDelete`). Defense impairment combined with data-destruction preparation within the same process. This convergence indicates coordinated pre-encryption activity.
