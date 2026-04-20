# esentutl.exe

**Binary:** `C:\Windows\System32\esentutl.exe`
**BSM prefix:** ESE
**ATT&CK:** T1003.003, T1564.004

## Intended Purpose

Esentutl.exe is the Extensible Storage Engine utility. It provides database maintenance operations for ESE databases (used by Active Directory, Exchange, and Windows Search): integrity checking, defragmentation, repair, and file copy with raw I/O. The `/y` flag performs a raw binary copy.

*Reference: [Microsoft Docs — esentutl](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/esentutl)*

## Abuse Surface

1. **Credential file extraction** — `esentutl /y /vss C:\Windows\NTDS\ntds.dit /d C:\temp\ntds.dit`. Copies the Active Directory database (ntds.dit) or SAM/SECURITY/SYSTEM hives using raw I/O, bypassing file locks. T1003.003.
2. **ADS copy** — `esentutl /y {SOURCE} /d {PATH}:{STREAM}`. Copies file content into an NTFS Alternate Data Stream. T1564.004.

*Reference: [ATT&CK T1003.003](https://attack.mitre.org/techniques/T1003/003/)*

## BSM Detections

### BN — Benign

**ESE-BN1** — Standard ESE operation. No credential file access, no ADS targeting. Database maintenance or integrity checking.

### OOB — OutOfBound

**ESE-OOB1** — Credential file extraction (`CmdHasNtdsAccess`). The `/y` copy operation targets a credential file (ntds.dit, SAM, SECURITY, SYSTEM, or variants; see *Credential Files* in DETECTIONS.md). This is the offline credential extraction technique.

**ESE-OOB2** — ADS copy (`CmdHasAdsPath` with `/y` present). The `/y` operation writes to an NTFS Alternate Data Stream. No legitimate ESE maintenance operation routes data through ADS.
