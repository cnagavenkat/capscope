# net.exe / net1.exe

**Binary:** `C:\Windows\System32\net.exe`, `C:\Windows\System32\net1.exe`
**BSM prefix:** NET
**ATT&CK:** T1136.001, T1489, T1087.001

## Intended Purpose

Net.exe is the Windows network command-line tool. It manages user accounts, groups, services, shares, sessions, and other network resources. Net1.exe is the actual implementation binary — net.exe internally calls net1.exe for command execution. Both binaries share a single BSM.

Administrators use net for user account management (`net user`), group membership management (`net localgroup`), service control (`net start`, `net stop`), and share management (`net share`, `net use`).

*Reference: [Microsoft Docs — net](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/net)*

## Abuse Surface

1. **Local account creation** — `net user {NAME} {PASSWORD} /add`. Creates a local user account for persistence. T1136.001.
2. **Privilege escalation** — `net localgroup administrators {NAME} /add`. Adds the attacker-created account to the local Administrators group. T1136.001.
3. **Service disruption** — `net stop {SECURITY_SERVICE}`. Stops security or backup services as a precursor to defense impairment. T1489.
4. **Share enumeration** — `net share`. Lists available network shares for lateral movement reconnaissance. T1087.001.

*Reference: [ATT&CK T1136.001](https://attack.mitre.org/techniques/T1136/001/)*

## Behavioral Contrast

Legitimate net.exe operations include querying user accounts, joining domains, and mapping network drives. The divergences: creating local user accounts outside of controlled provisioning workflows, adding accounts to the administrators group, and stopping security services are high-confidence abuse indicators.

## BSM Detections

### BN — Benign

**NET-BN1** — Standard net operation. No user creation, no admin group modification, no security/backup service stop, no share enumeration. Standard net commands (e.g., `net use`, `net time`, `net view`).

### SUS — Suspicious

**NET-SUS1** — Stop a security or backup service (`CmdHasNetServiceStop`). The `stop` subcommand targets a recognized security or backup service (see *Security Services* and *Backup Services* in DETECTIONS.md). Service restarts during maintenance produce this signal. T1489.

**NET-SUS2** — Share enumeration (`CmdHasNetShare`). The `share` subcommand lists network shares. Legitimate in administrative contexts but also used for lateral-movement reconnaissance.

### OOB — OutOfBound

**NET-OOB1** — Add user to administrators group (`CmdHasAdminGroupAdd`). The command line contains `localgroup`, `administrators`, and `/add`. Directly adding a user to the local Administrators group is a privilege escalation operation that occurs only during attacker-controlled account provisioning or rare emergency administration. T1136.001.

**NET-OOB2** — Create user account (`CmdHasUserAdd`). The command line contains `user` and `/add`. Creating a local user account via net.exe is uncommon in enterprise environments where accounts are provisioned through Active Directory. T1136.001.

### CAC — ConfirmedAttackChain

**NET-CAC1** — User creation AND administrator group modification (`CmdHasUserAdd` AND `CmdHasAdminGroupAdd`). Both account creation and privilege grant within the same process or command sequence. This is the complete privilege-escalation chain: create account, then grant administrative access.
