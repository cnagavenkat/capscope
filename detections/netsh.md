# netsh.exe

**Binary:** `C:\Windows\System32\netsh.exe`
**BSM prefix:** NS
**ATT&CK:** T1562.004, T1090.001

## Intended Purpose

Netsh.exe is the Windows network shell. It configures network interfaces, firewalls, routing, and remote access settings from the command line. Administrators use netsh for firewall rule management, IP address configuration, wireless profile management, and network diagnostics.

*Reference: [Microsoft Docs — netsh](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh)*

## Abuse Surface

1. **Firewall disable** — `netsh advfirewall set allprofiles state off`. Disables the Windows Firewall across all profiles. T1562.004.
2. **Firewall allow rule** — `netsh advfirewall firewall add rule name=... action=allow`. Creates permissive firewall rules to allow inbound connections for C2 or lateral movement. T1562.004.
3. **Port proxy (tunneling)** — `netsh interface portproxy add v4tov4 listenport=... connectaddress=...`. Configures port forwarding for network tunneling. T1090.001.

*Reference: [ATT&CK T1562.004](https://attack.mitre.org/techniques/T1562/004/)*

## Behavioral Contrast

Legitimate netsh operations configure network interfaces, query diagnostic information, and manage firewall rules during authorized system setup. The divergences: disabling the firewall entirely is a defense impairment action that legitimate administrators rarely perform (they add specific rules instead); port proxy configuration creates network tunnels that bypass perimeter controls.

## BSM Detections

### BN — Benign

**NS-BN1** — Standard network configuration. No firewall disable, no firewall allow rule, no port proxy.

### SUS — Suspicious

**NS-SUS1** — Firewall allow rule addition (`CmdHasFirewallAllow`). The command line adds a firewall rule with `action=allow`. Network-aware applications add firewall rules during installation. Ambiguous alone.

### OOB — OutOfBound

**NS-OOB1** — Firewall profile disable (`CmdHasFirewallDisable`). The command line sets `state off` on one or more firewall profiles. Disabling the firewall removes all inbound filtering. This is an explicit defense impairment action.

**NS-OOB2** — Port proxy configuration (`CmdHasPortProxy`). The command line configures `portproxy add`. Port proxying creates a local-to-remote forwarding tunnel that can be used for C2 communication or lateral movement.

### CAC — ConfirmedAttackChain

**NS-CAC1** — Firewall disable AND non-enterprise parent (`CmdHasFirewallDisable` AND `!HasEnterpriseParent`). The firewall was disabled by a process whose parent is not an enterprise deployment tool. Legitimate firewall management originates from Group Policy, SCCM, or administrative consoles — not from script chains or untrusted parent processes.
