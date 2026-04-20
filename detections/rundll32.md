# rundll32.exe

**Binary:** `C:\Windows\System32\rundll32.exe`, `C:\Windows\SysWOW64\rundll32.exe`
**BSM prefix:** R
**ATT&CK:** T1218.011, T1003.001, T1564.004

## Intended Purpose

Rundll32 loads and runs 32-bit dynamic-link libraries. It provides a generic host for executing exported functions from DLL files. The Windows shell uses rundll32 extensively for system operations: launching Control Panel applets (`shell32.dll,Control_RunDLL`), configuring printers (`printui.dll,PrintUIEntry`), and invoking shell verbs (`shell32.dll,OpenAs_RunDLL`). MSI installers use it for custom actions during software installation and removal.

In normal operation, rundll32 loads a DLL from a system-trusted path (`System32`, `SysWOW64`, `WinSxS`, or `Program Files`) and calls a named export function. It may spawn child processes when the loaded DLL's functionality requires it (e.g., Control Panel applets opening sub-dialogs). It does not connect to external networks or write executable files during standard DLL hosting.

*Reference: [Microsoft Docs — rundll32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32)*

## Abuse Surface

The LOLBAS project documents over 20 abuse functions for rundll32, spanning multiple DLLs. The primary abuse categories are:

1. **JavaScript/VBScript execution** — `rundll32.exe javascript:"\..\mshtml,RunHTMLApplication";...`. Executes inline script via the mshtml engine. Mapped to T1218.011.

2. **DLL proxy execution** — `rundll32.exe {user-path}\malicious.dll,EntryPoint`. Loads and executes an attacker-supplied DLL. The core proxy execution abuse case. T1218.011.

3. **DLL from ADS** — `rundll32.exe "{path}:{stream}.dll",DllMain`. Loads a DLL from an Alternate Data Stream. T1564.004.

4. **DLL from SMB share** — `rundll32.exe \\{remote}\share\payload.dll,EntryPoint`. Loads a DLL from a network share. T1218.011.

5. **LSASS credential dump** — `rundll32.exe comsvcs.dll,MiniDump {LSASS_PID} dump.bin full`. Uses the comsvcs.dll MiniDump export to dump LSASS process memory. T1003.001.

6. **INF-based proxy** — `rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 {inf}`. Executes commands specified in an INF file. T1218.011.

7. **WebDAV fetch** — `rundll32.exe davclnt.dll,DavSetCookie {URL}`. Triggers WebDAV authentication to a remote server. T1218.011.

*Reference: [LOLBAS — Rundll32](https://lolbas-project.github.io/lolbas/Binaries/Rundll32/)*

## Behavioral Contrast

Legitimate rundll32 operations load DLLs from system-trusted directories (System32, SysWOW64, WinSxS, Program Files) and call well-known exports. The loaded code runs in-process. Legitimate instances rarely produce executable file output, rarely connect to external networks, and when they spawn children, those children are typically other system processes (e.g., mmc.exe from Control Panel).

Abuse diverges in several observable ways:

- Legitimate instances load DLLs from trusted paths. Malicious instances load DLLs from user-writable paths (see *Staging Paths* in DETECTIONS.md) or paths outside standard system directories.
- Legitimate instances do not use the `javascript:` or `vbscript:` script protocol. This protocol is exclusively an abuse vector.
- Legitimate instances do not reference `comsvcs.dll` with `MiniDump`. This combination exists solely for credential dumping.
- Legitimate instances do not reference `setupapi.dll` with `InstallHinfSection` from untrusted contexts. This is an INF-based proxy execution technique.
- Empty command-line rundll32 instances (no DLL argument) indicate process injection — the process was created as a host, then injected with code remotely.

## BSM Detections

### BN — Benign

**R-BN1** — DLL loaded from a system-trusted path with a known export function. No anomalous command-line indicators or behavioral signals. Standard DLL hosting operation.

### SUS — Suspicious

**R-SUS1** — DLL from a user-writable path AND LOLBin child spawned, but no additional behavioral convergence (`CmdHasUserPathDll` AND `HasLolbinChild`, without the third signal required for OOB). Two signals present but insufficient for enforcement — MSI custom actions can produce this exact pattern during legitimate software installation.

**R-SUS2** — Empty command line (`CmdIsEmpty`). Rundll32 was launched without specifying a DLL. This is the initial signature of process injection: an attacker creates a rundll32 process as a hollow host, then injects code. Alone this is ambiguous — some COM activation paths launch rundll32 without visible arguments.

**R-SUS3** — `davclnt.dll` referenced in command line (`CmdHasDavclnt`). The WebDAV client DLL can be abused to trigger authentication to attacker-controlled servers. Ambiguous alone because legitimate WebDAV operations also use this DLL.

**R-SUS4** — DLL loaded from a user-writable path (`CmdHasUserPathDll`; see *Staging Paths* in DETECTIONS.md). The DLL path is outside System32, SysWOW64, WinSxS, and Program Files. Alone this is ambiguous — application installers temporarily place DLLs in user-profile paths during custom actions.

**R-SUS5** — LOLBin child process spawned (`HasLolbinChild`). The loaded DLL created a monitored LOLBin as a child process. Alone this is ambiguous — Control Panel applets and installer custom actions may launch system binaries.

**R-SUS6** — Executable file output (`HasExecutableOutput`). Rundll32 wrote a file with an executable extension. Alone this is ambiguous — installer DLLs may extract application files during installation.

### OOB — OutOfBound

**R-OOB1** — Script protocol in command line (`CmdHasScriptProtocol`). The command line contains `javascript:` or `vbscript:`. This invokes the mshtml RunHTMLApplication pathway, which is exclusively an abuse technique documented in LOLBAS. No legitimate Windows operation uses this syntax. Zero-FP signal.

**R-OOB2** — comsvcs.dll MiniDump reference (`CmdHasComsvcs`). The command line references comsvcs.dll with MiniDump, ordinal #24, or mdmp arguments. This is the LSASS credential dump technique (T1003.001). No legitimate administrative operation uses this combination. Zero-FP signal.

**R-OOB3** — setupapi.dll InstallHinfSection reference (`CmdHasSetupapi`). The command line references setupapi.dll with InstallHinfSection. This is the INF-based proxy execution technique. While setupapi is used legitimately during driver installation, the explicit rundll32-to-setupapi invocation with InstallHinfSection is characteristic of proxy execution abuse.

**R-OOB4** — Empty command line AND LOLBin child spawned. Convergence of R-SUS2 and R-SUS5. A rundll32 process created with no arguments (injection host) that subsequently spawns a monitored LOLBin. The combination of injection-host creation and chain propagation exceeds the behavioral envelope.

**R-OOB5** — User-path DLL AND executable output. Convergence of R-SUS4 and R-SUS6. A DLL from a user-writable path that produces executable file output. Legitimate installer DLLs may produce executable output, but the combination of untrusted DLL origin with executable file creation indicates payload staging.

**R-OOB6** — User-path DLL AND LOLBin child AND at least one additional behavioral signal (executable output, external network, staging-path write, registry write, or cross-process handle). Three-signal convergence. The DLL origin is untrusted, a chain is forming, and a third independent behavioral signal confirms the activity is outside the legitimate DLL-hosting envelope.

### CAC — ConfirmedAttackChain

**R-CAC1** — LOLBin child spawned AND one of: script protocol, comsvcs reference, setupapi reference, or executable output. An already-OOB signal (indicating known proxy execution, credential dump, or INF proxy) combined with chain propagation to another LOLBin. The proxy execution has produced a downstream execution chain.
