# certutil.exe

**Binary:** `C:\Windows\System32\certutil.exe`, `C:\Windows\SysWOW64\certutil.exe`
**BSM prefix:** C
**ATT&CK:** T1105, T1140, T1564.004

## Intended Purpose

Certutil is a command-line program installed as part of Windows Certificate Services. Its documented functions include displaying certification authority configuration, configuring Certificate Services, backing up and restoring CA components, and verifying certificates, key pairs, and certificate chains. Administrators use certutil for operations such as listing certificate stores (`-store`), verifying signatures (`-verify`), computing file hashes (`-hashfile`), and managing CRL distribution points.

The binary operates as a single-process tool — it performs its task and exits. It does not spawn child processes, does not write executable files, and does not connect to arbitrary network endpoints during normal certificate operations. Network connections during legitimate use are limited to certificate revocation checking via OCSP (port 80/443) and CRL distribution point retrieval.

*Reference: [Microsoft Docs — certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)*

## Abuse Surface

The LOLBAS project documents four abuse functions for certutil:

1. **Download via `-urlcache`** — `certutil.exe -urlcache -f {URL} {PATH}`. Downloads an arbitrary file from a remote URL and saves it to disk. Mapped to ATT&CK T1105 (Ingress Tool Transfer).

2. **Download via `-verifyctl`** — `certutil.exe -verifyctl -f {URL} {PATH}`. Alternative download mechanism using the CTL verification subsystem. Also mapped to T1105.

3. **Download to ADS** — `certutil.exe -urlcache -f {URL} {PATH}:{STREAM}`. Downloads a file and writes it to an NTFS Alternate Data Stream, hiding the payload from standard directory listings. Mapped to T1105 and T1564.004 (Hide Artifacts: NTFS File Attributes).

4. **Base64 decode** — `certutil -decode {INPUT} {OUTPUT}`. Decodes a Base64-encoded file. Attackers encode payloads as Base64 certificates, transfer them, then decode on the target. Mapped to T1140 (Deobfuscate/Decode Files or Information).

5. **Base64 encode** — `certutil -encode {INPUT} {OUTPUT}`. Encodes a file as Base64 in certificate format. Used to prepare payloads for transfer that bypass content inspection.

*Reference: [LOLBAS — Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)*

## Behavioral Contrast

Legitimate certutil operations produce a narrow, predictable set of OS-level behaviors. Certificate management involves reading from certificate stores and writing small certificate files (typically under 10KB) with standard certificate extensions (.cer, .crt, .pfx, .pem, .p7b, .p7c, .sst, .der, .p12). Hash computation (`-hashfile`) reads a file and prints to stdout — no file writes at all. CRL checking connects to known PKI infrastructure on standard ports.

The abuse functions produce behaviors that diverge from this envelope in observable ways:

- Legitimate use never produces files with executable extensions (.exe, .dll, .scr). The `-decode` abuse path does.
- Legitimate use never writes to NTFS Alternate Data Streams. The ADS download path does.
- Legitimate use never spawns child processes. Attack chains that use certutil as a downloader then execute the result require a separate process.
- Legitimate use connects only to PKI endpoints on standard ports (80, 443). Downloading from arbitrary C2 infrastructure often uses non-standard ports.
- Legitimate file output is small (certificates are typically under 10KB). Downloaded payloads are typically larger.

These divergences map directly to CapScope's behavioral signals and form the basis for the detection conditions below.

## BSM Detections

### BN — Benign

**C-BN1** — No anomalous signals observed. The process operated within the documented certificate management envelope: no executable output, no ADS writes, no child processes, no staging-path writes, no external network connections to non-PKI ports.

### SUS — Suspicious

Each of the following signals is individually ambiguous. A URL in arguments could be a legitimate CRL distribution point. A staging-path write could be a temporary certificate cache. An external network connection could be a revocation check.

**C-SUS1** — URL present in command-line arguments (`HasUrlInArgs`). Certutil's `-urlcache` and `-verifyctl` functions accept URLs. This is also the primary download abuse vector (LOLBAS functions #1 and #2). Alone, this is ambiguous because CRL retrieval also uses URLs.

**C-SUS2** — File written to a staging path (`HasStagingPathWrite`; see *Staging Paths* in DETECTIONS.md). Legitimate certutil may cache certificates in user-profile paths during store operations, though this is uncommon.

**C-SUS3** — Output file has a non-certificate extension (`HasNonCertExtension`; see *Certificate Extensions* in DETECTIONS.md). Legitimate certutil writes certificate-format files. A `.exe`, `.bat`, or `.ps1` output extension indicates the decoded or downloaded content is not a certificate.

**C-SUS4** — Output file exceeds 100KB (`HasLargeFileWrite`). Certificate files are typically under 10KB. PFX bundles with private keys may reach 10–20KB. Files significantly larger than this are unlikely to be certificates.

**C-SUS5** — External network connection observed (`HasExternalNetwork`). Certutil connects externally during CRL checking and `-urlcache` operations. This signal alone cannot distinguish legitimate revocation checking from payload download.

### OOB — OutOfBound

Each OOB detection requires either a signal with empirically zero benign occurrence, or the convergence of two independent SUS-level signals.

**C-OOB1** — Executable file output from certutil (`HasExecutableOutput`). Certutil wrote a file with an executable extension (.exe, .dll, .scr, .com, .sys, .drv). No legitimate certutil operation produces executable output. This is the `-decode` abuse path where an attacker decodes a Base64-encoded payload into an executable. Zero-FP signal.

**C-OOB2** — Alternate data stream write from certutil (`HasAdsWrite`). Certutil wrote to an NTFS Alternate Data Stream. No legitimate certutil operation uses ADS. This is the ADS download path documented in LOLBAS function #3 (T1564.004). Zero-FP signal.

**C-OOB3** — Child process spawned from certutil (`HasChildProcess`). Certutil is architecturally a single-process tool — it does not spawn child processes during any documented operation. A child process indicates the certutil invocation is being used as part of a multi-stage chain where the downloaded or decoded payload is subsequently executed. Mapped to T1059.

**C-OOB4** — URL in arguments AND non-certificate file extension. Convergence of C-SUS1 and C-SUS3. The combination of a URL argument (download) with non-certificate output (payload) indicates the `-urlcache` function is being used to download a non-certificate file. Neither signal alone is definitive; their convergence is.

**C-OOB5** — Staging-path write AND non-certificate extension. Convergence of C-SUS2 and C-SUS3. A file written to a staging path with a non-certificate extension. Legitimate certificate caching would produce certificate-extension files.

**C-OOB6** — Staging-path write AND large file. Convergence of C-SUS2 and C-SUS4. A file exceeding 100KB written to a staging path. Certificate files cached during legitimate operations are small.

**C-OOB7** — External network connection on a non-standard port (`HasExternalNetwork` AND `HasNonStandardPort`). Legitimate certificate revocation checking uses HTTP (port 80) or HTTPS (port 443), as specified in RFC 6960 (OCSP) and RFC 5280 (CRL distribution). A connection to a non-standard port indicates the network activity is not PKI-related.

### CAC — ConfirmedAttackChain

**C-CAC1** — Executable output or ADS write AND LOLBin child. Convergence of C-OOB1 or C-OOB2 with `HasLolbinChild`. Certutil produced an executable file (or wrote to ADS) and a monitored LOLBin was subsequently spawned. This is the complete download-decode-execute attack chain: certutil retrieves or decodes a payload, then a second LOLBin executes it. The presence of both payload delivery (OOB signal) and execution handoff (LOLBin child) within a single certutil process tree confirms a multi-stage attack.
