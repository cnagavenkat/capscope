// ============================================================================
// CapScope — BsmEngine.cs
// Generic BSM engine + 33 binary-specific detection tables (34 binaries, PS+pwsh combined).
// Rule IDs match the contrast table HTML document.
// ============================================================================

namespace CapScope.Core;

public readonly record struct DetectionResult(Verdict Verdict, string DetectionId, string Reason);

public static class BsmEngine
{
    public static DetectionResult? Evaluate(ProcessState proc)
    {
        var snap = proc.Snap;

        // Phase 0: Pre-check (first evaluation only)
        if (!proc.PreCheckDone)
        {
            proc.PreCheckDone = true;
            var precheck = EvaluatePreCheck(proc, snap);
            if (precheck != null &&
                proc.TryEscalate(precheck.Value.Verdict, precheck.Value.DetectionId, precheck.Value.Reason))
            {
                return precheck.Value;
            }
        }

        // Phase 1: Binary-specific detections
        var result = BinaryBsm.EvalBinary(snap);

        // Enterprise de-escalation
        if (snap.HasEnterpriseParent &&
            proc.CurrentVerdict == Verdict.Suspicious &&
            result.Verdict <= Verdict.Suspicious)
        {
            proc.TryDeescalate("DEESC_ENT", "Enterprise parent context");
            return null;
        }

        // Phase 3: Monotonic escalation
        if (result.Verdict > proc.CurrentVerdict)
        {
            if (proc.TryEscalate(result.Verdict, result.DetectionId, result.Reason))
                return result;
        }

        return null;
    }

    private static DetectionResult? EvaluatePreCheck(ProcessState proc, ObservableSnap snap)
    {
        if (snap.Signature == SignatureState.Invalid) { proc.PreCheckAnomaly = true; return new(Verdict.Suspicious, "CHAIN-SIG", "Invalid signature"); }
        if (snap.HasScriptHostParent) return new(Verdict.Suspicious, "CHAIN-SCRHOST", "Launched by script host");
        if (snap.IsTaintedByParent) return new(Verdict.Suspicious, "CHAIN-TAINT", "Parent chain OutOfBound+");
        return null;
    }
}

// ============================================================================
// BinaryBsm — 34 binaries, 33 Eval functions (PS+pwsh combined)
// ============================================================================

public static class BinaryBsm
{
    public static DetectionResult EvalBinary(ObservableSnap s)
    {
        string name = Path.GetFileName(s.BinaryName).ToLowerInvariant();
        return name switch
        {
            "certutil.exe"                   => EvalCertutil(s),
            "rundll32.exe"                   => EvalRundll32(s),
            "powershell.exe" or "pwsh.exe"   => EvalPowerShell(s),
            "cmd.exe"                        => EvalCmd(s),
            "mshta.exe"                      => EvalMshta(s),
            "wmic.exe"                       => EvalWmic(s),
            "regsvr32.exe"                   => EvalRegsvr32(s),
            "msiexec.exe"                    => EvalMsiexec(s),
            "bitsadmin.exe"                  => EvalBitsadmin(s),
            "sc.exe"                         => EvalSc(s),
            "reg.exe"                        => EvalReg(s),
            "schtasks.exe"                   => EvalSchtasks(s),
            "wscript.exe"                    => EvalWscript(s),
            "cscript.exe"                    => EvalCscript(s),
            "at.exe"                         => EvalAt(s),
            "csc.exe"                        => EvalCsc(s),
            "vbc.exe"                        => EvalVbc(s),
            "control.exe"                    => EvalControl(s),
            "msbuild.exe"                    => EvalMsbuild(s),
            "installutil.exe"                => EvalInstallutil(s),
            "cmstp.exe"                      => EvalCmstp(s),
            "odbcconf.exe"                   => EvalOdbcconf(s),
            "regasm.exe"                     => EvalRegasm(s),
            "regsvcs.exe"                    => EvalRegsvcs(s),
            "forfiles.exe"                   => EvalForfiles(s),
            "esentutl.exe"                   => EvalEsentutl(s),
            "netsh.exe"                      => EvalNetsh(s),
            "eventvwr.exe"                   => EvalEventvwr(s),
            "diskshadow.exe"                 => EvalDiskshadow(s),
            "vssadmin.exe"                   => EvalVssadmin(s),
            "bcdedit.exe"                    => EvalBcdedit(s),
            "net.exe" or "net1.exe"          => EvalNet(s),
            _ => new(Verdict.Suspicious, "UNK", $"Unrecognized LOLBin: {name}")
        };
    }

    // ══════════════════════════════════════════════════════════
    // 1. CERTUTIL — T1105, T1140
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalCertutil(ObservableSnap s)
    {
        if ((s.HasExecutableOutput || s.HasAdsWrite) && s.HasLolbinChild)
            return new(Verdict.ConfirmedAttackChain, "C-CAC1", "Download/decode + child execution");
        if (s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "C-OOB1", "Executable file output from certutil");
        if (s.HasAdsWrite)
            return new(Verdict.OutOfBound, "C-OOB2", "Alternate data stream write from certutil");
        if (s.HasChildProcess)
            return new(Verdict.OutOfBound, "C-OOB3", "Child process spawned from certutil (T1059)");
        if (s.HasUrlInArgs && s.HasNonCertExtension)
            return new(Verdict.OutOfBound, "C-OOB4", "URL argument with non-certificate file output");
        if (s.HasStagingPathWrite && s.HasNonCertExtension)
            return new(Verdict.OutOfBound, "C-OOB5", "Staging path write with non-certificate extension");
        if (s.HasStagingPathWrite && s.HasLargeFileWrite)
            return new(Verdict.OutOfBound, "C-OOB6", "Staging path write with large file (>100KB)");
        if (s.HasExternalNetwork && s.HasNonStandardPort)
            return new(Verdict.OutOfBound, "C-OOB7", "Non-PKI port (RFC 6960)");
        if (s.HasUrlInArgs)
            return new(Verdict.Suspicious, "C-SUS1", "URL in command arguments");
        if (s.HasStagingPathWrite)
            return new(Verdict.Suspicious, "C-SUS2", "Write to staging path");
        if (s.HasNonCertExtension)
            return new(Verdict.Suspicious, "C-SUS3", "Non-certificate extension");
        if (s.HasLargeFileWrite)
            return new(Verdict.Suspicious, "C-SUS4", "File output exceeds 100KB");
        if (s.HasExternalNetwork)
            return new(Verdict.Suspicious, "C-SUS5", "External network");
        return new(Verdict.Benign, "C-BN1", "Within cert management envelope");
    }

    // ══════════════════════════════════════════════════════════
    // 2. RUNDLL32 — T1218.011
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalRundll32(ObservableSnap s)
    {
        if (s.HasLolbinChild && (s.CmdHasScriptProtocol || s.CmdHasComsvcs || s.CmdHasSetupapi || s.HasExecutableOutput))
            return new(Verdict.ConfirmedAttackChain, "R-CAC1", "Signed-binary proxy execution with chain propagation");
        if (s.CmdHasScriptProtocol)
            return new(Verdict.OutOfBound, "R-OOB1", "Script protocol in rundll32 command line");
        if (s.CmdHasComsvcs)
            return new(Verdict.OutOfBound, "R-OOB2", "comsvcs MiniDump — LSASS dump");
        if (s.CmdHasSetupapi)
            return new(Verdict.OutOfBound, "R-OOB3", "setupapi InstallHinfSection — INF proxy");
        if (s.CmdIsEmpty && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "R-OOB4", "Empty command line with LOLBin child spawn");
        if (s.CmdHasUserPathDll && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "R-OOB5", "User-path DLL + exec output");
        if (s.CmdHasUserPathDll && s.HasLolbinChild &&
            (s.HasExecutableOutput || s.HasExternalNetwork || s.HasStagingPathWrite ||
             s.HasRegistryWrite || s.HasCrossProcessHandle))
            return new(Verdict.OutOfBound, "R-OOB6", "User-path DLL + LOLBin child + behavioral convergence");
        if (s.CmdHasUserPathDll && s.HasLolbinChild)
            return new(Verdict.Suspicious, "R-SUS1", "User-path DLL with LOLBin child (single-signal pair)");
        if (s.CmdIsEmpty)
            return new(Verdict.Suspicious, "R-SUS2", "Empty command line — possible injection host");
        if (s.CmdHasDavclnt)
            return new(Verdict.Suspicious, "R-SUS3", "davclnt — WebDAV fetch");
        if (s.CmdHasUserPathDll)
            return new(Verdict.Suspicious, "R-SUS4", "DLL from user-writable path");
        if (s.HasLolbinChild)
            return new(Verdict.Suspicious, "R-SUS5", "LOLBin child spawned");
        if (s.HasExecutableOutput)
            return new(Verdict.Suspicious, "R-SUS6", "Executable output");
        return new(Verdict.Benign, "R-BN1", "System DLL + known export");
    }

    // ══════════════════════════════════════════════════════════
    // 3. POWERSHELL / PWSH — T1059.001
    // ══════════════════════════════════════════════════════════
    // Behavioral-first redesign.
    // Signal tiers: HIGH = HasExternalNetwork, HasExecutableOutput (strong discriminator)
    //              MEDIUM = HasLolbinChild (amplifier only — never standalone)
    //              NOISE  = HasScriptOutput, HasStagingPathWrite (excluded — low discriminative power)
    // Design: P-C1/P-O1/P-O2 are pure behavioral (no Cmd* dependency).
    //         P-O3/P-O4/P-O5 use Cmd* + behavioral convergence (service delegation — ETW
    //         attributes download/stealth effects to PS process, not to a delegated service).
    //         P-S1–S6 are single-signal Suspicious.
    //         LolbinChild only appears as convergence amplifier, never standalone.
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalPowerShell(ObservableSnap s)
    {
        // ── CONFIRMED: Credential access ──
        // Source: ATT&CK T1003.001 (LSASS Memory). Cross-process handle to LSASS
        // from PowerShell is Mimikatz/sekurlsa. Zero legitimate PS use.
        if (s.HasCrossProcessHandle && s.HasLsassAccess)
            return new(Verdict.ConfirmedAttackChain, "P-CAC1", "Credential access via process handle to LSASS");

        // ── OOB: Pure behavioral — no Cmd* dependency ──

        // Source: ATT&CK T1055 (Process Injection). Cross-process handle from PS
        // = injection, debugging, or memory manipulation. Empirically rare in benign PS;
        // benign PowerShell rarely opens handles to other processes.
        if (s.HasCrossProcessHandle)
            return new(Verdict.OutOfBound, "P-OOB1", "Cross-process handle from PowerShell");

        // Source: Behavioral convergence. 2+ HIGH-tier signals co-occurring in
        // a single PS process. Each alone is dual-use; together the overlap
        // with benign shrinks to <0.5% (product of independent benign rates).
        // Signals: ExtNet, ExecOutput (individually rare in benign), LolbinChild (amplifier).
        int strong = (s.HasExternalNetwork ? 1 : 0) + (s.HasExecutableOutput ? 1 : 0) +
                     (s.HasLolbinChild ? 1 : 0);
        if (strong >= 2)
            return new(Verdict.OutOfBound, "P-OOB2", "Behavioral convergence: 2+ of {network, exec output, LOLBin child}");

        // ── OOB: Cmd* + behavioral convergence ──
        // These use Cmd* because the capability is in-process (no service delegation).
        // Cmd* alone = Suspicious. Cmd* + behavioral signal = OutOfBound.

        // Source: ATT&CK T1059.001 + T1564.003 / T1027. Stealth or encoding flags
        // indicate evasion intent. When combined with ANY strong behavioral signal,
        // the convergence eliminates benign explanations.
        // Old P-O6+P-O7 consolidated. Requires behavioral backing.
        bool anyStrong = s.HasExternalNetwork || s.HasExecutableOutput || s.HasLolbinChild;
        if ((s.CmdHasStealthFlags || s.CmdHasEncodedCommand) && anyStrong)
            return new(Verdict.OutOfBound, "P-OOB3", "Evasion indicators with behavioral signal convergence");

        // Source: LOLBAS Function #3 (Download cradle) + T1105.
        // Download function in cmdline + payload activity (exec write or LOLBin child).
        // Old P-O4/P-O5 consolidated. Requires payload evidence.
        if (s.CmdHasDownloadFunc && (s.HasExecutableOutput || s.HasLolbinChild))
            return new(Verdict.OutOfBound, "P-OOB4", "Download cradle with payload delivery activity");

        // Source: ATT&CK T1059.001 (Add-Type inline compilation) + T1055 (P/Invoke).
        // Compiling C#/P/Invoke that produces an executable output file = dropper.
        if (s.CmdHasAddType && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "P-OOB5", "Add-Type compilation + executable drop");

        // ── SUSPICIOUS: Single behavioral signal ──

        // Source: ATT&CK T1071.001 / T1105. PS connecting externally is dual-use
        // (admin scripts hit APIs). Suspicious alone; convergence lifts to OOB.
        if (s.HasExternalNetwork)
            return new(Verdict.Suspicious, "P-SUS1", "External network connection");

        // Source: ATT&CK T1105. PS writing an executable to disk. Dual-use
        // (package managers). Suspicious alone.
        if (s.HasExecutableOutput)
            return new(Verdict.Suspicious, "P-SUS2", "Executable file output");

        // ── SUSPICIOUS: Single Cmd* signal ──

        // Source: ATT&CK T1564.003 (Hidden Window) + general evasion tradecraft.
        // 3+ of {-WindowStyle Hidden, -NoProfile, -NonInteractive, -EP Bypass, -NoLogo}.
        // Enterprise deployment routinely uses 3 flags (SCCM preamble).
        // Enterprise de-escalation (DEESC_ENT) handles the benign case.
        if (s.CmdHasStealthFlags)
            return new(Verdict.Suspicious, "P-SUS3", "Multiple evasion indicators (-NoProfile, -Hidden, etc.)");

        // Source: LOLBAS Function #2 (Encoded command). T1027 / T1059.001.
        // Dual-use: Intune/SCCM use -enc for complex payloads.
        if (s.CmdHasEncodedCommand)
            return new(Verdict.Suspicious, "P-SUS4", "Encoded command");

        // Source: LOLBAS Function #3 (Download cradle). T1105 / T1059.001.
        // Dual-use: admin scripts download packages/configs.
        if (s.CmdHasDownloadFunc)
            return new(Verdict.Suspicious, "P-SUS5", "Download cradle in command line");

        // Source: ATT&CK T1059.001. Add-Type / P/Invoke / [Ref].Assembly.
        // Dual-use: admin scripts use Add-Type for Windows API access.
        if (s.CmdHasAddType)
            return new(Verdict.Suspicious, "P-SUS6", "Add-Type / P/Invoke");

        // ── BENIGN: Within documented PowerShell envelope ──
        // Source: MS Docs — PowerShell is designed for system management.
        // No abuse signals detected.
        return new(Verdict.Benign, "P-BN1", "Within PowerShell envelope");
    }

    // ══════════════════════════════════════════════════════════
    // 4. CMD — T1059.003
    // Fixed: removed duplicate CmdHasBatchFromStaging condition
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalCmd(ObservableSnap s)
    {
        if (s.CmdHasBatchFromStaging && s.HasExecutableOutput)
            return new(Verdict.ConfirmedAttackChain, "CMD-CAC1", "Batch execution chain with executable payload");
        if (s.HasUrlInArgs && s.CmdInvokesLolbin)
            return new(Verdict.OutOfBound, "CMD-OOB1", "URL in command with LOLBin child invocation");
        if (s.ChildCount >= 3 && s.HasLolbinChild && (s.HasUrlInArgs || s.HasExecutableOutput || s.HasScriptOutput))
            return new(Verdict.OutOfBound, "CMD-OOB2", "LOLBin nesting with behavioral convergence");
        if (s.ChildCount >= 3 && s.HasLolbinChild)
            return new(Verdict.Suspicious, "CMD-SUS1", "Multiple LOLBin children");
        if (s.CmdHasBatchFromStaging)
            return new(Verdict.Suspicious, "CMD-SUS2", "Batch execution from staging path");
        if (s.CmdInvokesLolbin)
            return new(Verdict.Suspicious, "CMD-SUS3", "cmd /c invokes LOLBin");
        if (s.HasUrlInArgs)
            return new(Verdict.Suspicious, "CMD-SUS4", "URL in cmd payload");
        return new(Verdict.Benign, "CMD-BN1", "Standard command interpreter");
    }

    // ══════════════════════════════════════════════════════════
    // 5. MSHTA — T1218.005
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalMshta(ObservableSnap s)
    {
        if ((s.CmdHasRemoteUrl || s.CmdHasInlineScript) && s.HasLolbinChild && s.ChildCount >= 2)
            return new(Verdict.ConfirmedAttackChain, "M-CAC1", "HTA multi-stage execution chain");
        if (s.CmdHasRemoteUrl)
            return new(Verdict.OutOfBound, "M-OOB1", "Remote URL HTA execution");
        if (s.CmdHasAdsPath)
            return new(Verdict.OutOfBound, "M-OOB2", "ADS-hosted HTA");
        if (s.CmdHasInlineScript && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "M-OOB3", "Inline script + LOLBin child");
        if (s.CmdIsEmpty && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "M-OOB4", "No-argument invocation with LOLBin child spawn");
        if (s.CmdHasInlineScript)
            return new(Verdict.Suspicious, "M-SUS1", "Inline script protocol");
        if (s.CmdIsEmpty)
            return new(Verdict.Suspicious, "M-SUS2", "No-argument invocation — COM activation pattern");
        if (s.HasLolbinChild)
            return new(Verdict.Suspicious, "M-SUS3", "LOLBin child from HTA");
        return new(Verdict.Benign, "M-BN1", "Local HTA within envelope");
    }

    // ══════════════════════════════════════════════════════════
    // 6. WMIC — T1047
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalWmic(ObservableSnap s)
    {
        if (s.CmdHasProcessCreate && s.HasLolbinChild)
            return new(Verdict.ConfirmedAttackChain, "W-CAC1", "WMI-launched execution chain with propagation");
        if (s.CmdHasNonStdXsl)
            return new(Verdict.OutOfBound, "W-OOB1", "Non-standard XSL — Squiblytwo");
        if (s.CmdHasRemoteNode && s.CmdHasProcessCreate)
            return new(Verdict.OutOfBound, "W-OOB2", "Remote WMI + process create");
        if (s.CmdHasProcessCreate && s.CmdHasLolbinPayload)
            return new(Verdict.OutOfBound, "W-OOB3", "WMI process create targeting LOLBin");
        if (s.CmdHasShadowDelete && s.HasDefensePolicyWrite)
            return new(Verdict.OutOfBound, "W-OOB4", "Shadow deletion with defense policy modification");
        if (s.CmdHasProcessCreate)
            return new(Verdict.Suspicious, "W-SUS1", "WMI process call create");
        if (s.CmdHasRemoteNode)
            return new(Verdict.Suspicious, "W-SUS2", "Remote /node:");
        if (s.CmdHasShadowDelete)
            return new(Verdict.Suspicious, "W-SUS3", "Shadow copy delete");
        return new(Verdict.Benign, "W-BN1", "Standard WMI query");
    }

    // ══════════════════════════════════════════════════════════
    // 7. REGSVR32 — T1218.010
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalRegsvr32(ObservableSnap s)
    {
        if (s.HasLolbinChild && (s.CmdHasScrobj || s.CmdHasRemoteSct || s.IsFromUserPath))
            return new(Verdict.ConfirmedAttackChain, "RSV-CAC1", "Signed-binary proxy execution with chain propagation");
        if (s.CmdHasScrobj)
            return new(Verdict.OutOfBound, "RSV-OOB1", "scrobj.dll — Squiblydoo");
        if (s.CmdHasRemoteSct)
            return new(Verdict.OutOfBound, "RSV-OOB2", "Remote SCT");
        if (s.CmdHasUserPathDll && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "RSV-OOB3", "User-path DLL + exec output");
        if (s.CmdHasUserPathDll && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "RSV-OOB4", "User-path DLL + child");
        if (s.CmdHasUserPathDll)
            return new(Verdict.Suspicious, "RSV-SUS1", "DLL from user-writable path");
        // HasLolbinChild alone removed — DLL registration normally spawns children
        return new(Verdict.Benign, "RSV-BN1", "System DLL registration");
    }

    // ══════════════════════════════════════════════════════════
    // 8. MSIEXEC — T1218.007
    // Fixed: removed duplicate HasExecutableOutput && HasLolbinChild
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalMsiexec(ObservableSnap s)
    {
        // Exclude msiexec /V (Windows service process) and -Embedding (worker processes)
        var args = s.Arguments.TrimStart();
        bool isMsiService = args.StartsWith("/V", StringComparison.OrdinalIgnoreCase) ||
                            args.Contains("-Embedding", StringComparison.OrdinalIgnoreCase);
        if (isMsiService)
            return new(Verdict.Benign, "MSI-BN1", "MSI service/worker process");

        if (s.HasExecutableOutput && s.HasLolbinChild)
            return new(Verdict.ConfirmedAttackChain, "MSI-CAC1", "MSI payload delivery with behavioral convergence");
        if (s.CmdHasRemoteUrl)
            return new(Verdict.OutOfBound, "MSI-OOB1", "Remote MSI install");
        if (s.CmdHasDllRegProxy)
            return new(Verdict.Suspicious, "MSI-SUS1", "DLL registration proxy /y|/z");
        if (s.HasExecutableOutput)
            return new(Verdict.Suspicious, "MSI-SUS2", "Executable output from MSI");
        // HasLolbinChild alone removed — MSI always spawns LOLBin children during install
        return new(Verdict.Benign, "MSI-BN2", "Standard MSI operation");
    }

    // ══════════════════════════════════════════════════════════
    // 9-30: Remaining original binaries (unchanged logic)
    // ══════════════════════════════════════════════════════════

    static DetectionResult EvalBitsadmin(ObservableSnap s)
    {
        if (s.CmdHasSetNotify)
            return new(Verdict.OutOfBound, "BA-OOB1", "SetNotifyCmdLine — execution trigger");
        if (s.CmdHasTransferToStaging && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "BA-OOB2", "Transfer + executable destination");
        if (s.CmdHasTransferToStaging)
            return new(Verdict.Suspicious, "BA-SUS1", "Transfer to staging");
        return new(Verdict.Benign, "BA-BN1", "Standard BITS operation");
    }

    // ══════════════════════════════════════════════════════════
    // SC.EXE — T1543.003, T1489, T1562.001
    // All operations delegate to SCM (services.exe writes registry).
    // Detection is command-line only — no behavioral proxy.
    // Service stop+disable convergence evaluated before individual stop/delete.
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalSc(ObservableSnap s)
    {
        // Multi-step impairment: stop + disable in same invocation
        if (s.CmdHasServiceStop && s.CmdHasServiceDisable)
            return new(Verdict.OutOfBound, "SC-OOB1", "Service stop with subsequent disable");
        if (s.CmdHasServiceDisable)
            return new(Verdict.OutOfBound, "SC-OOB2", "Disable security service");
        if (s.CmdHasServiceDelete)
            return new(Verdict.OutOfBound, "SC-OOB3", "Delete security service");
        if (s.CmdHasServiceCreate && s.CmdHasStagingPayload)
            return new(Verdict.Suspicious, "SC-SUS1", "Service create with staging binPath");
        if (s.CmdHasServiceStop)
            return new(Verdict.Suspicious, "SC-SUS2", "Stop security/backup service");
        if (s.CmdHasServiceCreate)
            return new(Verdict.Suspicious, "SC-SUS3", "Service creation");
        return new(Verdict.Benign, "SC-BN1", "Standard service management");
    }

    static DetectionResult EvalReg(ObservableSnap s)
    {
        if (s.CmdHasCredHive)
            return new(Verdict.OutOfBound, "REG-OOB1", "Credential hive save");
        if (s.CmdHasPersistenceReg && !s.HasEnterpriseParent)
            return new(Verdict.OutOfBound, "REG-OOB2", "Persistence registry key from untrusted parent");
        if (s.CmdHasDefenseReg && s.CmdHasShadowDelete)
            return new(Verdict.OutOfBound, "REG-OOB3", "Defense policy + shadow deletion");
        if (s.CmdHasPersistenceReg)
            return new(Verdict.Suspicious, "REG-SUS1", "Add to persistence keys");
        if (s.CmdHasDefenseReg)
            return new(Verdict.Suspicious, "REG-SUS2", "Modify security policy");
        if (s.CmdHasAdsExport)
            return new(Verdict.Suspicious, "REG-SUS3", "Export to ADS");
        if (s.CmdHasHiveLoad)
            return new(Verdict.Suspicious, "REG-SUS4", "Load/unload hive");
        return new(Verdict.Benign, "REG-BN1", "Standard registry operation");
    }

    static DetectionResult EvalSchtasks(ObservableSnap s)
    {
        if (s.CmdHasRemoteTarget)
            return new(Verdict.OutOfBound, "ST-OOB1", "Remote task creation");
        if (s.CmdHasLolbinPayload && !s.HasEnterpriseParent)
            return new(Verdict.OutOfBound, "ST-OOB2", "LOLBin in task command from untrusted parent");
        if (s.CmdHasLolbinPayload)
            return new(Verdict.Suspicious, "ST-SUS1", "Scheduled task /tr LOLBin");
        if (s.CmdHasStagingPayload)
            return new(Verdict.Suspicious, "ST-SUS2", "Task /tr from staging");
        return new(Verdict.Benign, "ST-BN1", "Standard task management");
    }

    static DetectionResult EvalWscript(ObservableSnap s)
    {
        if (s.CmdHasStagingScript && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "WS-OOB1", "Staging script + LOLBin child");
        if (s.CmdHasEngineOverride && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "WS-OOB2", "Engine override + child");
        if (s.CmdHasStagingScript)
            return new(Verdict.Suspicious, "WS-SUS1", "Script from staging path");
        if (s.CmdHasEngineOverride)
            return new(Verdict.Suspicious, "WS-SUS2", "//e: engine override");
        if (s.HasLolbinChild)
            return new(Verdict.Suspicious, "WS-SUS3", "LOLBin child");
        return new(Verdict.Benign, "WS-BN1", "Standard script execution");
    }

    static DetectionResult EvalCscript(ObservableSnap s)
    {
        if (s.CmdHasStagingScript && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "CS-OOB1", "Staging script + LOLBin child");
        if (s.CmdHasStagingScript)
            return new(Verdict.Suspicious, "CS-SUS1", "Script from staging");
        if (s.HasLolbinChild)
            return new(Verdict.Suspicious, "CS-SUS2", "LOLBin child");
        return new(Verdict.Benign, "CS-BN1", "Standard console script");
    }

    static DetectionResult EvalAt(ObservableSnap s)
    {
        if (s.CmdHasLolbinPayload)
            return new(Verdict.OutOfBound, "AT-OOB1", "LOLBin payload via deprecated scheduler");
        return new(Verdict.Suspicious, "AT-SUS1", "Deprecated scheduler invocation (at.exe)");
    }

    static DetectionResult EvalCsc(ObservableSnap s)
    {
        if (s.IsNonBuildParent && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "CSC-OOB1", "Non-build parent + exec output");
        if (s.IsNonBuildParent)
            return new(Verdict.Suspicious, "CSC-SUS1", "CSC from non-build parent");
        return new(Verdict.Benign, "CSC-BN1", "Standard compilation");
    }

    static DetectionResult EvalVbc(ObservableSnap s)
    {
        if (s.IsNonBuildParent && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "VBC-OOB1", "Non-build parent + exec output");
        if (s.IsNonBuildParent)
            return new(Verdict.Suspicious, "VBC-SUS1", "VBC from non-build parent");
        return new(Verdict.Benign, "VBC-BN1", "Standard compilation");
    }

    // ══════════════════════════════════════════════════════════
    // CONTROL.EXE — T1218.002 (Control Panel)
    // LOLBAS: execute arbitrary CPL (DLL) from user-writable path.
    // Note: control.exe ALWAYS spawns rundll32.exe to load CPL files —
    // this is standard Windows behavior. HasLolbinChild alone would fire
    // on every Control Panel operation. CTL-Q3 scoped to non-rundll32
    // LOLBin children only.
    // Control Panel child processes are typically rundll32.exe (expected).
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalControl(ObservableSnap s)
    {
        if (s.IsFromUserPath && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "CTL-OOB1", "User-path CPL + LOLBin child");
        if (s.IsFromUserPath)
            return new(Verdict.Suspicious, "CTL-SUS1", "CPL from user-writable path");
        if (s.IsNonExplorerParent)
            return new(Verdict.Suspicious, "CTL-SUS2", "Non-explorer parent");
        // CTL-Q3: Only non-rundll32 LOLBin children are suspicious.
        // rundll32 is the expected child for CPL loading.
        if (s.HasLolbinChild && !s.ChildBinaries.All(c =>
            c.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase)))
            return new(Verdict.Suspicious, "CTL-SUS3", "Non-rundll32 LOLBin child from Control Panel");
        return new(Verdict.Benign, "CTL-BN1", "Standard Control Panel");
    }

    static DetectionResult EvalMsbuild(ObservableSnap s)
    {
        if (s.HasLolbinChild)
            return new(Verdict.OutOfBound, "MSB-OOB1", "Build executing chain — inline task");
        if (s.IsNonBuildParent && s.CmdHasStagingPayload)
            return new(Verdict.OutOfBound, "MSB-OOB2", "Untrusted parent with staging project");
        if (s.IsNonBuildParent)
            return new(Verdict.Suspicious, "MSB-SUS1", "MSBuild from non-dev parent");
        return new(Verdict.Benign, "MSB-BN1", "Standard build");
    }

    // ══════════════════════════════════════════════════════════
    // INSTALLUTIL — T1218.004
    // LOLBAS: /U bypass executes Uninstall method, bypassing AppLocker.
    // Rarely invoked on modern endpoints. Non-deployment parent is suspicious.
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalInstallutil(ObservableSnap s)
    {
        if (s.IsFromUserPath && s.IsNonBuildParent)
            return new(Verdict.OutOfBound, "IU-OOB1", "Staging assembly from non-build parent");
        if (s.IsNonBuildParent)
            return new(Verdict.Suspicious, "IU-SUS1", "Non-deployment parent");
        return new(Verdict.Benign, "IU-BN1", "Standard .NET installation");
    }

    static DetectionResult EvalCmstp(ObservableSnap s)
    {
        if (s.CmdHasUacBypass)
            return new(Verdict.OutOfBound, "CM-OOB1", "UAC bypass /s /au");
        return new(Verdict.Suspicious, "CM-SUS1", "Connection Manager profile installation (cmstp.exe)");
    }

    // ══════════════════════════════════════════════════════════
    // ODBCCONF — T1218.008
    // LOLBAS: REGSVR action loads arbitrary DLL.
    // Rarely invoked on modern endpoints.
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalOdbcconf(ObservableSnap s)
    {
        if (s.IsFromUserPath)
            return new(Verdict.OutOfBound, "ODB-OOB1", "Staged DLL via ODBC REGSVR");
        return new(Verdict.Suspicious, "ODB-SUS1", "ODBC configuration utility invoked (odbcconf.exe)");
    }

    static DetectionResult EvalRegasm(ObservableSnap s)
    {
        if (s.IsFromUserPath && s.HasExecutableOutput)
            return new(Verdict.OutOfBound, "RA-OOB1", "Staged assembly + exec output");
        if (s.IsFromUserPath)
            return new(Verdict.Suspicious, "RA-SUS1", "Assembly from staging");
        return new(Verdict.Benign, "RA-BN1", "Standard COM registration");
    }

    static DetectionResult EvalRegsvcs(ObservableSnap s)
    {
        if (s.IsFromUserPath && s.IsNonBuildParent)
            return new(Verdict.OutOfBound, "RS-OOB1", "Staged assembly from untrusted parent");
        if (s.IsFromUserPath)
            return new(Verdict.Suspicious, "RS-SUS1", "Assembly from staging");
        return new(Verdict.Benign, "RS-BN1", "Standard COM+ registration");
    }

    static DetectionResult EvalForfiles(ObservableSnap s)
    {
        if (s.CmdHasAdsPath)
            return new(Verdict.OutOfBound, "FF-OOB1", "ADS proxy execution");
        if (s.CmdHasLolbinPayload && s.HasLolbinChild)
            return new(Verdict.OutOfBound, "FF-OOB2", "LOLBin proxy executing chain");
        if (s.CmdHasLolbinPayload)
            return new(Verdict.Suspicious, "FF-SUS1", "Indirect LOLBin via /c");
        if (s.HasLolbinChild)
            return new(Verdict.Suspicious, "FF-SUS2", "LOLBin child");
        return new(Verdict.Benign, "FF-BN1", "Standard file management");
    }

    static DetectionResult EvalEsentutl(ObservableSnap s)
    {
        if (s.CmdHasNtdsAccess)
            return new(Verdict.OutOfBound, "ESE-OOB1", "Credential file extraction");
        if (s.CmdHasAdsPath)
            return new(Verdict.OutOfBound, "ESE-OOB2", "ADS copy manipulation");
        return new(Verdict.Benign, "ESE-BN1", "Standard ESE operation");
    }

    static DetectionResult EvalNetsh(ObservableSnap s)
    {
        if (s.CmdHasFirewallDisable && !s.HasEnterpriseParent)
            return new(Verdict.ConfirmedAttackChain, "NS-CAC1", "Firewall state modified by untrusted parent");
        if (s.CmdHasFirewallDisable)
            return new(Verdict.OutOfBound, "NS-OOB1", "Firewall profile disable");
        if (s.CmdHasPortProxy)
            return new(Verdict.OutOfBound, "NS-OOB2", "Port proxy — tunneling");
        if (s.CmdHasFirewallAllow)
            return new(Verdict.Suspicious, "NS-SUS1", "Firewall allow rule");
        return new(Verdict.Benign, "NS-BN1", "Standard network config");
    }

    static DetectionResult EvalEventvwr(ObservableSnap s)
    {
        if (s.CmdHasRegistryHijack && s.HasChildProcess)
            return new(Verdict.ConfirmedAttackChain, "EV-CAC1", "Registry hijack with non-MMC child execution (T1548.002)");
        if (s.CmdHasRegistryHijack)
            return new(Verdict.OutOfBound, "EV-OOB1", "mscfile registry hijacked");
        if (s.HasChildProcess && !s.ChildBinaries.Any(c => c.Equals("mmc.exe", StringComparison.OrdinalIgnoreCase)))
            return new(Verdict.Suspicious, "EV-SUS1", "Non-mmc child");
        return new(Verdict.Benign, "EV-BN1", "Standard Event Viewer");
    }

    // ══════════════════════════════════════════════════════════
    // DISKSHADOW.EXE — T1003.003 (NTDS), T1218 (proxy exec)
    // LOLBAS: exec command, script mode.
    // LIMITATION: DS-O1/DS-O2 check for "exec"/"expose" on the command
    // line, but these are typed INSIDE interactive mode or inside the
    // script file referenced by /s, not on the cmdline itself. These
    // rules are retained for completeness but may be unreachable in
    // practice. The reliable detection point is DS-Q1 (script mode /s).
    // Elevated to OOB: script-mode diskshadow is almost exclusively
    // used for abuse (credential theft via shadow copies or proxy exec).
    // Diskshadow is rarely used on client endpoints (primarily server-side).
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalDiskshadow(ObservableSnap s)
    {
        if (s.CmdHasDiskShadowExpose && s.CmdHasNtdsAccess)
            return new(Verdict.ConfirmedAttackChain, "DS-CAC1", "Shadow copy exposure with credential file access");
        // Note: DS-O1/DS-O2 may be unreachable — see comment above
        if (s.CmdHasDiskShadowScript && s.CmdHasDiskShadowExec)
            return new(Verdict.OutOfBound, "DS-OOB1", "Script mode with exec directive");
        if (s.CmdHasDiskShadowScript && s.CmdHasDiskShadowExpose)
            return new(Verdict.OutOfBound, "DS-OOB2", "Script mode with expose directive");
        // DS-Q1 elevated from Suspicious → OOB: script mode on modern
        // endpoints is almost exclusively abuse.
        if (s.CmdHasDiskShadowScript)
            return new(Verdict.OutOfBound, "DS-OOB3", "Script mode — non-interactive execution");
        return new(Verdict.Benign, "DS-BN1", "Standard diskshadow");
    }

    // ══════════════════════════════════════════════════════════
    // 31. VSSADMIN — T1490
    // MS Docs: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin
    // ATT&CK:  https://attack.mitre.org/techniques/T1490/
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalVssadmin(ObservableSnap s)
    {
        // Confirmed: shadow delete + defense impairment convergence in chain
        if (s.CmdHasShadowDelete && s.HasDefensePolicyWrite)
            return new(Verdict.ConfirmedAttackChain, "VS-CAC1", "Shadow deletion with concurrent defense impairment");

        // OutOfBound: delete shadows — zero-FP in malware context
        // Evidence: Ransomware universally uses "delete shadows /all /quiet"
        // MS Docs: legitimate use is "list shadows", "create shadow", "resize"
        if (s.CmdHasShadowDelete)
            return new(Verdict.OutOfBound, "VS-OOB1", "Shadow copy deletion (T1490)");

        // OutOfBound: resize shadowstorage to minimum — force-delete via shrink
        if (s.CmdHasShadowResizeMin)
            return new(Verdict.OutOfBound, "VS-OOB2", "Resize shadowstorage to minimum — force deletion");

        return new(Verdict.Benign, "VS-BN1", "Standard VSS admin operation");
    }

    // ══════════════════════════════════════════════════════════
    // BCDEDIT — T1490, T1562.001, T1553.006
    // MS Docs: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit
    // ATT&CK:  https://attack.mitre.org/techniques/T1490/
    // All operations go through BCD store API — command-line only.
    // BC-O4 removed: was dead code (CmdHasShadowDelete never set by bcdedit parser).
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalBcdedit(ObservableSnap s)
    {
        // OutOfBound: disable recovery — zero legitimate runtime use from malware context
        // MS Docs: only legitimate use is OS install/repair
        if (s.CmdHasRecoveryDisable)
            return new(Verdict.OutOfBound, "BC-OOB1", "Boot recovery disabled (T1490)");

        // OutOfBound: ignore all boot failures — conceals system damage
        if (s.CmdHasBootPolicyIgnore)
            return new(Verdict.OutOfBound, "BC-OOB2", "Boot policy set to ignore failures");

        // Suspicious: safeboot manipulation — may be legitimate admin
        if (s.CmdHasSafebootManip)
            return new(Verdict.Suspicious, "BC-SUS1", "Safeboot manipulation");

        return new(Verdict.Benign, "BC-BN1", "Standard boot config query");
    }

    // ══════════════════════════════════════════════════════════
    // 33. NET / NET1 — T1136.001, T1489, T1087.001
    // MS Docs: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/net
    // ATT&CK:  https://attack.mitre.org/techniques/T1136/001/
    //          https://attack.mitre.org/techniques/T1489/
    // ══════════════════════════════════════════════════════════
    static DetectionResult EvalNet(ObservableSnap s)
    {
        // Confirmed: user add + admin group add = privilege escalation chain
        if (s.CmdHasUserAdd && s.CmdHasAdminGroupAdd)
            return new(Verdict.ConfirmedAttackChain, "NET-CAC1", "User creation with administrator group modification");

        // OutOfBound: add user to administrators group — zero-FP
        // No legitimate runtime scenario creates admin accounts
        if (s.CmdHasAdminGroupAdd)
            return new(Verdict.OutOfBound, "NET-OOB1", "Add user to administrators group (T1136.001)");

        // OutOfBound: create user account — zero-FP in malware context
        if (s.CmdHasUserAdd)
            return new(Verdict.OutOfBound, "NET-OOB2", "Create user account (T1136.001)");

        // Suspicious: stop security/backup service — may be admin maintenance
        if (s.CmdHasNetServiceStop)
            return new(Verdict.Suspicious, "NET-SUS1", "Stop security/backup service (T1489)");

        // Suspicious: net share — recon indicator
        if (s.CmdHasNetShare)
            return new(Verdict.Suspicious, "NET-SUS2", "Net share — recon indicator");

        return new(Verdict.Benign, "NET-BN1", "Standard net operation");
    }
}
