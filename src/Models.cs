// ============================================================================
// CapScope — Models.cs
// Issue 1 fix: ChildCount, FilesWrittenCount are fields (Interlocked-safe).
// Issue 2 fix: SignatureState enum (Unknown/Valid/Invalid). Pre-check only
//   fires on explicitly Invalid, not on Unknown.
// ============================================================================

namespace CapScope.Core;

using System.Collections.Concurrent;

public enum Verdict { Benign = 0, Suspicious = 1, OutOfBound = 2, ConfirmedAttackChain = 3 }

public enum SignatureState { Unknown = 0, Valid = 1, Invalid = 2 }

public sealed class ObservableSnap
{
    // ── Process identity ──
    public string BinaryName { get; set; } = "";
    public string ImagePath { get; set; } = "";
    public string Arguments { get; set; } = "";
    public uint Pid { get; set; }
    public uint ParentPid { get; set; }
    public string ParentBinary { get; set; } = "";
    public DateTime StartTime { get; set; }

    // ── Pre-check (Issue 2: three-state signature) ──
    public bool PathValid { get; set; } = true;
    public SignatureState Signature { get; set; } = SignatureState.Unknown;

    // ── Parent context ──
    public bool HasScriptHostParent { get; set; }
    public bool HasEnterpriseParent { get; set; }
    public bool HasLolbinParent { get; set; }
    public bool IsTaintedByParent { get; set; }

    // ── S1: Child processes ──
    public bool HasChildProcess { get; set; }
    public bool HasLolbinChild { get; set; }
    public int ChildCount;             // Issue 1: field, not property (Interlocked-safe)
    public ConcurrentBag<string> ChildBinaries { get; } = new();

    // ── S4-S8: File I/O ──
    public bool HasFileWrite { get; set; }
    public bool HasExecutableOutput { get; set; }
    public bool HasScriptOutput { get; set; }
    public bool HasStagingPathWrite { get; set; }
    public bool HasAdsWrite { get; set; }
    public bool HasLargeFileWrite { get; set; }
    public bool HasNonCertExtension { get; set; }
    public int FilesWrittenCount;      // Issue 1: field, not property

    // ── S9-S11: Network ──
    public bool HasExternalNetwork { get; set; }
    public bool HasNonStandardPort { get; set; }
    public bool HasUrlInArgs { get; set; }

    // ── S12-S14: Registry ──
    public bool HasRegistryWrite { get; set; }
    public bool HasPersistenceKeyWrite { get; set; }
    public bool HasDefensePolicyWrite { get; set; }
    public bool HasCredentialHiveSave { get; set; }
    public bool HasSecurityServiceConfig { get; set; }

    // ── S15-S16: Cross-process ──
    public bool HasCrossProcessHandle { get; set; }
    public bool HasLsassAccess { get; set; }

    // ── S17: .NET CLR ──
    public bool HasClrLoading { get; set; }
    public bool HasStagingDllLoad { get; set; }

    // ═══════════════════════════════════════════════════════════
    // Command-line hints (fast-path, NOT detection basis)
    // ═══════════════════════════════════════════════════════════
    public bool CmdIsEmpty { get; set; }
    // powershell
    public bool CmdHasEncodedCommand { get; set; }
    public bool CmdHasStealthFlags { get; set; }
    public bool CmdHasDownloadFunc { get; set; }
    public bool CmdHasAddType { get; set; }
    // rundll32
    public bool CmdHasScriptProtocol { get; set; }
    public bool CmdHasComsvcs { get; set; }
    public bool CmdHasDavclnt { get; set; }
    public bool CmdHasSetupapi { get; set; }
    public bool CmdHasUserPathDll { get; set; }
    // regsvr32
    public bool CmdHasScrobj { get; set; }
    public bool CmdHasRemoteSct { get; set; }
    // mshta
    public bool CmdHasInlineScript { get; set; }
    public bool CmdHasRemoteUrl { get; set; }
    public bool CmdHasAdsPath { get; set; }
    // wmic
    public bool CmdHasProcessCreate { get; set; }
    public bool CmdHasNonStdXsl { get; set; }
    public bool CmdHasRemoteNode { get; set; }
    public bool CmdHasShadowDelete { get; set; }
    // msiexec
    public bool CmdHasDllRegProxy { get; set; }
    // bitsadmin
    public bool CmdHasSetNotify { get; set; }
    public bool CmdHasTransferToStaging { get; set; }
    // sc
    public bool CmdHasServiceCreate { get; set; }
    public bool CmdHasServiceDisable { get; set; }
    public bool CmdHasServiceStop { get; set; }
    public bool CmdHasServiceDelete { get; set; }
    // reg
    public bool CmdHasCredHive { get; set; }
    public bool CmdHasPersistenceReg { get; set; }
    public bool CmdHasDefenseReg { get; set; }
    public bool CmdHasAdsExport { get; set; }
    public bool CmdHasHiveLoad { get; set; }
    // schtasks/forfiles
    public bool CmdHasLolbinPayload { get; set; }
    public bool CmdHasStagingPayload { get; set; }
    public bool CmdHasRemoteTarget { get; set; }
    // wscript/cscript
    public bool CmdHasStagingScript { get; set; }
    public bool CmdHasEngineOverride { get; set; }
    // cmd
    public bool CmdHasBatchFromStaging { get; set; }
    public bool CmdInvokesLolbin { get; set; }
    // netsh
    public bool CmdHasFirewallDisable { get; set; }
    public bool CmdHasFirewallAllow { get; set; }
    public bool CmdHasPortProxy { get; set; }
    // eventvwr/cmstp
    public bool CmdHasUacBypass { get; set; }
    public bool CmdHasRegistryHijack { get; set; }
    // diskshadow
    public bool CmdHasDiskShadowScript { get; set; }
    public bool CmdHasDiskShadowExec { get; set; }
    public bool CmdHasDiskShadowExpose { get; set; }
    // esentutl
    public bool CmdHasNtdsAccess { get; set; }
    // msiexec DLL reg
    // vssadmin
    public bool CmdHasShadowResizeMin { get; set; }
    // bcdedit
    public bool CmdHasRecoveryDisable { get; set; }
    public bool CmdHasBootPolicyIgnore { get; set; }
    public bool CmdHasSafebootManip { get; set; }
    // net/net1
    public bool CmdHasUserAdd { get; set; }
    public bool CmdHasAdminGroupAdd { get; set; }
    public bool CmdHasNetServiceStop { get; set; }
    public bool CmdHasNetShare { get; set; }
    // derived
    public bool IsFromUserPath { get; set; }
    public bool IsNonBuildParent { get; set; }
    public bool IsNonExplorerParent { get; set; }
}

public sealed class ProcessState
{
    public uint Pid { get; set; }
    public string BinaryName { get; set; } = "";
    public ObservableSnap Snap { get; set; } = new();
    public Verdict CurrentVerdict { get; set; } = Verdict.Benign;
    public Verdict PeakVerdict { get; set; } = Verdict.Benign;
    public string? LastDetectionId { get; set; }
    public string? LastReason { get; set; }
    public DateTime StartTime { get; set; }
    public DateTime? ExitTime { get; set; }
    public DateTime? FirstSuspiciousTime { get; set; }
    public DateTime? FirstOobTime { get; set; }
    public DateTime? FirstCacTime { get; set; }
    public bool IsAlive => ExitTime == null;
    public bool PreCheckAnomaly { get; set; }
    public bool PreCheckDone { get; set; }
    public ConcurrentBag<string> Detections { get; } = new();
    public string? FamilyLabel { get; set; }
    private readonly object _lock = new();

    public bool TryEscalate(Verdict newVerdict, string detectionId, string reason)
    {
        lock (_lock)
        {
            if (newVerdict <= CurrentVerdict) return false;
            CurrentVerdict = newVerdict;
            if (newVerdict > PeakVerdict) PeakVerdict = newVerdict;
            LastDetectionId = detectionId; LastReason = reason;
            Detections.Add($"{detectionId}:{newVerdict}");

            var now = DateTime.UtcNow;
            if (newVerdict >= Verdict.Suspicious && FirstSuspiciousTime == null)
                FirstSuspiciousTime = now;
            if (newVerdict >= Verdict.OutOfBound && FirstOobTime == null)
                FirstOobTime = now;
            if (newVerdict >= Verdict.ConfirmedAttackChain && FirstCacTime == null)
                FirstCacTime = now;

            return true;
        }
    }

    public bool TryDeescalate(string detectionId, string reason)
    {
        lock (_lock)
        {
            if (CurrentVerdict != Verdict.Suspicious) return false;
            CurrentVerdict = Verdict.Benign;
            LastDetectionId = detectionId; LastReason = reason;
            Detections.Add($"{detectionId}:DeEsc");
            return true;
        }
    }
}
