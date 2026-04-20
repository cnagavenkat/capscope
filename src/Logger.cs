// ============================================================================
// CapScope — Logger.cs
// Full JSON logging: PROC arrivals, SIG signals, VERDICT, CHAIN, ENFORCE
// Everything visible on console is also written to the JSONL file.
// ============================================================================
namespace CapScope.Core;
using System.Text.Json;
using System.Text.Json.Serialization;

public enum LogFormat { Text, Json }
public enum LogLevel { Debug=0, Info=1, Verdict=2, Chain=3, Enforce=4, System=5 }

public static class Logger
{
    private static LogFormat _format = LogFormat.Text;
    private static LogLevel _minLevel = LogLevel.Verdict;
    private static StreamWriter? _fw;
    private static readonly object _wl = new();
    private static readonly JsonSerializerOptions JO = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    public static void Init(LogFormat f, LogLevel l, string? path = null)
    {
        _format = f; _minLevel = l;
        if (path != null) _fw = new StreamWriter(path, true) { AutoFlush = true };
    }

    public static void Shutdown() => _fw?.Close();

    private static string Ts() => DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

    private static string VTag(CapScope.Core.Verdict v) => v switch
    {
        CapScope.Core.Verdict.ConfirmedAttackChain => "[CRIT]",
        CapScope.Core.Verdict.OutOfBound => "[HIGH]",
        CapScope.Core.Verdict.Suspicious => "[SUSP]",
        _ => "[    ]",
    };

    private static void EmitText(LogLevel l, string comp, string msg)
    {
        if (l < _minLevel) return;
        var line = $"{Ts()} [{comp,-7}] {msg}";
        lock (_wl) { Console.Error.WriteLine(line); _fw?.WriteLine(line); }
    }

    private static void EmitJson(object o)
    {
        var j = JsonSerializer.Serialize(o, JO);
        lock (_wl) { _fw?.WriteLine(j); }
    }

    // ── PROC: every monitored LOLBin arrival ──
    public static void LogProcessArrival(uint pid, uint ppid, string binary, string cmdLine, string parentName)
    {
        if (_format == LogFormat.Json)
        {
            EmitJson(new
            {
                EventTime = Ts(), Level = "PROC",
                ProcessId = pid, ParentProcessId = ppid,
                ImageName = binary, ParentImage = parentName,
                CommandLine = cmdLine,
            });
        }
    }

    // ── CHILD: non-LOLBin child of suspicious+ parent ──
    public static void LogChildProcess(uint pid, uint ppid, string binary, string parentName, string parentVerdict)
    {
        if (_format == LogFormat.Json)
        {
            EmitJson(new
            {
                EventTime = Ts(), Level = "CHILD",
                ProcessId = pid, ParentProcessId = ppid,
                ImageName = binary, ParentImage = parentName,
                ParentVerdict = parentVerdict,
            });
        }
    }

    // ── SIG: behavioral signal observed on a monitored process ──
    public static void LogSignal(ProcessState proc, string signal)
    {
        if (_format == LogFormat.Json)
        {
            EmitJson(new
            {
                EventTime = Ts(), Level = "SIG",
                ProcessId = proc.Pid, ImageName = proc.BinaryName,
                Signal = signal,
            });
        }
    }

    // ── VERDICT: BSM evaluation result ──
    public static void LogVerdict(ProcessState p, DetectionResult r)
    {
        if (_format == LogFormat.Json)
        {
            var s = p.Snap;
            var signals = new List<string>();
            if (s.HasUrlInArgs) signals.Add("URL");
            if (s.HasExternalNetwork) signals.Add("ExtNet");
            if (s.HasExecutableOutput) signals.Add("ExecOut");
            if (s.HasStagingPathWrite) signals.Add("Staging");
            if (s.HasLargeFileWrite) signals.Add("LargeFile");
            if (s.HasChildProcess) signals.Add($"Child({s.ChildCount})");
            if (s.HasLolbinChild) signals.Add("LolChild");
            if (s.HasCrossProcessHandle) signals.Add("CrossProc");
            if (s.HasLsassAccess) signals.Add("LSASS");
            if (s.HasAdsWrite) signals.Add("ADS");
            if (s.IsTaintedByParent) signals.Add("TAINTED");
            if (s.HasStagingDllLoad) signals.Add("StagingDll");
            if (s.CmdHasDownloadFunc) signals.Add("DlCradle");
            if (s.CmdHasStealthFlags) signals.Add("Stealth");
            if (s.CmdHasEncodedCommand) signals.Add("Encoded");
            if (s.CmdHasShadowDelete) signals.Add("ShadowDel");
            if (s.CmdHasRecoveryDisable) signals.Add("RecovDis");
            if (s.CmdHasUserAdd) signals.Add("UserAdd");
            if (s.CmdHasFirewallDisable) signals.Add("FwDisable");
            if (s.CmdHasScriptProtocol) signals.Add("ScriptProto");
            if (s.CmdHasComsvcs) signals.Add("Comsvcs");
            if (s.CmdHasCredHive) signals.Add("CredHive");
            if (s.CmdHasRemoteUrl) signals.Add("RemoteURL");
            if (s.CmdHasPersistenceReg) signals.Add("PersistReg");

            EmitJson(new
            {
                EventTime = Ts(), Level = "VERDICT",
                ProcessId = p.Pid, Image = p.Snap.ImagePath, ImageName = p.BinaryName,
                ParentProcessId = p.Snap.ParentPid, ParentImage = p.Snap.ParentBinary,
                CommandLine = p.Snap.Arguments,
                DetectionId = r.DetectionId, VerdictLevel = r.Verdict.ToString(), Reason = r.Reason,
                PeakVerdict = p.PeakVerdict.ToString(),
                SignatureState = p.Snap.Signature.ToString(),
                Detections = p.Detections.ToArray(),
                Signals = signals.Count > 0 ? signals.ToArray() : null,
            });
        }
        else if (r.Verdict >= CapScope.Core.Verdict.Suspicious || _minLevel <= LogLevel.Debug)
        {
            EmitText(LogLevel.Verdict, "VERDICT",
                $"{VTag(r.Verdict)} {p.BinaryName} PID={p.Pid} det={r.DetectionId} " +
                $"verdict={r.Verdict} reason=\"{r.Reason}\" " +
                $"parent={p.Snap.ParentBinary}({p.Snap.ParentPid})");
        }
    }

    public static void ChainAlert(ChainAlert a, EnforcementRecord r)
    {
        if (_format == LogFormat.Json)
        {
            EmitJson(new
            {
                EventTime = Ts(), Level = "CHAIN_ALERT",
                ChainVerdict = a.ChainVerdict.ToString(),
                RootPid = a.Root.Pid, RootImage = a.Root.BinaryName,
                TriggerPid = a.TriggerPid, TriggerDetectionId = a.TriggerDetectionId,
                TriggerReason = a.TriggerReason,
                ChainSize = a.Root.TotalNodes,
                Action = r.Action.ToString(), Success = r.Success, Detail = r.Detail,
                ContainedPids = r.ContainedPids,
                Chain = a.ChainPath.Select(n => new
                {
                    Pid = n.Pid, Image = n.Binary,
                    VerdictLevel = n.Verdict.ToString(),
                    Alive = n.IsAlive, Evidence = n.Evidence,
                }),
            });
        }
        else
        {
            var act = r.Action.HasFlag(EnforcementAction.Kill) ? "KILL" :
                      r.Action.HasFlag(EnforcementAction.Suspend) ? "SUSPEND" : "ALERT";
            EmitText(LogLevel.Chain, "CHAIN",
                $"{VTag(a.ChainVerdict)} {act} root={a.Root.BinaryName}({a.Root.Pid}) " +
                $"trigger_pid={a.TriggerPid} det={a.TriggerDetectionId} nodes={a.Root.TotalNodes}");
            foreach (var n in a.ChainPath)
            {
                EmitText(LogLevel.Chain, "CHAIN",
                    $"  {VTag(n.Verdict)} {n.Binary} PID={n.Pid} [{(n.IsAlive ? "alive" : "exited")}]");
                foreach (var e in n.Evidence.TakeLast(2))
                    EmitText(LogLevel.Debug, "CHAIN", $"    {e}");
            }
            EmitText(LogLevel.Chain, "CHAIN", $"  {r.Detail}");
        }
    }

    public static void ChainEscalation(ChainNode n, string escalationId)
    {
        if (_format == LogFormat.Json)
            EmitJson(new { EventTime = Ts(), Level = "CHAIN_ESC", DetectionId = escalationId,
                ProcessId = n.Pid, Image = n.BinaryName, VerdictLevel = n.Verdict.ToString() });
        else
            EmitText(LogLevel.Chain, "CHAIN", $"{escalationId}: {n.BinaryName} PID={n.Pid} -> {n.Verdict}");
    }

    public static void Enforcement(EnforcementRecord r)
    {
        if (_format == LogFormat.Json)
            EmitJson(new { EventTime = Ts(), Level = "ENFORCE", TargetPid = r.TargetPid,
                TargetImage = r.TargetBinary, VerdictLevel = r.Verdict.ToString(),
                Action = r.Action.ToString(), Success = r.Success, Detail = r.Detail,
                ContainedPids = r.ContainedPids });
        else
        {
            var a = r.Action.HasFlag(EnforcementAction.Kill) ? "KILL" :
                    r.Action.HasFlag(EnforcementAction.Suspend) ? "SUSPEND" : "LOG";
            EmitText(LogLevel.Enforce, "ENFORCE",
                $"{a} trigger={r.TargetBinary}({r.TargetPid}) v={r.Verdict} " +
                $"det={r.DetectionId} contained={r.ContainedPids.Length} " +
                $"{(r.Success ? "OK" : "FAIL")} {r.Detail}");
        }
    }

    public static void LogHeartbeat(int procs, int verdicts, int chains, int enforced, string hubStats)
    {
        if (_format == LogFormat.Json)
            EmitJson(new { EventTime = Ts(), Level = "HEARTBEAT",
                ProcessesSeen = procs, Verdicts = verdicts,
                Chains = chains, Enforced = enforced, HubStats = hubStats });
    }

    public static void System(string c, string m) => EmitText(LogLevel.System, c, m);
    public static void Info(string c, string m) => EmitText(LogLevel.Info, c, m);
    public static void Debug(string c, string m) => EmitText(LogLevel.Debug, c, m);
}
