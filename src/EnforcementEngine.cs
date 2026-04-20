// ============================================================================
// CapScope — EnforcementEngine.cs
// Maps chain verdicts to actions. Detect vs Enforce modes.
// Trigger-first containment with subtree + optional root sweep.
// ============================================================================

namespace CapScope.Core;

using System.Collections.Concurrent;
using System.Runtime.InteropServices;

[Flags]
public enum EnforcementAction { None = 0, Log = 1, Alert = 2, Suspend = 4, Kill = 8 }
public enum EnforcementMode { Detect, Enforce }

public sealed class EnforcementRecord
{
    public DateTime Timestamp { get; set; }
    public uint TargetPid { get; set; }
    public string TargetBinary { get; set; } = "";
    public uint TriggerPid { get; set; }
    public string TriggerBinary { get; set; } = "";
    public Verdict Verdict { get; set; }
    public EnforcementAction Action { get; set; }
    public bool Success { get; set; }
    public string Detail { get; set; } = "";
    public string DetectionId { get; set; } = "";
    public int ChainSize { get; set; }
    public uint[] ContainedPids { get; set; } = Array.Empty<uint>();
    public List<ChainNodeSummary> ChainPath { get; set; } = new();
}

public sealed class EnforcementEngine
{
    private enum ProcState { None, Suspended, Killed, Resumed }

    private readonly EnforcementMode _mode;
    private readonly Action<string> _log;
    private readonly ConcurrentDictionary<uint, ProcState> _states = new();
    private readonly List<EnforcementRecord> _auditLog = new();
    private readonly object _auditLock = new();
    private int _suspends, _kills, _alerts, _resumes;

    public EnforcementEngine(EnforcementMode mode, Action<string>? log = null)
    { _mode = mode; _log = log ?? Console.Error.WriteLine; }

    public EnforcementRecord HandleChainAlert(ChainAlert alert)
    {
        var root = alert.Root;
        var action = ResolveAction(alert.ChainVerdict);
        var triggerPid = alert.TriggerPid != 0 ? alert.TriggerPid : root.Pid;
        var triggerBinary = alert.ChainPath.FirstOrDefault(p => p.Pid == triggerPid)?.Binary
                            ?? root.BinaryName;

        var containmentOrder = new List<uint>();
        containmentOrder.Add(triggerPid);
        foreach (var pid in alert.SubtreePids)
            if (!containmentOrder.Contains(pid)) containmentOrder.Add(pid);
        if (!containmentOrder.Contains(root.Pid)) containmentOrder.Add(root.Pid);

        if (_mode == EnforcementMode.Detect)
        {
            if (action.HasFlag(EnforcementAction.Alert)) Interlocked.Increment(ref _alerts);
            var act = action.HasFlag(EnforcementAction.Kill) ? "KILL" : action.HasFlag(EnforcementAction.Suspend) ? "SUSPEND" : "ALERT";
            return Audit(root, alert, action, true, $"DETECT — would {act} PID {triggerPid}", new[] { triggerPid }, triggerPid, triggerBinary);
        }

        bool allOk = true;
        var contained = new List<uint>();
        string detail = "Logged";

        if (action.HasFlag(EnforcementAction.Kill) || action.HasFlag(EnforcementAction.Suspend))
        {
            foreach (var pid in containmentOrder)
            {
                if (ShouldSkip(pid, action)) continue;
                bool ok = action.HasFlag(EnforcementAction.Kill) ? ProcessControl.Kill(pid) : ProcessControl.Suspend(pid);
                if (ok)
                {
                    _states[pid] = action.HasFlag(EnforcementAction.Kill) ? ProcState.Killed : ProcState.Suspended;
                    contained.Add(pid);
                    if (action.HasFlag(EnforcementAction.Kill)) Interlocked.Increment(ref _kills);
                    else Interlocked.Increment(ref _suspends);
                }
                else
                {
                    var op = action.HasFlag(EnforcementAction.Kill) ? "Kill" : "Suspend";
                    if (!ProcessControl.IsAlive(pid))
                    {
                        // Process already exited — not a real failure, just too late
                        _log($"[ENFORCE] {op} skipped pid={pid} (process already exited)");
                        _states[pid] = ProcState.Killed; // Mark as handled so we don't retry
                        contained.Add(pid); // Count as contained (damage already done but tracked)
                    }
                    else
                    {
                        allOk = false;
                        _log($"[ENFORCE] {op} FAILED pid={pid} (process alive but operation denied)");
                    }
                }
            }

            var noun = action.HasFlag(EnforcementAction.Kill) ? "killed" : "suspended";
            detail = contained.Count > 0
                ? $"Contained {contained.Count} PID(s): {noun} trigger/subtree/root"
                : $"No PID contained ({(action.HasFlag(EnforcementAction.Kill) ? "kill" : "suspend")} failed)";
        }

        if (action.HasFlag(EnforcementAction.Alert)) Interlocked.Increment(ref _alerts);
        return Audit(root, alert, action, allOk, detail, contained.ToArray(), triggerPid, triggerBinary);
    }

    private bool ShouldSkip(uint pid, EnforcementAction action)
    {
        if (!_states.TryGetValue(pid, out var existing)) return false;
        if (existing == ProcState.Killed) return true;
        if (existing == ProcState.Suspended && !action.HasFlag(EnforcementAction.Kill)) return true;
        return false;
    }

    public bool Resume(uint pid, string reason)
    {
        if (!_states.TryGetValue(pid, out var st) || st != ProcState.Suspended)
        { _log($"[ENFORCE] Cannot resume PID {pid}: state={st}"); return false; }

        bool ok = _mode == EnforcementMode.Enforce ? ProcessControl.Resume(pid) : true;
        if (ok) { _states[pid] = ProcState.Resumed; Interlocked.Increment(ref _resumes); }
        _log($"[ENFORCE] Resume PID {pid}: {(ok ? "OK" : "FAIL")} reason={reason}");
        return ok;
    }

    private static EnforcementAction ResolveAction(Verdict v) => v switch
    {
        Verdict.Benign => EnforcementAction.Log,
        Verdict.Suspicious => EnforcementAction.Log | EnforcementAction.Alert,
        Verdict.OutOfBound => EnforcementAction.Log | EnforcementAction.Alert | EnforcementAction.Suspend,
        Verdict.ConfirmedAttackChain => EnforcementAction.Log | EnforcementAction.Alert | EnforcementAction.Kill,
        _ => EnforcementAction.Log,
    };

    private EnforcementRecord Audit(ChainNode root, ChainAlert alert, EnforcementAction action, bool ok, string detail, uint[] containedPids, uint targetPid, string targetBinary)
    {
        var rec = new EnforcementRecord
        {
            Timestamp = DateTime.UtcNow,
            TargetPid = targetPid,
            TargetBinary = targetBinary,
            TriggerPid = alert.TriggerPid,
            TriggerBinary = alert.ChainPath.FirstOrDefault(p => p.Pid == alert.TriggerPid)?.Binary ?? targetBinary,
            Verdict = alert.ChainVerdict,
            Action = action,
            Success = ok,
            Detail = detail,
            DetectionId = alert.TriggerDetectionId,
            ChainSize = root.TotalNodes,
            ContainedPids = containedPids,
            ChainPath = new(alert.ChainPath),
        };
        lock (_auditLock) { _auditLog.Add(rec); }
        return rec;
    }

    public IReadOnlyList<EnforcementRecord> AuditLog { get { lock (_auditLock) return _auditLog.ToList(); } }
    public IEnumerable<(uint Pid, string State)> SuspendedProcesses =>
        _states.Where(kv => kv.Value == ProcState.Suspended).Select(kv => (kv.Key, kv.Value.ToString()));
    public string Stats() => $"suspends={_suspends} kills={_kills} alerts={_alerts} resumes={_resumes} mode={_mode}";
}

public static class ProcessControl
{
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_QUERY_LIMITED = 0x1000;
    private const int CAPSCOPE_EXIT = unchecked((int)0xC5DEAD);

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint a, bool b, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, int code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);

    private const uint STILL_ACTIVE = 259;

    public static bool Suspend(uint pid)
    {
        var h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            // Check if process is still alive before suspending
            if (GetExitCodeProcess(h, out uint exitCode) && exitCode != STILL_ACTIVE)
                return false; // Process already exited — not a failure, just too late
            int status = NtSuspendProcess(h);
            return status == 0;
        }
        finally { CloseHandle(h); }
    }

    public static bool Resume(uint pid)
    {
        var h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return NtResumeProcess(h) == 0; }
        finally { CloseHandle(h); }
    }

    public static bool Kill(uint pid)
    {
        var h = OpenProcess(PROCESS_TERMINATE, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return TerminateProcess(h, CAPSCOPE_EXIT); }
        finally { CloseHandle(h); }
    }

    public static bool IsAlive(uint pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return GetExitCodeProcess(h, out uint ec) && ec == STILL_ACTIVE; }
        finally { CloseHandle(h); }
    }
}
