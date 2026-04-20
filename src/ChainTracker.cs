// ============================================================================
// CapScope — ChainTracker.cs
// Cross-process chain assembly. 4 escalation rules. Deferred execution.
// Thread-safe: per-node lock on Children/Evidence, chain-level lock on rules.
// ============================================================================

namespace CapScope.Core;

using System.Collections.Concurrent;

public sealed class ChainNode
{
    public uint Pid { get; set; }
    public string BinaryName { get; set; } = "";
    public Verdict Verdict { get; set; } = Verdict.Benign;
    public ChainNode? Parent { get; set; }
    public DateTime StartTime { get; set; }
    public DateTime? ExitTime { get; set; }
    public bool IsAlive => ExitTime == null;
    public bool IsTainted { get; set; }

    // Thread-safe: guarded by Lock
    internal readonly object Lock = new();
    private readonly List<ChainNode> _children = new();
    private readonly List<string> _evidence = new();

    public IReadOnlyList<ChainNode> Children { get { lock (Lock) return _children.ToList(); } }
    public IReadOnlyList<string> Evidence { get { lock (Lock) return _evidence.ToList(); } }

    public void AddChild(ChainNode child) { lock (Lock) _children.Add(child); }
    public void RemoveChild(ChainNode child) { lock (Lock) _children.Remove(child); }
    public void AddEvidence(string ev) { lock (Lock) _evidence.Add(ev); }

    public int ChildCountDirect { get { lock (Lock) return _children.Count; } }

    public ChainNode ChainRoot { get { var c = this; while (c.Parent != null) c = c.Parent; return c; } }

    public int LolbinDepth
    {
        get { int d = 0; var c = Parent; while (c != null) { d++; c = c.Parent; } return d; }
    }

    public IEnumerable<ChainNode> AllDescendants()
    {
        // Iterative BFS to avoid stack overflow on deep chains
        var queue = new Queue<ChainNode>();
        foreach (var c in Children) queue.Enqueue(c);
        while (queue.Count > 0)
        {
            var node = queue.Dequeue();
            yield return node;
            foreach (var c in node.Children) queue.Enqueue(c);
        }
    }

    public int TotalNodes => 1 + AllDescendants().Count();

    public Verdict ChainMaxVerdict
    {
        get
        {
            var max = Verdict;
            foreach (var d in AllDescendants())
                if (d.Verdict > max) max = d.Verdict;
            return max;
        }
    }
}

public sealed class DeferredExecution
{
    public uint OriginPid { get; set; }
    public string OriginBinary { get; set; } = "";
    public string TargetBinary { get; set; } = "";
    public Verdict OriginVerdict { get; set; }
    public DateTime CreatedAt { get; set; }
    public DeferredType Type { get; set; }
}

public enum DeferredType { WmiProcessCreate, ScheduledTask, ServiceCreate }

public sealed class ChainAlert
{
    public ChainNode Root { get; set; } = null!;
    public Verdict ChainVerdict { get; set; }
    public string TriggerDetectionId { get; set; } = "";
    public string TriggerReason { get; set; } = "";
    public uint TriggerPid { get; set; }
    public List<ChainNodeSummary> ChainPath { get; } = new();
    public uint[] SubtreePids { get; set; } = Array.Empty<uint>();
    public DateTime Timestamp { get; set; }
}

public record ChainNodeSummary(uint Pid, string Binary, Verdict Verdict, bool IsAlive, List<string> Evidence);

// ============================================================================
// CHAIN TRACKER
// ============================================================================

public sealed class ChainTracker
{
    private readonly ConcurrentDictionary<uint, ChainNode> _nodes = new();
    private readonly ConcurrentQueue<uint> _evictionQueue = new();
    private const int MaxNodes = 10_000;

    private readonly ConcurrentDictionary<string, DeferredExecution> _deferred = new();
    private static readonly TimeSpan DeferredRetention = TimeSpan.FromHours(24);

    private readonly ConcurrentDictionary<uint, string> _svchostGroups = new();
    private static readonly TimeSpan BenignRetention = TimeSpan.FromSeconds(60);
    private readonly ConcurrentQueue<(uint Pid, DateTime ExitTime)> _benignExitQueue = new();

    // Chain-level reentrancy guard
    private readonly object _chainLock = new();

    // Alert deduplication: (rootPid, verdict) → last alert time
    private readonly ConcurrentDictionary<(uint RootPid, uint TriggerPid, string DetectionId, Verdict Verdict), DateTime> _alertHistory = new();
    private static readonly TimeSpan AlertDedup = TimeSpan.FromSeconds(5);

    // Callbacks
    public Action<ChainAlert>? OnChainAlert;
    public Action<ChainNode, string>? OnChainEscalation;

    private static readonly HashSet<string> ServiceMediators = new(StringComparer.OrdinalIgnoreCase)
    { "wmiprvse.exe", "taskeng.exe", "taskhostw.exe", "services.exe", "svchost.exe" };

    public void Initialize()
    {
        try
        {
            foreach (var proc in System.Diagnostics.Process.GetProcessesByName("svchost"))
            {
                try
                {
                    var cmdLine = GetProcessCommandLine(proc.Id);
                    var kIdx = cmdLine.IndexOf("-k ", StringComparison.OrdinalIgnoreCase);
                    if (kIdx >= 0)
                    {
                        var group = cmdLine[(kIdx + 3)..].Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                        _svchostGroups[(uint)proc.Id] = group.ToLowerInvariant();
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    // ═══════════════════════════════════════════════════════════
    //  PROCESS ARRIVAL
    // ═══════════════════════════════════════════════════════════

    public ChainNode? HandleProcessStart(ProcessState proc)
    {
        var node = new ChainNode
        {
            Pid = proc.Pid,
            BinaryName = proc.BinaryName,
            StartTime = proc.StartTime,
            Verdict = proc.CurrentVerdict,
        };

        ChainNode? parentNode = null;
        if (_nodes.TryGetValue(proc.Snap.ParentPid, out parentNode))
        {
            node.Parent = parentNode;
            parentNode.AddChild(node);
        }
        else if (ServiceMediators.Contains(proc.Snap.ParentBinary))
        {
            var deferred = TryMatchDeferred(proc.BinaryName, proc.StartTime);
            if (deferred != null && _nodes.TryGetValue(deferred.OriginPid, out var origin))
            {
                node.Parent = origin;
                origin.AddChild(node);
                node.IsTainted = deferred.OriginVerdict >= Verdict.Suspicious;
                node.AddEvidence($"DEFERRED: {deferred.Type} from {deferred.OriginBinary} (PID {deferred.OriginPid})");
            }
            else if (deferred != null)
            {
                node.IsTainted = deferred.OriginVerdict >= Verdict.Suspicious;
                node.AddEvidence($"DEFERRED_TAINT: origin evicted, was {deferred.OriginVerdict}");
            }
        }

        // Taint from parent
        if (parentNode != null && parentNode.Verdict >= Verdict.OutOfBound)
        {
            node.IsTainted = true;
            node.AddEvidence($"PARENT_TAINT: {parentNode.BinaryName} (PID {parentNode.Pid}) is {parentNode.Verdict}");
        }

        AddNode(proc.Pid, node);

        lock (_chainLock) { EvaluateChain(node, proc); }

        return node;
    }

    // ═══════════════════════════════════════════════════════════
    //  VERDICT ESCALATION
    // ═══════════════════════════════════════════════════════════

    public void HandleVerdictEscalation(ProcessState proc, DetectionResult result)
    {
        if (!_nodes.TryGetValue(proc.Pid, out var node)) return;
        node.Verdict = proc.CurrentVerdict;
        node.AddEvidence($"{result.DetectionId}: {result.Reason} -> {result.Verdict}");

        lock (_chainLock)
        {
            EvaluateChain(node, proc);
            RecordDeferredIfApplicable(proc);
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  4 CHAIN ESCALATION RULES (under _chainLock)
    // ═══════════════════════════════════════════════════════════

    private void EvaluateChain(ChainNode node, ProcessState proc)
    {
        // R1: Depth >= 3 LOLBins -> root to Suspicious
        if (node.LolbinDepth >= 2)
        {
            var root = node.ChainRoot;
            if (root.Verdict < Verdict.Suspicious)
            {
                root.Verdict = Verdict.Suspicious;
                root.AddEvidence($"CHAIN-DEPTH: depth={node.LolbinDepth + 1} -> root Suspicious");
                OnChainEscalation?.Invoke(root, "CHAIN-DEPTH");
            }
        }

        // R2: OutOfBound -> taint descendants
        if (node.Verdict >= Verdict.OutOfBound)
            foreach (var desc in node.AllDescendants())
                if (!desc.IsTainted)
                {
                    desc.IsTainted = true;
                    desc.AddEvidence($"CHAIN-PROPAGATE: ancestor {node.BinaryName} (PID {node.Pid}) OutOfBound");
                }

        // R3: Parent Suspicious + this Suspicious -> parent OutOfBound
        if (node.Verdict >= Verdict.Suspicious && node.Parent != null && node.Parent.Verdict == Verdict.Suspicious)
        {
            node.Parent.Verdict = Verdict.OutOfBound;
            node.Parent.AddEvidence($"CHAIN-CONVERGE: convergence with child {node.BinaryName} (PID {node.Pid})");
            OnChainEscalation?.Invoke(node.Parent, "CHAIN-CONVERGE");

            // R2 cascade: parent now OutOfBound -> taint its descendants
            foreach (var desc in node.Parent.AllDescendants())
                if (!desc.IsTainted)
                {
                    desc.IsTainted = true;
                    desc.AddEvidence($"CHAIN-PROPAGATE (via CONVERGE): parent {node.Parent.BinaryName} escalated");
                }

            // If the escalated parent is the chain root, emit alert
            if (node.Parent.Parent == null)
                EmitChainAlert(node.Parent, node, proc);
        }

        // R4: ConfirmedAttackChain -> enforce on root
        if (node.Verdict >= Verdict.ConfirmedAttackChain)
            EmitChainAlert(node.ChainRoot, node, proc);

        // Also alert on root reaching OutOfBound (for suspend)
        if (node.Verdict == Verdict.OutOfBound && node.Parent == null)
            EmitChainAlert(node, node, proc);
    }

    // ═══════════════════════════════════════════════════════════
    //  PROCESS EXIT
    // ═══════════════════════════════════════════════════════════

    public void HandleProcessExit(uint pid)
    {
        if (!_nodes.TryGetValue(pid, out var node)) return;
        node.ExitTime = DateTime.UtcNow;

        if (node.Verdict <= Verdict.Benign && !node.IsTainted)
            _benignExitQueue.Enqueue((pid, DateTime.UtcNow));
    }

    // ═══════════════════════════════════════════════════════════
    //  DEFERRED EXECUTION
    // ═══════════════════════════════════════════════════════════

    private void RecordDeferredIfApplicable(ProcessState proc)
    {
        var snap = proc.Snap;
        var binary = proc.BinaryName.ToLowerInvariant();

        if (binary == "wmic.exe" && snap.CmdHasProcessCreate)
        {
            var target = ExtractTarget(snap.Arguments, "create");
            if (!string.IsNullOrEmpty(target))
                _deferred[$"wmi_{target}_{DateTime.UtcNow.Ticks}"] = new DeferredExecution
                { OriginPid = proc.Pid, OriginBinary = proc.BinaryName, TargetBinary = target,
                  OriginVerdict = proc.CurrentVerdict, CreatedAt = DateTime.UtcNow, Type = DeferredType.WmiProcessCreate };
        }

        if (binary == "schtasks.exe" && snap.CmdHasLolbinPayload)
        {
            var target = ExtractTarget(snap.Arguments, "/tr ");
            if (!string.IsNullOrEmpty(target))
                _deferred[$"task_{target}_{DateTime.UtcNow.Ticks}"] = new DeferredExecution
                { OriginPid = proc.Pid, OriginBinary = proc.BinaryName, TargetBinary = target,
                  OriginVerdict = proc.CurrentVerdict, CreatedAt = DateTime.UtcNow, Type = DeferredType.ScheduledTask };
        }

        if (binary == "sc.exe" && snap.CmdHasServiceCreate)
        {
            var target = ExtractTarget(snap.Arguments, "binpath=");
            if (!string.IsNullOrEmpty(target))
                _deferred[$"svc_{target}_{DateTime.UtcNow.Ticks}"] = new DeferredExecution
                { OriginPid = proc.Pid, OriginBinary = proc.BinaryName, TargetBinary = target,
                  OriginVerdict = proc.CurrentVerdict, CreatedAt = DateTime.UtcNow, Type = DeferredType.ServiceCreate };
        }
    }

    private DeferredExecution? TryMatchDeferred(string childBinary, DateTime childStart)
    {
        var childName = Path.GetFileName(childBinary).ToLowerInvariant();
        DeferredExecution? best = null; string? bestKey = null;

        foreach (var kv in _deferred)
        {
            if ((childStart - kv.Value.CreatedAt) > DeferredRetention) continue;
            var defTarget = Path.GetFileName(kv.Value.TargetBinary).ToLowerInvariant();
            if (defTarget == childName || childName.Contains(defTarget))
                if (best == null || kv.Value.CreatedAt > best.CreatedAt) { best = kv.Value; bestKey = kv.Key; }
        }

        if (bestKey != null) _deferred.TryRemove(bestKey, out _);
        return best;
    }

    // ═══════════════════════════════════════════════════════════
    //  ALERT EMISSION (with dedup)
    // ═══════════════════════════════════════════════════════════

    private void EmitChainAlert(ChainNode root, ChainNode trigger, ProcessState triggerProc)
    {
        var key = (
            RootPid: root.Pid,
            TriggerPid: trigger.Pid,
            DetectionId: triggerProc.LastDetectionId ?? "CHAIN",
            Verdict: root.ChainMaxVerdict);

        if (_alertHistory.TryGetValue(key, out var lastAlert) && (DateTime.UtcNow - lastAlert) < AlertDedup)
            return; // Deduplicated
        _alertHistory[key] = DateTime.UtcNow;

        var subtree = new List<uint> { trigger.Pid };
        foreach (var d in trigger.AllDescendants()) subtree.Add(d.Pid);

        var alert = new ChainAlert
        {
            Root = root,
            ChainVerdict = root.ChainMaxVerdict,
            TriggerDetectionId = triggerProc.LastDetectionId ?? "CHAIN",
            TriggerReason = triggerProc.LastReason ?? "Chain escalation",
            TriggerPid = trigger.Pid,
            SubtreePids = subtree.Distinct().ToArray(),
            Timestamp = DateTime.UtcNow,
        };
        BuildChainPath(root, alert.ChainPath);
        OnChainAlert?.Invoke(alert);
    }

    private static void BuildChainPath(ChainNode node, List<ChainNodeSummary> path)
    {
        path.Add(new(node.Pid, node.BinaryName, node.Verdict, node.IsAlive, node.Evidence.ToList()));
        foreach (var child in node.Children) BuildChainPath(child, path);
    }

    // ═══════════════════════════════════════════════════════════
    //  MAINTENANCE
    // ═══════════════════════════════════════════════════════════

    public void RunMaintenance()
    {
        var now = DateTime.UtcNow;

        // Purge benign exited
        while (_benignExitQueue.TryPeek(out var item))
        {
            if ((now - item.ExitTime) < BenignRetention) break;
            _benignExitQueue.TryDequeue(out _);
            if (_nodes.TryGetValue(item.Pid, out var node) &&
                node.Verdict <= Verdict.Benign && !node.IsTainted && !node.IsAlive)
            {
                node.Parent?.RemoveChild(node);
                _nodes.TryRemove(item.Pid, out _);
            }
        }

        // Purge expired deferred
        foreach (var kv in _deferred)
            if ((now - kv.Value.CreatedAt) > DeferredRetention) _deferred.TryRemove(kv.Key, out _);

        // Purge expired alert history
        foreach (var kv in _alertHistory)
            if ((now - kv.Value).TotalMinutes > 5) _alertHistory.TryRemove(kv.Key, out _);
    }

    // ═══════════════════════════════════════════════════════════
    //  HELPERS
    // ═══════════════════════════════════════════════════════════

    private void AddNode(uint pid, ChainNode node)
    {
        _nodes[pid] = node;
        _evictionQueue.Enqueue(pid);
        while (_nodes.Count > MaxNodes && _evictionQueue.TryDequeue(out var old))
            if (_nodes.TryGetValue(old, out var n) && n.Verdict <= Verdict.Benign && !n.IsAlive && !n.IsTainted)
            { n.Parent?.RemoveChild(n); _nodes.TryRemove(old, out _); }
    }

    private static string ExtractTarget(string args, string keyword)
    {
        var lower = args.ToLowerInvariant();
        var idx = lower.IndexOf(keyword);
        if (idx < 0) return "";
        var rest = args[(idx + keyword.Length)..].Trim().Trim('"', '\'');
        var first = rest.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        return Path.GetFileName(first.Trim('"'));
    }

    private static string GetProcessCommandLine(int pid)
    {
        try
        {
            using var s = new System.Management.ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (var o in s.Get()) return o["CommandLine"]?.ToString() ?? "";
        }
        catch { }
        return "";
    }

    // Public API
    public ChainNode? GetNode(uint pid) => _nodes.TryGetValue(pid, out var n) ? n : null;
    public IEnumerable<ChainNode> GetAllRoots() => _nodes.Values.Where(n => n.Parent == null);
    public bool IsTainted(uint pid) => _nodes.TryGetValue(pid, out var n) && (n.IsTainted || n.Verdict >= Verdict.OutOfBound);
    public int ActiveChainCount => _nodes.Values.Count(n => n.Parent == null);
    public int TotalNodeCount => _nodes.Count;
    public string Stats() => $"chains={ActiveChainCount} nodes={TotalNodeCount} deferred={_deferred.Count}";
}
