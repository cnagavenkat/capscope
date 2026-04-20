// ============================================================================
// CapScope — Program.cs
// Color-coded console, interactive mode selector, smart defaults.
// Chain alerts in B1 format. Verdicts with behavioral signal context.
// ============================================================================

namespace CapScope;

using CapScope.Core;
using CapScope.ETW;

public static class Program
{
    static TelemetryHub _hub = null!;
    static ChainTracker _chain = null!;
    static EnforcementEngine _enforce = null!;
    static KernelConsumer _kernel = null!;
    static SysmonConsumer _sysmon = null!;
    static DotNetRuntimeConsumer _dotnet = null!;
    static TimingLogger _timing = null!;
    static bool _running = true;
    static int _verdictCount, _chainAlertCount, _enforcedCount, _allProcCount;
    static readonly object _consoleLock = new();

    // ── ANSI color codes ──
    const string RST   = "\x1b[0m";
    const string DIM   = "\x1b[90m";
    const string RED   = "\x1b[91m";
    const string GRN   = "\x1b[92m";
    const string YEL   = "\x1b[93m";
    const string CYN   = "\x1b[96m";
    const string WHT   = "\x1b[97m";

    static string SevColor(Verdict v) => v switch
    {
        Verdict.ConfirmedAttackChain => RED,
        Verdict.OutOfBound => YEL,
        Verdict.Suspicious => CYN,
        _ => DIM,
    };

    static string SevTag(Verdict v) => v switch
    {
        Verdict.ConfirmedAttackChain => "CRIT",
        Verdict.OutOfBound => "HIGH",
        Verdict.Suspicious => "SUSP",
        _ => "    ",
    };

    public static void Main(string[] args)
    {
        EnableAnsi();
        var w = Console.Error;

        w.WriteLine();
        w.WriteLine($"  {WHT}CapScope — Behavioral LOLBin Detection{RST}");
        w.WriteLine($"  {DIM}Per-Process BSM | Chain Tracking | ETW Signals{RST}");
        w.WriteLine($"  {DIM}34 LOLBins | 186 Detections | 17 Signal Categories{RST}");
        w.WriteLine();

        if (!IsAdmin())
        {
            w.WriteLine($"  {RED}[!] FATAL: Run as Administrator for ETW access.{RST}");
            Environment.Exit(1);
        }

        bool enforceMode;
        bool jsonLog;
        string? outFile;

        if (args.Length > 0)
        {
            enforceMode = args.Contains("--enforce");
            jsonLog = args.Contains("--json");
            outFile = ArgVal(args, "--out");
        }
        else
        {
            w.WriteLine($"  {WHT}Select mode:{RST}");
            w.WriteLine($"    {GRN}[1]{RST} Detect  — monitor and log to console");
            w.WriteLine($"    {GRN}[2]{RST} Detect  + JSON log");
            w.WriteLine($"    {YEL}[3]{RST} Enforce — detect + suspend/kill");
            w.WriteLine($"    {YEL}[4]{RST} Enforce + JSON log");
            w.WriteLine();
            w.Write($"  Choice [1-4]: ");
            var choice = Console.ReadLine()?.Trim() ?? "1";
            enforceMode = choice is "3" or "4";
            jsonLog = choice is "2" or "4";
            outFile = null;
        }

        var mode = enforceMode ? EnforcementMode.Enforce : EnforcementMode.Detect;

        if (jsonLog && outFile == null)
        {
            var logDir = @"C:\CapScope\logs";
            Directory.CreateDirectory(logDir);
            var ts = DateTime.Now.ToString("yyyy-MM-dd_HHmmss");
            var modeStr = enforceMode ? "enforce" : "detect";
            outFile = Path.Combine(logDir, $"capscope_{modeStr}_{ts}.jsonl");
        }

        var logFormat = jsonLog ? LogFormat.Json : LogFormat.Text;
        Logger.Init(logFormat, LogLevel.Debug, outFile);
        Logger.System("SYS", $"CapScope starting. mode={mode} binaries=34 detections=186 signals=17");

        var modeColor = enforceMode ? YEL : GRN;
        var modeLabel = enforceMode ? "ENFORCE (suspend/kill active)" : "DETECT (log only)";
        w.WriteLine();
        w.WriteLine($"  Mode:  {modeColor}{modeLabel}{RST}");
        if (outFile != null)
            w.WriteLine($"  Log:   {GRN}{outFile}{RST}");
        else
            w.WriteLine($"  Log:   {DIM}console only{RST}");
        w.WriteLine();

        PathUtil.InitializeVolumeMap();
        _chain = new ChainTracker(); _chain.Initialize();
        _enforce = new EnforcementEngine(mode, msg => Logger.Info("ENFORCE", msg));
        _hub = new TelemetryHub(); _hub.StartSignatureWorker();
        _timing = new TimingLogger("timing_results.csv");
        w.WriteLine($"  {DIM}[+] Components initialized{RST}");

        // ── Wire callbacks ──
        _hub.OnProcessStart = proc =>
        {
            var node = _chain.HandleProcessStart(proc);
            if (node != null && node.IsTainted)
            {
                proc.Snap.IsTaintedByParent = true;
                _hub.Reevaluate(proc);
            }
        };

        _hub.OnVerdictEscalation = (proc, result) =>
        {
            _chain.HandleVerdictEscalation(proc, result);
            Logger.LogVerdict(proc, result);
            Interlocked.Increment(ref _verdictCount);
            PrintVerdict(proc, result);
        };

        _hub.OnProcessExit = pid =>
        {
            var proc = _hub.GetProcess(pid);
            if (proc != null && proc.PeakVerdict > Verdict.Benign)
                _timing.LogProcess(proc);
            _chain.HandleProcessExit(pid);
        };

        _chain.OnChainAlert = alert =>
        {
            var record = _enforce.HandleChainAlert(alert);
            Logger.ChainAlert(alert, record);
            Logger.Enforcement(record);
            Interlocked.Increment(ref _chainAlertCount);
            if (record.ContainedPids.Length > 0) Interlocked.Increment(ref _enforcedCount);
            PrintChainAlert(alert, record);
        };

        _chain.OnChainEscalation = (node, escalationId) => Logger.ChainEscalation(node, escalationId);

        _hub.OnAnyProcessStart = (pid, ppid, binary, cmdLine) =>
        {
            Interlocked.Increment(ref _allProcCount);
            bool isMonitored = PathUtil.MonitoredBinaries.Contains(binary);
            var parentProc = _hub.GetProcess(ppid);
            var parentName = parentProc?.BinaryName ?? "";

            if (isMonitored)
            {
                Logger.LogProcessArrival(pid, ppid, binary, cmdLine ?? "", parentName);
                lock (_consoleLock)
                {
                    var now = DateTime.Now.ToString("HH:mm:ss.fff");
                    var args2 = (cmdLine?.Length > 120) ? cmdLine[..120] + "..." : (cmdLine ?? "");
                    var parentStr = string.IsNullOrEmpty(parentName) ? $"({ppid})" : $"{parentName}({ppid})";
                    w.WriteLine($"  {GRN}{now} [PROC]{RST} {binary} PID={pid} parent={parentStr}");
                    w.WriteLine($"  {DIM}             args: {args2}{RST}");
                }
            }
            else if (parentProc != null && parentProc.CurrentVerdict >= Verdict.Suspicious)
            {
                Logger.LogChildProcess(pid, ppid, binary, parentName, parentProc.CurrentVerdict.ToString());
                lock (_consoleLock)
                {
                    var now = DateTime.Now.ToString("HH:mm:ss.fff");
                    w.WriteLine($"  {DIM}{now} [CHILD] {binary} PID={pid} spawned by {parentName}({ppid}) [v={parentProc.CurrentVerdict}]{RST}");
                }
            }
        };

        _hub.OnSignalObserved = (proc, signal) =>
        {
            Logger.LogSignal(proc, signal);
            lock (_consoleLock)
            {
                var now = DateTime.Now.ToString("HH:mm:ss.fff");
                w.WriteLine($"  {DIM}{now}   [SIG] {proc.BinaryName}({proc.Pid}): {signal}{RST}");
            }
        };

        _kernel = new KernelConsumer(_hub, msg => Logger.Info("KERNEL", msg)); _kernel.Start();
        _sysmon = new SysmonConsumer(_hub, msg => Logger.Info("SYSMON", msg)); _sysmon.Start();
        _dotnet = new DotNetRuntimeConsumer(_hub, msg => Logger.Info("DOTNET", msg)); _dotnet.Start();

        w.WriteLine($"  {DIM}[+] ETW sessions active (Kernel + Sysmon + .NET Runtime){RST}");
        w.WriteLine();
        w.WriteLine($"  {WHT}LIVE — Chain alerts and enforcement actions appear below{RST}");
        w.WriteLine($"  {DIM}Type 'help' for commands, 'quit' to exit{RST}");
        w.WriteLine();

        Logger.System("SYS", "All ETW sessions active. Monitoring started.");

        var heartbeat = new Timer(_ =>
        {
            _chain.RunMaintenance(); _hub.RunMaintenance();
            var lost = _kernel.EventsLost;
            if (lost > 0) Logger.System("ETW", $"Kernel events lost: {lost}");
            lock (_consoleLock)
            {
                w.WriteLine($"  {DIM}[{DateTime.Now:HH:mm:ss}] procs={_allProcCount} verdicts={_verdictCount} chains={_chainAlertCount} enforced={_enforcedCount} | {_hub.Stats()}{RST}");
            }
            Logger.LogHeartbeat(_allProcCount, _verdictCount, _chainAlertCount, _enforcedCount, _hub.Stats());
        }, null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));

        Console.CancelKeyPress += (_, e) => { e.Cancel = true; _running = false; };

        while (_running)
        {
            try
            {
                w.Write($"{DIM}> {RST}");
                var line = Console.ReadLine();
                if (line == null) break;
                if (line.Trim().Length > 0) HandleCommand(line.Trim());
            }
            catch (Exception ex) { Logger.System("SYS", $"Error: {ex.Message}"); }
        }

        w.WriteLine();
        w.WriteLine($"  {WHT}SHUTDOWN{RST}");
        heartbeat.Dispose(); _hub.StopSignatureWorker();
        foreach (var proc in _hub.GetAllMonitored())
            if (proc.PeakVerdict > Verdict.Benign)
                _timing.LogProcess(proc);
        _timing.Flush();
        _kernel.Stop(); _sysmon.Stop(); _dotnet.Stop();
        w.WriteLine($"  {DIM}Verdicts:  {_verdictCount}{RST}");
        w.WriteLine($"  {DIM}Chains:    {_chainAlertCount}{RST}");
        w.WriteLine($"  {DIM}Enforced:  {_enforcedCount}{RST}");
        w.WriteLine($"  {DIM}Processes: {_allProcCount}{RST}");
        w.WriteLine($"  {DIM}EtwLost:   {_kernel.EventsLost}{RST}");
        if (outFile != null)
            w.WriteLine($"  Log saved: {GRN}{outFile}{RST}");
        w.WriteLine();
        Logger.System("SYS", $"Final: verdicts={_verdictCount} chains={_chainAlertCount} enforced={_enforcedCount} procs={_allProcCount} EtwLost={_kernel.EventsLost}");
        Logger.Shutdown();
    }

    static void PrintVerdict(ProcessState proc, DetectionResult result)
    {
        lock (_consoleLock)
        {
            var w = Console.Error;
            var now = DateTime.Now.ToString("HH:mm:ss.fff");
            var color = SevColor(result.Verdict);
            var tag = SevTag(result.Verdict);
            var parent = proc.Snap.ParentBinary;
            var ppid = proc.Snap.ParentPid;
            var parentStr = string.IsNullOrEmpty(parent) ? $"({ppid})" : $"{parent}({ppid})";

            w.WriteLine($"  {color}{now} [{tag}]{RST} {proc.BinaryName} PID={proc.Pid} det={result.DetectionId} v={result.Verdict}");
            w.WriteLine($"  {DIM}             reason: {result.Reason}{RST}");
            w.WriteLine($"  {DIM}             parent: {parentStr} | peak: {proc.PeakVerdict} | detections: [{string.Join(", ", proc.Detections)}]{RST}");

            var s = proc.Snap;
            var signals = new List<string>();
            if (s.HasUrlInArgs) signals.Add("URL");
            if (s.HasExternalNetwork) signals.Add("ExtNet");
            if (s.HasExecutableOutput) signals.Add("ExecOut");
            if (s.HasStagingPathWrite) signals.Add("Staging");
            if (s.HasLargeFileWrite) signals.Add("LargeFile");
            if (s.HasChildProcess) signals.Add($"Child({s.ChildCount})");
            if (s.HasLolbinChild) signals.Add("LolChild");
            if (s.HasCrossProcessHandle) signals.Add("CrossProc");
            if (s.HasLsassAccess) signals.Add("LSASS!");
            if (s.HasAdsWrite) signals.Add("ADS");
            if (s.IsTaintedByParent) signals.Add("TAINTED");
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
            if (signals.Count > 0)
                w.WriteLine($"  {DIM}             signals: [{string.Join(", ", signals)}]{RST}");
        }
    }

    static void PrintChainAlert(ChainAlert alert, EnforcementRecord record)
    {
        lock (_consoleLock)
        {
            var w = Console.Error;
            var now = DateTime.Now.ToString("HH:mm:ss");
            var verdict = alert.ChainVerdict;
            var color = SevColor(verdict);
            var tag = SevTag(verdict);

            w.WriteLine();
            w.WriteLine($"  {color}══════════════════════════════════════════{RST}");
            w.WriteLine($"  {color}>> ALERT [{tag}] {now} | {alert.TriggerDetectionId}: {alert.TriggerReason}{RST}");

            foreach (var n in alert.ChainPath)
            {
                var alive = n.IsAlive ? "alive" : "exited";
                var nColor = SevColor(n.Verdict);
                var nTag = SevTag(n.Verdict);
                var taint = n.Evidence.Any(e => e.Contains("TAINT")) ? $" {RED}TAINTED{RST}" : "";
                var marker = n.Pid == alert.TriggerPid ? " << trigger" : "";
                var r3 = n.Evidence.Any(e => e.Contains("CHAIN-CONVERGE")) ? " << R3" : "";

                w.WriteLine($"  {color}  {nColor}[{nTag}]{RST} {n.Binary}({n.Pid}) [{alive}]{taint}{DIM}{marker}{r3}{RST}");
                foreach (var ev in n.Evidence.TakeLast(2))
                    w.WriteLine($"  {DIM}         {ev}{RST}");
            }

            if (record.Detail.Contains("DETECT"))
            {
                var verb = record.Action.HasFlag(EnforcementAction.Kill) ? "kill" : "suspend";
                w.WriteLine($"  {color}  ACTION: DETECT — would {verb} {record.ContainedPids.Length} PID(s){RST}");
            }
            else if (record.ContainedPids.Length > 0)
            {
                var verb = record.Action.HasFlag(EnforcementAction.Kill) ? "KILL" : "SUSPEND";
                var ok = record.Success ? "SUCCESS" : "PARTIAL";
                w.Write($"  {color}  ACTION: {verb} {record.ContainedPids.Length} — {ok} |{RST}");
                foreach (var pid in record.ContainedPids)
                {
                    var alive = ProcessControl.IsAlive(pid);
                    if (alive)
                        w.Write($" {GRN}{pid}:frozen{RST}");
                    else
                        w.Write($" {DIM}{pid}:exited{RST}");
                }
                w.WriteLine();
            }
            else
            {
                w.WriteLine($"  {DIM}  ACTION: targets already exited{RST}");
            }

            w.WriteLine($"  {color}══════════════════════════════════════════{RST}");
            w.WriteLine();
        }
    }

    static void HandleCommand(string input)
    {
        var parts = input.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        var cmd = parts[0].ToLowerInvariant();
        var w = Console.Error;

        switch (cmd)
        {
            case "help":
                w.WriteLine();
                w.WriteLine($"  {WHT}Commands:{RST}");
                w.WriteLine($"  {DIM}status              Live event counters{RST}");
                w.WriteLine($"  {DIM}chains              Active attack chain trees{RST}");
                w.WriteLine($"  {DIM}suspended           Suspended processes{RST}");
                w.WriteLine($"  {DIM}resume <pid> <why>  Resume a suspended PID{RST}");
                w.WriteLine($"  {DIM}process <pid>       Inspect process + evidence{RST}");
                w.WriteLine($"  {DIM}audit               Enforcement log (last 20){RST}");
                w.WriteLine($"  {DIM}quit                Graceful shutdown{RST}");
                w.WriteLine();
                break;

            case "status":
                w.WriteLine();
                w.WriteLine($"  {WHT}Verdicts: {_verdictCount}  |  Chains: {_chainAlertCount}  |  Enforced: {_enforcedCount}  |  Procs: {_allProcCount}{RST}");
                w.WriteLine($"  {DIM}Hub:     {_hub.Stats()}{RST}");
                w.WriteLine($"  {DIM}Chain:   {_chain.Stats()}{RST}");
                w.WriteLine($"  {DIM}Enforce: {_enforce.Stats()}{RST}");
                w.WriteLine($"  {DIM}EtwLost: {_kernel.EventsLost}{RST}");
                w.WriteLine();
                break;

            case "chains":
                var roots = _chain.GetAllRoots().OrderByDescending(r => r.ChainMaxVerdict).ToList();
                if (!roots.Any()) { w.WriteLine($"  {DIM}No active chains.{RST}"); break; }
                w.WriteLine();
                foreach (var r in roots)
                {
                    var c = SevColor(r.Verdict);
                    w.WriteLine($"  {c}[{SevTag(r.Verdict)}]{RST} {r.BinaryName} PID={r.Pid} [{(r.IsAlive?"alive":"exited")}] max={r.ChainMaxVerdict} nodes={r.TotalNodes}");
                    foreach (var ch in r.AllDescendants())
                    {
                        var cc = SevColor(ch.Verdict);
                        w.WriteLine($"    {cc}[{SevTag(ch.Verdict)}]{RST} +-- {ch.BinaryName} PID={ch.Pid} [{(ch.IsAlive?"alive":"exited")}]{(ch.IsTainted?$" {RED}TAINTED{RST}":"")}");
                    }
                }
                w.WriteLine();
                break;

            case "suspended":
                var susp = _enforce.SuspendedProcesses.ToList();
                if (!susp.Any()) { w.WriteLine($"  {DIM}No suspended processes.{RST}"); break; }
                w.WriteLine();
                foreach (var (pid, _) in susp)
                {
                    var p = _hub.GetProcess(pid);
                    w.Write($"  PID={pid} ({p?.BinaryName ?? "?"}) v={p?.CurrentVerdict}");
                    try
                    {
                        var proc = System.Diagnostics.Process.GetProcessById((int)pid);
                        w.WriteLine($"  {GRN}Responding={proc.Responding}{RST}");
                    }
                    catch { w.WriteLine($"  {DIM}(process gone){RST}"); }
                }
                w.WriteLine();
                break;

            case "resume":
                if (parts.Length < 3 || !uint.TryParse(parts[1], out uint rPid))
                { w.WriteLine($"  {DIM}Usage: resume <pid> <reason>{RST}"); break; }
                var resumed = _enforce.Resume(rPid, parts[2]);
                w.WriteLine(resumed ? $"  {GRN}Resumed PID {rPid}{RST}" : $"  {RED}Failed to resume PID {rPid}{RST}");
                break;

            case "process":
                if (parts.Length < 2 || !uint.TryParse(parts[1], out uint pPid))
                { w.WriteLine($"  {DIM}Usage: process <pid>{RST}"); break; }
                var ps = _hub.GetProcess(pPid);
                if (ps == null) { w.WriteLine($"  {DIM}PID {pPid} not found.{RST}"); break; }
                var vc = SevColor(ps.CurrentVerdict);
                w.WriteLine();
                w.WriteLine($"  {WHT}{ps.BinaryName} (PID {pPid}){RST}");
                w.WriteLine($"  Verdict:    {vc}{ps.CurrentVerdict}{RST}");
                w.WriteLine($"  Peak:       {ps.PeakVerdict}");
                w.WriteLine($"  Signature:  {ps.Snap.Signature}");
                w.WriteLine($"  Image:      {ps.Snap.ImagePath}");
                w.WriteLine($"  Parent:     {ps.Snap.ParentBinary} (PID {ps.Snap.ParentPid})");
                w.WriteLine($"  Detections:  {string.Join(", ", ps.Detections)}");
                var cn = _chain.GetNode(pPid);
                if (cn != null)
                {
                    w.WriteLine($"  Chain:      depth={cn.LolbinDepth} tainted={cn.IsTainted}");
                    foreach (var ev in cn.Evidence) w.WriteLine($"  {DIM}  - {ev}{RST}");
                }
                w.WriteLine();
                break;

            case "audit":
                var log = _enforce.AuditLog;
                if (!log.Any()) { w.WriteLine($"  {DIM}No enforcement actions.{RST}"); break; }
                w.WriteLine();
                foreach (var r in log.TakeLast(20))
                {
                    var ac = r.Success ? GRN : RED;
                    w.WriteLine($"  {DIM}[{r.Timestamp:HH:mm:ss.fff}]{RST} {ac}{r.Action}{RST} PID={r.TargetPid} ({r.TargetBinary}) v={r.Verdict} det={r.DetectionId} {(r.Success?$"{GRN}OK{RST}":$"{RED}FAIL{RST}")}");
                }
                w.WriteLine();
                break;

            case "quit": case "exit": case "q": _running = false; break;
            default: w.WriteLine($"  {DIM}Unknown: {cmd}. Type 'help'.{RST}"); break;
        }
    }

    static void EnableAnsi()
    {
        try
        {
            var handle = GetStdHandle(-12);
            GetConsoleMode(handle, out uint mode);
            SetConsoleMode(handle, mode | 0x0004);
        }
        catch { }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    static extern IntPtr GetStdHandle(int nStdHandle);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    static bool IsAdmin()
    {
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    static string? ArgVal(string[] args, string key)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(key, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }
}
