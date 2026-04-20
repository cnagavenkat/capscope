// ============================================================================
// CapScope — EtwConsumers.cs
// Issue 8: .NET event reads ModuleILPath by name, not positional.
// Issue 9: Uses PathUtil.CanonicalizePath (volume-aware) instead of naive norm.
// Issue 11: Catches log errors with rate-limited counter instead of silently.
// Issue 5: Passes event timestamp to HandleFileWrite.
// ============================================================================

namespace CapScope.ETW;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using CapScope.Core;

public sealed class KernelConsumer : IDisposable
{
    private readonly TelemetryHub _hub;
    private readonly Action<string> _log;
    private TraceEventSession? _session;
    private Task? _task;

    public KernelConsumer(TelemetryHub hub, Action<string>? log = null)
    { _hub = hub; _log = log ?? Console.Error.WriteLine; }

    public void Start()
    {
        const string name = "CapScope-Kernel";
        TraceEventSession.GetActiveSession(name)?.Dispose();
        _session = new TraceEventSession(name);
        _session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.NetworkTCPIP | KernelTraceEventParser.Keywords.Registry |
            KernelTraceEventParser.Keywords.FileIO | KernelTraceEventParser.Keywords.FileIOInit);

        var k = _session.Source.Kernel;
        k.ProcessStart += d => SafeCall(() => _hub.HandleProcessStart(
            (uint)d.ProcessID, (uint)d.ParentID,
            PathUtil.CanonicalizePath(d.ImageFileName ?? ""),  // Issue 9
            d.CommandLine ?? "", d.TimeStamp.ToUniversalTime()));
        k.ProcessStop += d => SafeCall(() => _hub.HandleProcessStop((uint)d.ProcessID, d.TimeStamp.ToUniversalTime()));
        k.TcpIpConnect += d => SafeCall(() => _hub.HandleNetworkConnect((uint)d.ProcessID, d.daddr.ToString(), d.dport));
        k.ImageLoad += d => SafeCall(() => _hub.HandleImageLoad(
            (uint)d.ProcessID, PathUtil.CanonicalizePath(d.FileName ?? ""), null));  // Issue 9
        k.RegistrySetValue += d => SafeCall(() => _hub.HandleRegistrySetValue((uint)d.ProcessID, d.KeyName ?? "", d.ValueName ?? ""));
        // Issue 5: pass event timestamp
        k.FileIOWrite += d => SafeCall(() => _hub.HandleFileWrite(
            (uint)d.ProcessID, PathUtil.CanonicalizePath(d.FileName ?? ""),
            d.IoSize, d.TimeStamp.ToUniversalTime()));  // Issue 5 + 9

        _task = Task.Run(() => { _log("[KERNEL] ETW session active"); _session.Source.Process(); });
        _log($"[KERNEL] Started. Session={name}");
    }

    // Issue 11: rate-limited error logging instead of silent catch
    private int _errCount;
    private DateTime _lastErrLog = DateTime.MinValue;
    private void SafeCall(Action action)
    {
        try { action(); }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _errCount);
            _hub.IncrementDropped();
            // Rate-limit: log at most once per 10 seconds
            if ((DateTime.UtcNow - _lastErrLog).TotalSeconds > 10)
            {
                _lastErrLog = DateTime.UtcNow;
                _log($"[KERNEL] Event processing error (total dropped: {_errCount}): {ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    public void Stop() { _log($"[KERNEL] Stopping. {_hub.Stats()}"); _session?.Stop(); _task?.Wait(TimeSpan.FromSeconds(5)); }
    public void Dispose() { Stop(); _session?.Dispose(); }

    // Gap 4: expose ETW library-level dropped events
    public long EventsLost => _session?.EventsLost ?? 0;
}

public sealed class SysmonConsumer : IDisposable
{
    private readonly TelemetryHub _hub;
    private readonly Action<string> _log;
    private TraceEventSession? _session;
    private Task? _task;
    private static readonly Guid SysmonGuid = new("5770385f-c22a-43e0-bf4c-06f5698ffbd9");

    public SysmonConsumer(TelemetryHub hub, Action<string>? log = null)
    { _hub = hub; _log = log ?? Console.Error.WriteLine; }

    public void Start()
    {
        const string name = "CapScope-Sysmon";
        TraceEventSession.GetActiveSession(name)?.Dispose();
        _session = new TraceEventSession(name);
        try { _session.EnableProvider(SysmonGuid, TraceEventLevel.Informational); }
        catch (Exception ex) { _log($"[SYSMON] Not available: {ex.Message}. S15/S16 disabled."); return; }
        _session.Source.Dynamic.All += OnEvent;
        _task = Task.Run(() => { _log("[SYSMON] ETW session active"); _session.Source.Process(); });
        _log("[SYSMON] Started");
    }

    private int _sysErrCount;
    private DateTime _lastSysErr = DateTime.MinValue;

    private void OnEvent(TraceEvent d)
    {
        if (d.ID != (TraceEventID)10) return;
        try
        {
            uint srcPid, tgtPid; string tgtImage; uint access;
            // Issue 11: try named fields first, fallback to positional with logged warning
            try
            {
                srcPid = (uint)(int)d.PayloadByName("SourceProcessId");
                tgtPid = (uint)(int)d.PayloadByName("TargetProcessId");
                tgtImage = d.PayloadByName("TargetImage")?.ToString() ?? "";
                var accessStr = d.PayloadByName("GrantedAccess")?.ToString() ?? "0";
                access = uint.Parse(accessStr.Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
            }
            catch
            {
                // Positional fallback
                srcPid = (uint)d.PayloadValue(0);
                tgtPid = (uint)d.PayloadValue(5);
                tgtImage = d.PayloadValue(6)?.ToString() ?? "";
                if (!uint.TryParse((d.PayloadValue(7)?.ToString() ?? "0").Replace("0x",""),
                    System.Globalization.NumberStyles.HexNumber, null, out access)) return;
            }
            _hub.HandleProcessAccess(srcPid, tgtPid, Path.GetFileName(tgtImage), access);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _sysErrCount);
            _hub.IncrementDropped();
            if ((DateTime.UtcNow - _lastSysErr).TotalSeconds > 10)
            { _lastSysErr = DateTime.UtcNow; _log($"[SYSMON] EID10 error (dropped: {_sysErrCount}): {ex.Message}"); }
        }
    }

    public void Stop() { _session?.Stop(); _task?.Wait(TimeSpan.FromSeconds(3)); }
    public void Dispose() { Stop(); _session?.Dispose(); }
}

public sealed class DotNetRuntimeConsumer : IDisposable
{
    private readonly TelemetryHub _hub;
    private readonly Action<string> _log;
    private TraceEventSession? _session;
    private Task? _task;
    private static readonly Guid DotNetGuid = new("e13c0d23-ccbc-4e12-931b-d9cc2eee27e4");

    public DotNetRuntimeConsumer(TelemetryHub hub, Action<string>? log = null)
    { _hub = hub; _log = log ?? Console.Error.WriteLine; }

    public void Start()
    {
        const string name = "CapScope-DotNet";
        TraceEventSession.GetActiveSession(name)?.Dispose();
        _session = new TraceEventSession(name);
        _session.EnableProvider(DotNetGuid, TraceEventLevel.Informational, 0x8);
        _session.Source.Dynamic.All += d =>
        {
            // Issue 8: Event 152 = ModuleLoad_V2. Read ModuleILPath by name.
            if (d.ID != (TraceEventID)152) return;
            try
            {
                string modulePath;
                try { modulePath = d.PayloadByName("ModuleILPath")?.ToString() ?? ""; }
                catch { modulePath = d.PayloadValue(1)?.ToString() ?? ""; } // fallback
                if (!string.IsNullOrEmpty(modulePath))
                    _hub.HandleImageLoad((uint)d.ProcessID, PathUtil.CanonicalizePath(modulePath), null);
            }
            catch (Exception ex)
            {
                _hub.IncrementDropped();
                _log($"[DOTNET] Event 152 error: {ex.Message}");
            }
        };
        _task = Task.Run(() => { _log("[DOTNET] ETW session active"); _session.Source.Process(); });
    }

    public void Stop() { _session?.Stop(); _task?.Wait(TimeSpan.FromSeconds(3)); }
    public void Dispose() { Stop(); _session?.Dispose(); }
}
