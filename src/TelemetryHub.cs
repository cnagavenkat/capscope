// ============================================================================
// CapScope — TelemetryHub.cs
// Central coordinator. ETW events → ObservableSnap → BSM → ChainTracker.
// Supports three-state signatures, reevaluation, bootstrap onboarding, and
// file-exec correlation using event timestamps.
// ============================================================================

namespace CapScope.Core;

using System.Collections.Concurrent;

public sealed class TelemetryHub
{
    private readonly ConcurrentDictionary<uint, ProcessState> _monitored = new();
    private readonly ConcurrentQueue<uint> _evictionQueue = new();
    private const int MaxProcesses = 10_000;

    private readonly ConcurrentDictionary<uint, ParentInfo> _parents = new();
    private readonly ConcurrentQueue<uint> _parentEviction = new();
    private const int MaxParents = 10_000;

    private readonly ConcurrentDictionary<string, FileWriteRecord> _recentWrites = new();
    private readonly ConcurrentDictionary<uint, ConcurrentDictionary<string, long>> _fileSizes = new();
    private readonly ConcurrentDictionary<uint, DateTime> _mscfileHijacks = new();

    public Action<ProcessState>? OnProcessStart;
    public Action<ProcessState, DetectionResult>? OnVerdictEscalation;
    public Action<uint>? OnProcessExit;
    public Action<uint, uint, string, string>? OnAnyProcessStart;      // pid, ppid, binary, cmdline
    public Action<ProcessState, string>? OnSignalObserved;             // proc, signal description

    private long _evtProcess, _evtFile, _evtNetwork, _evtRegistry, _evtImage, _evtEval, _evtDropped;

    // ── Background signature verification via WinVerifyTrust ──
    private readonly BlockingCollection<(uint Pid, string ImagePath)> _sigQueue = new(1000);
    private Task? _sigWorker;
    private int _sigErrors;
    private DateTime _lastSigErrLog = DateTime.MinValue;
    private int _sigQueueDrops;
    private DateTime _lastSigQueueLog = DateTime.MinValue;

    public void StartSignatureWorker()
    {
        _sigWorker = Task.Run(() =>
        {
            foreach (var (pid, path) in _sigQueue.GetConsumingEnumerable())
            {
                try
                {
                    var state = VerifySignature(path);
                    HandleSignatureResult(pid, state);
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref _sigErrors);
                    if ((DateTime.UtcNow - _lastSigErrLog).TotalSeconds > 10)
                    {
                        _lastSigErrLog = DateTime.UtcNow;
                        Console.Error.WriteLine($"[SIG] Error (total={_sigErrors}): {ex.GetType().Name}: {ex.Message}");
                    }
                }
            }
        });
    }

    public void StopSignatureWorker()
    {
        _sigQueue.CompleteAdding();
        _sigWorker?.Wait(TimeSpan.FromSeconds(3));
        if (_sigErrors > 0) Console.Error.WriteLine($"[SIG] Worker stopped. Total errors: {_sigErrors}");
    }

    // Authenticode verification via WinVerifyTrust.
    // Cache-only retrieval, no online revocation checks.
    // "Valid" = signed with certificate chaining to trusted root in local store.
    [System.Runtime.InteropServices.DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false,
        CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential,
        CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject;
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice;
        public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData;
        public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    private static SignatureState VerifySignature(string imagePath)
    {
        if (string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath))
            return SignatureState.Unknown;
        try
        {
            var fi = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)System.Runtime.InteropServices.Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = imagePath, hFile = IntPtr.Zero, pgKnownSubject = IntPtr.Zero,
            };
            var fp = System.Runtime.InteropServices.Marshal.AllocHGlobal(
                System.Runtime.InteropServices.Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                System.Runtime.InteropServices.Marshal.StructureToPtr(fi, fp, false);
                var wd = new WINTRUST_DATA
                {
                    cbStruct = (uint)System.Runtime.InteropServices.Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = 2, fdwRevocationChecks = 0, dwUnionChoice = 1, pFile = fp,
                    dwStateAction = 0, dwProvFlags = 0x00000010,
                };
                var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                return WinVerifyTrust(new IntPtr(-1), ref action, ref wd) == 0
                    ? SignatureState.Valid : SignatureState.Invalid;
            }
            finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(fp); }
        }
        catch { return SignatureState.Unknown; }
    }

    public void HandleProcessStart(uint pid, uint parentPid, string imagePath,
        string cmdLine, DateTime time, string? signer = null)
    {
        Interlocked.Increment(ref _evtProcess);

        string binaryName = Path.GetFileName(imagePath);
        CacheParent(pid, binaryName);

        // Notify about every process start (for visibility)
        OnAnyProcessStart?.Invoke(pid, parentPid, binaryName, cmdLine ?? "");

        // PID reuse guard: if this PID was previously monitored but now belongs
        // to a different process, remove the stale entry
        if (_monitored.TryGetValue(pid, out var stale) && !stale.IsAlive)
            _monitored.TryRemove(pid, out _);

        // Canonicalize once — ETW returns NT device paths like \Device\HarddiskVolume3\...
        string canonPath = PathUtil.CanonicalizePath(imagePath);
        CheckFileExecCorrelation(canonPath, time, pid);

        if (!PathUtil.IsMonitoredBinary(binaryName)) return;

        var parentName = _parents.TryGetValue(parentPid, out var pi) ? pi.Name : "";
        var signature = signer == null
            ? SignatureState.Unknown
            : signer.Equals("unsigned", StringComparison.OrdinalIgnoreCase)
                ? SignatureState.Invalid
                : SignatureState.Valid;

        var snap = new ObservableSnap
        {
            BinaryName = binaryName,
            ImagePath = canonPath,
            Arguments = StripBinaryFromArgs(cmdLine, imagePath),
            Pid = pid,
            ParentPid = parentPid,
            ParentBinary = parentName,
            StartTime = time,
            PathValid = PathUtil.IsValidLolbinPath(canonPath),
            Signature = signature,
        };

        CommandLineParser.Parse(snap);

        if (binaryName.Equals("eventvwr.exe", StringComparison.OrdinalIgnoreCase))
        {
            if (_mscfileHijacks.Values.Any(t => (time - t).TotalSeconds < 10))
                snap.CmdHasRegistryHijack = true;
        }

        var proc = new ProcessState
        {
            Pid = pid,
            BinaryName = binaryName,
            Snap = snap,
            StartTime = time,
            PreCheckAnomaly = !snap.PathValid || snap.Signature == SignatureState.Invalid,
        };

        AddMonitored(pid, proc);
        OnProcessStart?.Invoke(proc);

        // Queue async signature verification
        if (proc.Snap.Signature == SignatureState.Unknown && !string.IsNullOrEmpty(canonPath))
        {
            if (!_sigQueue.TryAdd((pid, canonPath)))
            {
                Interlocked.Increment(ref _sigQueueDrops);
                if ((DateTime.UtcNow - _lastSigQueueLog).TotalSeconds > 10)
                {
                    _lastSigQueueLog = DateTime.UtcNow;
                    Console.Error.WriteLine($"[SIG] Queue full — {_sigQueueDrops} total skipped");
                }
            }
        }

        if (_monitored.TryGetValue(parentPid, out var parentProc))
        {
            var ps = parentProc.Snap;
            ps.HasChildProcess = true;
            Interlocked.Increment(ref ps.ChildCount);
            ps.ChildBinaries.Add(binaryName);
            if (PathUtil.MonitoredBinaries.Contains(binaryName))
            {
                ps.HasLolbinChild = true;
                OnSignalObserved?.Invoke(parentProc, $"LolChild: spawned {binaryName}(PID {pid})");
            }
            EvaluateAndNotify(parentProc);
        }

        EvaluateAndNotify(proc);
    }

    public void HandleProcessStop(uint pid, DateTime time)
    {
        if (_monitored.TryGetValue(pid, out var proc))
        {
            proc.ExitTime = time;
            _fileSizes.TryRemove(pid, out _);
            OnProcessExit?.Invoke(pid);
        }
    }

    public void HandleFileWrite(uint pid, string filePath, long size)
        => HandleFileWrite(pid, filePath, size, DateTime.UtcNow);

    public void HandleFileWrite(uint pid, string filePath, long size, DateTime time)
    {
        Interlocked.Increment(ref _evtFile);
        if (!_monitored.TryGetValue(pid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard
        if (string.IsNullOrEmpty(filePath)) return;

        var snap = proc.Snap;
        string normalPath = PathUtil.NormalizePath(filePath);

        snap.HasFileWrite = true;
        Interlocked.Increment(ref snap.FilesWrittenCount);

        if (PathUtil.IsExecutableExtension(normalPath))
        {
            snap.HasExecutableOutput = true;
            RecordFileWrite(normalPath, pid, time);
            OnSignalObserved?.Invoke(proc, $"ExecOutput: {Path.GetFileName(normalPath)} ({size/1024}KB)");
        }
        if (PathUtil.IsScriptExtension(normalPath))
            snap.HasScriptOutput = true;
        if (PathUtil.IsStagingPath(normalPath))
        {
            snap.HasStagingPathWrite = true;
            OnSignalObserved?.Invoke(proc, $"StagingWrite: {Path.GetFileName(normalPath)}");
        }
        if (PathUtil.IsAdsPath(normalPath))
        {
            snap.HasAdsWrite = true;
            OnSignalObserved?.Invoke(proc, $"ADS: {Path.GetFileName(normalPath)}");
        }

        if (size > 0)
        {
            var pidFiles = _fileSizes.GetOrAdd(pid, _ => new ConcurrentDictionary<string, long>());
            var key = normalPath.ToLowerInvariant();
            var cumulative = pidFiles.AddOrUpdate(key, size, (_, prev) => prev + size);
            if (cumulative > 100_000)
                snap.HasLargeFileWrite = true;
        }

        if (proc.BinaryName.Equals("certutil.exe", StringComparison.OrdinalIgnoreCase))
        {
            var ext = Path.GetExtension(normalPath);
            if (!string.IsNullOrEmpty(ext) && !PathUtil.IsCertificateExtension(normalPath))
                snap.HasNonCertExtension = true;
        }

        EvaluateAndNotify(proc);
    }

    public void HandleNetworkConnect(uint pid, string destIp, int destPort)
    {
        Interlocked.Increment(ref _evtNetwork);
        if (!_monitored.TryGetValue(pid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard

        if (!PathUtil.IsLocalAddress(destIp))
        {
            proc.Snap.HasExternalNetwork = true;
            OnSignalObserved?.Invoke(proc, $"ExtNet: {destIp}:{destPort}");
            if (PathUtil.IsNonStandardPort(destPort))
                proc.Snap.HasNonStandardPort = true;
        }

        EvaluateAndNotify(proc);
    }

    public void HandleRegistrySetValue(uint pid, string keyPath, string valueName)
    {
        Interlocked.Increment(ref _evtRegistry);

        string fullKey = $@"{keyPath}\{valueName}".ToLowerInvariant();

        if (fullKey.Contains(@"mscfile\shell\open\command"))
        {
            _mscfileHijacks[pid] = DateTime.UtcNow;
            if (_monitored.TryGetValue(pid, out var writer))
            {
                writer.Snap.CmdHasRegistryHijack = true;
                EvaluateAndNotify(writer);
            }
        }

        if (!_monitored.TryGetValue(pid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard
        var snap = proc.Snap;
        snap.HasRegistryWrite = true;

        if (PathUtil.IsPersistenceKey(fullKey))
            snap.HasPersistenceKeyWrite = true;
        if (PathUtil.IsDefensePolicyKey(fullKey))
            snap.HasDefensePolicyWrite = true;

        foreach (var svc in PathUtil.SecurityServices)
            if (fullKey.Contains(svc.ToLowerInvariant())) { snap.HasSecurityServiceConfig = true; break; }

        EvaluateAndNotify(proc);
    }

    public void HandleImageLoad(uint pid, string imagePath, string? signer)
    {
        Interlocked.Increment(ref _evtImage);
        if (!_monitored.TryGetValue(pid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard

        string lower = imagePath.ToLowerInvariant();

        if ((lower.Contains("clr.dll") || lower.Contains("clrjit.dll") ||
             lower.Contains("mscorlib.dll") || lower.Contains("coreclr.dll")) &&
            !IsExpectedDotNet(proc.BinaryName))
            proc.Snap.HasClrLoading = true;

        if (PathUtil.IsStagingPath(imagePath))
            proc.Snap.HasStagingDllLoad = true;

        if (signer != null)
        {
            proc.Snap.Signature = signer.Equals("unsigned", StringComparison.OrdinalIgnoreCase)
                ? SignatureState.Invalid
                : SignatureState.Valid;
        }

        EvaluateAndNotify(proc);
    }

    public void HandleProcessAccess(uint sourcePid, uint targetPid, string targetName, uint accessMask)
    {
        if (!_monitored.TryGetValue(sourcePid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard

        const uint PROCESS_VM_WRITE = 0x0020;
        const uint PROCESS_CREATE_THREAD = 0x0002;
        if ((accessMask & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD)) != 0)
        {
            proc.Snap.HasCrossProcessHandle = true;
            OnSignalObserved?.Invoke(proc, $"CrossProc: -> {targetName}(PID {targetPid}) mask=0x{accessMask:X}");
        }
        if (targetName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase))
        {
            proc.Snap.HasLsassAccess = true;
            OnSignalObserved?.Invoke(proc, $"LSASS: access to lsass.exe!");
        }

        EvaluateAndNotify(proc);
    }

    public void HandleSignatureResult(uint pid, SignatureState result)
    {
        if (!_monitored.TryGetValue(pid, out var proc)) return;
        if (!proc.IsAlive) return;  // PID reuse guard
        proc.Snap.Signature = result;
        if (result == SignatureState.Invalid)
        {
            proc.PreCheckAnomaly = true;
            if (proc.TryEscalate(Verdict.Suspicious, "CHAIN-SIG", "Signature verified as invalid"))
                OnVerdictEscalation?.Invoke(proc, new DetectionResult(Verdict.Suspicious, "CHAIN-SIG", "Signature verified as invalid"));
            return;
        }

        EvaluateAndNotify(proc);
    }

    public void Reevaluate(ProcessState proc) => EvaluateAndNotify(proc);

    public void OnboardBootstrapped()
    {
        foreach (var proc in _monitored.Values.OrderBy(p => p.StartTime).ThenBy(p => p.Pid))
        {
            OnProcessStart?.Invoke(proc);
            EvaluateAndNotify(proc);
        }
    }

    private void EvaluateAndNotify(ProcessState proc)
    {
        for (int i = 0; i < 4; i++)
        {
            Interlocked.Increment(ref _evtEval);
            var result = BsmEngine.Evaluate(proc);
            if (result == null) break;
            OnVerdictEscalation?.Invoke(proc, result.Value);
        }
    }

    private void RecordFileWrite(string filePath, uint writerPid, DateTime time)
    {
        _recentWrites[filePath.ToLowerInvariant()] = new FileWriteRecord(writerPid, time);
    }

    private void CheckFileExecCorrelation(string imagePath, DateTime time, uint pid)
    {
        var key = PathUtil.NormalizePath(imagePath).ToLowerInvariant();
        if (_recentWrites.TryRemove(key, out var record) && _monitored.TryGetValue(record.WriterPid, out var writer))
        {
            writer.Snap.HasChildProcess = true;
            EvaluateAndNotify(writer);
        }
    }

    public void RunMaintenance()
    {
        var cutoff = DateTime.UtcNow.AddSeconds(-60);
        foreach (var kv in _recentWrites)
            if (kv.Value.Time < cutoff) _recentWrites.TryRemove(kv.Key, out _);
    }

    private void AddMonitored(uint pid, ProcessState proc)
    {
        _monitored[pid] = proc;
        _evictionQueue.Enqueue(pid);
        while (_monitored.Count > MaxProcesses && _evictionQueue.TryDequeue(out var old))
            if (_monitored.TryGetValue(old, out var oldProc) && !oldProc.IsAlive)
                _monitored.TryRemove(old, out _);
    }

    private void CacheParent(uint pid, string name)
    {
        _parents[pid] = new ParentInfo(name);
        _parentEviction.Enqueue(pid);
        while (_parents.Count > MaxParents && _parentEviction.TryDequeue(out var old))
            _parents.TryRemove(old, out _);
    }

    private static bool IsExpectedDotNet(string binaryName) => binaryName.ToLowerInvariant() switch
    {
        "powershell.exe" or "pwsh.exe" or "csc.exe" or "vbc.exe" or
        "msbuild.exe" or "installutil.exe" or "regasm.exe" or "regsvcs.exe" => true,
        _ => false,
    };

    private static string StripBinaryFromArgs(string cmdLine, string imagePath)
    {
        if (string.IsNullOrWhiteSpace(cmdLine)) return "";
        var trimmed = cmdLine.Trim();
        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 0 && endQuote + 1 < trimmed.Length) return trimmed[(endQuote + 1)..].Trim();
        }
        var binaryName = Path.GetFileName(imagePath);
        var idx = trimmed.IndexOf(binaryName, StringComparison.OrdinalIgnoreCase);
        if (idx >= 0)
        {
            var after = idx + binaryName.Length;
            if (after < trimmed.Length) return trimmed[after..].Trim();
        }
        var spaceIdx = trimmed.IndexOf(' ');
        return spaceIdx > 0 ? trimmed[(spaceIdx + 1)..].Trim() : "";
    }

    public ProcessState? GetProcess(uint pid) => _monitored.TryGetValue(pid, out var p) ? p : null;
    public IEnumerable<ProcessState> GetAllMonitored() => _monitored.Values;
    public void RemoveProcess(uint pid) => _monitored.TryRemove(pid, out _);
    public void IncrementDropped() => Interlocked.Increment(ref _evtDropped);

    public string Stats() =>
        $"proc={Interlocked.Read(ref _evtProcess)} file={Interlocked.Read(ref _evtFile)} " +
        $"net={Interlocked.Read(ref _evtNetwork)} reg={Interlocked.Read(ref _evtRegistry)} " +
        $"img={Interlocked.Read(ref _evtImage)} eval={Interlocked.Read(ref _evtEval)} dropped={Interlocked.Read(ref _evtDropped)} active={_monitored.Count}";
}

public record ParentInfo(string Name);
public record FileWriteRecord(uint WriterPid, DateTime Time);
