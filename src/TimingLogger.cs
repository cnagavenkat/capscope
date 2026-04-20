namespace CapScope.Core;

using System.Collections.Concurrent;

public sealed class TimingLogger
{
    private readonly string _outputPath;
    private readonly ConcurrentBag<string> _rows = new();

    public TimingLogger(string outputPath)
    {
        _outputPath = outputPath;
    }

    public void LogProcess(ProcessState proc)
    {
        var start = proc.StartTime;
        var susMs = proc.FirstSuspiciousTime.HasValue
            ? (proc.FirstSuspiciousTime.Value - start).TotalMilliseconds.ToString("F1") : "";
        var oobMs = proc.FirstOobTime.HasValue
            ? (proc.FirstOobTime.Value - start).TotalMilliseconds.ToString("F1") : "";
        var cacMs = proc.FirstCacTime.HasValue
            ? (proc.FirstCacTime.Value - start).TotalMilliseconds.ToString("F1") : "";
        var rules = string.Join("; ", proc.Detections).Replace("\"", "'");

        _rows.Add($"{proc.Pid},{proc.BinaryName},{proc.PeakVerdict}," +
                  $"{proc.LastDetectionId},{start:O},{susMs},{oobMs},{cacMs},\"{rules}\"");
    }

    public void Flush()
    {
        using var writer = new StreamWriter(_outputPath);
        writer.WriteLine("pid,binary,verdict,rule_id,start_time,first_sus_ms,first_oob_ms,first_cac_ms,rules_fired");
        foreach (var row in _rows)
            writer.WriteLine(row);
        Console.WriteLine($"[TIMING] Wrote {_rows.Count} entries to {_outputPath}");
    }
}
