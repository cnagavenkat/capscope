// ============================================================================
// CapScope — PathUtil.cs
// Issue 9 fix: Volume-to-drive mapping via QueryDosDevice for NT paths.
// Issue 10 fix: Canonical path normalization used everywhere.
// ============================================================================

namespace CapScope.Core;

using System.Runtime.InteropServices;
using System.Collections.Concurrent;

public static class PathUtil
{
    // ── 34 monitored LOLBins ──
    public static readonly HashSet<string> MonitoredBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe",
        "rundll32.exe","regsvr32.exe","mshta.exe","msiexec.exe","msbuild.exe",
        "installutil.exe","cmstp.exe","control.exe","odbcconf.exe",
        "wmic.exe","schtasks.exe","at.exe","sc.exe",
        "certutil.exe","bitsadmin.exe","reg.exe",
        "csc.exe","vbc.exe","regasm.exe","regsvcs.exe",
        "forfiles.exe","esentutl.exe","netsh.exe","eventvwr.exe","diskshadow.exe",
        "vssadmin.exe","bcdedit.exe","net.exe","net1.exe",
    };

    private static readonly string SystemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string System32 = Path.Combine(SystemRoot, "System32");
    private static readonly string SysWOW64 = Path.Combine(SystemRoot, "SysWOW64");

    private static readonly string[] ValidLolbinPaths = {
        System32.ToLowerInvariant(), SysWOW64.ToLowerInvariant(),
        Path.Combine(SystemRoot, "Microsoft.NET").ToLowerInvariant(),
        Path.Combine(SystemRoot, "WinSxS").ToLowerInvariant(),
    };

    private static readonly string[] StagingIndicators = {
        "\\temp\\","\\tmp\\","\\appdata\\","\\desktop\\","\\downloads\\",
        "\\public\\","\\programdata\\","\\users\\","\\recycle",
    };

    private static readonly HashSet<string> EnterpriseParents = new(StringComparer.OrdinalIgnoreCase)
    { "ccmexec.exe","scclient.exe","gpscript.exe","svchost.exe","services.exe",
      "wmiprvse.exe","taskeng.exe","taskhostw.exe","mmc.exe","wsmprovhost.exe" };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    { "mshta.exe","wscript.exe","cscript.exe" };

    public static readonly HashSet<string> BuildTools = new(StringComparer.OrdinalIgnoreCase)
    { "msbuild.exe","devenv.exe","dotnet.exe","powershell.exe","pwsh.exe","csc.exe","vbc.exe" };

    private static readonly HashSet<string> ExecutableExts = new(StringComparer.OrdinalIgnoreCase)
    { ".exe",".dll",".scr",".com",".sys",".drv" };
    private static readonly HashSet<string> ScriptExts = new(StringComparer.OrdinalIgnoreCase)
    { ".ps1",".psm1",".psd1",".vbs",".vbe",".js",".jse",".wsf",".wsh",".bat",".cmd",".hta" };
    public static readonly HashSet<string> CertificateExts = new(StringComparer.OrdinalIgnoreCase)
    { ".cer",".crt",".pfx",".pem",".p7b",".p7c",".sst",".der",".p12" };

    private static readonly string[] PersistenceKeys = {
        @"\run\",@"\run""",@"\run ",@"\runonce\",@"\runonce""",@"\runonce ",
        @"\winlogon\",@"\appinit_dlls",
        @"\image file execution options\",@"\shell\open\command" };
    private static readonly string[] DefenseKeys = {
        @"windows defender",@"disableantispyware",@"disablerealtimemonitoring",
        @"disablebehaviormonitoring",@"disableioavprotection",@"amsi",
        @"mpssvc",@"enablelua",@"consentpromptbehavioradmin",
        @"localaccounttokenfilterpolicy" };

    public static readonly HashSet<string> SecurityServices = new(StringComparer.OrdinalIgnoreCase)
    { "windefend","mpssvc","wscsvc","securityhealthservice","sense","diagtrack","wdfilter","wdnissvc" };
    public static readonly HashSet<string> BackupServices = new(StringComparer.OrdinalIgnoreCase)
    { "vss","wbengine","swprv","srservice","veeam","sql","oracle","mysql","mssql" };

    private static readonly string[] LocalNetPrefixes = {
        "127.","10.","192.168.","0.0.0.0","::1","fe80:","169.254.",
        "172.16.","172.17.","172.18.","172.19.","172.20.","172.21.",
        "172.22.","172.23.","172.24.","172.25.","172.26.","172.27.",
        "172.28.","172.29.","172.30.","172.31." };
    private static readonly HashSet<int> StandardPorts = new() { 80, 443 };

    // ── Issue 9: Volume-to-drive letter mapping ──
    private static readonly ConcurrentDictionary<string, string> VolumeMap = new(StringComparer.OrdinalIgnoreCase);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, char[] lpTargetPath, uint ucchMax);

    // Gap 5: resolve 8.3 short paths like C:\PROGRA~1\ → C:\Program Files\
    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern uint GetLongPathName(string lpszShortPath, char[] lpszLongPath, uint cchBuffer);

    public static void InitializeVolumeMap()
    {
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    var letter = drive.Name.TrimEnd('\\');  // "C:"
                    var buf = new char[260];
                    uint len = QueryDosDevice(letter, buf, (uint)buf.Length);
                    if (len > 0)
                    {
                        var devicePath = new string(buf, 0, (int)len).TrimEnd('\0').Split('\0')[0];
                        VolumeMap[devicePath.ToLowerInvariant()] = letter;
                    }
                }
                catch { /* drive not ready — skip */ }
            }
        }
        catch { /* DriveInfo.GetDrives() failed — continue without volume map */ }
    }

    // ── Issue 9+10: Canonical path resolution — single method, used everywhere ──
    public static string CanonicalizePath(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return "";

        // NT device path → drive letter
        if (raw.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var kv in VolumeMap)
            {
                if (raw.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase))
                    return kv.Value + raw[kv.Key.Length..];
            }
            // Issue 8 fix: unknown volume — return raw path unchanged.
            // Wrong canonicalization (guessing C:) is worse than no canonicalization.
            // Path classification will fail gracefully (staging detection may miss,
            // but no false matches on the wrong drive).
            return raw;
        }

        // Environment variable expansion
        raw = raw.Replace("%SystemRoot%", SystemRoot, StringComparison.OrdinalIgnoreCase)
                 .Replace("%windir%", SystemRoot, StringComparison.OrdinalIgnoreCase)
                 .Replace("%TEMP%", Path.GetTempPath().TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

        // Gap 5: resolve short 8.3 paths (e.g., C:\PROGRA~1\ → C:\Program Files\)
        if (raw.Contains('~'))
        {
            try
            {
                var buf = new char[520];
                uint len = GetLongPathName(raw, buf, (uint)buf.Length);
                if (len > 0 && len < buf.Length)
                    raw = new string(buf, 0, (int)len);
            }
            catch { } // File may not exist — keep raw path
        }

        return raw;
    }

    // ── Classification methods ──
    public static bool IsMonitoredBinary(string imagePath) => MonitoredBinaries.Contains(Path.GetFileName(imagePath));
    public static bool IsValidLolbinPath(string imagePath)
    { var l = imagePath.ToLowerInvariant(); foreach (var v in ValidLolbinPaths) if (l.StartsWith(v)) return true; return false; }
    public static bool IsStagingPath(string p)
    { var l = p.ToLowerInvariant(); foreach (var s in StagingIndicators) if (l.Contains(s)) return true; return false; }
    public static bool IsAdsPath(string p) => p.Length >= 4 && p.IndexOf(':', 2) > 2;
    public static bool IsExecutableExtension(string p) => ExecutableExts.Contains(Path.GetExtension(p));
    public static bool IsScriptExtension(string p) => ScriptExts.Contains(Path.GetExtension(p));
    public static bool IsCertificateExtension(string p) => CertificateExts.Contains(Path.GetExtension(p));
    public static bool IsEnterpriseParent(string n) => EnterpriseParents.Contains(n);
    public static bool IsScriptHostParent(string n) => ScriptHosts.Contains(n);
    public static bool IsLolbinParent(string n) => MonitoredBinaries.Contains(n);
    public static bool IsBuildTool(string n) => BuildTools.Contains(n);
    public static bool IsExplorerParent(string n) => n.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
    public static bool IsLocalAddress(string ip) { foreach (var p in LocalNetPrefixes) if (ip.StartsWith(p)) return true; return false; }
    public static bool IsNonStandardPort(int port) => !StandardPorts.Contains(port);
    public static bool IsPersistenceKey(string k)
    { var l = k.ToLowerInvariant(); foreach (var p in PersistenceKeys) if (l.Contains(p)) return true; return false; }
    public static bool IsDefensePolicyKey(string k)
    { var l = k.ToLowerInvariant(); foreach (var p in DefenseKeys) if (l.Contains(p)) return true; return false; }

    public static bool IsCredentialHiveSave(string args)
    {
        var l = args.ToLowerInvariant();
        if (!l.Contains("save")) return false;
        return l.Contains(" sam ") || l.Contains(@"\sam") ||
               l.Contains(" security ") || l.Contains(@"\security") ||
               l.Contains(" system ") || l.Contains(@"\system");
    }

    public static bool IsNtdsOrCredentialFile(string filePath)
    {
        var fname = Path.GetFileName(filePath).ToLowerInvariant();
        return fname is "ntds.dit" or "sam" or "security" or "system" or
               "sam.dat" or "security.dat" or "system.dat" or
               "sam.hiv" or "security.hiv" or "system.hiv" ||
               filePath.ToLowerInvariant().Contains(@"\ntds.dit");
    }

    // Deprecated: use CanonicalizePath instead
    public static string NormalizePath(string p) => CanonicalizePath(p);
}
