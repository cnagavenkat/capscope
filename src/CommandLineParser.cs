// ============================================================================
// CapScope — CommandLineParser.cs
// Issue 6 fix: HasToken() helper for word-boundary matching — catches first
//   and last token positions, not just Contains(" token ").
// Issue 7 fix: ParseCertutil no longer sets HasNonCertExtension from verb.
//   That flag is set only by TelemetryHub.HandleFileWrite from actual ext.
// ============================================================================

namespace CapScope.Core;

using System.Text.RegularExpressions;

public static class CommandLineParser
{
    // Gap 6: word-boundary token check — matches token at start, end, or between
    // common command-line delimiters: space, comma, equals, semicolon, pipe, tab
    static bool HasToken(string lower, string token)
        => Regex.IsMatch(lower, $@"(^|[\s,;=|]){Regex.Escape(token)}([\s,;=|]|$)", RegexOptions.IgnoreCase);

    public static void Parse(ObservableSnap snap)
    {
        var args = snap.Arguments ?? "";
        var lower = args.ToLowerInvariant();
        var binary = Path.GetFileName(snap.BinaryName).ToLowerInvariant();

        snap.CmdIsEmpty = string.IsNullOrWhiteSpace(args);
        snap.HasUrlInArgs = lower.Contains("http://") || lower.Contains("https://");

        switch (binary)
        {
            case "certutil.exe":    ParseCertutil(snap, lower); break;
            case "rundll32.exe":    ParseRundll32(snap, lower, args); break;
            case "powershell.exe": case "pwsh.exe": ParsePowerShell(snap, lower); break;
            case "cmd.exe":         ParseCmd(snap, lower); break;
            case "mshta.exe":       ParseMshta(snap, lower); break;
            case "wmic.exe":        ParseWmic(snap, lower); break;
            case "regsvr32.exe":    ParseRegsvr32(snap, lower); break;
            case "msiexec.exe":     ParseMsiexec(snap, lower); break;
            case "bitsadmin.exe":   ParseBitsadmin(snap, lower); break;
            case "sc.exe":          ParseSc(snap, lower); break;
            case "reg.exe":         ParseReg(snap, lower); break;
            case "schtasks.exe":    ParseSchtasks(snap, lower); break;
            case "wscript.exe": case "cscript.exe": ParseScriptHost(snap, lower); break;
            case "at.exe":          ParseAt(snap, lower); break;
            case "csc.exe": case "vbc.exe": break;
            case "control.exe":     ParseControl(snap, lower); break;
            case "msbuild.exe":     ParseMsbuild(snap, lower); break;
            case "installutil.exe": ParseInstallutil(snap, lower); break;
            case "cmstp.exe":       ParseCmstp(snap, lower); break;
            case "odbcconf.exe":    ParseOdbcconf(snap, lower); break;
            case "regasm.exe": case "regsvcs.exe": ParseRegasm(snap, lower); break;
            case "forfiles.exe":    ParseForfiles(snap, lower); break;
            case "esentutl.exe":    ParseEsentutl(snap, lower); break;
            case "netsh.exe":       ParseNetsh(snap, lower); break;
            case "eventvwr.exe":    break;
            case "diskshadow.exe":  ParseDiskshadow(snap, lower); break;
            case "vssadmin.exe":    ParseVssadmin(snap, lower); break;
            case "bcdedit.exe":     ParseBcdedit(snap, lower); break;
            case "net.exe": case "net1.exe": ParseNet(snap, lower); break;
        }

        var parentName = Path.GetFileName(snap.ParentBinary ?? "");
        snap.HasScriptHostParent = PathUtil.IsScriptHostParent(parentName);
        snap.HasEnterpriseParent = PathUtil.IsEnterpriseParent(parentName);
        snap.HasLolbinParent = PathUtil.IsLolbinParent(parentName);
        snap.IsNonBuildParent = !PathUtil.IsBuildTool(parentName) && !string.IsNullOrEmpty(parentName);
        snap.IsNonExplorerParent = !PathUtil.IsExplorerParent(parentName) && !string.IsNullOrEmpty(parentName);
    }

    // Issue 7 fix: ParseCertutil does NOT set HasNonCertExtension.
    // That flag is only set by TelemetryHub.HandleFileWrite from actual file extension.
    static void ParseCertutil(ObservableSnap s, string lower) { /* no verb-based inference */ }

    static void ParseRundll32(ObservableSnap s, string lower, string raw)
    {
        s.CmdHasScriptProtocol = lower.Contains("javascript:") || lower.Contains("vbscript:");
        s.CmdHasComsvcs = lower.Contains("comsvcs") &&
            (lower.Contains("minidump") || lower.Contains("#24") || lower.Contains("mdmp"));
        s.CmdHasDavclnt = lower.Contains("davclnt");
        s.CmdHasSetupapi = lower.Contains("setupapi") && lower.Contains("installhinfsection");
        if (!s.CmdIsEmpty && !s.CmdHasScriptProtocol)
        {
            var dllPath = ExtractRundll32DllPath(raw);
            if (!string.IsNullOrEmpty(dllPath))
            {
                s.CmdHasUserPathDll = PathUtil.IsStagingPath(dllPath) ||
                    (!PathUtil.IsValidLolbinPath(dllPath) &&
                     !dllPath.Contains("\\Program Files", StringComparison.OrdinalIgnoreCase));
                s.IsFromUserPath = s.CmdHasUserPathDll;
            }
        }
    }

    static void ParsePowerShell(ObservableSnap s, string lower)
    {
        int sc = 0;
        bool hw = lower.Contains("-windowstyle") && lower.Contains("hidden");
        if (!hw) hw = Regex.IsMatch(lower, @"-w\s+h");
        if (hw) sc++;
        if (Regex.IsMatch(lower, @"-nop\b") || lower.Contains("-noprofile")) sc++;
        if (lower.Contains("-noninteractive") || Regex.IsMatch(lower, @"-noni\b")) sc++;
        if (lower.Contains("-executionpolicy") && lower.Contains("bypass")) sc++;
        if (lower.Contains("-nologo")) sc++;
        s.CmdHasStealthFlags = sc >= 3;

        s.CmdHasEncodedCommand = lower.Contains("-encodedcommand") || lower.Contains("-enco ") ||
            lower.Contains("-enc ") || Regex.IsMatch(lower, @"(?:^|\s)-e\s+[A-Za-z0-9+/]{20,}[A-Za-z0-9+/=]*(?:\s|$)");

        s.CmdHasDownloadFunc = lower.Contains("downloadstring") || lower.Contains("downloadfile") ||
            lower.Contains("invoke-webrequest") || lower.Contains("iwr ") ||
            lower.Contains("webclient") || lower.Contains("start-bitstransfer") ||
            lower.Contains("invoke-restmethod") || lower.Contains("irm ") ||
            lower.Contains("net.webclient");

        s.CmdHasAddType = lower.Contains("add-type") || lower.Contains("dllimport") ||
            lower.Contains("marshal::") || lower.Contains("system.codedom") || lower.Contains("[ref].assembly");
    }

    static void ParseCmd(ObservableSnap s, string lower)
    {
        var cIdx = lower.IndexOf("/c "); if (cIdx < 0) cIdx = lower.IndexOf("/k ");
        if (cIdx < 0) return;
        var payload = lower[(cIdx + 3)..].Trim();
        var firstToken = payload.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        firstToken = Path.GetFileName(firstToken.Trim('"', '\''));
        s.CmdInvokesLolbin = PathUtil.MonitoredBinaries.Contains(firstToken);
        if (payload.Contains(".bat") || payload.Contains(".cmd"))
            s.CmdHasBatchFromStaging = PathUtil.IsStagingPath(payload);
    }

    static void ParseMshta(ObservableSnap s, string lower)
    {
        s.CmdHasInlineScript = lower.Contains("vbscript:") || lower.Contains("javascript:");
        s.CmdHasRemoteUrl = lower.Contains("http://") || lower.Contains("https://");
        s.CmdHasAdsPath = PathUtil.IsAdsPath(lower);
    }

    static void ParseWmic(ObservableSnap s, string lower)
    {
        s.CmdHasProcessCreate = HasToken(lower, "process") && HasToken(lower, "call") && HasToken(lower, "create");
        s.CmdHasRemoteNode = lower.Contains("/node:");
        s.CmdHasRemoteTarget = s.CmdHasRemoteNode;
        s.CmdHasShadowDelete = lower.Contains("shadowcopy") && HasToken(lower, "delete");
        var fmtMatch = Regex.Match(lower, @"/format:""?([^"">\s]+)");
        if (fmtMatch.Success)
        {
            var xsl = fmtMatch.Groups[1].Value;
            var std = new[] { "csv","list","htable","hform","table","rawxml","texttable" };
            s.CmdHasNonStdXsl = !std.Any(f => xsl.EndsWith(f, StringComparison.OrdinalIgnoreCase)) &&
                                !xsl.Contains("wbem\\", StringComparison.OrdinalIgnoreCase);
        }
        if (s.CmdHasProcessCreate)
            foreach (var b in PathUtil.MonitoredBinaries)
                if (lower.Contains(b.ToLower())) { s.CmdHasLolbinPayload = true; break; }
    }

    static void ParseRegsvr32(ObservableSnap s, string lower)
    {
        s.CmdHasScrobj = lower.Contains("scrobj");
        s.CmdHasRemoteSct = lower.Contains("/i:http") || lower.Contains("/i:\"http");
        if (!s.CmdIsEmpty && !s.CmdHasScrobj)
        {
            var parts = lower.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var dll = parts.LastOrDefault(p => !p.StartsWith("/") && !p.StartsWith("-")) ?? "";
            s.CmdHasUserPathDll = !string.IsNullOrEmpty(dll.Trim('"')) && PathUtil.IsStagingPath(dll.Trim('"'));
            s.IsFromUserPath = s.CmdHasUserPathDll;
        }
    }

    static void ParseMsiexec(ObservableSnap s, string lower)
    {
        s.CmdHasRemoteUrl = lower.Contains("http://") || lower.Contains("https://");
        s.CmdHasDllRegProxy = lower.Contains("/y") || lower.Contains("/z");
    }

    static void ParseBitsadmin(ObservableSnap s, string lower)
    {
        s.CmdHasSetNotify = lower.Contains("setnotifycmdline");
        if (lower.Contains("/transfer") || lower.Contains("/addfile"))
            s.CmdHasTransferToStaging = PathUtil.IsStagingPath(lower);
    }

    // Issue 6 fix: use HasToken for sc subcommands
    static void ParseSc(ObservableSnap s, string lower)
    {
        s.CmdHasServiceCreate = HasToken(lower, "create");
        if (HasToken(lower, "config") && lower.Contains("start=") && lower.Contains("disabled"))
            foreach (var svc in PathUtil.SecurityServices)
                if (lower.Contains(svc.ToLower())) { s.CmdHasServiceDisable = true; break; }
        if (HasToken(lower, "stop"))
            foreach (var svc in PathUtil.SecurityServices.Concat(PathUtil.BackupServices))
                if (lower.Contains(svc.ToLower())) { s.CmdHasServiceStop = true; break; }
        if (HasToken(lower, "delete"))
            foreach (var svc in PathUtil.SecurityServices)
                if (lower.Contains(svc.ToLower())) { s.CmdHasServiceDelete = true; break; }
        if (s.CmdHasServiceCreate)
        {
            var m = Regex.Match(lower, @"binpath\s*=\s*""?([^""]+)");
            if (m.Success) s.CmdHasStagingPayload = PathUtil.IsStagingPath(m.Groups[1].Value);
        }
    }

    // Issue 6 fix: use HasToken for reg subcommands
    static void ParseReg(ObservableSnap s, string lower)
    {
        s.CmdHasCredHive = PathUtil.IsCredentialHiveSave(lower);
        s.CmdHasPersistenceReg = HasToken(lower, "add") && PathUtil.IsPersistenceKey(lower);
        s.CmdHasDefenseReg = HasToken(lower, "add") && PathUtil.IsDefensePolicyKey(lower);
        s.CmdHasHiveLoad = HasToken(lower, "load") || HasToken(lower, "unload");
        if (HasToken(lower, "export"))
        {
            var parts = lower.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var ei = Array.FindIndex(parts, p => p == "export");
            if (ei >= 0 && ei + 2 < parts.Length) s.CmdHasAdsExport = PathUtil.IsAdsPath(parts[ei + 2]);
        }
    }

    static void ParseSchtasks(ObservableSnap s, string lower)
    {
        s.CmdHasRemoteTarget = lower.Contains("/s ");
        var trMatch = Regex.Match(lower, @"/tr\s+""?([^""]+)""?");
        if (trMatch.Success)
        {
            var payload = trMatch.Groups[1].Value;
            var ft = Path.GetFileName(payload.Split(' ')[0].Trim('"'));
            s.CmdHasLolbinPayload = PathUtil.MonitoredBinaries.Contains(ft);
            s.CmdHasStagingPayload = PathUtil.IsStagingPath(payload);
        }
    }

    static void ParseScriptHost(ObservableSnap s, string lower)
    { s.CmdHasEngineOverride = lower.Contains("//e:"); s.CmdHasStagingScript = PathUtil.IsStagingPath(lower); }

    static void ParseAt(ObservableSnap s, string lower)
    { foreach (var b in PathUtil.MonitoredBinaries) if (lower.Contains(b.ToLower())) { s.CmdHasLolbinPayload = true; break; } }

    static void ParseControl(ObservableSnap s, string lower)
    { if (!s.CmdIsEmpty) s.IsFromUserPath = PathUtil.IsStagingPath(lower); }

    static void ParseMsbuild(ObservableSnap s, string lower) => s.CmdHasStagingPayload = PathUtil.IsStagingPath(lower);
    static void ParseInstallutil(ObservableSnap s, string lower) => s.IsFromUserPath = PathUtil.IsStagingPath(lower);
    static void ParseCmstp(ObservableSnap s, string lower) => s.CmdHasUacBypass = lower.Contains("/s") && lower.Contains("/au");
    static void ParseOdbcconf(ObservableSnap s, string lower) => s.IsFromUserPath = lower.Contains("regsvr") && PathUtil.IsStagingPath(lower);
    static void ParseRegasm(ObservableSnap s, string lower) => s.IsFromUserPath = PathUtil.IsStagingPath(lower);

    static void ParseForfiles(ObservableSnap s, string lower)
    {
        var m = Regex.Match(lower, @"/c\s+""?([^""]+)""?");
        if (m.Success)
        {
            var payload = m.Groups[1].Value;
            s.CmdHasAdsPath = PathUtil.IsAdsPath(payload);
            var ft = Path.GetFileName(payload.Split(' ')[0].Trim('"'));
            s.CmdHasLolbinPayload = PathUtil.MonitoredBinaries.Contains(ft);
        }
    }

    static void ParseEsentutl(ObservableSnap s, string lower)
    { if (lower.Contains("/y")) { s.CmdHasNtdsAccess = PathUtil.IsNtdsOrCredentialFile(lower); s.CmdHasAdsPath = PathUtil.IsAdsPath(lower); } }

    static void ParseNetsh(ObservableSnap s, string lower)
    {
        s.CmdHasFirewallDisable = lower.Contains("advfirewall") && lower.Contains("state") && lower.Contains("off");
        s.CmdHasFirewallAllow = lower.Contains("firewall") && HasToken(lower, "add") && HasToken(lower, "rule") && lower.Contains("allow");
        s.CmdHasPortProxy = lower.Contains("portproxy") && HasToken(lower, "add");
    }

    static void ParseDiskshadow(ObservableSnap s, string lower)
    { s.CmdHasDiskShadowScript = lower.Contains("/s "); s.CmdHasDiskShadowExec = HasToken(lower, "exec"); s.CmdHasDiskShadowExpose = HasToken(lower, "expose"); }

    // Issue 6 fix: use HasToken for net subcommands
    static void ParseVssadmin(ObservableSnap s, string lower)
    {
        s.CmdHasShadowDelete = HasToken(lower, "delete") && lower.Contains("shadows");
        if (HasToken(lower, "resize") && lower.Contains("shadowstorage"))
        {
            var m = Regex.Match(lower, @"maxsize=(\d+)(mb|gb|kb)?");
            if (m.Success && long.TryParse(m.Groups[1].Value, out long sz))
            {
                long bytes = m.Groups[2].Value switch { "gb" => sz*1024*1024*1024, "mb" => sz*1024*1024, "kb" => sz*1024, _ => sz };
                s.CmdHasShadowResizeMin = bytes < 1024L*1024*1024;
            }
            else if (!lower.Contains("unbounded")) s.CmdHasShadowResizeMin = true;
        }
    }

    static void ParseBcdedit(ObservableSnap s, string lower)
    {
        s.CmdHasRecoveryDisable = lower.Contains("recoveryenabled") && (lower.Contains(" no") || lower.Contains("0"));
        s.CmdHasBootPolicyIgnore = lower.Contains("bootstatuspolicy") && lower.Contains("ignoreallfailures");
        s.CmdHasSafebootManip = lower.Contains("safeboot");
    }

    static void ParseNet(ObservableSnap s, string lower)
    {
        s.CmdHasUserAdd = HasToken(lower, "user") && lower.Contains("/add");
        s.CmdHasAdminGroupAdd = lower.Contains("localgroup") && lower.Contains("administrators") && lower.Contains("/add");
        if (HasToken(lower, "stop"))
            foreach (var svc in PathUtil.SecurityServices.Concat(PathUtil.BackupServices))
                if (lower.Contains(svc.ToLower())) { s.CmdHasNetServiceStop = true; break; }
        s.CmdHasNetShare = HasToken(lower, "share");
    }

    static string ExtractRundll32DllPath(string raw)
    {
        var args = raw.Trim();
        if (args.StartsWith("rundll32", StringComparison.OrdinalIgnoreCase))
        { var i = args.IndexOf(' '); if (i > 0) args = args[(i+1)..].Trim(); }
        if (args.StartsWith('"')) { var e = args.IndexOf('"', 1); if (e > 0) return args[1..e]; }
        var c = args.IndexOf(','); if (c > 0) return args[..c].Trim();
        return args.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
    }
}
