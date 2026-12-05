using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace ProcessIdentifier;

/// <summary>Windows Firewall rules via netsh (inbound + outbound block for one program).</summary>
public static class FirewallService
{
    public static string RuleName(string exePath) => RuleName(exePath, "WPI block - ");

    /// <summary>Rule name prefix used before the rename – still recognised so old blocks can be removed.</summary>
    private static string LegacyRuleName(string exePath) => RuleName(exePath, "ProcessCleaner block - ");

    private static string RuleName(string exePath, string prefix) =>
        prefix + Path.GetFileName(exePath).Replace("\"", "") + " - " + ShortHash(exePath);

    private static string ShortHash(string s) =>
        Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(Encoding.UTF8.GetBytes(s.ToLowerInvariant())))[..8];

    /// <summary>
    /// The path is embedded in a netsh command line. Windows file names can't contain quotes, but the check is
    /// explicit so a crafted path (quotes, control characters, relative path) can never inject extra arguments.
    /// </summary>
    private static void ValidatePath(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !Path.IsPathFullyQualified(exePath)
            || exePath.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
            throw new ArgumentException("Refusing to create a firewall rule for an unexpected path: " + exePath);
    }

    public static async Task<(bool ok, string output)> BlockAsync(string exePath)
    {
        ValidatePath(exePath);
        var name = RuleName(exePath);
        var o = await NetshAsync($"advfirewall firewall add rule name=\"{name}\" dir=out action=block program=\"{exePath}\" enable=yes profile=any");
        var i = await NetshAsync($"advfirewall firewall add rule name=\"{name}\" dir=in action=block program=\"{exePath}\" enable=yes profile=any");
        return (o.code == 0 && i.code == 0, (o.output + "\n" + i.output).Trim());
    }

    public static async Task<(bool ok, string output)> UnblockAsync(string exePath)
    {
        ValidatePath(exePath);
        var r = await NetshAsync($"advfirewall firewall delete rule name=\"{RuleName(exePath)}\"");
        var legacy = await NetshAsync($"advfirewall firewall delete rule name=\"{LegacyRuleName(exePath)}\"");
        return (r.code == 0 || legacy.code == 0, r.code == 0 ? r.output.Trim() : legacy.output.Trim());
    }

    public static async Task<bool> IsBlockedAsync(string exePath)
    {
        ValidatePath(exePath);
        var r = await NetshAsync($"advfirewall firewall show rule name=\"{RuleName(exePath)}\"");
        if (r.code == 0) return true;
        var legacy = await NetshAsync($"advfirewall firewall show rule name=\"{LegacyRuleName(exePath)}\"");
        return legacy.code == 0;
    }

    private static async Task<(int code, string output)> NetshAsync(string args)
    {
        var psi = new ProcessStartInfo("netsh.exe", args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        return (p.ExitCode, await stdout + await stderr);
    }
}

public static class ExportService
{
    public sealed record ConnExport(string Protocol, string Local, string Remote, int RemotePort, string Hostname, string State);

    public sealed record ProcExport(
        int Pid, string Name, int ParentPid, string Parent, string? Path, string? CommandLine, DateTime? Started,
        string? Sha256, string Signature, string? Signer, string? Company, string? Product, string? Description, string? Version,
        int RiskScore, string RiskLevel, IReadOnlyList<string> RiskFactors,
        string? VirusTotal, string? AiVerdict, int? AiConfidence, string? AiIdentity, string? AiPurpose, string? AiRecommendation,
        double RecvKBps, double SendKBps, long TotalRecvBytes, long TotalSentBytes,
        List<ConnExport> Connections);

    public static void WriteJson(string file, IEnumerable<ProcExport> rows) =>
        File.WriteAllText(file, JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }));

    public static void WriteCsv(string file, IEnumerable<ProcExport> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("PID,Name,ParentPID,Parent,Path,SHA256,Signature,Signer,Company,Description,Version,RiskScore,RiskLevel,RiskFactors,VirusTotal,AIVerdict,AIConfidence,AIIdentity,RecvKBps,SendKBps,TotalRecvBytes,TotalSentBytes,RemoteEndpoints");
        foreach (var r in rows)
        {
            string remotes = string.Join(" | ", r.Connections.Where(c => c.Remote != "*")
                .Select(c => $"{c.Remote}:{c.RemotePort}{(c.Hostname != "" ? $" ({c.Hostname})" : "")}").Distinct());
            sb.AppendLine(string.Join(",", new object?[]
            {
                r.Pid, r.Name, r.ParentPid, r.Parent, r.Path, r.Sha256, r.Signature, r.Signer, r.Company, r.Description, r.Version,
                r.RiskScore, r.RiskLevel, string.Join(" | ", r.RiskFactors.Select(f => f.Trim())), r.VirusTotal, r.AiVerdict, r.AiConfidence,
                r.AiIdentity, r.RecvKBps, r.SendKBps, r.TotalRecvBytes, r.TotalSentBytes, remotes
            }.Select(Csv)));
        }
        File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
    }

    private static string Csv(object? v)
    {
        var s = Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) ?? "";
        return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }
}
