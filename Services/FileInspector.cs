using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace ProcessIdentifier;

/// <summary>Offline checks: hash, version resource, Authenticode signature and location heuristics.</summary>
public static class FileInspector
{
    private static readonly HashSet<string> KernelPseudo = new(StringComparer.OrdinalIgnoreCase)
    {
        "Idle", "System", "System Idle Process", "Registry", "Memory Compression", "MemCompression",
        "Secure System", "vmmem", "vmmemWSL", "Interrupts"
    };

    private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string Sys32 = Path.Combine(WinDir, "System32");
    private static readonly string SysWow = Path.Combine(WinDir, "SysWOW64");

    /// <summary>Well-known Windows binaries and the folders they legitimately run from.</summary>
    private static readonly Dictionary<string, string[]> SystemBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["svchost.exe"] = new[] { Sys32, SysWow },
        ["lsass.exe"] = new[] { Sys32 },
        ["lsaiso.exe"] = new[] { Sys32 },
        ["csrss.exe"] = new[] { Sys32 },
        ["winlogon.exe"] = new[] { Sys32 },
        ["services.exe"] = new[] { Sys32 },
        ["smss.exe"] = new[] { Sys32 },
        ["wininit.exe"] = new[] { Sys32 },
        ["spoolsv.exe"] = new[] { Sys32 },
        ["taskhostw.exe"] = new[] { Sys32 },
        ["dllhost.exe"] = new[] { Sys32, SysWow },
        ["conhost.exe"] = new[] { Sys32 },
        ["rundll32.exe"] = new[] { Sys32, SysWow },
        ["dwm.exe"] = new[] { Sys32 },
        ["sihost.exe"] = new[] { Sys32 },
        ["ctfmon.exe"] = new[] { Sys32, SysWow },
        ["fontdrvhost.exe"] = new[] { Sys32 },
        ["audiodg.exe"] = new[] { Sys32 },
        ["smartscreen.exe"] = new[] { Sys32 },
        ["RuntimeBroker.exe"] = new[] { Sys32 },
        ["SearchIndexer.exe"] = new[] { Sys32 },
        ["WmiPrvSE.exe"] = new[] { Path.Combine(Sys32, "wbem"), Path.Combine(SysWow, "wbem") },
        ["explorer.exe"] = new[] { WinDir },
        ["regsvr32.exe"] = new[] { Sys32, SysWow },
        ["wuauclt.exe"] = new[] { Sys32 },
        ["userinit.exe"] = new[] { Sys32 },
    };

    private static readonly Regex DoubleExtension = new(@"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar|mp3|mp4)\.(exe|scr|com|bat|cmd|pif)$", RegexOptions.IgnoreCase);

    public static LocalResult Inspect(string? path, string processName)
    {
        var r = new LocalResult();
        if (path == null)
        {
            var bare = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? processName[..^4] : processName;
            if (KernelPseudo.Contains(processName) || KernelPseudo.Contains(bare))
            {
                r.KernelPseudo = true;
                r.Signature = new SignatureResult(SignatureStatus.NotApplicable, "Windows kernel", false, "Kernel / minimal process – no image file");
                r.Flags.Add(("Windows kernel or minimal process", 0));
                return r;
            }
            r.Signature = new SignatureResult(SignatureStatus.Unknown, null, false, "Image path not accessible");
            r.Flags.Add(("Executable path not accessible (protected process or access denied)", 5));
            return r;
        }

        path = NativeMethods.NormalizePath(path)!;
        var fi = new FileInfo(path);
        if (!fi.Exists)
        {
            r.Signature = new SignatureResult(SignatureStatus.Unknown, null, false, "File missing");
            r.Flags.Add(("Executable no longer exists on disk (deleted after launch?)", 40));
            return r;
        }

        r.Exists = true;
        r.Size = fi.Length;
        r.LastWriteUtc = fi.LastWriteTimeUtc;

        try { r.Sha256 = Sha256(path); }
        catch (Exception ex) { r.Error = "Hashing failed: " + ex.Message; }

        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            r.Company = Clean(v.CompanyName);
            r.Description = Clean(v.FileDescription);
            r.Product = Clean(v.ProductName);
            r.FileVersion = Clean(v.FileVersion);
            r.OriginalFilename = Clean(v.OriginalFilename);
        }
        catch { }

        try { r.Signature = WinTrust.Check(path); }
        catch (Exception ex) { r.Signature = new SignatureResult(SignatureStatus.Error, null, false, ex.Message); }

        Heuristics(r, path, fi);
        return r;
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static string Sha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    private static void Heuristics(LocalResult r, string path, FileInfo fi)
    {
        var sig = r.Signature;
        bool signedOk = sig.Status == SignatureStatus.Valid;
        bool msSigned = signedOk && (sig.Signer?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ?? false);
        string name = fi.Name;
        string dir = fi.DirectoryName ?? "";
        string lower = path.ToLowerInvariant();

        switch (sig.Status)
        {
            case SignatureStatus.Valid: r.Flags.Add(($"Digitally signed by {sig.Signer ?? "unknown signer"}", 0)); break;
            case SignatureStatus.Unsigned: r.Flags.Add(("File is not digitally signed", 30)); break;
            case SignatureStatus.Invalid: r.Flags.Add(("Signature INVALID – file modified after signing", 60)); break;
            case SignatureStatus.Revoked: r.Flags.Add(("Signing certificate REVOKED", 60)); break;
            case SignatureStatus.Untrusted: r.Flags.Add(($"Signature not trusted: {sig.Detail}", 35)); break;
            case SignatureStatus.Expired: r.Flags.Add(("Signing certificate expired (no timestamp)", 10)); break;
            case SignatureStatus.Error: r.Flags.Add(($"Signature check error: {sig.Detail}", 10)); break;
        }

        // Masquerading as a Windows system binary from the wrong folder
        if (SystemBinaries.TryGetValue(name, out var allowed))
        {
            if (!allowed.Any(a => string.Equals(a.TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
                r.Flags.Add(($"'{name}' is a Windows system name but runs from an unexpected folder ({dir})", 60));
            else if (!msSigned)
                r.Flags.Add(($"System binary '{name}' is not signed by Microsoft", 50));
        }
        else if (!msSigned)
        {
            // Look-alike names (svch0st.exe, scvhost.exe, lsas.exe …)
            string stem = Path.GetFileNameWithoutExtension(name);
            foreach (var sys in SystemBinaries.Keys)
            {
                string sysStem = Path.GetFileNameWithoutExtension(sys);
                if (sysStem.Length >= 5 && Levenshtein(stem.ToLowerInvariant(), sysStem.ToLowerInvariant()) == 1)
                {
                    r.Flags.Add(($"Name '{name}' looks like a misspelling of system binary '{sys}'", 40));
                    break;
                }
            }
        }

        // Suspicious locations
        if (lower.Contains(@"\appdata\local\temp\") || lower.Contains(@"\windows\temp\"))
            r.Flags.Add(("Runs from a TEMP folder", signedOk ? 10 : 25));
        else if (lower.Contains(@"\downloads\"))
            r.Flags.Add(("Runs from a Downloads folder", signedOk ? 5 : 20));
        else if (lower.Contains(@"\users\public\") || lower.Contains(@"\$recycle.bin\") || lower.Contains(@"\perflogs\"))
            r.Flags.Add(("Runs from an unusual world-writable folder", 30));
        else if (Regex.IsMatch(lower, @"^[a-z]:\\programdata\\[^\\]+\.exe$"))
            r.Flags.Add(("Runs directly from the ProgramData root", 25));
        else if (Regex.IsMatch(lower, @"^[a-z]:\\[^\\]+\.exe$"))
            r.Flags.Add(("Runs from the root of a drive", 20));
        else if (lower.Contains(@"\appdata\roaming\") && !signedOk)
            r.Flags.Add(("Unsigned program in AppData\\Roaming (common malware persistence location)", 15));
        else if (lower.Contains(@"\appdata\") && !signedOk)
            r.Flags.Add(("Unsigned program in the user profile (AppData)", 5));

        if (DoubleExtension.IsMatch(name))
            r.Flags.Add(("Double file extension (e.g. invoice.pdf.exe)", 40));

        try
        {
            if (fi.Attributes.HasFlag(FileAttributes.Hidden))
                r.Flags.Add(("Executable file has the Hidden attribute", 15));
        }
        catch { }

        if (r.Company == null && r.Description == null && !signedOk)
            r.Flags.Add(("No version information (company / description missing)", 10));

        if (r.OriginalFilename != null)
        {
            var orig = r.OriginalFilename.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) ? r.OriginalFilename[..^4] : r.OriginalFilename;
            if (orig.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !orig.Equals(name, StringComparison.OrdinalIgnoreCase))
                r.Flags.Add(($"File was renamed (original filename: {orig})", signedOk ? 10 : 15));
        }

        if (r.LastWriteUtc > DateTime.UtcNow.AddDays(-2) && !signedOk)
            r.Flags.Add(("Unsigned executable created/modified in the last 48 hours", 10));
    }

    private static int Levenshtein(string a, string b)
    {
        if (Math.Abs(a.Length - b.Length) > 1) return 99;
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
            for (int j = 1; j <= b.Length; j++)
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
        return d[a.Length, b.Length];
    }
}
