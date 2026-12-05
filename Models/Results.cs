namespace ProcessIdentifier;

public sealed class VtResult
{
    public bool Found { get; set; }
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Harmless { get; set; }
    public int Undetected { get; set; }
    public int Reputation { get; set; }
    public string? ThreatLabel { get; set; }
    public string? MeaningfulName { get; set; }
    public DateTime? FirstSubmission { get; set; }
    public int TimesSubmitted { get; set; }
    public DateTime CheckedUtc { get; set; }

    public int TotalEngines => Malicious + Suspicious + Harmless + Undetected;
}

public sealed class AiResult
{
    public string Identity { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Purpose { get; set; } = "";
    public string Verdict { get; set; } = "unknown";
    public int Confidence { get; set; }
    public List<string> Reasons { get; set; } = new();
    public string Recommendation { get; set; } = "";
    public List<string> Sources { get; set; } = new();
    public string Model { get; set; } = "";
    public bool UsedWebSearch { get; set; }
    public DateTime CheckedUtc { get; set; }
}

/// <summary>Output of the local (offline) inspection of an executable.</summary>
public sealed class LocalResult
{
    public bool Exists { get; set; }
    public long Size { get; set; }
    public DateTime? LastWriteUtc { get; set; }
    public string? Sha256 { get; set; }
    public string? Company { get; set; }
    public string? Description { get; set; }
    public string? Product { get; set; }
    public string? FileVersion { get; set; }
    public string? OriginalFilename { get; set; }
    public SignatureResult Signature { get; set; } = new(SignatureStatus.Unknown, null, false, "");
    public bool KernelPseudo { get; set; }
    public List<(string Text, int Score)> Flags { get; } = new();
    public string? Error { get; set; }
}

public sealed record ProcInfo(int Pid, int ParentPid, string Name, string? Path, string? CommandLine,
    DateTime? StartTime, double MemoryMB);
