using System.Text;

namespace ProcessIdentifier;

/// <summary>
/// Analysis of one executable image. Shared by all processes running from the same file
/// (e.g. dozens of svchost.exe instances), so it is checked only once.
/// </summary>
public sealed class FileAnalysis : ObservableObject
{
    public FileAnalysis(string key, string? filePath, string processName)
    {
        Key = key;
        FilePath = filePath;
        ProcessName = processName;
    }

    public string Key { get; }
    public string? FilePath { get; }
    public string ProcessName { get; }
    public string FileName => FilePath != null ? System.IO.Path.GetFileName(FilePath) : ProcessName;

    // ---- local inspection ----
    public bool LocalDone { get; private set; }
    public bool Exists { get; private set; }
    public long Size { get; private set; }
    public DateTime? LastWriteUtc { get; private set; }
    public string? Sha256 { get; private set; }
    public string? Company { get; private set; }
    public string? Description { get; private set; }
    public string? Product { get; private set; }
    public string? FileVersion { get; private set; }
    public string? OriginalFilename { get; private set; }
    public SignatureStatus SignatureStatus { get; private set; }
    public string? Signer { get; private set; }
    public bool CatalogSigned { get; private set; }
    public string SignatureDetail { get; private set; } = "";
    public bool IsKernelPseudo { get; private set; }
    public string? LocalError { get; private set; }
    public IReadOnlyList<(string Text, int Score)> LocalFlags { get; private set; } = Array.Empty<(string, int)>();
    public int LocalScore => LocalFlags.Sum(f => f.Score);

    public void ApplyLocal(LocalResult r)
    {
        Exists = r.Exists; Size = r.Size; LastWriteUtc = r.LastWriteUtc; Sha256 = r.Sha256;
        Company = r.Company; Description = r.Description; Product = r.Product;
        FileVersion = r.FileVersion; OriginalFilename = r.OriginalFilename;
        SignatureStatus = r.Signature.Status; Signer = r.Signature.Signer;
        CatalogSigned = r.Signature.Catalog; SignatureDetail = r.Signature.Detail;
        IsKernelPseudo = r.KernelPseudo; LocalError = r.Error;
        LocalFlags = r.Flags.ToArray();
        LocalDone = true;
        Recompute();
        Notify(nameof(SignatureText), nameof(SignatureKind), nameof(SignatureGlyph), nameof(Publisher),
               nameof(Description), nameof(StatusText), nameof(RiskDisplay));
    }

    private System.Windows.Media.ImageSource? _icon;
    public System.Windows.Media.ImageSource? Icon { get => _icon; set { _icon = value; OnPropertyChanged(); } }

    /// <summary>ok / warn / bad / na / pending – drives badge colours.</summary>
    public string SignatureKind => !LocalDone ? "pending" : SignatureStatus switch
    {
        SignatureStatus.Valid => "ok",
        SignatureStatus.NotApplicable => "na",
        SignatureStatus.Invalid or SignatureStatus.Revoked or SignatureStatus.Untrusted => "bad",
        _ => "warn"
    };

    public string SignatureGlyph => SignatureKind switch
    {
        "ok" => "\uE73E",      // check mark
        "bad" => "\uE783",     // error
        "warn" => "\uE7BA",    // warning
        "na" => "\uE946",      // info
        _ => "\uE916"          // stopwatch
    };

    public string VtKind => Vt == null ? (VtError != null ? "warn" : "none")
        : !Vt.Found ? "unknown"
        : Vt.Malicious >= 2 ? "bad"
        : Vt.Malicious == 1 || Vt.Suspicious > 0 ? "warn"
        : "ok";

    public string AiKind => Ai == null ? (AiError != null ? "warn" : "none") : Ai.Verdict switch
    {
        "legitimate" or "likely_legitimate" => "ok",
        "malicious" => "bad",
        "suspicious" => "high",
        "potentially_unwanted" => "warn",
        _ => "unknown"
    };

    private void Notify(params string[] names)
    {
        foreach (var n in names) OnPropertyChanged(n);
    }

    public bool IsTrustedSigned => SignatureStatus == SignatureStatus.Valid;
    public bool IsMicrosoftSigned => IsTrustedSigned && (Signer?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ?? false);

    // ---- online results ----
    private VtResult? _vt;
    public VtResult? Vt { get => _vt; set { _vt = value; Recompute(); OnPropertyChanged(nameof(VtText)); OnPropertyChanged(nameof(VtKind)); } }

    private AiResult? _ai;
    public AiResult? Ai { get => _ai; set { _ai = value; Recompute(); OnPropertyChanged(nameof(AiText)); OnPropertyChanged(nameof(AiKind)); } }

    private string? _vtError;
    public string? VtError
    {
        get => _vtError;
        set { if (_vtError == value) return; _vtError = value; OnPropertyChanged(nameof(VtText)); OnPropertyChanged(nameof(VtKind)); }
    }

    private string? _aiError;
    public string? AiError
    {
        get => _aiError;
        set { if (_aiError == value) return; _aiError = value; OnPropertyChanged(nameof(AiText)); OnPropertyChanged(nameof(AiKind)); }
    }

    private string? _onlineState;
    public string? OnlineState
    {
        get => _onlineState;
        set { if (_onlineState == value) return; _onlineState = value; OnPropertyChanged(nameof(StatusText)); }
    }

    public bool OnlineQueued { get; set; }

    // Only shown in the Details pane, which is rebuilt periodically – no grid notification needed.
    public bool? FirewallBlocked { get; set; }

    // ---- risk ----
    public int RiskScore { get; private set; }
    public string RiskLevel { get; private set; } = "…";
    public IReadOnlyList<string> RiskFactors { get; private set; } = Array.Empty<string>();

    public string RiskDisplay => LocalDone ? $"{RiskScore,3}  {RiskLevel}" : "…";

    private void Recompute()
    {
        var factors = new List<string>();
        int score = 0;
        foreach (var (text, s) in LocalFlags)
        {
            score += s;
            factors.Add(s > 0 ? $"+{s}  {text}" : $"      {text}");
        }

        if (Vt != null)
        {
            if (Vt.Found)
            {
                int add = Vt.Malicious switch { >= 5 => 80, >= 2 => 50, 1 => 20, _ => 0 };
                if (add > 0) { score += add; factors.Add($"+{add}  VirusTotal: {Vt.Malicious}/{Vt.TotalEngines} engines flag it as malicious{(Vt.ThreatLabel != null ? $" ({Vt.ThreatLabel})" : "")}"); }
                if (Vt.Suspicious > 0) { score += 10; factors.Add($"+10  VirusTotal: {Vt.Suspicious} engines flag it as suspicious"); }
                if (Vt.Malicious == 0 && Vt.Suspicious == 0) factors.Add($"      VirusTotal: clean (0/{Vt.TotalEngines})");
            }
            else if (!IsTrustedSigned)
            {
                score += 10; factors.Add("+10  Hash unknown to VirusTotal (rare / never-seen file)");
            }
            else factors.Add("      Hash unknown to VirusTotal (but validly signed)");
        }

        if (Ai != null)
        {
            int baseAdd = Ai.Verdict switch
            {
                "malicious" => 70,
                "suspicious" => 35,
                "potentially_unwanted" => 25,
                "unknown" => 5,
                "likely_legitimate" => -10,
                "legitimate" => -25,
                _ => 0
            };
            int add = (int)Math.Round(baseAdd * Math.Clamp(Ai.Confidence, 0, 100) / 100.0);
            // The AI reads metadata the file's author controls (name, version info, command line), so it can be
            // talked into "legitimate" by prompt injection. It may raise risk for any file, but lower it only for
            // files whose Authenticode signature is valid.
            if (add < 0 && !IsTrustedSigned)
            {
                factors.Add($"      AI verdict: {Ai.Verdict} ({Ai.Confidence}% confidence) – not used to lower risk of an unsigned file");
            }
            else
            {
                score += add;
                factors.Add($"{(add >= 0 ? "+" : "")}{add}  AI verdict: {Ai.Verdict} ({Ai.Confidence}% confidence)");
            }
        }

        int oldScore = RiskScore;
        string oldLevel = RiskLevel;
        RiskScore = Math.Clamp(score, 0, 100);
        RiskLevel = !LocalDone ? "…" : RiskScore switch { < 20 => "Low", < 50 => "Medium", < 75 => "High", _ => "Critical" };
        RiskFactors = factors;

        // Notify only what actually changed – a blanket refresh re-binds every cell of every row using this file.
        if (oldScore != RiskScore) OnPropertyChanged(nameof(RiskScore));
        if (oldLevel != RiskLevel) OnPropertyChanged(nameof(RiskLevel));
        if (oldScore != RiskScore || oldLevel != RiskLevel) OnPropertyChanged(nameof(RiskDisplay));
    }

    // ---- display helpers ----
    public string SignatureText => !LocalDone ? "…" : SignatureStatus switch
    {
        SignatureStatus.Valid => CatalogSigned ? "Valid (catalog)" : "Valid",
        SignatureStatus.Unsigned => "UNSIGNED",
        SignatureStatus.Invalid => "INVALID (tampered)",
        SignatureStatus.Untrusted => "Untrusted",
        SignatureStatus.Expired => "Expired",
        SignatureStatus.Revoked => "REVOKED",
        SignatureStatus.NotApplicable => "n/a (kernel)",
        SignatureStatus.Error => "Error",
        _ => "Unknown"
    };

    public string Publisher => Signer ?? Company ?? "";

    public string VtText => Vt == null
        ? (VtError != null ? "error" : "")
        : Vt.Found ? $"{Vt.Malicious}/{Vt.TotalEngines}" : "not found";

    public string AiText => Ai == null ? (AiError != null ? "error" : "") : Ai.Verdict.Replace('_', ' ');

    public string StatusText => !LocalDone ? "Inspecting…" : OnlineState ?? "";

    public void AppendDetails(StringBuilder sb)
    {
        sb.AppendLine("── FILE ─────────────────────────────────────────────");
        sb.AppendLine($"Path:              {FilePath ?? "(not accessible)"}");
        if (Exists)
        {
            sb.AppendLine($"SHA-256:           {Sha256}");
            sb.AppendLine($"Size / modified:   {Fmt.Bytes(Size)}  /  {LastWriteUtc?.ToLocalTime():yyyy-MM-dd HH:mm}");
            sb.AppendLine($"Company:           {Company}");
            sb.AppendLine($"Product:           {Product}");
            sb.AppendLine($"Description:       {Description}");
            sb.AppendLine($"Version:           {FileVersion}");
            sb.AppendLine($"Original filename: {OriginalFilename}");
        }
        sb.AppendLine($"Signature:         {SignatureText}{(Signer != null ? $"  –  signer: {Signer}" : "")}");
        sb.AppendLine($"                   {SignatureDetail}");
        if (LocalError != null) sb.AppendLine($"Error:             {LocalError}");
        if (FirewallBlocked == true) sb.AppendLine("Firewall:          BLOCKED by Windows Process Identifier rule");

        sb.AppendLine();
        sb.AppendLine($"── RISK: {RiskScore} ({RiskLevel}) ───────────────────────────────");
        if (RiskFactors.Count == 0) sb.AppendLine("      No risk factors found.");
        foreach (var f in RiskFactors) sb.AppendLine(f);

        sb.AppendLine();
        sb.AppendLine("── VIRUSTOTAL ───────────────────────────────────────");
        if (Vt == null) sb.AppendLine(VtError != null ? $"Error: {VtError}" : "Not checked yet (use 'Analyze online').");
        else if (!Vt.Found) sb.AppendLine("Hash not present in VirusTotal database.");
        else
        {
            sb.AppendLine($"Detections:        {Vt.Malicious} malicious, {Vt.Suspicious} suspicious, {Vt.Harmless + Vt.Undetected} clean  (of {Vt.TotalEngines})");
            if (Vt.ThreatLabel != null) sb.AppendLine($"Threat label:      {Vt.ThreatLabel}");
            if (Vt.MeaningfulName != null) sb.AppendLine($"Known as:          {Vt.MeaningfulName}");
            sb.AppendLine($"Community rep.:    {Vt.Reputation}   Submissions: {Vt.TimesSubmitted}   First seen: {Vt.FirstSubmission:yyyy-MM-dd}");
            sb.AppendLine($"Checked:           {Vt.CheckedUtc.ToLocalTime():yyyy-MM-dd HH:mm}");
        }

        sb.AppendLine();
        sb.AppendLine("── AI ANALYSIS ──────────────────────────────────────");
        if (Ai == null) sb.AppendLine(AiError != null ? $"Error: {AiError}" : "Not analyzed yet (use 'Analyze online').");
        else
        {
            sb.AppendLine($"Identity:          {Ai.Identity}");
            sb.AppendLine($"Vendor:            {Ai.Vendor}");
            sb.AppendLine($"Purpose:           {Ai.Purpose}");
            sb.AppendLine($"Verdict:           {Ai.Verdict}  ({Ai.Confidence}% confidence)");
            foreach (var r in Ai.Reasons) sb.AppendLine($"  • {r}");
            sb.AppendLine($"Recommendation:    {Ai.Recommendation}");
            if (Ai.Sources.Count > 0)
            {
                sb.AppendLine("Sources:");
                foreach (var s in Ai.Sources.Take(10)) sb.AppendLine($"  {s}");
            }
            sb.AppendLine($"Model:             {Ai.Model}{(Ai.UsedWebSearch ? " + web search" : "")}   ({Ai.CheckedUtc.ToLocalTime():yyyy-MM-dd HH:mm})");
        }
    }
}
