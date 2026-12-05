using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ProcessIdentifier;

public enum AutoOnlineMode { Off, SuspiciousOnly, All }

public sealed class AppSettings
{
    public string OpenAiApiKey { get; set; } = "";
    public string OpenAiModel { get; set; } = "gpt-5-mini";
    public bool UseWebSearch { get; set; } = true;
    public bool IncludeCommandLine { get; set; }
    public string VirusTotalApiKey { get; set; } = "";
    public int VtRequestsPerMinute { get; set; } = 4;
    public AutoOnlineMode AutoOnline { get; set; } = AutoOnlineMode.SuspiciousOnly;
    public bool ResolveHostnames { get; set; } = true;

    public string EffectiveOpenAiKey =>
        !string.IsNullOrWhiteSpace(OpenAiApiKey) ? OpenAiApiKey.Trim() : Environment.GetEnvironmentVariable("OPENAI_API_KEY") ?? "";
    public string EffectiveVtKey =>
        !string.IsNullOrWhiteSpace(VirusTotalApiKey) ? VirusTotalApiKey.Trim() : Environment.GetEnvironmentVariable("VT_API_KEY") ?? "";
}

public static class AppPaths
{
    public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WindowsProcessIdentifier");

    /// <summary>Folder used before the app was renamed; its settings and cache are migrated once.</summary>
    private static readonly string LegacyDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ProcessCleaner");

    static AppPaths()
    {
        try
        {
            if (Directory.Exists(Dir) || !Directory.Exists(LegacyDir)) return;
            Directory.CreateDirectory(Dir);
            foreach (var f in Directory.GetFiles(LegacyDir))
                File.Copy(f, Path.Combine(Dir, Path.GetFileName(f)), overwrite: false);
        }
        catch { /* best effort */ }
    }
    public static string Settings => Path.Combine(Dir, "settings.json");
    public static string Cache => Path.Combine(Dir, "analysis-cache.json");
}

/// <summary>Settings on disk; API keys are encrypted with Windows DPAPI (current user).</summary>
public static class SettingsStore
{
    private sealed class Dto
    {
        public string? OpenAiApiKeyProtected { get; set; }
        public string? OpenAiModel { get; set; }
        public bool UseWebSearch { get; set; } = true;
        public bool IncludeCommandLine { get; set; }
        public string? VirusTotalApiKeyProtected { get; set; }
        public int VtRequestsPerMinute { get; set; } = 4;
        public AutoOnlineMode AutoOnline { get; set; } = AutoOnlineMode.SuspiciousOnly;
        public bool ResolveHostnames { get; set; } = true;
    }

    public static AppSettings Load()
    {
        var s = new AppSettings();
        try
        {
            if (!File.Exists(AppPaths.Settings)) return s;
            var d = JsonSerializer.Deserialize<Dto>(File.ReadAllText(AppPaths.Settings));
            if (d == null) return s;
            s.OpenAiApiKey = Unprotect(d.OpenAiApiKeyProtected);
            s.OpenAiModel = string.IsNullOrWhiteSpace(d.OpenAiModel) ? s.OpenAiModel : d.OpenAiModel;
            s.UseWebSearch = d.UseWebSearch;
            s.IncludeCommandLine = d.IncludeCommandLine;
            s.VirusTotalApiKey = Unprotect(d.VirusTotalApiKeyProtected);
            s.VtRequestsPerMinute = Math.Clamp(d.VtRequestsPerMinute, 1, 1000);
            s.AutoOnline = d.AutoOnline;
            s.ResolveHostnames = d.ResolveHostnames;
        }
        catch { }
        return s;
    }

    public static void Save(AppSettings s)
    {
        Directory.CreateDirectory(AppPaths.Dir);
        var d = new Dto
        {
            OpenAiApiKeyProtected = Protect(s.OpenAiApiKey),
            OpenAiModel = s.OpenAiModel,
            UseWebSearch = s.UseWebSearch,
            IncludeCommandLine = s.IncludeCommandLine,
            VirusTotalApiKeyProtected = Protect(s.VirusTotalApiKey),
            VtRequestsPerMinute = s.VtRequestsPerMinute,
            AutoOnline = s.AutoOnline,
            ResolveHostnames = s.ResolveHostnames
        };
        File.WriteAllText(AppPaths.Settings, JsonSerializer.Serialize(d, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string? Protect(string? plain) => string.IsNullOrEmpty(plain) ? null
        : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.CurrentUser));

    private static string Unprotect(string? b64)
    {
        if (string.IsNullOrEmpty(b64)) return "";
        try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(b64), null, DataProtectionScope.CurrentUser)); }
        catch { return ""; }
    }
}

/// <summary>Persists VirusTotal / AI results by SHA-256 so files are not re-queried on every start.</summary>
public sealed class AnalysisCache
{
    private sealed class Entry
    {
        public VtResult? Vt { get; set; }
        public AiResult? Ai { get; set; }
    }

    private static readonly TimeSpan VtMaxAge = TimeSpan.FromDays(3);
    private static readonly TimeSpan AiMaxAge = TimeSpan.FromDays(30);

    private Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private bool _dirty;

    public AnalysisCache()
    {
        try
        {
            if (File.Exists(AppPaths.Cache))
                _entries = JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(AppPaths.Cache))
                           ?? new Dictionary<string, Entry>();
            _entries = new Dictionary<string, Entry>(_entries, StringComparer.OrdinalIgnoreCase);
        }
        catch { }
    }

    public VtResult? GetVt(string sha) =>
        _entries.TryGetValue(sha, out var e) && e.Vt != null && DateTime.UtcNow - e.Vt.CheckedUtc < VtMaxAge ? e.Vt : null;

    public AiResult? GetAi(string sha) =>
        _entries.TryGetValue(sha, out var e) && e.Ai != null && DateTime.UtcNow - e.Ai.CheckedUtc < AiMaxAge ? e.Ai : null;

    public void SetVt(string sha, VtResult vt) { Get(sha).Vt = vt; _dirty = true; }
    public void SetAi(string sha, AiResult ai) { Get(sha).Ai = ai; _dirty = true; }

    public void Clear() { _entries.Clear(); _dirty = true; Save(); }

    private Entry Get(string sha)
    {
        if (!_entries.TryGetValue(sha, out var e)) _entries[sha] = e = new Entry();
        return e;
    }

    public void Save()
    {
        if (!_dirty) return;
        try
        {
            Directory.CreateDirectory(AppPaths.Dir);
            File.WriteAllText(AppPaths.Cache, JsonSerializer.Serialize(_entries));
            _dirty = false;
        }
        catch { }
    }
}
