using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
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
}

/// <summary>
/// Admin-only storage for data the elevated app trusts (VirusTotal / AI verdicts).
/// It must not live in %APPDATA%: any non-elevated program running as the user could write a fake
/// "clean" verdict for its own hash there. The folder is owned by Administrators, does not inherit
/// permissions and grants access to Administrators and SYSTEM only.
/// </summary>
public static class SecureStore
{
    public static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WindowsProcessIdentifier");
    public static string Cache => Path.Combine(Dir, "analysis-cache.json");

    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    public static bool IsElevated
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    /// <summary>Creates/locks the folder. False when not elevated or locking failed: the caller must not persist.</summary>
    public static bool Ensure()
    {
        if (!IsElevated) return false;
        try
        {
            var dir = Directory.CreateDirectory(Dir);
            var sec = new DirectorySecurity();
            sec.SetOwner(Admins);
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { Admins, LocalSystem })
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            dir.SetAccessControl(sec);

            // A file planted before the folder was locked can keep its own ACL: drop anything we did not write.
            foreach (var f in dir.GetFiles())
                if (!IsTrustedOwner(f)) f.Delete();
            return true;
        }
        catch { return false; }
    }

    public static bool IsTrustedOwner(FileInfo f)
    {
        var owner = f.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        return owner != null && (owner.Equals(Admins) || owner.Equals(LocalSystem));
    }

    /// <summary>Make Administrators the owner (default owner can be the user, depending on policy).</summary>
    public static void TakeOwnership(string file)
    {
        var fi = new FileInfo(file);
        var sec = fi.GetAccessControl();
        sec.SetOwner(Admins);
        fi.SetAccessControl(sec);
    }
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

    /// <summary>False when the admin-only store is unavailable (e.g. not elevated): results stay in memory only.</summary>
    public bool Persistent { get; }

    public AnalysisCache()
    {
        // Never read the old user-writable cache (%APPDATA%): it cannot be trusted by an elevated process.
        Persistent = SecureStore.Ensure();
        if (!Persistent) return;
        try
        {
            var file = new FileInfo(SecureStore.Cache);
            if (file.Exists && SecureStore.IsTrustedOwner(file))
                _entries = JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(file.FullName))
                           ?? new Dictionary<string, Entry>();
            _entries = new Dictionary<string, Entry>(_entries, StringComparer.OrdinalIgnoreCase);
        }
        catch { _entries = new(StringComparer.OrdinalIgnoreCase); }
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
        if (!_dirty || !Persistent) return;
        try
        {
            File.WriteAllText(SecureStore.Cache, JsonSerializer.Serialize(_entries));
            SecureStore.TakeOwnership(SecureStore.Cache);
            _dirty = false;
        }
        catch { }
    }
}
