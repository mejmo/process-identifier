using System.Runtime.InteropServices;
using System.Text;

namespace ProcessIdentifier;

internal static class NativeMethods
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint SHOP_FILEPATH = 2;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern bool SHObjectProperties(IntPtr hwnd, uint shopObjectType, string pszObjectName, string? pszPropertyPage);

    /// <summary>
    /// Strips Win32 long-path prefixes (\\?\C:\…, \\?\UNC\server\…) that WMI sometimes reports, so the
    /// same file always has the same path. Otherwise e.g. "\\?\C:\WINDOWS\system32\conhost.exe" looks
    /// like a system binary running from the wrong folder.
    /// </summary>
    public static string? NormalizePath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return path;
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path[8..];
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\??\", StringComparison.Ordinal)) return path[4..];
        return path;
    }

    public static string? QueryProcessPath(int pid)
    {
        if (pid <= 4) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (!QueryFullProcessImageName(h, 0, sb, ref size)) return null;
            var p = NormalizePath(sb.ToString())!;
            return System.IO.Path.IsPathRooted(p) ? p : null;
        }
        finally { CloseHandle(h); }
    }
}
