using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ProcessIdentifier;

/// <summary>Extracts an executable's icon as a frozen (thread-safe) WPF image.</summary>
internal static class IconLoader
{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconEx(string file, int index, out IntPtr large, out IntPtr small, uint count);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr h);

    public static ImageSource? Load(string? path)
    {
        if (path == null) return null;
        IntPtr large = IntPtr.Zero, small = IntPtr.Zero;
        try
        {
            if (ExtractIconEx(path, 0, out large, out small, 1) == 0) return null;
            var h = large != IntPtr.Zero ? large : small; // 32 px source scales down crisply on high-DPI
            if (h == IntPtr.Zero) return null;
            var img = Imaging.CreateBitmapSourceFromHIcon(h, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            img.Freeze();
            return img;
        }
        catch { return null; }
        finally
        {
            if (large != IntPtr.Zero) DestroyIcon(large);
            if (small != IntPtr.Zero) DestroyIcon(small);
        }
    }
}
