using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using Microsoft.Win32;

namespace ProcessIdentifier;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;

    private static readonly HashSet<string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "csrss.exe", "wininit.exe", "winlogon.exe", "smss.exe", "lsass.exe", "services.exe", "System",
        "svchost.exe", "dwm.exe", "lsaiso.exe", "fontdrvhost.exe", "Registry", "MsMpEng.exe"
    };

    public MainWindow()
    {
        InitializeComponent();
        _vm = new MainViewModel();
        DataContext = _vm;
        Closed += (_, _) => _vm.Dispose();

        if (_vm.Settings.EffectiveOpenAiKey == "" && _vm.Settings.EffectiveVtKey == "")
            _vm.Status = "Tip: open Settings and add your OpenAI and VirusTotal API keys to enable online analysis.";
    }

    private ProcessItem? Sel => _vm.Selected;

    private void ProcessGrid_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        _vm.Selected = ProcessGrid.SelectedItem as ProcessItem;

    private void ProcessGrid_UserInput(object sender, RoutedEventArgs e) =>
        _vm.LastUserInputTicks = Environment.TickCount64;

    private void ProcessGrid_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        // Ignore scroll-position changes caused by rows being added/removed (extent change)
        if (e.ExtentHeightChange == 0 && (e.VerticalChange != 0 || e.HorizontalChange != 0))
            _vm.LastUserInputTicks = Environment.TickCount64;
    }

    private void ProcessGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (Sel != null && (e.OriginalSource as FrameworkElement)?.DataContext is ProcessItem)
            DetailTabs.SelectedIndex = 1;
    }

    private bool Require(out ProcessItem p)
    {
        p = Sel!;
        if (p != null) return true;
        MessageBox.Show(this, "Select a process first.", Title, MessageBoxButton.OK, MessageBoxImage.Information);
        return false;
    }

    private bool RequirePath(out ProcessItem p, out string path)
    {
        path = "";
        if (!Require(out p)) return false;
        if (p.File.FilePath is string fp) { path = fp; return true; }
        MessageBox.Show(this, "The executable path of this process is not accessible.", Title, MessageBoxButton.OK, MessageBoxImage.Information);
        return false;
    }

    // ───── analysis ─────

    private void AnalyzeSelected_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out var p, out _)) return;
        _vm.RequestOnline(p.File, force: false);
        if (!p.File.OnlineQueued && p.File.Vt != null)
            _vm.Status = "Already analyzed (cached). Use 'Re-analyze' to query again.";
    }

    private void Reanalyze_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out var p, out _)) return;
        _vm.RequestOnline(p.File, force: true);
    }

    private void AnalyzeSuspicious_Click(object sender, RoutedEventArgs e) => _vm.AnalyzeAllOnline(onlySuspicious: true);

    private void AnalyzeAll_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this,
                "This sends the SHA-256 hash of every running executable to VirusTotal and its metadata to OpenAI.\n\n" +
                "With a free VirusTotal key (4 lookups/minute) this can take a long time; results are cached.\n\nContinue?",
                Title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            _vm.AnalyzeAllOnline(onlySuspicious: false);
    }

    // ───── file actions ─────

    private void OpenLocation_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out _, out var path)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
    }

    private void Properties_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out _, out var path)) return;
        NativeMethods.SHObjectProperties(new WindowInteropHelper(this).Handle, NativeMethods.SHOP_FILEPATH, path, null);
    }

    private void SearchWeb_Click(object sender, RoutedEventArgs e)
    {
        if (!Require(out var p)) return;
        var q = $"\"{p.File.FileName}\" {p.File.Publisher} process";
        OpenUrl("https://www.google.com/search?q=" + Uri.EscapeDataString(q.Trim()));
    }

    private void OpenVt_Click(object sender, RoutedEventArgs e)
    {
        if (!Require(out var p)) return;
        if (p.File.Sha256 == null) { _vm.Status = "No hash available for this process."; return; }
        OpenUrl("https://www.virustotal.com/gui/file/" + p.File.Sha256);
    }

    private static void OpenUrl(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });

    private void CopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (RequirePath(out _, out var path)) Clipboard.SetText(path);
    }

    private void CopyHash_Click(object sender, RoutedEventArgs e)
    {
        if (Require(out var p) && p.File.Sha256 != null) Clipboard.SetText(p.File.Sha256);
    }

    // ───── firewall ─────

    private async void Block_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out var p, out var path)) return;
        if (MessageBox.Show(this, $"Block ALL inbound and outbound network traffic for:\n\n{path}\n\n(Windows Firewall rule \"{FirewallService.RuleName(path)}\")",
                Title, MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK) return;

        var (ok, output) = await FirewallService.BlockAsync(path);
        await _vm.CheckFirewallAsync(p.File, path);
        _vm.Status = ok ? $"Firewall: blocked {p.File.FileName}" : "Firewall rule failed: " + output;
        if (!ok) MessageBox.Show(this, output, "Firewall", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    private async void Unblock_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePath(out var p, out var path)) return;
        var (ok, output) = await FirewallService.UnblockAsync(path);
        await _vm.CheckFirewallAsync(p.File, path);
        _vm.Status = ok ? $"Firewall: removed block for {p.File.FileName}" : "No Windows Process Identifier rule found: " + output;
    }

    // ───── kill ─────

    private void Kill_Click(object sender, RoutedEventArgs e)
    {
        if (!Require(out var p)) return;
        KillProcesses(new[] { p });
    }

    private void KillAll_Click(object sender, RoutedEventArgs e)
    {
        if (!Require(out var p)) return;
        KillProcesses(_vm.Processes.Where(x => x.File == p.File).ToList());
    }

    private void KillProcesses(IReadOnlyList<ProcessItem> targets)
    {
        if (targets.Count == 0) return;
        var first = targets[0];
        bool critical = CriticalProcesses.Contains(first.Name);
        string list = string.Join("\n", targets.Take(10).Select(t => $"  {t.Name} (PID {t.Pid})")) + (targets.Count > 10 ? $"\n  … and {targets.Count - 10} more" : "");
        string msg = $"Terminate {targets.Count} process(es)?\n\n{list}\n\nUnsaved data in these programs will be lost.";
        if (critical)
            msg = "⚠ WARNING: this is a critical Windows process. Killing it can crash Windows (blue screen) or log you out.\n\n" + msg;

        if (MessageBox.Show(this, msg, "Kill process", MessageBoxButton.YesNo, critical ? MessageBoxImage.Stop : MessageBoxImage.Warning,
                MessageBoxResult.No) != MessageBoxResult.Yes) return;

        var errors = new List<string>();
        foreach (var t in targets)
        {
            try
            {
                using var proc = Process.GetProcessById(t.Pid);
                proc.Kill();
            }
            catch (Exception ex) { errors.Add($"{t.Name} ({t.Pid}): {ex.Message}"); }
        }
        _vm.Status = errors.Count == 0 ? $"Terminated {targets.Count} process(es)." : $"Some processes could not be terminated.";
        if (errors.Count > 0) MessageBox.Show(this, string.Join("\n", errors), "Kill process", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    // ───── connections ─────

    private ConnectionItem? SelConn => ConnGrid.SelectedItem as ConnectionItem;

    private void CopyRemoteIp_Click(object sender, RoutedEventArgs e)
    {
        if (SelConn?.RemoteIp is { } ip) Clipboard.SetText(ip.ToString());
    }

    private void CopyHostname_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(SelConn?.RemoteHost)) Clipboard.SetText(SelConn!.RemoteHost);
    }

    private void LookupIp_Click(object sender, RoutedEventArgs e)
    {
        if (SelConn?.RemoteIp is { } ip) OpenUrl("https://ipinfo.io/" + ip);
    }

    private void LookupIpVt_Click(object sender, RoutedEventArgs e)
    {
        if (SelConn?.RemoteIp is { } ip) OpenUrl("https://www.virustotal.com/gui/ip-address/" + ip);
    }

    // ───── export / settings ─────

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Filter = "JSON report (*.json)|*.json|CSV spreadsheet (*.csv)|*.csv",
            FileName = $"ProcessIdentifier-{DateTime.Now:yyyyMMdd-HHmm}"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var rows = _vm.BuildExport().ToList();
            if (dlg.FileName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)) ExportService.WriteCsv(dlg.FileName, rows);
            else ExportService.WriteJson(dlg.FileName, rows);
            _vm.Status = $"Exported {rows.Count} processes to {dlg.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        var w = new SettingsWindow(_vm.Settings) { Owner = this };
        if (w.ShowDialog() == true)
        {
            _vm.ApplySettings(w.Result!);
            if (w.ClearCacheRequested) _vm.ClearCache();
        }
    }
}
