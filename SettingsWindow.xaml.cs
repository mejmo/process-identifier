using System.Windows;

namespace ProcessIdentifier;

public partial class SettingsWindow : Window
{
    public AppSettings? Result { get; private set; }
    public bool ClearCacheRequested { get; private set; }

    public SettingsWindow(AppSettings s)
    {
        InitializeComponent();
        OpenAiKey.Password = s.OpenAiApiKey;
        Model.Text = s.OpenAiModel;
        WebSearch.IsChecked = s.UseWebSearch;
        IncludeCmd.IsChecked = s.IncludeCommandLine;
        VtKey.Password = s.VirusTotalApiKey;
        VtRate.Text = s.VtRequestsPerMinute.ToString();
        (s.AutoOnline switch
        {
            AutoOnlineMode.Off => ModeOff,
            AutoOnlineMode.All => ModeAll,
            _ => ModeSuspicious
        }).IsChecked = true;
        ResolveHosts.IsChecked = s.ResolveHostnames;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(VtRate.Text, out var rate) || rate < 1)
        {
            MessageBox.Show(this, "Requests per minute must be a positive number.", Title);
            return;
        }
        Result = new AppSettings
        {
            OpenAiApiKey = OpenAiKey.Password.Trim(),
            OpenAiModel = string.IsNullOrWhiteSpace(Model.Text) ? "gpt-5-mini" : Model.Text.Trim(),
            UseWebSearch = WebSearch.IsChecked == true,
            IncludeCommandLine = IncludeCmd.IsChecked == true,
            VirusTotalApiKey = VtKey.Password.Trim(),
            VtRequestsPerMinute = rate,
            AutoOnline = ModeOff.IsChecked == true ? AutoOnlineMode.Off
                       : ModeAll.IsChecked == true ? AutoOnlineMode.All
                       : AutoOnlineMode.SuspiciousOnly,
            ResolveHostnames = ResolveHosts.IsChecked == true
        };
        DialogResult = true;
    }

    private void ClearCache_Click(object sender, RoutedEventArgs e)
    {
        ClearCacheRequested = true;
        MessageBox.Show(this, "Cached VirusTotal / AI results will be cleared when you click Save.", Title);
    }
}
