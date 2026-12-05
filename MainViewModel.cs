using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using System.Windows.Data;
using System.Windows.Threading;

namespace ProcessIdentifier;

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private readonly Dictionary<int, ProcessItem> _byPid = new();
    private readonly Dictionary<string, FileAnalysis> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly ProcessEnumerator _enumerator = new();
    private readonly NetworkMonitor _net = new();
    private readonly HostnameResolver _dns = new();
    private readonly AnalysisCache _cache = new();
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromMinutes(3) };
    private readonly VirusTotalClient _vt;
    private readonly OpenAiClient _ai;
    private readonly Channel<FileAnalysis> _localQueue = Channel.CreateUnbounded<FileAnalysis>();
    private readonly Channel<(FileAnalysis File, bool Force)> _onlineQueue = Channel.CreateUnbounded<(FileAnalysis, bool)>();
    private readonly DispatcherTimer _timer;
    private NetSample? _lastSample;
    private int _tick;
    private bool _busy;

    public MainViewModel()
    {
        Settings = SettingsStore.Load();
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("WindowsProcessIdentifier/1.0");
        _vt = new VirusTotalClient(_http);
        _ai = new OpenAiClient(_http);

        ProcessesView = (ListCollectionView)CollectionViewSource.GetDefaultView(Processes);
        // No live sorting: re-sorting ~600 rows on every per-second rate update makes the grid unusable.
        // Sorting is applied when a header is clicked, on insert, and optionally by the "Auto re-sort" option.
        ProcessesView.Filter = FilterProcess;
        ProcessesView.SortDescriptions.Add(new SortDescription("File.RiskScore", ListSortDirection.Descending));

        ConnectionsView = (ListCollectionView)new CollectionViewSource { Source = Connections }.View;

        _net.Start();

        for (int i = 0; i < 2; i++) _ = LocalWorker();
        for (int i = 0; i < 3; i++) _ = OnlineWorker();

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += OnTick;
        _timer.Start();
        OnTick(null, EventArgs.Empty);
    }

    public AppSettings Settings { get; private set; }
    public ObservableCollection<ProcessItem> Processes { get; } = new();
    public ListCollectionView ProcessesView { get; }
    public ObservableCollection<ConnectionItem> Connections { get; } = new();
    public ListCollectionView ConnectionsView { get; }

    private ProcessItem? _selected;
    public ProcessItem? Selected
    {
        get => _selected;
        set
        {
            if (!Set(ref _selected, value)) return;
            Connections.Clear();
            UpdateConnections();
            UpdateDetails();
            if (value?.File.FilePath is string path && value.File.FirewallBlocked == null)
                _ = CheckFirewallAsync(value.File, path);
        }
    }

    private string _details = "";
    public string Details { get => _details; private set => Set(ref _details, value); }

    private string _status = "Starting…";
    public string Status { get => _status; set => Set(ref _status, value); }

    private string _diagnostics = "";
    public string Diagnostics { get => _diagnostics; private set => Set(ref _diagnostics, value); }

    // ── dashboard summary ──
    private int _sumProcesses, _sumRisky, _sumUnsigned, _sumConnections, _sumQueued;
    private string _sumDown = "0", _sumUp = "0";
    public int SumProcesses { get => _sumProcesses; private set => Set(ref _sumProcesses, value); }
    public int SumRisky { get => _sumRisky; private set => Set(ref _sumRisky, value); }
    public int SumUnsigned { get => _sumUnsigned; private set => Set(ref _sumUnsigned, value); }
    public int SumConnections { get => _sumConnections; private set => Set(ref _sumConnections, value); }
    public int SumQueued { get => _sumQueued; private set => Set(ref _sumQueued, value); }
    public string SumDown { get => _sumDown; private set => Set(ref _sumDown, value); }
    public string SumUp { get => _sumUp; private set => Set(ref _sumUp, value); }

    private void UpdateSummary(int queued)
    {
        int risky = 0, unsigned = 0, conns = 0;
        double down = 0, up = 0;
        foreach (var p in Processes)
        {
            if (p.File.RiskLevel is "High" or "Critical") risky++;
            if (p.File.SignatureKind is "warn" or "bad" && p.File.FilePath != null) unsigned++;
            conns += p.ConnectionCount;
            down += p.RecvKBps;
            up += p.SendKBps;
        }
        SumProcesses = Processes.Count;
        SumRisky = risky;
        SumUnsigned = unsigned;
        SumConnections = conns;
        SumQueued = queued;
        SumDown = FormatRate(down);
        SumUp = FormatRate(up);
    }

    private static string FormatRate(double kbps) => kbps >= 1024 ? $"{kbps / 1024:N1} MB/s" : $"{kbps:N0} kB/s";

    private string _netStatus = "";
    public string NetStatus { get => _netStatus; private set => Set(ref _netStatus, value); }

    private string _filterText = "";
    public string FilterText { get => _filterText; set { if (Set(ref _filterText, value)) ProcessesView.Refresh(); } }

    private bool _onlyNetwork;
    public bool OnlyNetwork { get => _onlyNetwork; set { if (Set(ref _onlyNetwork, value)) ProcessesView.Refresh(); } }

    private bool _hideLowRisk;
    public bool HideLowRisk { get => _hideLowRisk; set { if (Set(ref _hideLowRisk, value)) ProcessesView.Refresh(); } }

    private bool _autoSort = true; // safe: paused while the mouse is over the list or the user scrolls
    /// <summary>Re-apply sort/filter every 5 s (skipped while the user is scrolling or clicking).</summary>
    public bool AutoSort { get => _autoSort; set { if (Set(ref _autoSort, value) && value) ProcessesView.Refresh(); } }

    /// <summary>Last time the user scrolled/clicked the process grid (set from the view).</summary>
    public long LastUserInputTicks { get; set; }
    private bool UserIsInteracting => Environment.TickCount64 - LastUserInputTicks < 4000;

    private bool _showListening = true;
    public bool ShowListening { get => _showListening; set { if (Set(ref _showListening, value)) UpdateConnections(); } }

    // ─────────────────────────── refresh loop ───────────────────────────

    private async void OnTick(object? sender, EventArgs e)
    {
        if (_busy) return;
        _busy = true;
        try
        {
            bool refreshProcs = _tick++ % 3 == 0;
            var sampleTask = Task.Run(_net.Sample);
            var procTask = refreshProcs ? Task.Run(_enumerator.Snapshot) : Task.FromResult<List<ProcInfo>>(null!);
            await Task.WhenAll(sampleTask, procTask);

            if (refreshProcs) ApplyProcesses(procTask.Result);
            ApplyNetwork(sampleTask.Result);
            UpdateConnections();
            if (_tick % 2 == 0) UpdateDetails();
            if (_tick % 5 == 0 && (AutoSort || OnlyNetwork || HideLowRisk) && !UserIsInteracting)
                ProcessesView.Refresh();

            int pending = _files.Values.Count(f => !f.LocalDone);
            int online = _files.Values.Count(f => f.OnlineQueued);
            Status = $"{Processes.Count} processes · {_files.Values.Count(f => f.FilePath != null)} executables" +
                     (pending > 0 ? $" · inspecting {pending}" : "") +
                     (online > 0 ? $" · online checks queued {online}" : "");
            UpdateSummary(online);
            NetStatus = _net.EtwRunning ? $"Live traffic · {_net.EventsPerSec:N0} ev/s" : _net.EtwStatus;
            if (_tick % 3 == 0)
                Diagnostics = $"App {Environment.WorkingSet / 1048576} MB · {ThreadPool.ThreadCount} pool threads · " +
                              $"{_net.FlowCount} flows · ETW lost {_net.EventsLost} · DNS queue {_dns.Pending}";
            if (_tick % 30 == 0) _cache.Save();
        }
        catch (Exception ex) { Status = "Refresh error: " + ex.Message; }
        finally { _busy = false; }
    }

    private void ApplyProcesses(List<ProcInfo> procs)
    {
        var alive = new HashSet<int>();
        foreach (var p in procs)
        {
            alive.Add(p.Pid);
            if (_byPid.TryGetValue(p.Pid, out var item))
            {
                if (item.Name == p.Name && item.StartTime == p.StartTime)
                {
                    item.MemoryMB = p.MemoryMB;
                    continue;
                }
                RemoveProcess(item);
            }
            item = new ProcessItem(p, GetOrCreateFile(p));
            _byPid[p.Pid] = item;
            Processes.Add(item);
        }

        foreach (var dead in _byPid.Values.Where(i => !alive.Contains(i.Pid)).ToList())
            RemoveProcess(dead);

        foreach (var item in Processes)
            item.ParentName = _byPid.TryGetValue(item.ParentPid, out var parent) && parent.Pid != item.Pid ? parent.Name : "";
    }

    private void RemoveProcess(ProcessItem item)
    {
        _byPid.Remove(item.Pid);
        Processes.Remove(item);
        _net.ForgetPid(item.Pid);
        if (item.File.FilePath == null) _files.Remove(item.File.Key); // per-PID entries would accumulate forever
        if (Selected == item) Selected = null;
    }

    private FileAnalysis GetOrCreateFile(ProcInfo p)
    {
        string key = p.Path ?? $"pid:{p.Pid}:{p.Name}";
        if (!_files.TryGetValue(key, out var fa))
        {
            fa = new FileAnalysis(key, p.Path, p.Name);
            _files[key] = fa;
            _localQueue.Writer.TryWrite(fa);
        }
        return fa;
    }

    private void ApplyNetwork(NetSample sample)
    {
        _lastSample = sample;
        long now = Environment.TickCount64;
        var active = new Dictionary<int, int>();
        var listen = new Dictionary<int, int>();
        var remotes = new Dictionary<int, HashSet<(IPAddress, int)>>();

        foreach (var s in sample.Sockets)
        {
            if (s.Protocol == Proto.TCP && s.State is "ESTABLISHED" or "SYN_SENT" or "SYN_RCVD" or "CLOSE_WAIT" or "FIN_WAIT1" or "FIN_WAIT2")
            {
                active[s.Pid] = active.GetValueOrDefault(s.Pid) + 1;
                if (!IPAddress.IsLoopback(s.RemoteAddress))
                    (remotes.TryGetValue(s.Pid, out var set) ? set : remotes[s.Pid] = new()).Add((s.RemoteAddress, s.RemotePort));
            }
            else if (s.State is "LISTEN" or "BOUND")
                listen[s.Pid] = listen.GetValueOrDefault(s.Pid) + 1;
        }
        foreach (var f in sample.Flows.Values)
        {
            if (f.Key.Protocol != Proto.UDP || now - f.LastSeenTicks > 15_000) continue;
            active[f.Key.Pid] = active.GetValueOrDefault(f.Key.Pid) + 1;
            if (!IPAddress.IsLoopback(f.Key.Remote))
                (remotes.TryGetValue(f.Key.Pid, out var set) ? set : remotes[f.Key.Pid] = new()).Add((f.Key.Remote, f.Key.RemotePort));
        }

        foreach (var item in Processes)
        {
            sample.PerPid.TryGetValue(item.Pid, out var ps);
            item.RecvKBps = (ps?.RecvBps ?? 0) / 1024;
            item.SendKBps = (ps?.SendBps ?? 0) / 1024;
            item.TotalRecv = ps?.TotalRecv ?? 0;
            item.TotalSent = ps?.TotalSent ?? 0;
            item.ConnectionCount = active.GetValueOrDefault(item.Pid);
            item.ListenCount = listen.GetValueOrDefault(item.Pid);
            if (remotes.TryGetValue(item.Pid, out var r))
            {
                foreach (var ep in r)
                    if (!item.RecentRemotes.Contains(ep) && item.RecentRemotes.Count < 50) item.RecentRemotes.Add(ep);
            }
        }
    }

    private void UpdateConnections()
    {
        var sel = Selected;
        var sample = _lastSample;
        if (sel == null || sample == null)
        {
            if (Connections.Count > 0) Connections.Clear();
            return;
        }

        long now = Environment.TickCount64;
        var flows = sample.Flows.Values.Where(f => f.Key.Pid == sel.Pid).ToDictionary(f => f.Key);
        var rows = new Dictionary<string, (string Proto, IPAddress Local, int LPort, IPAddress? Remote, int RPort, string State, FlowStat? Flow)>();

        foreach (var s in sample.Sockets)
        {
            if (s.Pid != sel.Pid) continue;
            if (s.Protocol == Proto.TCP)
            {
                if (s.State == "LISTEN" && !ShowListening) continue;
                var fk = new FlowKey(sel.Pid, Proto.TCP, s.LocalPort, s.RemoteAddress, s.RemotePort);
                flows.Remove(fk, out var flow);
                bool listening = s.State == "LISTEN";
                rows.TryAdd($"TCP|{s.LocalAddress}|{s.LocalPort}|{s.RemoteAddress}|{s.RemotePort}",
                    ("TCP", s.LocalAddress, s.LocalPort, listening ? null : s.RemoteAddress, s.RemotePort, s.State, flow));
            }
            else if (ShowListening)
            {
                rows.TryAdd($"UDP|{s.LocalAddress}|{s.LocalPort}|*",
                    ("UDP", s.LocalAddress, s.LocalPort, null, 0, "BOUND", null));
            }
        }

        // Flows seen by ETW but no longer in (or never in) the socket table: UDP peers and recently closed TCP
        foreach (var f in flows.Values)
        {
            if (now - f.LastSeenTicks > 15_000) continue;
            var proto = f.Key.Protocol.ToString();
            rows.TryAdd($"{proto}|{f.Local}|{f.Key.LocalPort}|{f.Key.Remote}|{f.Key.RemotePort}",
                (proto, f.Local, f.Key.LocalPort, f.Key.Remote, f.Key.RemotePort,
                 f.Key.Protocol == Proto.UDP ? "ACTIVE" : "CLOSED (recent)", f));
        }

        var existing = Connections.ToDictionary(c => c.Key);
        foreach (var c in existing.Values)
            if (!rows.ContainsKey(c.Key)) Connections.Remove(c);

        foreach (var (key, r) in rows)
        {
            if (!existing.TryGetValue(key, out var item))
            {
                var local = r.Local.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{r.Local}]:{r.LPort}" : $"{r.Local}:{r.LPort}";
                item = new ConnectionItem(key, r.Proto, local, r.Remote, r.RPort);
                Connections.Add(item);
            }
            item.State = r.State;
            item.RecvKBps = (r.Flow?.RecvBps ?? 0) / 1024;
            item.SendKBps = (r.Flow?.SendBps ?? 0) / 1024;
            item.TotalRecv = r.Flow?.TotalRecv ?? 0;
            item.TotalSent = r.Flow?.TotalSent ?? 0;
            if (r.Remote != null)
                item.RemoteHost = Settings.ResolveHostnames ? (_dns.Get(r.Remote) ?? "resolving…") : "";
        }
    }

    private void UpdateDetails()
    {
        var sel = Selected;
        if (sel == null) { Details = "Select a process to see details."; return; }
        var sb = new StringBuilder();
        sb.AppendLine($"{sel.Name}   (PID {sel.Pid})");
        sb.AppendLine($"Parent:            {(sel.ParentName != "" ? sel.ParentName : "?")} (PID {sel.ParentPid})");
        sb.AppendLine($"Started:           {sel.StartTime:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"Memory:            {sel.MemoryMB:N1} MB");
        sb.AppendLine($"Command line:      {sel.CommandLine}");
        sb.AppendLine($"Network:           ↓ {sel.RecvKBps:N1} kB/s  ↑ {sel.SendKBps:N1} kB/s   total ↓ {Fmt.Bytes(sel.TotalRecv)}  ↑ {Fmt.Bytes(sel.TotalSent)}   ({sel.ConnectionCount} active, {sel.ListenCount} listening)");
        sb.AppendLine();
        sel.File.AppendDetails(sb);
        var text = sb.ToString();
        if (text != Details) Details = text;
    }

    // ─────────────────────────── analysis pipeline ───────────────────────────

    private async Task LocalWorker()
    {
        await foreach (var fa in _localQueue.Reader.ReadAllAsync())
        {
            LocalResult r;
            System.Windows.Media.ImageSource? icon = null;
            try
            {
                r = await Task.Run(() =>
                {
                    icon = IconLoader.Load(fa.FilePath);
                    return FileInspector.Inspect(fa.FilePath, fa.ProcessName);
                });
            }
            catch (Exception ex) { r = new LocalResult { Error = ex.Message }; }

            fa.Icon = icon;
            fa.ApplyLocal(r);
            if (fa.Sha256 != null)
            {
                if (_cache.GetVt(fa.Sha256) is { } vt) fa.Vt = vt;
                if (_cache.GetAi(fa.Sha256) is { } ai) fa.Ai = ai;
            }

            bool auto = Settings.AutoOnline switch
            {
                AutoOnlineMode.All => true,
                AutoOnlineMode.SuspiciousOnly => fa.LocalScore >= 20,
                _ => false
            };
            if (auto) RequestOnline(fa, force: false, quiet: true);
        }
    }

    public void RequestOnline(FileAnalysis fa, bool force, bool quiet = false)
    {
        bool hasVt = Settings.EffectiveVtKey != "", hasAi = Settings.EffectiveOpenAiKey != "";
        if (!hasVt && !hasAi)
        {
            if (!quiet) Status = "Add a VirusTotal and/or OpenAI API key in Settings first.";
            return;
        }
        if (fa.FilePath == null || !fa.LocalDone) return;
        if (fa.OnlineQueued) return;
        if (!force && (fa.Vt != null || !hasVt) && (fa.Ai != null || !hasAi)) return;

        fa.OnlineQueued = true;
        fa.OnlineState = "Queued";
        _onlineQueue.Writer.TryWrite((fa, force));
    }

    public void AnalyzeAllOnline(bool onlySuspicious)
    {
        int n = 0;
        foreach (var fa in _files.Values.Where(f => f.FilePath != null && f.LocalDone)
                     .Where(f => !onlySuspicious || f.LocalScore >= 20 || f.RiskScore >= 20)
                     .OrderByDescending(f => f.RiskScore))
        {
            bool before = fa.OnlineQueued;
            RequestOnline(fa, force: false);
            if (!before && fa.OnlineQueued) n++;
        }
        Status = $"Queued {n} executables for online analysis.";
    }

    private async Task OnlineWorker()
    {
        await foreach (var (fa, force) in _onlineQueue.Reader.ReadAllAsync())
        {
            var settings = Settings;
            if (fa.Sha256 != null && settings.EffectiveVtKey != "" && (force || fa.Vt == null))
            {
                try
                {
                    fa.OnlineState = "VirusTotal…";
                    var vt = await _vt.LookupAsync(settings.EffectiveVtKey, fa.Sha256, settings.VtRequestsPerMinute);
                    fa.VtError = null;
                    fa.Vt = vt;
                    _cache.SetVt(fa.Sha256, vt);
                }
                catch (Exception ex) { fa.VtError = ex.Message; }
            }

            if (settings.EffectiveOpenAiKey != "" && (force || fa.Ai == null))
            {
                try
                {
                    fa.OnlineState = "Asking AI…";
                    var ai = await _ai.AnalyzeAsync(settings.EffectiveOpenAiKey, settings.OpenAiModel, settings.UseWebSearch, BuildAiContext(fa, settings));
                    fa.AiError = null;
                    fa.Ai = ai;
                    if (fa.Sha256 != null) _cache.SetAi(fa.Sha256, ai);
                }
                catch (Exception ex) { fa.AiError = ex.Message; }
            }

            fa.OnlineQueued = false;
            fa.OnlineState = fa.VtError != null || fa.AiError != null ? "Online check failed (see details)" : "Checked";
            _cache.Save();
        }
    }

    private string BuildAiContext(FileAnalysis fa, AppSettings settings)
    {
        // Everything below except hashes/numbers is attacker-controllable: cap lengths and strip control
        // characters so a crafted version resource or command line can't smuggle long instructions to the model.
        static string? U(string? s, int max = 200)
        {
            if (string.IsNullOrEmpty(s)) return s;
            var clean = new string(s.Where(c => !char.IsControl(c)).ToArray());
            return clean.Length > max ? clean[..max] + "…[truncated]" : clean;
        }

        var procs = Processes.Where(p => p.File == fa).Take(5).ToList();
        var endpoints = procs.SelectMany(p => p.RecentRemotes).Distinct().Take(20)
            .Select(ep => new { ip = ep.Ip.ToString(), port = ep.Port, hostname = U(_dns.Get(ep.Ip) ?? "", 120) })
            .ToList();

        var ctx = new
        {
            file_name = U(fa.FileName, 120),
            path = U(fa.FilePath, 300),
            sha256 = fa.Sha256,
            size_bytes = fa.Size,
            last_modified_utc = fa.LastWriteUtc,
            version_info = new { company = U(fa.Company), product = U(fa.Product), description = U(fa.Description), version = U(fa.FileVersion, 60), original_filename = U(fa.OriginalFilename, 120) },
            signature = new { status = fa.SignatureStatus.ToString(), signer = U(fa.Signer), via_catalog = fa.CatalogSigned, detail = U(fa.SignatureDetail) },
            local_heuristic_findings = fa.LocalFlags.Select(f => f.Text).ToList(),
            virustotal = fa.Vt == null ? null : new
            {
                found = fa.Vt.Found, malicious = fa.Vt.Malicious, suspicious = fa.Vt.Suspicious,
                total_engines = fa.Vt.TotalEngines, threat_label = U(fa.Vt.ThreatLabel, 120), known_as = U(fa.Vt.MeaningfulName, 120)
            },
            running_instances = procs.Select(p => new
            {
                pid = p.Pid,
                parent_process = U(p.ParentName, 120),
                started = p.StartTime,
                command_line = settings.IncludeCommandLine ? U(p.CommandLine, 500) : null,
                listening_ports = p.ListenCount
            }).ToList(),
            remote_endpoints = endpoints
        };
        return JsonSerializer.Serialize(ctx, new JsonSerializerOptions { WriteIndented = true });
    }

    // ─────────────────────────── filtering / actions ───────────────────────────

    private bool FilterProcess(object o)
    {
        if (o is not ProcessItem p) return false;
        if (OnlyNetwork && p.ConnectionCount == 0 && p.ListenCount == 0 && p.RecvKBps == 0 && p.SendKBps == 0) return false;
        if (HideLowRisk && p.File.LocalDone && p.File.RiskLevel == "Low") return false;
        if (string.IsNullOrWhiteSpace(FilterText)) return true;
        var t = FilterText.Trim();
        return p.Name.Contains(t, StringComparison.OrdinalIgnoreCase)
               || p.Pid.ToString() == t
               || (p.ImagePath?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false)
               || p.File.Publisher.Contains(t, StringComparison.OrdinalIgnoreCase)
               || (p.File.Description?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    public async Task CheckFirewallAsync(FileAnalysis fa, string path)
    {
        try { fa.FirewallBlocked = await FirewallService.IsBlockedAsync(path); }
        catch { }
    }

    public void ApplySettings(AppSettings s)
    {
        Settings = s;
        SettingsStore.Save(s);
        Status = "Settings saved.";
    }

    public void ClearCache()
    {
        _cache.Clear();
        Status = "Online result cache cleared.";
    }

    public IEnumerable<ExportService.ProcExport> BuildExport()
    {
        var sample = _lastSample;
        foreach (var p in Processes.OrderByDescending(p => p.File.RiskScore))
        {
            var conns = new List<ExportService.ConnExport>();
            if (sample != null)
            {
                foreach (var s in sample.Sockets.Where(s => s.Pid == p.Pid))
                {
                    bool bound = s.State is "LISTEN" or "BOUND";
                    conns.Add(new ExportService.ConnExport(s.Protocol.ToString(), $"{s.LocalAddress}:{s.LocalPort}",
                        bound ? "*" : s.RemoteAddress.ToString(), bound ? 0 : s.RemotePort,
                        bound ? "" : _dns.Get(s.RemoteAddress) ?? "", s.State));
                }
                foreach (var f in sample.Flows.Values.Where(f => f.Key.Pid == p.Pid && f.Key.Protocol == Proto.UDP))
                    conns.Add(new ExportService.ConnExport("UDP", $"{f.Local}:{f.Key.LocalPort}", f.Key.Remote.ToString(),
                        f.Key.RemotePort, _dns.Get(f.Key.Remote) ?? "", "ACTIVE"));
            }
            var fa = p.File;
            yield return new ExportService.ProcExport(
                p.Pid, p.Name, p.ParentPid, p.ParentName, p.ImagePath, Settings.IncludeCommandLine ? p.CommandLine : null, p.StartTime,
                fa.Sha256, fa.SignatureText, fa.Signer, fa.Company, fa.Product, fa.Description, fa.FileVersion,
                fa.RiskScore, fa.RiskLevel, fa.RiskFactors,
                fa.Vt == null ? null : fa.VtText, fa.Ai?.Verdict, fa.Ai?.Confidence, fa.Ai?.Identity, fa.Ai?.Purpose, fa.Ai?.Recommendation,
                p.RecvKBps, p.SendKBps, p.TotalRecv, p.TotalSent, conns);
        }
    }

    public void Dispose()
    {
        _timer.Stop();
        _cache.Save();
        _net.Dispose();
        _http.Dispose();
    }
}
