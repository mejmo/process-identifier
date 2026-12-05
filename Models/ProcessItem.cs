using System.Net;

namespace ProcessIdentifier;

public sealed class ProcessItem : ObservableObject
{
    public ProcessItem(ProcInfo p, FileAnalysis file)
    {
        Pid = p.Pid;
        ParentPid = p.ParentPid;
        Name = p.Name;
        ImagePath = p.Path;
        CommandLine = p.CommandLine;
        StartTime = p.StartTime;
        _memoryMB = p.MemoryMB;
        File = file;
    }

    public int Pid { get; }
    public int ParentPid { get; }
    public string Name { get; }
    public string? ImagePath { get; }
    public string? CommandLine { get; }
    public DateTime? StartTime { get; }
    public FileAnalysis File { get; }

    private string _parentName = "";
    public string ParentName { get => _parentName; set => Set(ref _parentName, value); }

    private double _memoryMB;
    public double MemoryMB { get => _memoryMB; set => Set(ref _memoryMB, Math.Round(value, 1)); }

    private int _connectionCount;
    public int ConnectionCount { get => _connectionCount; set => Set(ref _connectionCount, value); }

    private int _listenCount;
    public int ListenCount { get => _listenCount; set => Set(ref _listenCount, value); }

    private double _recvKBps;
    public double RecvKBps { get => _recvKBps; set => Set(ref _recvKBps, Math.Round(value, 1)); }

    private double _sendKBps;
    public double SendKBps { get => _sendKBps; set => Set(ref _sendKBps, Math.Round(value, 1)); }

    private long _totalRecv;
    public long TotalRecv { get => _totalRecv; set { if (Set(ref _totalRecv, value)) OnPropertyChanged(nameof(TotalRecvText)); } }

    private long _totalSent;
    public long TotalSent { get => _totalSent; set { if (Set(ref _totalSent, value)) OnPropertyChanged(nameof(TotalSentText)); } }

    public string TotalRecvText => _totalRecv == 0 ? "" : Fmt.Bytes(_totalRecv);
    public string TotalSentText => _totalSent == 0 ? "" : Fmt.Bytes(_totalSent);

    /// <summary>Distinct remote endpoints seen recently (for AI context / export).</summary>
    public List<(IPAddress Ip, int Port)> RecentRemotes { get; set; } = new();
}

public sealed class ConnectionItem : ObservableObject
{
    public ConnectionItem(string key, string protocol, string localEndpoint, IPAddress? remoteIp, int remotePort)
    {
        Key = key;
        Protocol = protocol;
        LocalEndpoint = localEndpoint;
        RemoteIp = remoteIp;
        RemotePort = remotePort;
    }

    public string Key { get; }
    public string Protocol { get; }
    public string LocalEndpoint { get; }
    public IPAddress? RemoteIp { get; }
    public string RemoteAddress => RemoteIp == null ? "*" : RemoteIp.ToString();
    public int RemotePort { get; }
    public string RemotePortText => RemoteIp == null ? "" : RemotePort.ToString();

    private string _state = "";
    public string State { get => _state; set => Set(ref _state, value); }

    private string _remoteHost = "";
    public string RemoteHost { get => _remoteHost; set => Set(ref _remoteHost, value); }

    private double _recvKBps;
    public double RecvKBps { get => _recvKBps; set => Set(ref _recvKBps, Math.Round(value, 1)); }

    private double _sendKBps;
    public double SendKBps { get => _sendKBps; set => Set(ref _sendKBps, Math.Round(value, 1)); }

    private long _totalRecv;
    public long TotalRecv { get => _totalRecv; set { if (Set(ref _totalRecv, value)) OnPropertyChanged(nameof(TotalRecvText)); } }

    private long _totalSent;
    public long TotalSent { get => _totalSent; set { if (Set(ref _totalSent, value)) OnPropertyChanged(nameof(TotalSentText)); } }

    public string TotalRecvText => _totalRecv == 0 ? "" : Fmt.Bytes(_totalRecv);
    public string TotalSentText => _totalSent == 0 ? "" : Fmt.Bytes(_totalSent);
}
