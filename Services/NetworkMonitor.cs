using System.Collections.Concurrent;
using System.Net;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace ProcessIdentifier;

public readonly record struct FlowKey(int Pid, Proto Protocol, int LocalPort, IPAddress Remote, int RemotePort);

public sealed record FlowStat(FlowKey Key, IPAddress Local, double RecvBps, double SendBps,
    long TotalRecv, long TotalSent, long LastSeenTicks);

public sealed class PidStat
{
    public double RecvBps, SendBps;
    public long TotalRecv, TotalSent;
}

public sealed record NetSample(List<SocketRow> Sockets, Dictionary<FlowKey, FlowStat> Flows, Dictionary<int, PidStat> PerPid);

/// <summary>
/// Per-process / per-connection traffic using the ETW kernel TCP/IP provider
/// (the same data source Resource Monitor uses). Requires administrator rights.
/// </summary>
public sealed class NetworkMonitor : IDisposable
{
    private sealed class Counter
    {
        public long Recv, Sent, TotalRecv, TotalSent, LastSeen;
        public IPAddress Local = IPAddress.Any;
    }

    private const string SessionName = "WinProcessIdentifier-NetTrace";

    private readonly ConcurrentDictionary<FlowKey, Counter> _flows = new();
    private readonly ConcurrentDictionary<int, long[]> _pidTotals = new();
    private TraceEventSession? _session;
    private DateTime _lastSample = DateTime.UtcNow;

    public string EtwStatus { get; private set; } = "ETW not started";
    public bool EtwRunning { get; private set; }

    public void Start()
    {
        try
        {
            if (TraceEventSession.IsElevated() != true)
            {
                EtwStatus = "Not running as administrator – kB/s unavailable";
                return;
            }

            _session = new TraceEventSession(SessionName) { StopOnDispose = true };
            _session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            var k = _session.Source.Kernel;

            // Kernel TcpIp events: saddr/sport = local, daddr/dport = remote (for both directions)
            k.TcpIpRecv += d => Add(d.ProcessID, Proto.TCP, d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.TcpIpSend += d => Add(d.ProcessID, Proto.TCP, d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.TcpIpRecvIPV6 += d => Add(d.ProcessID, Proto.TCP, d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.TcpIpSendIPV6 += d => Add(d.ProcessID, Proto.TCP, d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.UdpIpRecv += d => Add(d.ProcessID, Proto.UDP, d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.UdpIpSend += d => Add(d.ProcessID, Proto.UDP, d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.UdpIpRecvIPV6 += d => Add(d.ProcessID, Proto.UDP, d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.UdpIpSendIPV6 += d => Add(d.ProcessID, Proto.UDP, d.saddr, d.sport, d.daddr, d.dport, d.size, true);

            var thread = new Thread(() =>
            {
                try { _session.Source.Process(); }
                catch (Exception ex) { EtwStatus = "ETW stopped: " + ex.Message; }
                EtwRunning = false;
            }) { IsBackground = true, Name = "ETW network trace" };
            thread.Start();

            EtwRunning = true;
            EtwStatus = "ETW live traffic";
        }
        catch (Exception ex)
        {
            EtwStatus = "ETW failed: " + ex.Message;
            EtwRunning = false;
        }
    }

    private void Add(int pid, Proto proto, IPAddress? local, int lport, IPAddress? remote, int rport, int size, bool send)
    {
        if (pid < 0 || remote == null) return;
        remote = IpHelper.Normalize(remote);
        var key = new FlowKey(pid, proto, lport, remote, rport);
        // static factory + argument: no closure allocation per packet (this runs for every packet on the machine)
        var c = _flows.GetOrAdd(key, static (_, l) => new Counter { Local = l != null ? IpHelper.Normalize(l) : IPAddress.Any }, local);
        if (send)
        {
            Interlocked.Add(ref c.Sent, size);
            Interlocked.Add(ref c.TotalSent, size);
        }
        else
        {
            Interlocked.Add(ref c.Recv, size);
            Interlocked.Add(ref c.TotalRecv, size);
        }
        c.LastSeen = Environment.TickCount64;

        var t = _pidTotals.GetOrAdd(pid, static _ => new long[2]);
        Interlocked.Add(ref t[send ? 1 : 0], size);
        Interlocked.Increment(ref _events);
    }

    private long _events;
    public double EventsPerSec { get; private set; }
    public long EventsLost => _session?.EventsLost ?? 0;
    public int FlowCount => _flows.Count;

    /// <summary>Take a sample: socket tables + traffic rates since the previous sample.</summary>
    public NetSample Sample()
    {
        var now = DateTime.UtcNow;
        double secs = Math.Max(0.2, (now - _lastSample).TotalSeconds);
        _lastSample = now;
        EventsPerSec = Interlocked.Exchange(ref _events, 0) / secs;
        long cutoff = Environment.TickCount64 - 60_000;

        var flows = new Dictionary<FlowKey, FlowStat>();
        var perPid = new Dictionary<int, PidStat>();

        foreach (var kv in _flows)
        {
            var c = kv.Value;
            long r = Interlocked.Exchange(ref c.Recv, 0);
            long s = Interlocked.Exchange(ref c.Sent, 0);
            if (r == 0 && s == 0 && c.LastSeen < cutoff)
            {
                _flows.TryRemove(kv.Key, out _);
                continue;
            }

            flows[kv.Key] = new FlowStat(kv.Key, c.Local, r / secs, s / secs,
                Interlocked.Read(ref c.TotalRecv), Interlocked.Read(ref c.TotalSent), c.LastSeen);

            if (!perPid.TryGetValue(kv.Key.Pid, out var ps)) perPid[kv.Key.Pid] = ps = new PidStat();
            ps.RecvBps += r / secs;
            ps.SendBps += s / secs;
        }

        foreach (var kv in _pidTotals)
        {
            if (!perPid.TryGetValue(kv.Key, out var ps)) perPid[kv.Key] = ps = new PidStat();
            ps.TotalRecv = Interlocked.Read(ref kv.Value[0]);
            ps.TotalSent = Interlocked.Read(ref kv.Value[1]);
        }

        return new NetSample(IpHelper.GetAll(), flows, perPid);
    }

    public void ForgetPid(int pid) => _pidTotals.TryRemove(pid, out _);

    public void Dispose()
    {
        try { _session?.Dispose(); } catch { }
        _session = null;
    }
}

/// <summary>Cached, throttled reverse-DNS lookups.</summary>
/// <remarks>
/// Reverse lookups block a thread (Windows getnameinfo is synchronous). They run on a few dedicated
/// threads with a bounded queue, so slow or unreachable DNS can never starve the .NET thread pool.
/// </remarks>
public sealed class HostnameResolver
{
    private const int Workers = 4;
    private readonly ConcurrentDictionary<IPAddress, string?> _cache = new();
    private readonly System.Collections.Concurrent.BlockingCollection<IPAddress> _queue = new(boundedCapacity: 256);

    public HostnameResolver()
    {
        for (int i = 0; i < Workers; i++)
            new Thread(Work) { IsBackground = true, Name = "Reverse DNS " + i, Priority = ThreadPriority.BelowNormal }.Start();
    }

    public int Pending => _queue.Count;

    /// <returns>Hostname, "" when it has none, or null while the lookup is still running.</returns>
    public string? Get(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return "localhost";
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return "";
        if (_cache.TryGetValue(ip, out var h)) return h;
        if (_cache.TryAdd(ip, null) && !_queue.TryAdd(ip))
            _cache.TryRemove(ip, out _); // queue full – try again on a later refresh
        return null;
    }

    private void Work()
    {
        foreach (var ip in _queue.GetConsumingEnumerable())
        {
            string name = "";
            try
            {
                name = Dns.GetHostEntry(ip).HostName;
                if (name == ip.ToString()) name = "";
            }
            catch { }
            _cache[ip] = name;
        }
    }
}
