using System.Net;
using System.Runtime.InteropServices;

namespace ProcessIdentifier;

public enum Proto { TCP, UDP }

/// <summary>One row of the OS TCP/UDP socket tables.</summary>
public readonly record struct SocketRow(Proto Protocol, int Pid, IPAddress LocalAddress, int LocalPort,
    IPAddress RemoteAddress, int RemotePort, string State);

/// <summary>Reads the TCP/UDP owner-PID tables via GetExtendedTcpTable / GetExtendedUdpTable.</summary>
internal static class IpHelper
{
    private const int AF_INET = 2, AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5, UDP_TABLE_OWNER_PID = 1;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    private static readonly string[] TcpStates =
    {
        "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
        "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"
    };

    public static List<SocketRow> GetAll()
    {
        var list = new List<SocketRow>(512);
        ReadTable(true, AF_INET, list);
        ReadTable(true, AF_INET6, list);
        ReadTable(false, AF_INET, list);
        ReadTable(false, AF_INET6, list);
        return list;
    }

    private static uint Call(bool tcp, IntPtr buf, ref int size, int af) => tcp
        ? GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        : GetExtendedUdpTable(buf, ref size, false, af, UDP_TABLE_OWNER_PID, 0);

    private static void ReadTable(bool tcp, int af, List<SocketRow> output)
    {
        int size = 0;
        Call(tcp, IntPtr.Zero, ref size, af);
        for (int attempt = 0; attempt < 5; attempt++)
        {
            size += 8192;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                uint rc = Call(tcp, buf, ref size, af);
                if (rc == 0)
                {
                    int count = Marshal.ReadInt32(buf);
                    Parse(tcp, af, buf + 4, count, output);
                    return;
                }
                if (rc != ERROR_INSUFFICIENT_BUFFER) return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    private static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    private static IPAddress V4(IntPtr p) => new((long)(uint)Marshal.ReadInt32(p));

    private static IPAddress V6(IntPtr p)
    {
        var b = new byte[16];
        Marshal.Copy(p, b, 0, 16);
        return Normalize(new IPAddress(b));
    }

    public static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static void Parse(bool tcp, int af, IntPtr rows, int count, List<SocketRow> output)
    {
        if (tcp && af == AF_INET)
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr r = rows + i * 24;
                int state = Marshal.ReadInt32(r);
                output.Add(new SocketRow(Proto.TCP, Marshal.ReadInt32(r + 20),
                    V4(r + 4), Port(Marshal.ReadInt32(r + 8)),
                    V4(r + 12), Port(Marshal.ReadInt32(r + 16)),
                    state is > 0 and < 13 ? TcpStates[state] : "?"));
            }
        }
        else if (tcp)
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr r = rows + i * 56;
                int state = Marshal.ReadInt32(r + 48);
                output.Add(new SocketRow(Proto.TCP, Marshal.ReadInt32(r + 52),
                    V6(r), Port(Marshal.ReadInt32(r + 20)),
                    V6(r + 24), Port(Marshal.ReadInt32(r + 44)),
                    state is > 0 and < 13 ? TcpStates[state] : "?"));
            }
        }
        else if (af == AF_INET)
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr r = rows + i * 12;
                output.Add(new SocketRow(Proto.UDP, Marshal.ReadInt32(r + 8),
                    V4(r), Port(Marshal.ReadInt32(r + 4)), IPAddress.Any, 0, "BOUND"));
            }
        }
        else
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr r = rows + i * 28;
                output.Add(new SocketRow(Proto.UDP, Marshal.ReadInt32(r + 24),
                    V6(r), Port(Marshal.ReadInt32(r + 20)), IPAddress.IPv6Any, 0, "BOUND"));
            }
        }
    }
}
