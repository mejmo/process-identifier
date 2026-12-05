using System.Diagnostics;
using System.Management;

namespace ProcessIdentifier;

/// <summary>
/// Enumerates processes. Cheap Process.GetProcesses() every refresh; WMI (parent PID,
/// command line, image path, start time) is queried only when new processes appear.
/// </summary>
public sealed class ProcessEnumerator
{
    private sealed class Meta
    {
        public string ProcName = "";
        public string Name = "";
        public int ParentPid;
        public string? Path;
        public string? CommandLine;
        public DateTime? Start;
    }

    private readonly Dictionary<int, Meta> _meta = new();

    public List<ProcInfo> Snapshot()
    {
        var procs = Process.GetProcesses();
        try
        {
            bool needWmi = procs.Any(p => !_meta.TryGetValue(p.Id, out var m) || m.ProcName != p.ProcessName);
            if (needWmi) LoadWmi(procs);

            var result = new List<ProcInfo>(procs.Length);
            var alive = new HashSet<int>();
            foreach (var p in procs)
            {
                alive.Add(p.Id);
                if (!_meta.TryGetValue(p.Id, out var m) || m.ProcName != p.ProcessName)
                {
                    m = new Meta { ProcName = p.ProcessName, Name = p.Id <= 4 ? p.ProcessName : p.ProcessName + ".exe", Path = NativeMethods.QueryProcessPath(p.Id) };
                    try { m.Start = p.StartTime; } catch { }
                    _meta[p.Id] = m;
                }

                double mem = 0;
                try { mem = p.WorkingSet64 / 1048576.0; } catch { }
                result.Add(new ProcInfo(p.Id, m.ParentPid, m.Name, m.Path, m.CommandLine, m.Start, mem));
            }

            foreach (var dead in _meta.Keys.Where(k => !alive.Contains(k)).ToList()) _meta.Remove(dead);
            return result;
        }
        finally
        {
            foreach (var p in procs) p.Dispose();
        }
    }

    private void LoadWmi(Process[] procs)
    {
        var byPid = procs.ToDictionary(p => p.Id);
        try
        {
            // Query only the new processes (a full Win32_Process query with command lines costs ~0.5 s of WMI CPU)
            var newPids = procs.Where(p => !_meta.TryGetValue(p.Id, out var m) || m.ProcName != p.ProcessName)
                               .Select(p => p.Id).ToList();
            string where = newPids.Count is > 0 and <= 40
                ? " WHERE " + string.Join(" OR ", newPids.Select(id => "ProcessId=" + id))
                : "";
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process" + where);
            using var results = searcher.Get();
            foreach (ManagementObject mo in results)
            {
                using (mo)
                {
                    int pid = Convert.ToInt32(mo["ProcessId"]);
                    if (!byPid.TryGetValue(pid, out var p)) continue;
                    if (_meta.TryGetValue(pid, out var existing) && existing.ProcName == p.ProcessName) continue;

                    var m = new Meta
                    {
                        ProcName = p.ProcessName,
                        Name = mo["Name"] as string ?? p.ProcessName,
                        ParentPid = Convert.ToInt32(mo["ParentProcessId"]),
                        Path = NativeMethods.NormalizePath(mo["ExecutablePath"] as string),
                        CommandLine = mo["CommandLine"] as string
                    };
                    if (string.IsNullOrEmpty(m.Path) || !System.IO.Path.IsPathRooted(m.Path))
                        m.Path = NativeMethods.QueryProcessPath(pid);
                    if (mo["CreationDate"] is string cd)
                    {
                        try { m.Start = ManagementDateTimeConverter.ToDateTime(cd); } catch { }
                    }
                    _meta[pid] = m;
                }
            }
        }
        catch
        {
            // WMI unavailable – fall back to per-process info in Snapshot()
        }
    }
}
