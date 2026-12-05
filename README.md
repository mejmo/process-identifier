<p align="center">
  <img src="Assets/logo.png" width="140" alt="Windows Process Identifier logo">
</p>

<h1 align="center">Windows Process Identifier</h1>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/.NET-9.0-512BD4?logo=dotnet&logoColor=white" alt=".NET 9">
  <img src="https://img.shields.io/badge/C%23-WPF-239120?logo=csharp&logoColor=white" alt="C# WPF">
  <img src="https://img.shields.io/badge/AI-OpenAI-412991?logo=openai&logoColor=white" alt="OpenAI">
  <img src="https://img.shields.io/badge/reputation-VirusTotal-394EFF?logo=virustotal&logoColor=white" alt="VirusTotal">
  <img src="https://img.shields.io/badge/network-ETW%20live%20traffic-0E7490" alt="ETW">
  <img src="https://img.shields.io/badge/runs%20as-Administrator-B91C1C" alt="Administrator">
</p>

<p align="center">
  See what every running process really is, whether its executable can be trusted, and who it talks to.
</p>

---

<p align="center">
  <img src="docs/screenshots/main.png" alt="Main window: process list with risk, signature and VirusTotal badges, and the selected process's connections" width="900">
</p>

## Features

- **Integrity:** Authenticode signature (embedded and Windows catalog), SHA-256 hash, version info, and warning signs such as system names in the wrong folder, look-alike names, Temp/Downloads locations, double extensions, renamed or deleted files.
- **Identification:** VirusTotal hash lookup (files are never uploaded) plus an OpenAI verdict with optional web search.
- **Risk score:** 0–100, with every contributing factor listed.
- **Network:** connections per process with remote IP, reverse-DNS hostname, state, and live **kB/s** per connection (ETW kernel tracing).
- **Actions:** kill the process, open its file location or properties, block or unblock it in Windows Firewall, export a JSON or CSV report.

## Run

```powershell
dotnet run -c Release
```

The app asks for administrator rights. It needs them for traffic measurement, full process paths and firewall rules.
Open **Settings** to add an OpenAI and a VirusTotal API key. Keys are encrypted with Windows DPAPI under
`%APPDATA%\WindowsProcessIdentifier` and are never stored in the repository.

<p align="center">
  <img src="docs/screenshots/settings.png" alt="Settings window" width="460">
</p>

## Privacy

VirusTotal receives only file hashes. OpenAI receives file metadata, signer, heuristic findings and remote endpoints.
Command lines are sent only if you enable that in Settings.
