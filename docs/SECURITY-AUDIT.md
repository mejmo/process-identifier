# Security audit — 2026-12-05

Scope: the whole application (≈ 3,000 lines of C#/XAML), its dependencies, and the build/release process.
Threat model: the app runs **as administrator** and processes data controlled by potentially malicious programs
(file names, version resources, command lines, network peers) and by online services.

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| H1 | High | **Prompt injection lowers risk.** File name, version info and command line, all controlled by the program's author, were sent to the AI, and a "legitimate" verdict reduced the risk score. Malware could talk the model into clearing itself. | Fixed: an AI verdict can lower risk only for validly signed files; the prompt marks metadata as untrusted; fields are length-capped and stripped of control characters. |
| H2 | High | **Cache poisoning across the privilege boundary.** The elevated app read VirusTotal and AI verdicts from `%APPDATA%`, which any non-elevated process can write, so malware could plant "0 detections / legitimate" for its own hash. | Fixed: cache moved to `%ProgramData%\WindowsProcessIdentifier`, owned by Administrators with a protected ACL (Administrators and SYSTEM only). Files with an untrusted owner are deleted. Without elevation nothing is persisted. |
| M1 | Medium | **Elevated binary in a user-writable location.** Running the admin app from a per-user folder lets non-elevated malware replace it and gain admin rights on the next start. | Fixed: per-machine installer into Program Files (`installer/`). The README says to use the installer. |
| M2 | Medium | **Non-reproducible dependencies.** Floating versions (`3.*`, `9.*`) meant a compromised or broken upstream release would be pulled in silently. | Fixed: exact versions, `packages.lock.json`, locked restore in CI, NuGet audit fails the build on high/critical advisories, Dependabot. |
| M3 | Medium | **No certificate revocation check.** Files signed with a revoked (e.g. stolen) certificate were reported as *Valid*. | Fixed: whole-chain revocation check against cached CRL/OCSP data (no network per file). If the status can't be determined offline, the signature is still checked and marked "revocation status not available offline". |
| M4 | Medium | **API key fragments in error messages.** OpenAI echoes part of a wrong key in error bodies, which were shown in the UI. | Fixed: `sk-…` tokens are masked in displayed errors. |
| L1 | Low | `netsh` command line built from an executable path. Not exploitable, since Windows file names can't contain quotes. | Hardened: explicit validation (fully qualified path, no quotes or control characters). |
| L2 | Low | API keys are protected with DPAPI *CurrentUser*: any process of the same user can decrypt them. | Accepted: inherent to storing a per-user secret. Environment variables are an alternative. |
| L3 | Info | Reverse DNS reveals the contacted IPs to the configured DNS resolver. | Accepted: can be turned off in Settings. |

## Checked and fine

- TLS certificate validation is never disabled; API endpoints are hard-coded HTTPS.
- URLs opened in the browser are built only from validated values (`IPAddress`, hex hash, `Uri.EscapeDataString`).
- JSON from VirusTotal and OpenAI is parsed with `System.Text.Json`, and AI output is displayed as text only.
- Killing processes requires confirmation, with an extra warning for critical system processes.
- No secrets in the repository or its history (gitleaks in CI).
- No known vulnerable NuGet packages (`dotnet list package --vulnerable --include-transitive`).

## Continuous checks (`.github/workflows/security.yml`)

NuGet vulnerabilities, gitleaks (full history), Semgrep (`p/csharp`, `p/secrets`), CodeQL (`security-extended`)
and dependency review on pull requests. They run on every push and PR and weekly. All actions are pinned to commit SHAs.
