# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
*Security* tab → *Report a vulnerability* (private vulnerability reporting).
Include the affected version, steps to reproduce and the impact. You will get an answer within a few days.

## Supported versions

Only the latest release receives security fixes.

## Security model in short

- The app runs **elevated**, so it is installed per-machine into Program Files, where only administrators can write.
- Online results (VirusTotal and AI verdicts) are cached in `%ProgramData%\WindowsProcessIdentifier`, which only
  Administrators and SYSTEM can access. Non-elevated software therefore can't plant fake "clean" verdicts.
- API keys are encrypted with Windows DPAPI for the current user (`%APPDATA%\WindowsProcessIdentifier`).
  VirusTotal receives only SHA-256 hashes; files are never uploaded.
- File metadata sent to the AI is treated as untrusted (prompt injection). An AI verdict can raise the risk of any
  file, but lowers it only for files with a valid Authenticode signature.
- Releases are Authenticode-signed (Azure Artifact Signing) and carry a Sigstore build-provenance attestation.

See [docs/SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) for the latest audit.
