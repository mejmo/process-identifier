# Code signing (Azure Artifact Signing)

Releases are signed the same way as **HomeFocus** and **sf-querynator**: one Azure Artifact Signing account
(formerly *Trusted Signing*) and one Entra ID app registration whose client secret GitHub Actions uses.
`.github/workflows/release.yml` signs `WindowsProcessIdentifier.exe` and the installer, then checks both
signatures with `Get-AuthenticodeSignature`. A tag push fails if signing is not configured; a manual run builds unsigned.

## What the repository needs

| Kind | Name | Value |
|---|---|---|
| Secret | `AZURE_TENANT_ID` | Entra ID tenant (directory) ID |
| Secret | `AZURE_CLIENT_ID` | Application (client) ID of the signing app registration |
| Secret | `AZURE_CLIENT_SECRET` | A client secret of that app registration |
| Variable | `AZURE_SIGNING_ENDPOINT` | `https://eus.codesigning.azure.net/` |
| Variable | `AZURE_SIGNING_ACCOUNT` | `Querynator` |
| Variable | `AZURE_SIGNING_PROFILE` | `SFQuerynator` |
| Variable | `AZURE_SIGNING_PUBLISHER` | `DevelMagic s.r.o.` (publisher name shown by the installer) |

The variables are the same values HomeFocus and sf-querynator use. Nothing new has to be created in Azure.

## Setup (reusing the existing Azure resources)

Run these yourself. Secret values are read from the terminal or piped, so they never end up in shell history or logs.

```powershell
# Variables (not secret)
gh variable set AZURE_SIGNING_ENDPOINT  -R mejmo/process-identifier -b "https://eus.codesigning.azure.net/"
gh variable set AZURE_SIGNING_ACCOUNT   -R mejmo/process-identifier -b "Querynator"
gh variable set AZURE_SIGNING_PROFILE   -R mejmo/process-identifier -b "SFQuerynator"
gh variable set AZURE_SIGNING_PUBLISHER -R mejmo/process-identifier -b "DevelMagic s.r.o."
```

Tenant ID and client ID are the same as in the other repositories. If you don't have them at hand:

```powershell
az login
az account show --query tenantId -o tsv
# The app registration that may sign: it holds the "Certificate Profile Signer" role on the signing account
az role assignment list --all --query "[?contains(roleDefinitionName, 'Certificate Profile Signer')].{app:principalName, role:roleDefinitionName, scope:scope}" -o table
```

```powershell
gh secret set AZURE_TENANT_ID -R mejmo/process-identifier   # paste the tenant ID when asked
gh secret set AZURE_CLIENT_ID -R mejmo/process-identifier   # paste the client ID when asked
```

**Client secret:** create a separate secret for this repository (`--append` keeps the ones HomeFocus and
sf-querynator use). It can then be revoked on its own, and it goes straight into GitHub without being displayed:

```powershell
az ad app credential reset --id <CLIENT_ID> --append --display-name "github: process-identifier" --years 1 --query password -o tsv |
  gh secret set AZURE_CLIENT_SECRET -R mejmo/process-identifier
```

Client secrets expire (here after 1 year). When signing starts failing with an authentication error, run the
command above again.

## Releasing

```powershell
git tag v1.0.0
git push origin v1.0.0
```

The workflow publishes a self-contained single-file exe and signs it. It then builds an Inno Setup installer
(per-machine, into Program Files), signs it, verifies both signatures, writes `SHA256SUMS.txt`, creates a
Sigstore build-provenance attestation and publishes a GitHub release.

Verify a downloaded installer:

```powershell
Get-AuthenticodeSignature .\WindowsProcessIdentifier-Setup-1.0.0.exe | Format-List Status, SignerCertificate
gh attestation verify .\WindowsProcessIdentifier-Setup-1.0.0.exe --repo mejmo/process-identifier
```

## From scratch (only if the shared account ever has to be rebuilt)

1. Register the resource provider: `az provider register --namespace Microsoft.CodeSigning`.
2. Create an Artifact Signing account in the Azure portal (Basic SKU), then complete **identity validation**
   for the organisation and create a **Public Trust** certificate profile.
3. Entra ID → App registrations → New registration (single tenant, no redirect URI) → note the client ID and
   tenant ID, then add a client secret under *Certificates & secrets*.
4. On the signing account (or the certificate profile), open Access control (IAM) and assign the
   *… Certificate Profile Signer* role to that app registration.
5. Set the secrets and variables above. The endpoint is the account's region, e.g. `https://weu.codesigning.azure.net/` for West Europe.
