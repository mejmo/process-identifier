using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace ProcessIdentifier;

public enum SignatureStatus { Unknown, Valid, Unsigned, Invalid, Untrusted, Expired, Revoked, Error, NotApplicable }

public sealed record SignatureResult(SignatureStatus Status, string? Signer, bool Catalog, string Detail);

/// <summary>
/// Authenticode verification: embedded signatures first, then Windows security catalogs
/// (most in-box Windows binaries such as svchost.exe are catalog-signed, not embedded-signed).
/// </summary>
internal static class WinTrust
{
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_REVOKE_WHOLECHAIN = 1;
    private const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80;

    // Revocation status could not be determined (no cached CRL/OCSP response and we never go online).
    private const int CRYPT_E_NO_REVOCATION_CHECK = unchecked((int)0x80092012);
    private const int CRYPT_E_REVOCATION_OFFLINE = unchecked((int)0x80092013);
    private const int CERT_E_REVOCATION_FAILURE = unchecked((int)0x800B010E);
    private const string RevocationUnknownNote = " (revocation status not available offline)";
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);
    private const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    private const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    private const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    private const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
    private const int TRUST_E_SUBJECT_NOT_TRUSTED = unchecked((int)0x800B0004);
    private const int CRYPT_E_SECURITY_SETTINGS = unchecked((int)0x80092026);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [In] ref Guid action, IntPtr data);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr pgSubsystem,
        string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile,
        ref uint pcbHash, [Out] byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash,
        uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    public static SignatureResult Check(string path)
    {
        var (rc, revUnknown) = VerifyEmbedded(path);
        if (rc == 0)
            return new SignatureResult(SignatureStatus.Valid, SignerOf(path), false,
                "Embedded Authenticode signature is valid" + (revUnknown ? RevocationUnknownNote : ", certificate not revoked"));

        if (rc is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
        {
            var cat = TryCatalog(path);
            if (cat != null) return cat;
            return new SignatureResult(SignatureStatus.Unsigned, null, false, "No embedded signature and not found in any Windows security catalog");
        }

        return Map(rc, SignerOf(path), false);
    }

    private static SignatureResult Map(int rc, string? signer, bool catalog) => rc switch
    {
        0 => new(SignatureStatus.Valid, signer, catalog, catalog ? "Signed via Windows security catalog" : "Valid signature"),
        TRUST_E_BAD_DIGEST => new(SignatureStatus.Invalid, signer, catalog, "Hash mismatch – file was MODIFIED after it was signed"),
        CERT_E_EXPIRED => new(SignatureStatus.Expired, signer, catalog, "Signing certificate expired and signature has no valid timestamp"),
        CERT_E_REVOKED => new(SignatureStatus.Revoked, signer, catalog, "Signing certificate was REVOKED"),
        CERT_E_UNTRUSTEDROOT => new(SignatureStatus.Untrusted, signer, catalog, "Certificate chains to an untrusted root (self-signed?)"),
        CERT_E_CHAINING => new(SignatureStatus.Untrusted, signer, catalog, "Certificate chain could not be built"),
        TRUST_E_EXPLICIT_DISTRUST => new(SignatureStatus.Untrusted, signer, catalog, "Certificate is explicitly distrusted"),
        TRUST_E_SUBJECT_NOT_TRUSTED => new(SignatureStatus.Untrusted, signer, catalog, "Subject not trusted"),
        CRYPT_E_SECURITY_SETTINGS => new(SignatureStatus.Untrusted, signer, catalog, "Blocked by local security settings"),
        _ => new(SignatureStatus.Error, signer, catalog, $"WinVerifyTrust returned 0x{rc:X8}")
    };

    private static string? SignerOf(string signedFile)
    {
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
            return cert.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch { return null; }
    }

    private static (int rc, bool revocationUnknown) VerifyEmbedded(string path)
    {
        IntPtr pPath = Marshal.StringToHGlobalUni(path);
        IntPtr pInfo = IntPtr.Zero;
        try
        {
            var info = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath };
            pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(info, pInfo, false);
            return VerifyWithRevocation(WTD_CHOICE_FILE, pInfo);
        }
        finally
        {
            Marshal.FreeHGlobal(pPath);
            if (pInfo != IntPtr.Zero) Marshal.FreeHGlobal(pInfo);
        }
    }

    /// <summary>
    /// Verifies with a whole-chain revocation check against locally cached CRL/OCSP data (no network: this
    /// runs for every executable). If revocation status is simply unavailable, the signature is re-checked
    /// without revocation so offline machines don't report every signed file as broken.
    /// </summary>
    private static (int rc, bool revocationUnknown) VerifyWithRevocation(uint choice, IntPtr union)
    {
        int rc = Verify(choice, union, checkRevocation: true);
        if (rc is CRYPT_E_NO_REVOCATION_CHECK or CRYPT_E_REVOCATION_OFFLINE or CERT_E_REVOCATION_FAILURE)
            return (Verify(choice, union, checkRevocation: false), true);
        return (rc, false);
    }

    private static int Verify(uint choice, IntPtr union, bool checkRevocation)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = checkRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pUnion = union,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | (checkRevocation ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : 0)
        };
        IntPtr pData = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
        try
        {
            Marshal.StructureToPtr(data, pData, false);
            var action = ActionGenericVerifyV2;
            int rc = WinVerifyTrust(IntPtr.Zero, ref action, pData);

            data = Marshal.PtrToStructure<WINTRUST_DATA>(pData);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, pData, true);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);
            return rc;
        }
        finally { Marshal.FreeHGlobal(pData); }
    }

    private static SignatureResult? TryCatalog(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();

        foreach (var alg in new string?[] { "SHA256", null /* SHA1 */ })
        {
            if (!CryptCATAdminAcquireContext2(out var hAdmin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
            try
            {
                uint cb = 0;
                CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, ref cb, null, 0);
                if (cb == 0) continue;
                var hash = new byte[cb];
                if (!CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, ref cb, hash, 0)) continue;

                IntPtr hCat = CryptCATAdminEnumCatalogFromHash(hAdmin, hash, cb, 0, IntPtr.Zero);
                if (hCat == IntPtr.Zero) continue;
                try
                {
                    var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = "" };
                    if (!CryptCATCatalogInfoFromContext(hCat, ref ci, 0)) continue;

                    var (rc, revUnknown) = VerifyCatalogMember(ci.wszCatalogFile, Convert.ToHexString(hash), path, hFile, hash, hAdmin);
                    var result = Map(rc, SignerOf(ci.wszCatalogFile), true);
                    return rc == 0
                        ? result with { Detail = "Signed via Windows security catalog: " + System.IO.Path.GetFileName(ci.wszCatalogFile) + (revUnknown ? RevocationUnknownNote : "") }
                        : result with { Detail = result.Detail + " (catalog " + System.IO.Path.GetFileName(ci.wszCatalogFile) + ")" };
                }
                finally { CryptCATAdminReleaseCatalogContext(hAdmin, hCat, 0); }
            }
            finally { CryptCATAdminReleaseContext(hAdmin, 0); }
        }
        return null;
    }

    private static (int rc, bool revocationUnknown) VerifyCatalogMember(string catalog, string tag, string path, IntPtr hFile, byte[] hash, IntPtr hAdmin)
    {
        IntPtr pCat = Marshal.StringToHGlobalUni(catalog);
        IntPtr pTag = Marshal.StringToHGlobalUni(tag);
        IntPtr pPath = Marshal.StringToHGlobalUni(path);
        var hashPin = GCHandle.Alloc(hash, GCHandleType.Pinned);
        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
        try
        {
            var info = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = pCat,
                pcwszMemberTag = pTag,
                pcwszMemberFilePath = pPath,
                hMemberFile = hFile,
                pbCalculatedFileHash = hashPin.AddrOfPinnedObject(),
                cbCalculatedFileHash = (uint)hash.Length,
                hCatAdmin = hAdmin
            };
            Marshal.StructureToPtr(info, pInfo, false);
            return VerifyWithRevocation(WTD_CHOICE_CATALOG, pInfo);
        }
        finally
        {
            Marshal.FreeHGlobal(pInfo);
            hashPin.Free();
            Marshal.FreeHGlobal(pCat);
            Marshal.FreeHGlobal(pTag);
            Marshal.FreeHGlobal(pPath);
        }
    }
}
