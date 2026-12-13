// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace RiraLicense;

public sealed partial class RiraLicenseClient
{
    private const string V2 = "rira_val_v2";
    private const string V1 = "rira_val_v1";
    private const string Offline = "rira_lic_v1";

    private static byte[] Decode(string encoded)
    {
        var text = encoded.Replace('-', '+').Replace('_', '/');
        try { return Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '=')); }
        catch (FormatException e) { throw new RiraLicenseException("Invalid base64 encoding", inner: e); }
    }

    private static byte[] ParsePublicKey(string key)
    {
        const string begin = "-----BEGIN PUBLIC KEY-----";
        const string end = "-----END PUBLIC KEY-----";
        if (key.StartsWith(begin, StringComparison.Ordinal) && key.EndsWith(end, StringComparison.Ordinal))
            key = key[begin.Length..^end.Length];
        var bytes = Decode(string.Concat(key.Where(c => !char.IsWhiteSpace(c))));
        if (bytes.Length == 32) return bytes;
        var header = Convert.FromHexString("302A300506032B6570032100");
        if (bytes.Length == 44 && bytes.AsSpan().StartsWith(header)) return bytes[header.Length..];
        throw new RiraLicenseException("Invalid Ed25519 public key");
    }

    private (string Prefix, T Claims) Verify<T>(string token, params string[] allowed)
    {
        if (publicKey == null) throw new RiraLicenseException("publicKey is required");
        var parts = token.Trim().Split('.');
        if (parts.Length != 3 || !allowed.Contains(parts[0])) throw new RiraLicenseException("Invalid token format");
        var payload = Decode(parts[1]);
        var signature = Decode(parts[2]);
        if (signature.Length != 64 || !Ed25519.Verify(signature, 0, publicKey, 0, payload, 0, payload.Length))
            throw new RiraLicenseException("Invalid Ed25519 signature");
        return (parts[0], Deserialize<T>(payload));
    }

    private void CheckScope(string? workspace, string? product, string? slug, bool allowMissingProduct)
    {
        if (options.WorkspaceId != null && workspace != options.WorkspaceId)
            throw new RiraLicenseException("workspaceId mismatch");
        if (options.ProductId != null && product != options.ProductId && slug != options.ProductId &&
            !(allowMissingProduct && string.IsNullOrEmpty(product) && string.IsNullOrEmpty(slug)))
            throw new RiraLicenseException("productId mismatch");
    }

    public Validation VerifyValidationToken(string token)
    {
        var (prefix, claims) = Verify<Validation>(token, options.AllowLegacyV1 ? [V2, V1] : [V2]);
        if ((claims.Version ?? V1) != prefix || string.IsNullOrEmpty(claims.LicenseKey))
            throw new RiraLicenseException("Invalid signed validation claims");
        CheckScope(claims.WorkspaceId, claims.ProductId, claims.ProductSlug,
            prefix == V1 || (!claims.Valid && claims.Reason == "license_not_found"));
        var expires = claims.TokenExpiresAt ?? (prefix == V1 ? claims.IssuedAt.AddMinutes(5)
            : throw new RiraLicenseException("Missing tokenExpiresAt"));
        var now = options.Now();
        if (claims.IssuedAt > now.AddSeconds(30) || expires < claims.IssuedAt || now > expires.AddSeconds(30))
            throw new RiraLicenseException("Validation token outside validity window");
        return claims;
    }

    private sealed record Bundle(string? Token);

    public OfflineGrant VerifyOfflineToken(string tokenOrBundle, OfflineOptions? constraints = null)
    {
        constraints ??= new();
        var token = tokenOrBundle.Trim();
        if (token.StartsWith('{'))
            token = Deserialize<Bundle>(Encoding.UTF8.GetBytes(token)).Token ?? throw new RiraLicenseException("Missing grant token");
        var (_, grant) = Verify<OfflineGrant>(token, Offline);
        if (grant.Version != Offline || grant.Status is not ("ACTIVE" or "TRIAL"))
            throw new RiraLicenseException("Invalid or inactive offline grant");
        CheckScope(grant.WorkspaceId, grant.ProductId, grant.ProductSlug, false);
        if (Clean(constraints.LicenseKey) is { } key &&
            !string.Equals(grant.LicenseKey, key, StringComparison.OrdinalIgnoreCase))
            throw new RiraLicenseException("licenseKey mismatch");
        var bound = Clean(grant.DeviceFingerprint);
        if (bound != Clean(constraints.DeviceFingerprint) && !(bound == null && constraints.AllowUnboundDevice))
            throw new RiraLicenseException("deviceFingerprint mismatch");
        var now = options.Now();
        if (constraints.CheckClock?.Invoke(now) == false) throw new RiraLicenseException("Clock rollback detected");
        if (grant.ExpiresAt <= now) throw new RiraLicenseException("Expired offline grant");
        return grant;
    }

    public static bool VerifyWebhookSignature(string secret, string timestamp, ReadOnlySpan<byte> rawBody, string signature)
    {
        if (string.IsNullOrEmpty(secret) || string.IsNullOrEmpty(timestamp) || string.IsNullOrEmpty(signature)) return false;
        var header = signature.Trim();
        if (!header.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase) || header.Length != 71) return false;
        byte[] actual;
        try { actual = Convert.FromHexString(header.AsSpan(7)); }
        catch (FormatException) { return false; }
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(secret));
        hmac.AppendData(Encoding.UTF8.GetBytes(timestamp + "."));
        hmac.AppendData(rawBody);
        return CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), actual);
    }
}
