// SPDX-License-Identifier: MIT
using System.Net;
using System.Text.Json;

namespace RiraLicense;

public sealed record RiraLicenseOptions
{
    public string? BaseUrl { get; init; }
    public string? ProductId { get; init; }
    public string? WorkspaceId { get; init; }
    public string? PublicKey { get; init; }
    public bool AllowLegacyV1 { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);
    public Func<DateTimeOffset> Now { get; init; } = () => DateTimeOffset.UtcNow;
}

public sealed record LicenseRequest(string LicenseKey, string? DeviceFingerprint = null)
{
    public string? DeviceName { get; init; }
    public string? ActivationToken { get; init; }
    public bool? AutoActivate { get; init; }
    public string? Nonce { get; init; }
}

public sealed record OfflineOptions
{
    public string? LicenseKey { get; init; }
    public string? DeviceFingerprint { get; init; }
    public bool AllowUnboundDevice { get; init; }
    public Func<DateTimeOffset, bool>? CheckClock { get; init; }
}

public sealed record PublicKeyInfo(string Algorithm, string KeyId, string PublicKey, string PublicKeyPem, string? WorkspaceId);
public sealed record DeviceActivation(bool Bound, int ActivationsUsed, int ActivationsMax);

public sealed record Validation
{
    public required bool Valid { get; init; }
    public string? Version { get; init; }
    public string? WorkspaceId { get; init; }
    public string? ProductId { get; init; }
    public string? ProductSlug { get; init; }
    public string? LicenseKey { get; init; }
    public string? Status { get; init; }
    public string? LicenseType { get; init; }
    public string? DeviceFingerprint { get; init; }
    public required DeviceActivation DeviceActivation { get; init; }
    public required string[] Entitlements { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public string? Reason { get; init; }
    public string? Nonce { get; init; }
    public required DateTimeOffset IssuedAt { get; init; }
    public DateTimeOffset? TokenExpiresAt { get; init; }
    public required string KeyId { get; init; }
    public string? Token { get; init; }
    public string? ActivationToken { get; init; }
    public bool HasEntitlement(string feature) => Entitlements.Contains(feature, StringComparer.Ordinal);
}

public sealed record OfflineGrant
{
    public required string Version { get; init; }
    public required string GrantId { get; init; }
    public required string KeyId { get; init; }
    public required string WorkspaceId { get; init; }
    public required string ProductId { get; init; }
    public string? ProductSlug { get; init; }
    public string? ProductName { get; init; }
    public required string LicenseId { get; init; }
    public required string LicenseKey { get; init; }
    public required string LicenseType { get; init; }
    public required string Status { get; init; }
    public string? DeviceFingerprint { get; init; }
    public int ActivationsMax { get; init; }
    public required string[] Entitlements { get; init; }
    public string? CustomerName { get; init; }
    public string? CustomerEmail { get; init; }
    public JsonElement? Metadata { get; init; }
    public required DateTimeOffset IssuedAt { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public bool HasEntitlement(string feature) => Entitlements.Contains(feature, StringComparer.Ordinal);
}

public sealed record LicenseSummary(string Id, string ProductId, string LicenseKey, string LicenseType,
    string Status, int ActivationsMax, int ActivationsUsed, string[] Entitlements, DateTimeOffset? ExpiresAt);
public sealed record Activation(string Id, string LicenseId, string DeviceFingerprint, string DeviceName,
    DateTimeOffset LastValidatedAt, DateTimeOffset CreatedAt);
public sealed record ActivateResult(bool Activated, Activation Activation, LicenseSummary License, string? ActivationToken);
public sealed record DeactivateResult(bool Deactivated, LicenseSummary License);

public sealed class RiraLicenseException(string message, HttpStatusCode? status = null, string? code = null,
    IReadOnlyDictionary<string, string>? fields = null, Exception? inner = null) : Exception(message, inner)
{
    public HttpStatusCode? Status { get; } = status;
    public string? Code { get; } = code;
    public IReadOnlyDictionary<string, string>? Fields { get; } = fields;
}
