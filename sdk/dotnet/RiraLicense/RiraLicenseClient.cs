// SPDX-License-Identifier: MIT
using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RiraLicense;

public sealed partial class RiraLicenseClient
{
    private static readonly HttpClient SharedHttp = new(new HttpClientHandler { AllowAutoRedirect = false });
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly RiraLicenseOptions options;
    private readonly HttpClient http;
    private readonly byte[]? publicKey;
    private readonly ConcurrentDictionary<(string, string), string> proofs = new();

    public RiraLicenseClient(RiraLicenseOptions options, HttpClient? httpClient = null)
    {
        this.options = options with
        {
            ProductId = Clean(options.ProductId),
            WorkspaceId = Clean(options.WorkspaceId),
            BaseUrl = Clean(options.BaseUrl)?.TrimEnd('/')
        };
        if (Clean(options.PublicKey) is { } key) publicKey = ParsePublicKey(key);
        http = httpClient ?? SharedHttp;
    }

    private static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    public Task<PublicKeyInfo> GetPublicKeyAsync(CancellationToken cancellationToken = default)
    {
        var query = options.WorkspaceId is { } ws ? "?workspaceId=" + Uri.EscapeDataString(ws)
            : options.ProductId is { } product ? "?productId=" + Uri.EscapeDataString(product) : "";
        return SendAsync<PublicKeyInfo>("public-key" + query, null, cancellationToken);
    }

    private LicenseRequest Normalize(LicenseRequest request, bool requireFingerprint)
    {
        if (options.ProductId is null) throw new RiraLicenseException("productId is required");
        var key = Clean(request.LicenseKey)?.ToUpperInvariant() ?? throw new RiraLicenseException("licenseKey is required");
        var device = Clean(request.DeviceFingerprint);
        if (device is null && requireFingerprint) throw new RiraLicenseException("deviceFingerprint is required");
        return request with
        {
            LicenseKey = key,
            DeviceFingerprint = device,
            DeviceName = Clean(request.DeviceName),
            ActivationToken = Clean(request.ActivationToken) ?? (device is null ? null : proofs.GetValueOrDefault((key, device)))
        };
    }

    public async Task<ActivateResult> ActivateAsync(LicenseRequest request, CancellationToken cancellationToken = default)
    {
        var r = Normalize(request, true);
        var result = await SendAsync<ActivateResult>("activate", new
        {
            options.ProductId, r.LicenseKey, r.DeviceFingerprint, r.DeviceName, r.ActivationToken
        }, cancellationToken).ConfigureAwait(false);
        if (result.Activated && Clean(result.ActivationToken) is { } proof)
            proofs[(r.LicenseKey, r.DeviceFingerprint!)] = proof;
        return result;
    }

    public async Task<DeactivateResult> DeactivateAsync(LicenseRequest request, CancellationToken cancellationToken = default)
    {
        var r = Normalize(request, true);
        var result = await SendAsync<DeactivateResult>("deactivate", new
        {
            options.ProductId, r.LicenseKey, r.DeviceFingerprint, r.ActivationToken
        }, cancellationToken).ConfigureAwait(false);
        if (result.Deactivated) proofs.TryRemove((r.LicenseKey, r.DeviceFingerprint!), out _);
        return result;
    }

    private sealed record Envelope(bool? Valid, string? Token, string? ActivationToken);

    public async Task<Validation> ValidateAsync(LicenseRequest request, CancellationToken cancellationToken = default)
    {
        var r = Normalize(request, false);
        var nonce = Clean(r.Nonce);
        if (publicKey is not null) nonce ??= Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var body = new
        {
            options.ProductId, r.LicenseKey, r.DeviceFingerprint, r.DeviceName, r.AutoActivate, nonce, r.ActivationToken
        };
        Validation result;
        if (publicKey is null)
        {
            result = await SendAsync<Validation>("validate", body, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            var envelope = await SendAsync<Envelope>("validate", body, cancellationToken).ConfigureAwait(false);
            var claims = VerifyValidationToken(envelope.Token ?? throw new RiraLicenseException("Missing signed token"));
            if (claims.Valid != envelope.Valid) throw new RiraLicenseException("valid mismatch");
            if (!string.Equals(claims.LicenseKey, r.LicenseKey, StringComparison.OrdinalIgnoreCase))
                throw new RiraLicenseException("licenseKey mismatch");
            if (r.DeviceFingerprint != null && r.DeviceFingerprint != claims.DeviceFingerprint)
                throw new RiraLicenseException("deviceFingerprint mismatch");
            if ((claims.Version == V2 || claims.Nonce != null) && nonce != claims.Nonce)
                throw new RiraLicenseException("nonce mismatch");
            result = claims with { Token = envelope.Token, ActivationToken = envelope.ActivationToken };
        }
        if (result.Valid && r.DeviceFingerprint != null && Clean(result.ActivationToken) is { } proof)
            proofs[(r.LicenseKey, r.DeviceFingerprint)] = proof;
        return result;
    }

    private sealed record ApiError(string? Error, string? Code, Dictionary<string, string>? Fields);

    private async Task<T> SendAsync<T>(string path, object? body, CancellationToken cancellationToken)
    {
        if (options.BaseUrl is null) throw new RiraLicenseException("baseUrl is required");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(options.Timeout);
        using var request = new HttpRequestMessage(body == null ? HttpMethod.Get : HttpMethod.Post,
            $"{options.BaseUrl}/api/v1/{path}");
        if (body != null) request.Content = JsonContent.Create(body, options: Json);
        using var response = await http.SendAsync(request, timeout.Token).ConfigureAwait(false);
        var bytes = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            ApiError? error = null;
            try { error = JsonSerializer.Deserialize<ApiError>(bytes, Json); }
            catch (JsonException) { /* Keep HTTP status even for non-JSON responses. */ }
            throw new RiraLicenseException(error?.Error ?? $"HTTP {(int)response.StatusCode}",
                response.StatusCode, error?.Code, error?.Fields);
        }
        return Deserialize<T>(bytes);
    }

    private static T Deserialize<T>(byte[] bytes)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, Json) ?? throw new RiraLicenseException("Empty JSON payload");
        }
        catch (JsonException e) { throw new RiraLicenseException("Invalid JSON payload", inner: e); }
    }
}
