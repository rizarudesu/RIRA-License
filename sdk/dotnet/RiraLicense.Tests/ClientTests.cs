// SPDX-License-Identifier: MIT
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Xunit;

namespace RiraLicense.Tests;

public class ClientTests
{
    private static readonly Dictionary<string, string> Vectors = JsonSerializer.Deserialize<Dictionary<string, string>>(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "tokens.json")))!;

    private static readonly RiraLicenseOptions Options = new()
    {
        BaseUrl = "https://license.example.com/",
        WorkspaceId = "22222222-2222-4222-8222-222222222222",
        ProductId = "studio",
        PublicKey = Vectors["pem"],
        Now = () => DateTimeOffset.FromUnixTimeSeconds(1795946460)
    };
    private static readonly LicenseRequest Request = new(" rira-test-1234-5678 ", "device-01");
    private static readonly OfflineOptions Device = new() { DeviceFingerprint = "device-01", LicenseKey = Request.LicenseKey };

    [Theory]
    [InlineData("pem")]
    [InlineData("spki")]
    [InlineData("raw")]
    public void VerifiesGoSignatures(string format)
    {
        var client = new RiraLicenseClient(Options with { PublicKey = Vectors[format] });
        var grant = client.VerifyOfflineToken(JsonSerializer.Serialize(new
        {
            token = Vectors["offline"],
            payload = new { entitlements = new[] { "admin" } }
        }), Device);
        Assert.Equal("Zoë 王", grant.CustomerName);
        Assert.True(grant.HasEntitlement("pro_export"));
        Assert.False(grant.HasEntitlement("admin"));
        Assert.True(client.VerifyValidationToken(Vectors["validation"]).Valid);
        Assert.Throws<RiraLicenseException>(() => client.VerifyValidationToken(Vectors["legacy"]));
        var legacy = new RiraLicenseClient(Options with { AllowLegacyV1 = true });
        Assert.True(legacy.VerifyValidationToken(Vectors["legacy"]).Valid);
    }

    [Fact]
    public void RejectsInvalidSignaturesAndClaims()
    {
        var client = new RiraLicenseClient(Options);
        var offline = Vectors["offline"];
        Assert.Throws<RiraLicenseException>(() => client.VerifyOfflineToken(offline.Replace(".ey", ".fy"), Device));
        Assert.Throws<RiraLicenseException>(() => client.VerifyOfflineToken(offline));
        Assert.Throws<RiraLicenseException>(() => client.VerifyOfflineToken(offline, Device with { LicenseKey = "other" }));
        Assert.Throws<RiraLicenseException>(() => client.VerifyOfflineToken(offline, Device with { CheckClock = _ => false }));
        Assert.Throws<RiraLicenseException>(() => client.VerifyOfflineToken(Vectors["unbound"], Device));
        client.VerifyOfflineToken(Vectors["unbound"], Device with { AllowUnboundDevice = true });
        foreach (var options in new[]
        {
            Options with { WorkspaceId = "other" },
            Options with { ProductId = "other" },
            Options with { Now = () => DateTimeOffset.FromUnixTimeSeconds(1900000000) }
        })
        {
            var wrong = new RiraLicenseClient(options);
            Assert.Throws<RiraLicenseException>(() => wrong.VerifyValidationToken(Vectors["validation"]));
            Assert.Throws<RiraLicenseException>(() => wrong.VerifyOfflineToken(offline, Device));
        }
    }

    [Fact]
    public void WebhookUsesOriginalBody()
    {
        static bool Verify(string body) => RiraLicenseClient.VerifyWebhookSignature(Vectors["webhookSecret"],
            Vectors["webhookTimestamp"], Encoding.UTF8.GetBytes(body), Vectors["webhookSignature"]);
        Assert.True(Verify(Vectors["webhookBody"]));
        Assert.False(Verify("{}"));
    }

    [Fact]
    public async Task OnlineLifecycle()
    {
        var handler = new TestHandler();
        using var http = new HttpClient(handler);
        var client = new RiraLicenseClient(Options, http);
        Assert.Equal(Vectors["spki"], (await client.GetPublicKeyAsync()).PublicKey);
        Assert.Equal("/api/v1/public-key?workspaceId=" + Options.WorkspaceId, handler.Paths[0]);
        await client.ActivateAsync(Request);
        var request = Request with { Nonce = "01010101010101010101010101010101", AutoActivate = false };
        var result = await client.ValidateAsync(request);
        Assert.True(result.Valid);
        Assert.False(result.HasEntitlement("admin"));
        Assert.Equal("RIRA-TEST-1234-5678", handler.Bodies[1].GetProperty("licenseKey").GetString());
        Assert.False(handler.Bodies[1].GetProperty("autoActivate").GetBoolean());
        Assert.Equal("proof", handler.Bodies[1].GetProperty("activationToken").GetString());
        await client.DeactivateAsync(Request);
        Assert.Equal("proof", handler.Bodies[2].GetProperty("activationToken").GetString());
        var error = await Assert.ThrowsAsync<RiraLicenseException>(() => client.ValidateAsync(Request));
        Assert.Equal("nonce mismatch", error.Message);
        Assert.False(handler.Bodies[3].TryGetProperty("activationToken", out _));
        Assert.Matches("^[0-9a-f]{32}$", handler.Bodies[3].GetProperty("nonce").GetString());
        await Assert.ThrowsAsync<RiraLicenseException>(() => client.ValidateAsync(request with { LicenseKey = "other" }));
        handler.Status = HttpStatusCode.Conflict;
        var conflict = await Assert.ThrowsAsync<RiraLicenseException>(() => client.ActivateAsync(Request));
        Assert.Equal(HttpStatusCode.Conflict, conflict.Status);
        Assert.Equal("LIMIT", conflict.Code);
    }

    private sealed class TestHandler : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public List<string> Paths { get; } = [];
        public List<JsonElement> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Paths.Add(request.RequestUri!.PathAndQuery);
            if (request.Content != null) Bodies.Add(await request.Content.ReadFromJsonAsync<JsonElement>(ct));
            object payload = request.RequestUri.AbsolutePath switch
            {
                "/api/v1/public-key" => new { publicKey = Vectors["spki"] },
                "/api/v1/activate" => new { activated = true, activationToken = "proof" },
                "/api/v1/validate" => new { valid = true, token = Vectors["validation"], entitlements = new[] { "admin" } },
                "/api/v1/deactivate" => new { deactivated = true },
                _ => throw new InvalidOperationException()
            };
            if (Status != HttpStatusCode.OK) payload = new { error = "No slots", code = "LIMIT" };
            return new HttpResponseMessage(Status) { Content = JsonContent.Create(payload) };
        }
    }
}
