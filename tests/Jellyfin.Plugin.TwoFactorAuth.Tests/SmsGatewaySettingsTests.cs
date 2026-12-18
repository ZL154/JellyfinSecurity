using System.Net;
using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

[Collection("SignInPolicy")]
public sealed class SmsGatewaySettingsTests
{
    [Theory]
    [InlineData("http://gateway.example.test/send", false)]
    [InlineData("https://other.example.test/send", false)]
    [InlineData("https://gateway.example.test:444/send", false)]
    [InlineData("https://gateway.example.test/send", true)]
    public async Task Configuration_rejects_moved_secrets_and_duplicate_names(string url, bool duplicate)
    {
        using var server = new PasskeyDisableSaveApi();
        server.Config.SmsGatewayUrl = "https://gateway.example.test/send";
        server.Config.SmsGatewayHeaders = ["X-Test: test-value"];
        var incoming = ConfigSecrets.Redact(server.Config);
        incoming.SmsGatewayUrl = url;
        if (duplicate) incoming.SmsGatewayHeaders = ["X-Test: new", " x-test : value"];
        using var result = await server.SaveAsync(incoming);
        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        var json = JsonSerializer.Deserialize<JsonElement>(await result.Content.ReadAsStringAsync());
        Assert.Equal(duplicate ? "SMS gateway header names must be unique." :
            "The SMS gateway address changed. Enter the header values again.", json.GetProperty("message").GetString());
        Assert.Equal("X-Test: test-value", Assert.Single(server.Config.SmsGatewayHeaders));
    }

    [Fact]
    public async Task A_path_change_preserves_the_header_and_a_new_origin_accepts_retyped_values()
    {
        using var server = new PasskeyDisableSaveApi();
        server.Config.SmsGatewayUrl = "https://gateway.example.test/send";
        server.Config.SmsGatewayHeaders = ["X-Test: first"];
        var incoming = ConfigSecrets.Redact(server.Config);
        incoming.SmsGatewayUrl = "https://GATEWAY.example.test:443/different";
        using var first = await server.SaveAsync(incoming);
        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.Equal("X-Test: first", Assert.Single(server.Config.SmsGatewayHeaders));
        incoming.SmsGatewayUrl = "https://new.example.test/";
        incoming.SmsGatewayHeaders = ["X-Test: replacement"];
        using var second = await server.SaveAsync(incoming);
        Assert.Equal(HttpStatusCode.NoContent, second.StatusCode);
        Assert.Equal("X-Test: replacement", Assert.Single(server.Config.SmsGatewayHeaders));
    }
}
