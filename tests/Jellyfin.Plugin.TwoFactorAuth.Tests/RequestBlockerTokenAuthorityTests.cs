using System.Net;
using System.Security.Claims;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

/// <summary>
/// The pending-2FA block must key on the token Jellyfin authenticated, not on
/// the plugin's own header parse. On Jellyfin 12 with legacy authorization off,
/// an attacker holding a blocked token could otherwise put a decoy in a header
/// the plugin reads first (X-Emby-Token, X-MediaBrowser-Token, ?api_key=) or
/// token-less metadata in X-Emby-Authorization, leaving the real blocked token
/// in Authorization — the plugin checked the decoy and forwarded while Jellyfin
/// authenticated the Authorization token.
/// </summary>
[Collection("SignInPolicy")]
public sealed class RequestBlockerTokenAuthorityTests : IDisposable
{
    private readonly Plugin? _previous = Plugin.Instance;
    private readonly Plugin _plugin;
    private readonly ChallengeStore _challenges = new();

    public RequestBlockerTokenAuthorityTests()
    {
        var xml = Substitute.For<IXmlSerializer>();
        xml.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
        _plugin = new Plugin(TestApplicationPaths.Create(), xml, Substitute.For<IApplicationHost>(), NullLogger<Plugin>.Instance);
        _plugin.Configuration.Enabled = true;
    }

    private async Task<(int Status, bool Forwarded)> SendAsync(
        Dictionary<string, string> headers, string? authenticatedToken, bool authThrows = false, bool missingClaim = false)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/Users";
        foreach (var (name, value) in headers) context.Request.Headers[name] = value;
        context.Connection.RemoteIpAddress = IPAddress.Parse("172.18.0.9");
        context.Response.Body = new MemoryStream();

        var auth = Substitute.For<IAuthenticationService>();
        if (authThrows)
        {
            auth.AuthenticateAsync(Arg.Any<HttpContext>(), "CustomAuthentication")
                .Returns<AuthenticateResult>(_ => throw new InvalidOperationException("auth down"));
        }
        else if (authenticatedToken is null && !missingClaim)
        {
            auth.AuthenticateAsync(Arg.Any<HttpContext>(), "CustomAuthentication")
                .Returns(AuthenticateResult.NoResult());
        }
        else
        {
            var claims = new List<Claim>
            {
                new("Jellyfin-UserId", Guid.NewGuid().ToString()),
            };
            if (authenticatedToken is not null) claims.Add(new Claim("Jellyfin-Token", authenticatedToken));
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
            auth.AuthenticateAsync(Arg.Any<HttpContext>(), "CustomAuthentication")
                .Returns(AuthenticateResult.Success(new AuthenticationTicket(principal, "CustomAuthentication")));
        }

        await using var services = new ServiceCollection().AddSingleton(auth).BuildServiceProvider();
        context.RequestServices = services;

        var forwarded = false;
        var blocker = new RequestBlockerMiddleware(_ => { forwarded = true; return Task.CompletedTask; }, _challenges, NullLogger<RequestBlockerMiddleware>.Instance);
        await blocker.InvokeAsync(context);
        return (context.Response.StatusCode, forwarded);
    }

    private const string Pending = "fedcba9876543210fedcba9876543210";
    private const string Verified = "0123456789abcdef0123456789abcdef";
    private const string Meta = "MediaBrowser Client=\"x\", Device=\"x\", DeviceId=\"x\", Version=\"1\"";

    [Fact]
    public async Task BlockedToken_WithDecoyXEmbyToken_IsRefused()
    {
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string>
        {
            ["X-Emby-Token"] = "deadbeefdeadbeefdeadbeefdeadbeef",
            ["Authorization"] = $"MediaBrowser Token=\"{Pending}\"",
        };
        Assert.Equal((403, false), await SendAsync(headers, authenticatedToken: Pending));
    }

    [Fact]
    public async Task BlockedToken_WithDecoyXMediaBrowserToken_IsRefused()
    {
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string>
        {
            ["X-MediaBrowser-Token"] = "deadbeefdeadbeefdeadbeefdeadbeef",
            ["Authorization"] = $"MediaBrowser Token=\"{Pending}\"",
        };
        Assert.Equal((403, false), await SendAsync(headers, authenticatedToken: Pending));
    }

    [Fact]
    public async Task BlockedToken_WithParserMissMetadataHeader_IsRefused()
    {
        // The plugin's parser reads X-Emby-Authorization first and finds no
        // token; Jellyfin reads Authorization. GetAccessToken therefore misses.
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string>
        {
            ["X-Emby-Authorization"] = Meta,
            ["Authorization"] = $"MediaBrowser Token=\"{Pending}\"",
        };
        Assert.Null(RequestBlockerMiddleware.GetAccessToken(BuildContext(headers)));
        Assert.Equal((403, false), await SendAsync(headers, authenticatedToken: Pending));
    }

    [Fact]
    public async Task VerifiedSession_WithStaleBlockedDecoyHeaders_IsNotBlocked()
    {
        // A stale blocked token sits in headers Jellyfin ignores (legacy off),
        // while Jellyfin authenticated a different, verified session.
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string>
        {
            ["X-Emby-Token"] = Pending,
            ["X-MediaBrowser-Token"] = Pending,
            ["Authorization"] = $"MediaBrowser Token=\"{Verified}\"",
        };
        Assert.Equal((200, true), await SendAsync(headers, authenticatedToken: Verified));
    }

    [Fact]
    public async Task BlockedToken_WhenAuthThrows_FailsClosed()
    {
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string> { ["X-Emby-Token"] = Pending };
        Assert.Equal((403, false), await SendAsync(headers, authenticatedToken: null, authThrows: true));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnresolvedAuthentication_ChecksAllCredentialSources(bool throws)
    {
        _challenges.BlockToken(Pending);
        var headers = new Dictionary<string, string>
        {
            ["X-Emby-Token"] = Verified,
            ["Authorization"] = $"MediaBrowser Token=\"{Pending}\"",
        };
        Assert.Equal((403, false), await SendAsync(headers, null, authThrows: throws));
    }

    [Fact]
    public async Task AuthenticatedSession_RequiresTokenClaim()
    {
        var headers = new Dictionary<string, string> { ["X-Emby-Token"] = Verified };
        Assert.Equal((403, false), await SendAsync(headers, null, missingClaim: true));
    }

    [Fact]
    public async Task NoAuthIndicator_IsForwarded()
        => Assert.Equal((200, true), await SendAsync(new Dictionary<string, string>(), authenticatedToken: null));

    [Fact]
    public async Task VerifiedSession_IsForwarded()
    {
        var headers = new Dictionary<string, string> { ["Authorization"] = $"MediaBrowser Token=\"{Verified}\"" };
        Assert.Equal((200, true), await SendAsync(headers, authenticatedToken: Verified));
    }

    [Fact]
    public void GetAccessToken_ReadsLegacyMediaBrowserTokenHeader()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Headers["X-MediaBrowser-Token"] = "k";
        Assert.Equal("k", RequestBlockerMiddleware.GetAccessToken(ctx));
    }

    private static HttpContext BuildContext(Dictionary<string, string> headers)
    {
        var ctx = new DefaultHttpContext();
        foreach (var (name, value) in headers) ctx.Request.Headers[name] = value;
        return ctx;
    }

    public void Dispose()
    {
        _challenges.Dispose();
        typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
    }
}
