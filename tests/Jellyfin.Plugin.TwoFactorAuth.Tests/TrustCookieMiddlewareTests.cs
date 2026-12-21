using System.Reflection;
using System.Text.RegularExpressions;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed class TrustCookieMiddlewareTests
{
    [Fact]
    public void AuthPathMatchingHasNoWallClockDeadline()
    {
        var field = typeof(TrustCookieMiddleware).GetField(
            "_trustAuthPathRegex",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(field);
        var regex = Assert.IsType<Regex>(field.GetValue(null));

        Assert.Equal(Regex.InfiniteMatchTimeout, regex.MatchTimeout);
        Assert.True(regex.Options.HasFlag(RegexOptions.NonBacktracking));
        Assert.True(regex.Options.HasFlag(RegexOptions.IgnoreCase));
        Assert.True(regex.Options.HasFlag(RegexOptions.CultureInvariant));
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("/", false)]
    [InlineData("/Users/AuthenticateByName", true)]
    [InlineData("Users/AuthenticateByName", true)]
    [InlineData("/uSeRs/aUtHeNtIcAtEbYnAmE", true)]
    [InlineData("/Users/AuthenticateByName/", true)]
    [InlineData("/Users/AuthenticateByName?foo=bar", true)]
    [InlineData("/Users/AuthenticateWithQuickConnect", true)]
    [InlineData("/jellyfin///Users/AuthenticateWithQuickConnect?device=1", true)]
    [InlineData("/Users/AuthenticateWithQuickConnectSuffix", false)]
    [InlineData("/TwoFactorAuth/Authenticate", true)]
    [InlineData("/TwoFactorAuth/Authenticate/", true)]
    [InlineData("/TwoFactorAuth/Authenticate?x=1", true)]
    [InlineData("/TwoFactorAuth/AuthenticateSuffix", false)]
    [InlineData("//QUICKCONNECT/authorize", true)]
    [InlineData("/QuickConnect/Authorize/", true)]
    [InlineData("/QuickConnect/Authorize?secret=1", true)]
    [InlineData("/QuickConnect/AuthorizeX", false)]
    [InlineData("/Users/3fa85f64-5717-4562-b3fc-2c963f66afa6/Authenticate", true)]
    [InlineData("/Users/3fa85f64-5717-4562-b3fc-2c963f66afa6/Authenticate/", true)]
    [InlineData("/Users/3fa85f64-5717-4562-b3fc-2c963f66afa6/Authenticate?x=1", true)]
    [InlineData("/Users/3fa85f64-5717-4562-b3fc-2c963f66afa6/AuthenticateSuffix", false)]
    [InlineData("/base/Users/3FA85F6457174562B3FC2C963F66AFA6/Authenticate?x", true)]
    [InlineData("/Users/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Authenticate", true)]
    [InlineData("/Users/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Authenticate", true)]
    [InlineData("/Users/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Authenticate", true)]
    [InlineData("/Users/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Authenticate", false)]
    [InlineData("/Users/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Authenticate", false)]
    [InlineData("/Users/3fa85f64-5717-4562-b3fc-2c963f66afag/Authenticate", false)]
    [InlineData("/Admin/Proxy/AuthenticateByName", false)]
    [InlineData("/Admin/Proxy/Users/AuthenticateByName/extra", true)]
    [InlineData("/Users/AuthenticateByName\n", true)]
    [InlineData("/Users/AuthenticateByNameSuffix", false)]
    [InlineData("/OtherUsers/AuthenticateByName", false)]
    [InlineData("/Users//AuthenticateByName", false)]
    [InlineData("/Users/Public", false)]
    [InlineData("/Items/Latest", false)]
    [InlineData("/System/Info/Public", false)]
    public void IsTrustAuthPathPreservesEndpointBoundaries(string? path, bool expected)
    {
        Assert.Equal(expected, TrustCookieMiddleware.IsTrustAuthPath(path));
    }

    [Theory]
    [InlineData(256, true)]
    [InlineData(257, false)]
    public void IsTrustAuthPathLimitsLeadingPaddedPath(int length, bool expected)
    {
        var path = "/Users/AuthenticateByName".PadLeft(length, '/');

        Assert.Equal(expected, TrustCookieMiddleware.IsTrustAuthPath(path));
    }

    [Theory]
    [InlineData(256, true)]
    [InlineData(257, false)]
    public void IsTrustAuthPathLimitsTrailingPaddedPath(int length, bool expected)
    {
        const string prefix = "/Users/AuthenticateByName/";
        var path = prefix + new string('a', length - prefix.Length);

        Assert.Equal(expected, TrustCookieMiddleware.IsTrustAuthPath(path));
    }
}
