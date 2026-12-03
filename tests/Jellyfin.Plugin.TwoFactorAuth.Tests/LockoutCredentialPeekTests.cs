using System.Text;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public class LockoutCredentialPeekTests
{
    // Jellyfin's AuthenticateUserByName DTO binds the password from "Pw",
    // case-insensitively. The gate must read the SAME field, or it judges a
    // credential Jellyfin never authenticated.
    [Theory]
    [InlineData("Pw")]
    [InlineData("PW")]
    [InlineData("pw")]
    public async Task PeekCredentials_AcceptsKnownPasswordFieldCasings(string field)
    {
        var (username, password) = await PeekAsync($"{{\"Username\":\"alice\",\"{field}\":\"secret\"}}");

        Assert.Equal("alice", username);
        Assert.Equal("secret", password);
    }

    // GHSA-2rvm: Jellyfin does NOT bind "Password"/"name"/etc. Reading those
    // aliases let the gate judge a value that never reached Jellyfin's auth,
    // so the gate now ignores them exactly as Jellyfin does.
    [Theory]
    [InlineData("Password")]
    [InlineData("password")]
    public async Task PeekCredentials_IgnoresAliasesJellyfinDoesNotBind(string field)
    {
        var (username, password) = await PeekAsync($"{{\"Username\":\"alice\",\"{field}\":\"secret\"}}");

        Assert.Equal("alice", username);
        Assert.Null(password);
    }

    private static async Task<(string? Username, string? Password)> PeekAsync(string json)
    {
        var context = new DefaultHttpContext();
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Request.Method = HttpMethods.Post;
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        return await LockoutMessageMiddleware.PeekCredentialsAsync(context.Request);
    }
}
