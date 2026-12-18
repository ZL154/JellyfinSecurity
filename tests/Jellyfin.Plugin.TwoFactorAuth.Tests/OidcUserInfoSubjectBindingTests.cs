using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Providers;
using MediaBrowser.Model.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

/// <summary>SECURITY: OIDC Core 5.3.2 says a /userinfo response whose sub
/// differs from the verified id_token's MUST NOT be used. The plugin merges
/// /userinfo groups, email, username and picture before it picks the Jellyfin
/// account, and POST /Oidc/Exchange lets an anonymous caller supply both the
/// id_token and the access_token. These drive the real pipeline (discovery,
/// JWKS, signature check, /userinfo) against a stub IdP.
///
/// The provider's AllowedGroups is satisfied only by the group /userinfo
/// returns, so the outcome shows whether /userinfo was used: "not in an
/// allowed group" means it was ignored, "No Jellyfin user matched" means it
/// was merged and sign-in went on to account resolution (no account exists in
/// the empty store).</summary>
[Collection("OIDC provider links")]
public sealed class OidcUserInfoSubjectBindingTests : IDisposable
{
    private const string Base = "https://10.0.0.5";
    private const string Issuer = Base + "/realms/test";
    private const string DiscoveryUrl = Base + "/.well-known/openid-configuration";
    private const string TokenEndpoint = Base + "/token";
    private const string UserInfoEndpoint = Base + "/userinfo";
    private const string JwksUri = Base + "/jwks";
    private const string ClientId = "jellyfin";
    private const string RedirectUri = "https://jf.example/TwoFactorAuth/Oidc/Callback";
    private const string Subject = "alice-sub";
    private const string AccessToken = "access-token-alice";

    private const string GroupsRefused = "Account is not in an allowed group";
    private const string NoAccountMatched = "No Jellyfin user matched";
    private const string UserInfoMismatch = "the userinfo response does not match the id token";

    private readonly string _sandbox;
    private readonly IApplicationPaths _paths;
    private readonly ILogger<OidcService> _log = Substitute.For<ILogger<OidcService>>();
    private readonly UserTwoFactorStore _store;
    private readonly IUserManager _users = Substitute.For<IUserManager>();
    private readonly StubIdp _idp;
    private readonly HttpClient _http;
    private readonly OidcService _oidc;
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly RsaSecurityKey _key;

    private readonly OidcProvider _provider = new()
    {
        Id = "test-idp",
        DiscoveryUrl = DiscoveryUrl,
        ClientId = ClientId,
        ClientSecret = "secret",
        AllowedGroups = "jf-users",
        // Literal private IP + this flag: the egress guard needs no DNS.
        AllowPrivateNetworks = true,
    };

    public OidcUserInfoSubjectBindingTests()
    {
        _paths = TestApplicationPaths.Create(out _sandbox);
        _store = new UserTwoFactorStore(_paths, Substitute.For<IServiceProvider>());
        _key = new RsaSecurityKey(_rsa) { KeyId = "k1" };
        _idp = new StubIdp(BuildJwks(_rsa));
        _http = new HttpClient(_idp);
        _oidc = new OidcService(
            _store,
            _users,
            _log,
            Substitute.For<IProviderManager>(),
            Substitute.For<IServerConfigurationManager>(),
            Substitute.For<ILibraryManager>(),
            _http);
    }

    public void Dispose()
    {
        _oidc.Dispose();
        _http.Dispose();
        _rsa.Dispose();
        _store.Dispose();
        Directory.Delete(_sandbox, recursive: true);
    }

    [Theory]
    [InlineData(false, PasswordRecoverySecondChannel.Off, "linked")]
    [InlineData(true, PasswordRecoverySecondChannel.Off, "linked")]
    [InlineData(false, PasswordRecoverySecondChannel.WhenAvailable, "linked")]
    [InlineData(true, PasswordRecoverySecondChannel.WhenAvailable, "linked")]
    [InlineData(false, PasswordRecoverySecondChannel.Required, "linked")]
    [InlineData(true, PasswordRecoverySecondChannel.Required, "linked")]
    [InlineData(false, PasswordRecoverySecondChannel.Required, "occupied")]
    [InlineData(true, PasswordRecoverySecondChannel.Required, "occupied")]
    [InlineData(false, PasswordRecoverySecondChannel.Required, "firstLink")]
    [InlineData(true, PasswordRecoverySecondChannel.Required, "firstLink")]
    [InlineData(false, PasswordRecoverySecondChannel.Required, "new")]
    [InlineData(true, PasswordRecoverySecondChannel.Required, "new")]
    [InlineData(true, PasswordRecoverySecondChannel.Off, "writeFailure")]
    public async Task Recovery_policy_protects_existing_mailboxes_during_sign_in(
        bool native, PasswordRecoverySecondChannel policy, string account)
    {
        var previous = Plugin.Instance;
        try
        {
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
            var config = new Plugin(_paths, serializer, Substitute.For<IApplicationHost>(), NullLogger<Plugin>.Instance).Configuration;
            config.PasswordRecoverySecondChannel = policy;
            config.OidcProviders.Add(_provider);
            var user = new User("alice", "provider", "reset");
            var key = user.Id.ToString("N");
            _users.GetUserById(user.Id).Returns(user);
            if (account == "new")
            {
                _provider.AutoCreateUsers = true;
                _users.CreateUserAsync(user.Username).Returns(user);
            }
            else if (account == "firstLink")
            {
                _provider.LinkExistingUsersByUsername = true;
                _users.GetUserByName(user.Username).Returns(user);
            }
            else
            {
                await _store.MutateAsync(user.Id, row => row.SsoLinks.Add(new()
                {
                    ProviderId = _provider.Id,
                    Issuer = Issuer,
                    Subject = Subject,
                }));
                if (account == "occupied") config.SetUserEmail(key, "prior@example.test");
            }

            if (account == "writeFailure")
            {
                serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>()))
                    .Do(_ => throw new IOException("Synthetic auto-fill failure"));
            }

            _idp.UserInfoBody = """
                {"sub":"alice-sub","groups":["jf-users"],"preferred_username":"alice",
                 "email":"verified@example.test","email_verified":true}
                """;
            var result = native
                ? await _oidc.ExchangeIdTokenAsync(_provider, SignIdToken(Subject, atHash: null), AccessToken)
                : await RunCodeFlowAsync();

            Assert.True(result.Success, result.Error);
            Assert.Equal(user.Id, result.UserId);
            var link = Assert.Single((await _store.GetUserDataAsync(user.Id)).SsoLinks);
            Assert.Equal(Subject, link.Subject);
            Assert.Equal("verified@example.test", link.Email);
            var fill = account == "new" || policy == PasswordRecoverySecondChannel.Off;
            if (account == "writeFailure")
            {
                serializer.Received(1).SerializeToFile(Arg.Any<object>(), Arg.Any<string>());
                Assert.Null(config.GetUserEmail(key));
            }
            else
            {
                Assert.Equal(account == "occupied" ? "prior@example.test" : fill ? "verified@example.test" : null,
                    config.GetUserEmail(key));
            }
            var skips = _log.ReceivedCalls().Where(c => c.GetMethodInfo().Name == "Log")
                .Select(c => c.GetArguments())
                .Where(args => args[2]!.ToString()!.Contains("password recovery second check", StringComparison.Ordinal));
            if (fill || account == "occupied")
            {
                Assert.Empty(skips);
            }
            else
            {
                var entry = Assert.Single(skips);
                Assert.Equal(LogLevel.Information, entry[0]);
                Assert.Equal("OIDC email auto-fill skipped for alice: the password recovery second check is on, so the email must be set on the account page.",
                    entry[2]!.ToString());
            }
        }
        finally
        {
            typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, previous);
        }
    }

    // ---- browser code flow: tokens come from our own token request ----

    [Fact]
    public async Task CodeFlow_UserInfoForADifferentSubject_RefusesSignIn()
    {
        _idp.UserInfoBody = """{ "sub": "mallory-sub", "groups": ["jf-users"], "email": "mallory@example.com", "email_verified": true }""";

        var result = await RunCodeFlowAsync();

        Assert.False(result.Success);
        Assert.Contains(UserInfoMismatch, result.Error, StringComparison.Ordinal);
        // Refused before account resolution: nothing from that response chose a user.
        Assert.Equal(1, _idp.UserInfoRequests);
        _users.DidNotReceiveWithAnyArgs().GetUserById(default);
        _users.DidNotReceiveWithAnyArgs().GetUserByName(default!);
    }

    [Fact]
    public async Task CodeFlow_UserInfoWithoutSubject_IsIgnored()
    {
        _idp.UserInfoBody = """{ "groups": ["jf-users"] }""";

        var result = await RunCodeFlowAsync();

        Assert.False(result.Success);
        Assert.Equal(1, _idp.UserInfoRequests);
        // The group only /userinfo carried was not merged.
        Assert.Contains(GroupsRefused, result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CodeFlow_UserInfoForTheSameSubject_IsMerged()
    {
        _idp.UserInfoBody = """{ "sub": "alice-sub", "groups": ["jf-users"] }""";

        var result = await RunCodeFlowAsync();

        Assert.Equal(1, _idp.UserInfoRequests);
        Assert.Equal("Bearer " + AccessToken, _idp.LastUserInfoAuthorization);
        // The merged group passed the allowlist; sign-in reached account lookup.
        Assert.Contains(NoAccountMatched, result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CodeFlow_SubjectComparisonIsOrdinal()
    {
        _idp.UserInfoBody = """{ "sub": "ALICE-SUB", "groups": ["jf-users"] }""";

        var result = await RunCodeFlowAsync();

        Assert.Contains(UserInfoMismatch, result.Error, StringComparison.Ordinal);
    }

    // ---- native token exchange: the caller supplies both tokens ----

    [Fact]
    public async Task Exchange_IdTokenWithoutAtHash_UserInfoForTheSameSubject_IsMerged()
    {
        // Native clients on IdPs that omit at_hash and put groups only at
        // /userinfo (Authelia, Keycloak, Authentik defaults) keep working.
        _idp.UserInfoBody = """{ "sub": "alice-sub", "groups": ["jf-users"] }""";
        var idToken = SignIdToken(Subject, atHash: null);

        var result = await _oidc.ExchangeIdTokenAsync(_provider, idToken, AccessToken);

        Assert.Equal(1, _idp.UserInfoRequests);
        Assert.Equal("Bearer " + AccessToken, _idp.LastUserInfoAuthorization);
        Assert.Contains(NoAccountMatched, result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Exchange_IdTokenWithoutAtHash_UserInfoForADifferentSubject_RefusesSignIn()
    {
        // The attack: my own valid id_token (no at_hash), someone else's
        // access_token. /userinfo answers with their sub; nothing is merged.
        _idp.UserInfoBody = """{ "sub": "mallory-sub", "groups": ["jf-users"], "email": "mallory@example.com", "email_verified": true, "preferred_username": "mallory" }""";
        var idToken = SignIdToken(Subject, atHash: null);

        var result = await _oidc.ExchangeIdTokenAsync(_provider, idToken, "mallorys-access-token");

        Assert.False(result.Success);
        Assert.Contains(UserInfoMismatch, result.Error, StringComparison.Ordinal);
        Assert.Equal(1, _idp.UserInfoRequests);
        _users.DidNotReceiveWithAnyArgs().GetUserById(default);
        _users.DidNotReceiveWithAnyArgs().GetUserByName(default!);
    }

    [Fact]
    public async Task Exchange_BoundAccessToken_UsesUserInfoWithTheSubjectCheck()
    {
        _idp.UserInfoBody = """{ "sub": "alice-sub", "groups": ["jf-users"] }""";
        var idToken = SignIdToken(Subject, atHash: AtHash(AccessToken));

        var result = await _oidc.ExchangeIdTokenAsync(_provider, idToken, AccessToken);

        Assert.Equal(1, _idp.UserInfoRequests);
        Assert.Contains(NoAccountMatched, result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Exchange_BoundAccessToken_UserInfoForADifferentSubject_RefusesSignIn()
    {
        _idp.UserInfoBody = """{ "sub": "mallory-sub", "groups": ["jf-users"] }""";
        var idToken = SignIdToken(Subject, atHash: AtHash(AccessToken));

        var result = await _oidc.ExchangeIdTokenAsync(_provider, idToken, AccessToken);

        Assert.False(result.Success);
        Assert.Contains(UserInfoMismatch, result.Error, StringComparison.Ordinal);
        _users.DidNotReceiveWithAnyArgs().GetUserById(default);
    }

    [Fact]
    public async Task Exchange_AtHashMismatch_IsRefusedWithoutCallingUserInfo()
    {
        _idp.UserInfoBody = """{ "sub": "alice-sub", "groups": ["jf-users"] }""";
        var idToken = SignIdToken(Subject, atHash: AtHash("a-different-access-token"));

        var result = await _oidc.ExchangeIdTokenAsync(_provider, idToken, AccessToken);

        Assert.False(result.Success);
        Assert.Contains("access token does not match the id token", result.Error, StringComparison.Ordinal);
        Assert.Equal(0, _idp.UserInfoRequests);
    }

    // ---- at_hash binding check ----

    [Fact]
    public void CheckAtHash_WhenTheCheckThrows_IsAMismatch()
    {
        // Unparseable id_token makes ReadJwtToken throw. Fail closed.
        Assert.Equal(OidcService.AtHashBinding.Mismatch, OidcService.CheckAtHash("not-a-jwt", AccessToken));
    }

    [Fact]
    public void CheckAtHash_ReportsBoundAndNotAsserted()
    {
        Assert.Equal(
            OidcService.AtHashBinding.Bound,
            OidcService.CheckAtHash(SignIdToken(Subject, AtHash(AccessToken)), AccessToken));
        Assert.Equal(
            OidcService.AtHashBinding.NotAsserted,
            OidcService.CheckAtHash(SignIdToken(Subject, atHash: null), AccessToken));
        Assert.Equal(
            OidcService.AtHashBinding.Mismatch,
            OidcService.CheckAtHash(SignIdToken(Subject, AtHash("other")), AccessToken));
    }

    // ---- helpers ----

    private async Task<OidcService.CallbackResult> RunCodeFlowAsync()
    {
        var (authUrl, state) = await _oidc.BeginAsync(_provider, RedirectUri, "/");
        var nonce = QueryValue(authUrl, "nonce");
        _idp.TokenBody = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["id_token"] = SignIdToken(Subject, atHash: null, nonce: nonce),
            ["access_token"] = AccessToken,
            ["token_type"] = "Bearer",
        });
        return await _oidc.CompleteAsync(_provider, "auth-code", state, RedirectUri);
    }

    private string SignIdToken(string sub, string? atHash, string? nonce = null)
    {
        var claims = new List<Claim>
        {
            new("sub", sub),
            new("iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
        };
        if (atHash is not null) claims.Add(new Claim("at_hash", atHash));
        if (nonce is not null) claims.Add(new Claim("nonce", nonce));
        var token = new JwtSecurityToken(
            issuer: Issuer,
            audience: ClientId,
            claims: claims,
            notBefore: DateTime.UtcNow.AddMinutes(-1),
            expires: DateTime.UtcNow.AddMinutes(5),
            signingCredentials: new SigningCredentials(_key, SecurityAlgorithms.RsaSha256));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static string AtHash(string accessToken)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
        return Base64UrlEncoder.Encode(hash.AsSpan(0, hash.Length / 2).ToArray());
    }

    private static string BuildJwks(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        return JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = "RSA",
                    use = "sig",
                    alg = "RS256",
                    kid = "k1",
                    n = Base64UrlEncoder.Encode(p.Modulus!),
                    e = Base64UrlEncoder.Encode(p.Exponent!),
                },
            },
        });
    }

    private static string QueryValue(string url, string key)
    {
        var query = new Uri(url).Query.TrimStart('?');
        foreach (var pair in query.Split('&'))
        {
            var kv = pair.Split('=', 2);
            if (kv[0] == key) return Uri.UnescapeDataString(kv[1]);
        }
        throw new InvalidOperationException($"'{key}' not in {url}");
    }

    /// <summary>Answers the four IdP endpoints the sign-in touches and counts
    /// /userinfo calls.</summary>
    private sealed class StubIdp : HttpMessageHandler
    {
        private readonly string _jwks;

        public StubIdp(string jwks) => _jwks = jwks;

        public string TokenBody { get; set; } = "{}";

        public string UserInfoBody { get; set; } = "{}";

        public int UserInfoRequests { get; private set; }

        public string? LastUserInfoAuthorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.GetLeftPart(UriPartial.Path);
            string body;
            switch (url)
            {
                case DiscoveryUrl:
                    body = JsonSerializer.Serialize(new Dictionary<string, string>
                    {
                        ["issuer"] = Issuer,
                        ["authorization_endpoint"] = Base + "/authorize",
                        ["token_endpoint"] = TokenEndpoint,
                        ["userinfo_endpoint"] = UserInfoEndpoint,
                        ["jwks_uri"] = JwksUri,
                    });
                    break;
                case JwksUri:
                    body = _jwks;
                    break;
                case TokenEndpoint:
                    body = TokenBody;
                    break;
                case UserInfoEndpoint:
                    UserInfoRequests++;
                    LastUserInfoAuthorization = request.Headers.Authorization?.ToString();
                    body = UserInfoBody;
                    break;
                default:
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
