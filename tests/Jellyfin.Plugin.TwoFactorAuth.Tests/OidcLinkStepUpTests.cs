using System.Collections;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Providers;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

// SECURITY: linking an identity provider from Setup is a factor change. A
// hijacked session must not plant an IdP account that signs in without the
// plugin's 2FA. Runs the real SecurityController and the real gate it shares
// with TwoFactorAuthController, so it joins that collection for Plugin.Instance.
[Collection("Self-service step-up")]
public sealed class OidcLinkStepUpTests
{
    [Theory]
    [InlineData(SelfServiceStepUpMode.Off)]
    [InlineData(SelfServiceStepUpMode.UserChoice)]
    [InlineData(SelfServiceStepUpMode.Forced)]
    public async Task A_user_without_a_factor_links_without_proof(SelfServiceStepUpMode mode)
    {
        using var fixture = new Fixture(mode, bypass: true);

        fixture.AssertLinkStarted(await fixture.LinkBeginAsync());
    }

    [Theory]
    [InlineData(SelfServiceStepUpMode.Off)]
    [InlineData(SelfServiceStepUpMode.UserChoice)]
    [InlineData(SelfServiceStepUpMode.Forced)]
    public async Task A_provider_that_skips_the_plugins_2fa_needs_proof_in_every_mode(SelfServiceStepUpMode mode)
    {
        using var fixture = new Fixture(mode, bypass: true);
        await fixture.EnrollAsync();

        fixture.AssertProofRequired(await fixture.LinkBeginAsync());
        await fixture.AssertFailuresAsync(0);
    }

    [Theory]
    [InlineData(SelfServiceStepUpMode.Off, false, false)]
    [InlineData(SelfServiceStepUpMode.UserChoice, false, false)]
    [InlineData(SelfServiceStepUpMode.UserChoice, true, true)]
    [InlineData(SelfServiceStepUpMode.Forced, false, true)]
    public async Task A_provider_that_keeps_the_plugins_2fa_follows_the_mode(SelfServiceStepUpMode mode, bool optedIn, bool proofRequired)
    {
        using var fixture = new Fixture(mode, bypass: false);
        await fixture.EnrollAsync(optedIn);

        var result = await fixture.LinkBeginAsync();

        if (proofRequired) fixture.AssertProofRequired(result);
        else fixture.AssertLinkStarted(result);
    }

    [Fact]
    public async Task A_wrong_code_counts_as_a_failure()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass: true);
        await fixture.EnrollAsync();

        fixture.AssertProofRequired(await fixture.LinkBeginAsync("000000"));

        await fixture.AssertFailuresAsync(1);
    }

    [Fact]
    public async Task Wrong_codes_share_the_step_up_bucket_with_other_factor_changes()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Forced, bypass: true);
        await fixture.EnrollAsync();

        // Fourteen guesses on another factor change and one here use up the
        // same 15-attempt budget, so the next guess here is refused unchecked.
        for (var i = 0; i < 14; i++)
            fixture.AssertProofRequired(await fixture.OtherChangeAsync("000000"));
        fixture.AssertProofRequired(await fixture.LinkBeginAsync("000000"));

        var limited = Assert.IsType<ObjectResult>(await fixture.LinkBeginAsync("000000"));
        Assert.Equal(StatusCodes.Status429TooManyRequests, limited.StatusCode);
        var body = JsonSerializer.SerializeToElement(limited.Value);
        Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
        Assert.Equal(0, fixture.PendingLinks);
        await fixture.AssertFailuresAsync(15);
    }

    [Fact]
    public async Task A_step_up_token_starts_exactly_one_link()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass: true);
        await fixture.EnrollAsync();
        var token = fixture.Challenges.MintUserStepUpToken(fixture.UserId);

        fixture.AssertLinkStarted(await fixture.LinkBeginAsync(token: token));
        fixture.AssertProofRequired(await fixture.LinkBeginAsync(token: token));

        Assert.Equal(1, fixture.PendingLinks);
        await fixture.AssertFailuresAsync(0);
    }

    [Fact]
    public async Task A_locked_out_account_cannot_link_even_with_a_valid_token()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Forced, bypass: true);
        await fixture.EnrollAsync();
        await fixture.Store.MutateAsync(fixture.UserId, data => data.LockoutEnd = DateTime.UtcNow.AddMinutes(10));
        var token = fixture.Challenges.MintUserStepUpToken(fixture.UserId);

        var result = Assert.IsType<ObjectResult>(await fixture.LinkBeginAsync(token: token));

        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        var body = JsonSerializer.SerializeToElement(result.Value);
        Assert.StartsWith("Account is locked out", body.GetProperty("message").GetString());
        Assert.False(body.TryGetProperty("stepUpRequired", out _));
        Assert.Equal(0, fixture.PendingLinks);
        // Refused before the gate, so the proof is still unspent.
        Assert.True(fixture.Challenges.ConsumeUserStepUpToken(token, fixture.UserId));
    }

    [Fact]
    public async Task Another_users_step_up_token_does_not_start_a_link()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Forced, bypass: true);
        await fixture.EnrollAsync();

        fixture.AssertProofRequired(await fixture.LinkBeginAsync(token: fixture.Challenges.MintUserStepUpToken(Guid.NewGuid())));
    }

    // SECURITY: the sign-in resolver links a non-admin by verified email, so
    // setting the plugin email is the indirect form of the same link.
    [Fact]
    public async Task Setting_an_email_needs_proof_in_mode_off_while_a_provider_skips_the_plugins_2fa()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass: true);
        await fixture.EnrollAsync();

        fixture.AssertProofRequired(await fixture.SetEmailAsync("attacker@example.com"));

        Assert.Null(fixture.Email);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Setting_an_email_in_mode_off_needs_no_proof_without_an_enabled_bypass_provider(bool bypass, bool enabled)
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass, providerEnabled: enabled);
        await fixture.EnrollAsync();

        Assert.IsType<OkObjectResult>(await fixture.SetEmailAsync("me@example.com"));

        Assert.Equal("me@example.com", fixture.Email);
    }

    [Fact]
    public async Task A_user_without_a_factor_sets_an_email_without_proof()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Forced, bypass: true);

        Assert.IsType<OkObjectResult>(await fixture.SetEmailAsync("me@example.com"));

        Assert.Equal("me@example.com", fixture.Email);
    }

    [Fact]
    public async Task Clearing_the_email_keeps_the_mode_rules()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass: true);
        await fixture.EnrollAsync();
        Plugin.Instance!.Configuration.SetUserEmail(fixture.UserId.ToString("N"), "me@example.com");

        Assert.IsType<OkObjectResult>(await fixture.SetEmailAsync(string.Empty));

        Assert.Null(fixture.Email);
    }

    [Fact]
    public async Task A_step_up_token_allows_one_email_change()
    {
        using var fixture = new Fixture(SelfServiceStepUpMode.Off, bypass: true);
        await fixture.EnrollAsync();
        var token = fixture.Challenges.MintUserStepUpToken(fixture.UserId);

        Assert.IsType<OkObjectResult>(await fixture.SetEmailAsync("me@example.com", token));
        fixture.AssertProofRequired(await fixture.SetEmailAsync("attacker@example.com", token));

        Assert.Equal("me@example.com", fixture.Email);
    }

    private sealed class Fixture : IDisposable
    {
        private const string ProviderId = "idp";

        private readonly string _sandbox;
        private readonly Plugin? _previous = Plugin.Instance;
        private readonly OidcService _oidc;
        private readonly SecurityController _controller;
        private readonly TwoFactorAuthController _factors;

        public Guid UserId { get; } = Guid.NewGuid();
        public UserTwoFactorStore Store { get; }
        public ChallengeStore Challenges { get; } = new();

        public Fixture(SelfServiceStepUpMode mode, bool bypass, bool providerEnabled = true)
        {
            var paths = TestApplicationPaths.Create(out _sandbox);
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
            var plugin = new Plugin(paths, serializer, Substitute.For<IApplicationHost>(), Substitute.For<ILogger<Plugin>>());
            var config = plugin.Configuration;
            config.SelfServiceStepUpMode = mode;
            config.ExemptAdministratorsFromLockout = false;
            // High enough that the shared 15-attempt bucket trips before a
            // lockout, which LinkBegin refuses first.
            config.MaxFailedAttempts = 100;
            config.LockoutDurationMinutes = 15;
            config.WelcomeEmailEnabled = false;
            config.PublicBaseUrl = "https://jf.example.com";
            config.OidcProviders.Add(new OidcProvider
            {
                Id = ProviderId,
                DisplayName = "IdP",
                DiscoveryUrl = "https://idp.example.com/.well-known/openid-configuration",
                ClientId = "jellyfin",
                Enabled = providerEnabled,
                BypassPluginTwoFa = bypass,
            });

            Store = new UserTwoFactorStore(paths, Substitute.For<IServiceProvider>());
            var totp = new TotpService(paths, Substitute.For<ILogger<TotpService>>());
            var stepUp = new StepUpService(totp, Challenges, Substitute.For<ILogger<StepUpService>>());
            var email = new EmailOtpService(Substitute.For<ILogger<EmailOtpService>>(), () => plugin.Configuration);
            // One limiter for both controllers, as DI hands them the same singleton.
            var limiter = new RateLimiter();

            _oidc = new OidcService(Store, Substitute.For<IUserManager>(), Substitute.For<ILogger<OidcService>>(),
                Substitute.For<IProviderManager>(), Substitute.For<IServerConfigurationManager>(), Substitute.For<ILibraryManager>());
            SeedDiscovery(_oidc);

            var user = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("Jellyfin-UserId", UserId.ToString()) }, "test"));
            var http = new DefaultHttpContext { User = user };
            http.Request.Scheme = "https";
            http.Request.Host = new HostString("jf.example.com");

            _controller = new SecurityController(
                oidc: _oidc, oidcBridge: null!, bans: null!, allowlist: null!, store: Store,
                passkeys: null!, passkeyChallenges: null!, userManager: null!, rateLimiter: limiter,
                stepUp: stepUp, challenges: Challenges, onboardingProofs: null!, sessionManager: null!,
                externalUrls: new ExternalUrlResolver(Substitute.For<IServerConfigurationManager>(), Substitute.For<ILogger<ExternalUrlResolver>>()),
                selfServiceStepUp: new SelfServiceStepUpGate(Store, Challenges, limiter, stepUp, email),
                logger: Substitute.For<ILogger<SecurityController>>())
            {
                ControllerContext = new ControllerContext { HttpContext = http },
            };

            _factors = new TwoFactorAuthController(
                store: Store, challengeStore: Challenges, totpService: totp, emailOtpService: email,
                deviceTokenService: null!, devicePairingService: null!, notificationService: null!,
                sessionManager: null!, userManager: null!, cookieSigner: null!, rateLimiter: limiter,
                recoveryCodes: null!, appPasswords: null!, pendingPairings: null!, deviceManager: null!,
                sessionTerm: null!, passkeys: null!, passkeyChallenges: null!, diagnostics: null!, stats: null!,
                userExport: null!, recoveryPdf: null!, ipBans: null!, allowlist: null!, stepUp: stepUp,
                scoreService: null!, configExport: null!, onboardingProofs: null!, externalUrls: null!,
                signInObserver: null!, logger: Substitute.For<ILogger<TwoFactorAuthController>>())
            {
                ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { User = user } },
            };
        }

        public int PendingLinks => ((ICollection)typeof(OidcService)
            .GetField("_pendingUserLinks", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(_oidc)!).Count;

        public Task EnrollAsync(bool optedIn = false) => Store.MutateAsync(UserId, data =>
        {
            data.TotpEnabled = true;
            data.TotpVerified = true;
            data.RequireStepUpForChanges = optedIn;
        });

        public Task<IActionResult> LinkBeginAsync(string? code = null, string? token = null)
            => _controller.OidcLinkBegin(ProviderId, new StepUpCodeRequest { Code = code, StepUpToken = token });

        public string? Email => Plugin.Instance!.Configuration.GetUserEmail(UserId.ToString("N"));

        public Task<IActionResult> SetEmailAsync(string email, string? token = null)
            => _factors.SetMyEmail(new SetEmailRequest { Email = email, StepUpToken = token });

        public async Task<IActionResult> OtherChangeAsync(string code)
            => await _factors.SetMyStepUpPreference(new TwoFactorAuthController.StepUpPrefRequest { Enabled = true, Code = code });

        public void AssertLinkStarted(IActionResult response)
        {
            var ok = Assert.IsType<OkObjectResult>(response);
            var authUrl = JsonSerializer.SerializeToElement(ok.Value).GetProperty("authUrl").GetString()!;
            Assert.StartsWith("https://idp.example.com/authorize?", authUrl);
            var state = Uri.UnescapeDataString(authUrl.Split('&').Single(p => p.StartsWith("state=", StringComparison.Ordinal))["state=".Length..]);
            Assert.True(_oidc.IsUserLinkState(state));
        }

        public void AssertProofRequired(IActionResult response)
        {
            var result = Assert.IsType<ObjectResult>(response);
            Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
            var body = JsonSerializer.SerializeToElement(result.Value);
            Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
            Assert.True(body.GetProperty("twoFactorRequired").GetBoolean());
            Assert.False(body.TryGetProperty("authUrl", out _));
        }

        public async Task AssertFailuresAsync(int failures)
            => Assert.Equal(failures, (await Store.GetUserDataAsync(UserId)).FailedAttemptCount);

        // BeginUserLinkAsync only needs the authorize endpoint; a cached
        // discovery document keeps the test off the network.
        private static void SeedDiscovery(OidcService oidc)
        {
            var discoveryType = typeof(OidcService).GetNestedType("Discovery", BindingFlags.NonPublic)!;
            var discovery = Activator.CreateInstance(discoveryType,
                "https://idp.example.com/authorize", "https://idp.example.com/token", string.Empty,
                "https://idp.example.com/jwks", "https://idp.example.com", DateTime.UtcNow, string.Empty,
                string.Empty, string.Empty)!;
            var cache = (IDictionary)typeof(OidcService)
                .GetField("_discoveryCache", BindingFlags.Instance | BindingFlags.NonPublic)!
                .GetValue(oidc)!;
            // Main's #358 keys the cache by MetadataCacheKey (Id + "\n" + DiscoveryUrl),
            // not the bare provider id, so an issuer re-point can be detected.
            cache[ProviderId + "\n" + "https://idp.example.com/.well-known/openid-configuration"] = discovery;
        }

        public void Dispose()
        {
            _oidc.Dispose();
            Store.Dispose();
            Challenges.Dispose();
            typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
            Directory.Delete(_sandbox, recursive: true);
        }
    }
}
