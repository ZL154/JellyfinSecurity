using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

// The controller and the reset service read Plugin.Instance. Keep its
// temporary configuration away from every other collection.
[CollectionDefinition("Password reset link origin", DisableParallelization = true)]
public sealed class PasswordResetLinkOriginCollection;

/// <summary>The reset email carries the reset token in its link, so the
/// link's address must be one the administrator declared, never the Host
/// header of whoever asked for the reset.</summary>
[Collection("Password reset link origin")]
public sealed class PasswordResetLinkOriginTests
{
    [Fact]
    public async Task Without_a_declared_public_address_no_reset_is_sent_whatever_host_was_asked()
    {
        using var fixture = new Fixture(publicBaseUrl: string.Empty);

        var result = await fixture.RequestAsync("victim", host: "attacker.example");

        AssertGenericAnswer(result);
        fixture.Users.DidNotReceiveWithAnyArgs().GetUserByName(default!);
    }

    [Fact]
    public async Task With_a_declared_public_address_the_reset_goes_ahead()
    {
        using var fixture = new Fixture(publicBaseUrl: "https://jellyfin.example.com");

        var result = await fixture.RequestAsync("victim", host: "attacker.example");

        AssertGenericAnswer(result);
        fixture.Users.Received(1).GetUserByName("victim");
    }

    [Fact]
    public void The_reset_link_is_built_on_the_declared_address()
    {
        Assert.StartsWith(
            "https://jellyfin.example.com/TwoFactorAuth/PasswordReset?token=",
            PasswordResetService.BuildResetLink("https://jellyfin.example.com", "t", "en"));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void The_login_page_offers_recovery_only_when_a_link_can_be_sent(bool baseKnown, bool offered)
    {
        var cfg = new PluginConfiguration
        {
            EnablePasswordRecovery = true,
            SmtpHost = "smtp.example.test",
            SmtpFromAddress = "jellyfin@example.test",
        };

        var body = JsonSerializer.SerializeToElement(
            TwoFactorAuthController.BuildPublicConfig(cfg, false, resetLinkBaseKnown: baseKnown));

        Assert.Equal(offered, body.GetProperty("passwordRecoveryEnabled").GetBoolean());
    }

    private static void AssertGenericAnswer(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.Equal(
            "If an account with that name or email exists and has an email on file, a reset link has been sent.",
            JsonSerializer.SerializeToElement(ok.Value).GetProperty("message").GetString());
    }

    private sealed class Fixture : IDisposable
    {
        private readonly string _sandbox;
        private readonly Plugin? _previous = Plugin.Instance;
        private readonly ServiceProvider _services;
        private readonly TwoFactorAuthController _controller;

        public Fixture(string publicBaseUrl)
        {
            var paths = TestApplicationPaths.Create(out _sandbox);
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
            var plugin = new Plugin(paths, serializer, Substitute.For<IApplicationHost>(), Substitute.For<ILogger<Plugin>>());
            plugin.Configuration.EnablePasswordRecovery = true;
            plugin.Configuration.SmtpHost = "smtp.example.test";
            plugin.Configuration.SmtpFromAddress = "jellyfin@example.test";
            plugin.Configuration.PublicBaseUrl = publicBaseUrl;

            var reset = new PasswordResetService(
                Users,
                Substitute.For<ISessionManager>(),
                new EmailOtpService(Substitute.For<ILogger<EmailOtpService>>(), () => plugin.Configuration),
                Substitute.For<ILogger<PasswordResetService>>());
            _services = new ServiceCollection().AddSingleton(reset).BuildServiceProvider();

            // No published server URL either: Jellyfin's network settings are empty.
            var externalUrls = new ExternalUrlResolver(
                Substitute.For<IServerConfigurationManager>(),
                Substitute.For<ILogger<ExternalUrlResolver>>());

            _controller = new TwoFactorAuthController(
                store: null!, challengeStore: null!, totpService: null!, emailOtpService: null!,
                deviceTokenService: null!, devicePairingService: null!, notificationService: null!,
                sessionManager: null!, userManager: null!, cookieSigner: null!, rateLimiter: new RateLimiter(),
                recoveryCodes: null!, appPasswords: null!, pendingPairings: null!, deviceManager: null!,
                sessionTerm: null!, passkeys: null!, passkeyChallenges: null!, diagnostics: null!, stats: null!,
                userExport: null!, recoveryPdf: null!, ipBans: null!, allowlist: null!, stepUp: null!,
                scoreService: null!, configExport: null!, onboardingProofs: null!, externalUrls: externalUrls,
                signInObserver: null!, logger: Substitute.For<ILogger<TwoFactorAuthController>>());
        }

        public IUserManager Users { get; } = Substitute.For<IUserManager>();

        public Task<IActionResult> RequestAsync(string identifier, string host)
        {
            var http = new DefaultHttpContext { RequestServices = _services };
            http.Request.Scheme = "https";
            http.Request.Host = new HostString(host);
            _controller.ControllerContext = new ControllerContext { HttpContext = http };
            return _controller.RequestPasswordReset(
                new TwoFactorAuthController.PasswordResetRequestBody { Identifier = identifier });
        }

        public void Dispose()
        {
            _services.Dispose();
            typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
            Directory.Delete(_sandbox, recursive: true);
        }
    }
}
