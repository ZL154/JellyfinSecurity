using System;
using System.Net;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Library;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

/// <summary>
/// [GHSA-xg22] The plugin's own standalone portal (POST /TwoFactorAuth/Authenticate)
/// is a password sign-in path, so "Disable password sign-in" has to hold on it
/// exactly as it does on Jellyfin's endpoints. Before the fix the action never
/// read DisablePasswordLogin, so an account with a password and no second factor
/// could sign in with the password alone through the portal while the admin had
/// switched password sign-in off — bypassing the identity provider.
/// </summary>
[Collection("SignInPolicy")]
public sealed class StandalonePortalDisablePasswordLoginTests : IDisposable
{
    private readonly Plugin? _previous = Plugin.Instance;
    private readonly string _sandbox;
    private readonly UserTwoFactorStore _store;
    private readonly IUserManager _users = Substitute.For<IUserManager>();
    private readonly Plugin _plugin;

    public StandalonePortalDisablePasswordLoginTests()
    {
        var paths = TestApplicationPaths.Create(out _sandbox);
        var serializer = Substitute.For<IXmlSerializer>();
        serializer.DeserializeFromFile(typeof(Configuration.PluginConfiguration), Arg.Any<string>())
            .Returns(new Configuration.PluginConfiguration());
        _plugin = new Plugin(paths, serializer, Substitute.For<IApplicationHost>(), NullLogger<Plugin>.Instance);
        _store = new UserTwoFactorStore(paths, Substitute.For<IServiceProvider>());
    }

    [Fact]
    public async Task Portal_refuses_a_non_admin_password_sign_in_when_password_login_is_disabled()
    {
        _plugin.Configuration.DisablePasswordLogin = true;
        var result = await Attempt(admin: false, password: "hunter2");

        var obj = Assert.IsType<ObjectResult>(result);
        Assert.Equal((int)HttpStatusCode.Forbidden, obj.StatusCode);
        // The recognizable body inject.js keys off.
        Assert.Contains("passwordLoginDisabled", System.Text.Json.JsonSerializer.Serialize(obj.Value));
    }

    [Fact]
    public async Task Portal_lets_an_admin_through_the_gate_when_the_admin_escape_hatch_is_on()
    {
        _plugin.Configuration.DisablePasswordLogin = true;
        _plugin.Configuration.AllowAdminPasswordLogin = true;

        // An admin passes the DisablePasswordLogin gate and reaches the 2FA step;
        // with TOTP on and no code supplied that is a 401, never the 403 above.
        var result = await Attempt(admin: true, password: "hunter2");
        Assert.IsType<UnauthorizedObjectResult>(result);
    }

    [Fact]
    public async Task Portal_is_unchanged_when_password_login_is_not_disabled()
    {
        _plugin.Configuration.DisablePasswordLogin = false;
        var result = await Attempt(admin: false, password: "hunter2");
        Assert.IsType<UnauthorizedObjectResult>(result);
    }

    private async Task<IActionResult> Attempt(bool admin, string password)
    {
        var user = new User("bob", "provider", "reset");
        if (admin)
        {
            user.SetPermission(PermissionKind.IsAdministrator, true);
        }

        _users.GetUserByName("bob").Returns(user);

        // TOTP enabled so an exempt/not-disabled attempt stops at the 2FA step
        // (a clean 401) instead of touching the session manager.
        await _store.SaveUserDataAsync(new UserTwoFactorData
        {
            UserId = user.Id,
            TotpEnabled = true,
            TotpVerified = true,
        });

        var paths = TestApplicationPaths.Create(out var banSandbox);
        var controller = new TwoFactorAuthController(
            store: _store,
            challengeStore: new ChallengeStore(),
            totpService: null!,
            emailOtpService: null!,
            deviceTokenService: new DeviceTokenService(),
            devicePairingService: null!,
            notificationService: null!,
            sessionManager: null!,
            userManager: _users,
            cookieSigner: null!,
            rateLimiter: new RateLimiter(),
            recoveryCodes: new RecoveryCodeService(),
            appPasswords: null!,
            pendingPairings: null!,
            deviceManager: null!,
            sessionTerm: null!,
            passkeys: null!,
            passkeyChallenges: null!,
            diagnostics: null!,
            stats: null!,
            userExport: null!,
            recoveryPdf: null!,
            ipBans: new IpBanService(paths, NullLogger<IpBanService>.Instance),
            allowlist: new IpAllowlistService(_store, NullLogger<IpAllowlistService>.Instance),
            stepUp: null!,
            scoreService: null!,
            configExport: null!,
            onboardingProofs: null!,
            externalUrls: null!,
            signInObserver: null!,
            logger: NullLogger<TwoFactorAuthController>.Instance)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    Connection = { RemoteIpAddress = IPAddress.Parse("203.0.113.9") },
                },
            },
        };

        return await controller.AuthenticateWithCode(new LoginWithCodeRequest
        {
            Username = "bob",
            Password = password,
        });
    }

    public void Dispose()
    {
        _store.Dispose();
        typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
        try { System.IO.Directory.Delete(_sandbox, recursive: true); } catch { /* best effort */ }
    }
}
