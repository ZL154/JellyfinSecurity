using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Library;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

// The controllers and the filter read Plugin.Instance. Keep its temporary
// configuration away from every other collection and restore the singleton
// after each test.
[CollectionDefinition("Admin step-up session", DisableParallelization = true)]
public sealed class AdminStepUpSessionCollection;

/// <summary>
/// The admin step-up grant is bound to the session that proved the factor,
/// and the unban and allowlist writes StepUpLevel documents under
/// AllConfigChanges check it. Each test drives the real controllers, the real
/// ChallengeStore and StepUpService, and a passkey step-up token as the proof.
/// </summary>
[Collection("Admin step-up session")]
public sealed class AdminStepUpSessionTests : IDisposable
{
    private const string DefaultProvider = "Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider";
    private const string BannedIp = "203.0.113.9";

    private readonly string _sandbox;
    private readonly Plugin? _previous = Plugin.Instance;
    private readonly Plugin _plugin;
    private readonly UserTwoFactorStore _store;
    private readonly ChallengeStore _challenges = new();
    private readonly TotpService _totp;
    private readonly StepUpService _stepUp;
    private readonly IpBanService _bans;
    private readonly IUserManager _users = Substitute.For<IUserManager>();
    private readonly User _admin = new("admin", DefaultProvider, "reset");
    private readonly User _member = new("member", DefaultProvider, "reset");

    public AdminStepUpSessionTests()
    {
        var paths = TestApplicationPaths.Create(out _sandbox);
        var serializer = Substitute.For<IXmlSerializer>();
        serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
        _plugin = new Plugin(paths, serializer, Substitute.For<IApplicationHost>(), Substitute.For<ILogger<Plugin>>());
        _plugin.Configuration.StepUpLevel = StepUpLevel.AllConfigChanges;
        _store = new UserTwoFactorStore(paths, Substitute.For<IServiceProvider>());
        _totp = new TotpService(paths, Substitute.For<ILogger<TotpService>>());
        _stepUp = new StepUpService(_totp, _challenges, Substitute.For<ILogger<StepUpService>>());
        _bans = new IpBanService(paths, NullLogger<IpBanService>.Instance);

        _admin.SetPermission(PermissionKind.IsAdministrator, true);
        foreach (var user in new[] { _admin, _member })
        {
            _users.GetUserById(user.Id).Returns(user);
        }
    }

    public void Dispose()
    {
        _bans.Dispose();
        _store.Dispose();
        _challenges.Dispose();
        typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
        try { Directory.Delete(_sandbox, recursive: true); } catch (IOException) { /* best-effort cleanup */ }
    }

    public static TheoryData<string> GuardedWrites() => new()
    {
        "DeleteBan",
        "SetMyAllowlist",
        "SetUserAllowlist",
        "SetDefaultLanguage",
        "SetMaxSessions",
    };

    [Fact]
    public async Task A_step_up_in_one_session_does_not_satisfy_another_session_of_the_same_admin()
    {
        await StepUpAsync("tab-a");

        AssertSucceeded(await WriteAsync("SetUserAllowlist", "tab-a"));
        AssertSucceeded(await WriteAsync("SetMaxSessions", "tab-a"));

        AssertStepUpRequired(await WriteAsync("SetUserAllowlist", "stolen"));
        AssertStepUpRequired(await WriteAsync("SetMaxSessions", "stolen"));
        AssertStepUpRequired(await WriteAsync("DeleteBan", "stolen"));
    }

    [Fact]
    public async Task A_step_up_in_one_session_does_not_open_the_plugin_configuration_save_in_another()
    {
        await StepUpAsync("tab-a");

        Assert.True(await RunConfigFilterAsync("tab-a"));
        Assert.False(await RunConfigFilterAsync("stolen"));
        Assert.False(await RunConfigFilterAsync(null));
    }

    [Fact]
    public async Task A_request_without_a_session_token_cannot_step_up_and_spends_no_proof()
    {
        var proof = _challenges.MintUserStepUpToken(_admin.Id);

        var refused = Assert.IsType<ObjectResult>(await Tfa(null).StepUpVerify(new StepUpVerifyRequest { StepUpToken = proof }));
        Assert.Equal(StatusCodes.Status403Forbidden, refused.StatusCode);

        AssertStepUpRequired(await WriteAsync("SetUserAllowlist", null));
        AssertStepUpRequired(await WriteAsync("SetDefaultLanguage", null));
        // The refusal came before the proof was looked at, so it is still usable.
        Assert.True(_challenges.ConsumeUserStepUpToken(proof, _admin.Id));
    }

    [Theory]
    [MemberData(nameof(GuardedWrites))]
    public async Task Each_guarded_write_asks_for_step_up_then_succeeds_in_the_session_that_stepped_up(string write)
    {
        AssertStepUpRequired(await WriteAsync(write, "tab-a"));

        await StepUpAsync("tab-a");

        AssertSucceeded(await WriteAsync(write, "tab-a"));
    }

    [Theory]
    [MemberData(nameof(GuardedWrites))]
    public async Task Each_guarded_write_passes_without_step_up_when_the_level_is_off(string write)
    {
        _plugin.Configuration.StepUpLevel = StepUpLevel.Off;

        AssertSucceeded(await WriteAsync(write, "tab-a"));
    }

    [Theory]
    [MemberData(nameof(GuardedWrites))]
    public async Task Each_guarded_write_is_a_config_change_that_the_destructive_level_leaves_alone(string write)
    {
        _plugin.Configuration.StepUpLevel = StepUpLevel.Destructive;

        AssertSucceeded(await WriteAsync(write, "tab-a"));
    }

    [Fact]
    public async Task A_regular_user_saves_their_own_allowlist_without_the_admin_step_up()
    {
        _plugin.Configuration.StepUpLevel = StepUpLevel.Everything;

        AssertSucceeded(await Security(_member.Id, "member-tab").SetMyAllowlist(Allowlist()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_unresolved_account_cannot_edit_its_allowlist(bool lookupThrows)
    {
        var id = Guid.NewGuid();
        if (lookupThrows)
        {
            _users.GetUserById(id).Returns(_ => throw new ArgumentException("Unknown user"));
        }
        var response = await Security(id, "session").SetMyAllowlist(Allowlist());
        Assert.IsType<UnauthorizedResult>(response);
    }

    private async Task StepUpAsync(string token)
    {
        var proof = _challenges.MintUserStepUpToken(_admin.Id);
        var result = await Tfa(token).StepUpVerify(new StepUpVerifyRequest { StepUpToken = proof });
        Assert.IsType<OkObjectResult>(result);
    }

    private async Task<IActionResult> WriteAsync(string write, string? token)
    {
        switch (write)
        {
            case "DeleteBan":
                _bans.Ban(BannedIp, "manual", "test", 24);
                return Security(_admin.Id, token).DeleteBan(BannedIp);
            case "SetMyAllowlist":
                return await Security(_admin.Id, token).SetMyAllowlist(Allowlist());
            case "SetUserAllowlist":
                return await Security(_admin.Id, token).SetUserAllowlist(_member.Id, Allowlist());
            case "SetDefaultLanguage":
                return Tfa(token).SetDefaultLanguage(new DefaultLanguageRequest { DefaultLanguage = "de" });
            case "SetMaxSessions":
                return await Tfa(token).SetMaxSessions(_member.Id, new TwoFactorAuthController.MaxSessionsRequest { Max = 3 });
            default:
                throw new ArgumentOutOfRangeException(nameof(write), write, null);
        }
    }

    private static SecurityController.IpAllowlistRequest Allowlist()
        => new() { Cidrs = new List<string> { "198.51.100.0/24" } };

    private async Task<bool> RunConfigFilterAsync(string? token)
    {
        var filter = new PluginConfigStepUpFilter(_stepUp, NullLogger<PluginConfigStepUpFilter>.Instance);
        var http = HttpContextFor(_admin.Id, token);
        http.Request.Method = HttpMethods.Post;
        http.Request.Path = "/Plugins/94879a0c-da24-4eb1-aa06-f28b4b9333b1/Configuration";
        var actionContext = new ActionContext(http, new RouteData(), new ActionDescriptor());
        var filters = new List<IFilterMetadata>();
        var executing = new ActionExecutingContext(actionContext, filters, new Dictionary<string, object?>(), controller: new object());
        var ran = false;
        await filter.OnActionExecutionAsync(executing, () =>
        {
            ran = true;
            return Task.FromResult(new ActionExecutedContext(actionContext, filters, controller: new object()));
        });
        if (!ran)
        {
            AssertStepUpRequired(executing.Result!);
        }
        return ran;
    }

    private TwoFactorAuthController Tfa(string? token) => new(
        store: _store, challengeStore: _challenges, totpService: _totp,
        emailOtpService: new EmailOtpService(Substitute.For<ILogger<EmailOtpService>>(), () => _plugin.Configuration),
        deviceTokenService: null!, devicePairingService: null!, notificationService: null!,
        sessionManager: null!, userManager: _users, cookieSigner: null!, rateLimiter: new RateLimiter(),
        recoveryCodes: null!, appPasswords: null!, pendingPairings: null!, deviceManager: null!,
        sessionTerm: null!, passkeys: null!, passkeyChallenges: null!, diagnostics: null!, stats: null!,
        userExport: null!, recoveryPdf: null!, ipBans: _bans, allowlist: null!,
        stepUp: _stepUp,
        scoreService: null!, configExport: null!, onboardingProofs: null!, externalUrls: null!,
        signInObserver: null!, logger: Substitute.For<ILogger<TwoFactorAuthController>>())
    {
        ControllerContext = new ControllerContext { HttpContext = HttpContextFor(_admin.Id, token) },
    };

    private SecurityController Security(Guid userId, string? token) => new(
        oidc: null!,
        oidcBridge: null!,
        bans: _bans,
        allowlist: null!,
        store: _store,
        passkeys: null!,
        passkeyChallenges: null!,
        userManager: _users,
        rateLimiter: new RateLimiter(),
        stepUp: _stepUp,
        challenges: _challenges,
        onboardingProofs: null!,
        sessionManager: null!,
        externalUrls: null!,
        selfServiceStepUp: new SelfServiceStepUpGate(_store, _challenges, new RateLimiter(), _stepUp, new EmailOtpService(NullLogger<EmailOtpService>.Instance, _store)),
        logger: NullLogger<SecurityController>.Instance)
    {
        ControllerContext = new ControllerContext { HttpContext = HttpContextFor(userId, token) },
    };

    // Jellyfin's CustomAuthenticationHandler puts the request's access token
    // in the "Jellyfin-Token" claim next to "Jellyfin-UserId".
    private static DefaultHttpContext HttpContextFor(Guid userId, string? token)
    {
        var claims = new List<Claim> { new("Jellyfin-UserId", userId.ToString()) };
        if (token is not null)
        {
            claims.Add(new Claim("Jellyfin-Token", token));
        }
        return new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
    }

    private static void AssertStepUpRequired(IActionResult response)
    {
        var result = Assert.IsType<ObjectResult>(response);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        var body = JsonSerializer.SerializeToElement(result.Value);
        Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("message").GetString()));
    }

    private static void AssertSucceeded(IActionResult response)
    {
        var result = Assert.IsAssignableFrom<IStatusCodeActionResult>(response);
        Assert.Equal(StatusCodes.Status200OK, result.StatusCode);
    }
}
