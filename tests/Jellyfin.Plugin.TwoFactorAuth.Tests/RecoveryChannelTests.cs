using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Text.RegularExpressions;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OtpNet;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

[Collection("Password reset")]
public sealed partial class RecoveryChannelTests : IDisposable
{
    private const string Number = "+15550100021";
    private const string Other = "+15550100043";
    private readonly string _sandbox;
    private readonly Plugin? _previous = Plugin.Instance;
    private readonly User _user = new("test", "provider", "reset");
    private readonly IUserManager _users = Substitute.For<IUserManager>();
    private readonly ISessionManager _sessions = Substitute.For<ISessionManager>();
    private readonly ChallengeStore _challenges = new();
    private readonly RecordingHandler _handler = new();
    private readonly Clock _clock = new();
    private readonly ILogger<SmsGateway> _logger = Substitute.For<ILogger<SmsGateway>>();
    private readonly ServiceProvider _services;
    private readonly PluginConfiguration _config;
    private readonly IApplicationHost _host = Substitute.For<IApplicationHost>();
    private readonly EmailOtpService _email;
    private readonly UserTwoFactorStore _store;
    private readonly TotpService _totp;
    private readonly SmsGateway _gateway;
    private readonly ILogger<PasswordResetService> _resetLog = Substitute.For<ILogger<PasswordResetService>>();
    private readonly PasswordResetService _reset;
    private readonly TwoFactorAuthController _api;
    private readonly ConfigExportService _export;
    private string? _chat;
    private string? _telegram;
    private bool _telegramAccepted = true;

    public RecoveryChannelTests()
    {
        var paths = TestApplicationPaths.Create(out _sandbox);
        var serializer = Substitute.For<IXmlSerializer>();
        serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
        _config = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance).Configuration;
        _config.EnablePasswordRecovery = true;
        _config.SmtpHost = "smtp.example.test";
        _config.SmtpFromAddress = "sender@example.test";
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.WhenAvailable;
        _config.SmsGatewayEnabled = true;
        _config.SmsGatewayUrl = "https://gateway.example.test/send";
        _config.SmsGatewayHeaders = ["X-Test: synthetic-value"];
        _config.TelegramBotToken = "123456:synthetic";
        _users.GetUserById(_user.Id).Returns(_user);
        _store = new UserTwoFactorStore(paths, Substitute.For<IServiceProvider>());
        _totp = new TotpService(paths, NullLogger<TotpService>.Instance);
        _email = new EmailOtpService(NullLogger<EmailOtpService>.Instance, () => Plugin.Instance?.Configuration);
        _gateway = new SmsGateway(_logger, _handler, _clock,
            (_, _) => Task.FromResult(new[] { IPAddress.Parse("192.0.2.1") }));
        var channels = new RecoveryChannels(_store, _totp, _gateway, (chat, text) =>
        {
            _chat = chat;
            _telegram = text;
            return Task.FromResult((_telegramAccepted, (string?)null));
        }, _clock);
        _reset = new PasswordResetService(_users, _sessions, _email, _resetLog, channels);
        _services = new ServiceCollection().AddSingleton(_reset).AddSingleton(channels).BuildServiceProvider();
        var score = new SecurityScoreService(_store, null!, _users, paths, NullLogger<SecurityScoreService>.Instance);
        _export = new ConfigExportService(_store, score, NullLogger<ConfigExportService>.Instance, () => _config);
        _api = new TwoFactorAuthController(
            store: _store, challengeStore: _challenges, totpService: _totp, emailOtpService: _email,
            deviceTokenService: null!, devicePairingService: null!, notificationService: null!,
            sessionManager: _sessions, userManager: _users, cookieSigner: null!, rateLimiter: new RateLimiter(),
            recoveryCodes: null!, appPasswords: null!, pendingPairings: null!, deviceManager: null!,
            sessionTerm: null!, passkeys: null!, passkeyChallenges: null!, diagnostics: null!, stats: null!,
            userExport: null!, recoveryPdf: null!, ipBans: null!, allowlist: null!,
            stepUp: new StepUpService(_totp, _challenges, NullLogger<StepUpService>.Instance),
            scoreService: score, configExport: _export, onboardingProofs: null!, externalUrls: null!,
            signInObserver: null!, logger: NullLogger<TwoFactorAuthController>.Instance);
        _api.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                RequestServices = _services,
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("Jellyfin-UserId", _user.Id.ToString())])),
            },
        };
    }

    private Task EnrollAsync() => _store.MutateAsync(_user.Id, d =>
    {
        d.RecoveryPhone = Number;
        d.RecoveryPhoneVerifiedAt = DateTime.UtcNow;
    });

    private string Token() => _reset.IssueToken(_user.Id);
    private static JsonElement Body(IActionResult result) => JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value);
    private static int? Status(IActionResult result) => Assert.IsAssignableFrom<ObjectResult>(result).StatusCode;
    private Task<IActionResult> Send(string token) => _api.SendResetSms(new() { Token = token });
    private Task<IActionResult> Verify(string token, string method, string code)
        => _api.VerifyResetCode(new() { Token = token, Method = method, Code = code });
    private Task<IActionResult> Complete(string token, string? grant = null)
        => _api.CompletePasswordReset(new() { Token = token, NewPassword = "changed", CompletionToken = grant });

    private async Task<string> Grant(string token, string method, string code)
    {
        var response = Body(await Verify(token, method, code));
        Assert.True(response.GetProperty("verified").GetBoolean());
        return response.GetProperty("completionToken").GetString()!;
    }

    [Theory]
    [InlineData(PasswordRecoverySecondChannel.Off, true, false)]
    [InlineData(PasswordRecoverySecondChannel.WhenAvailable, false, false)]
    [InlineData(PasswordRecoverySecondChannel.WhenAvailable, true, true)]
    [InlineData(PasswordRecoverySecondChannel.Required, false, true)]
    [InlineData(PasswordRecoverySecondChannel.Required, true, true)]
    public async Task Complete_enforces_policy_without_a_prior_validate(PasswordRecoverySecondChannel policy, bool phone, bool required)
    {
        _config.PasswordRecoverySecondChannel = policy;
        _config.EmailOtpEnabled = true;
        _config.SetUserEmail(_user.Id.ToString("N"), "test@example.test");
        if (phone) await EnrollAsync();
        var token = Token();
        Assert.Equal(required ? 400 : 200, Status(await Complete(token)));
        var body = Body(await _api.ValidatePasswordResetToken(Token()));
        Assert.Equal(required, body.GetProperty("secondChannelRequired").GetBoolean());
        Assert.Equal(required && phone, body.GetProperty("sms").GetBoolean());
        Assert.DoesNotContain(Number, body.ToString());
        if (required) await _users.DidNotReceiveWithAnyArgs().ChangePassword(default(Guid), default!);
    }

    [Fact]
    public async Task Sms_proof_is_bound_to_one_link_and_completion_preserves_factors()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var code = _handler.Code;
        Assert.Matches("^[0-9]{6}$", code);
        Assert.Equal(400, Status(await Verify(Token(), "sms", code)));
        Assert.Equal(400, Status(await Verify(token, "telegram", code)));
        Assert.Equal(400, Status(await Verify(token, "email", code)));
        var grant = await Grant(token, "sms", code);
        Assert.Equal(400, Status(await Verify(token, "sms", code)));
        Assert.False(Body(await _api.ValidatePasswordResetToken(token)).TryGetProperty("secondChannelPassed", out _));
        var before = JsonSerializer.Serialize(await _store.GetUserDataAsync(_user.Id));
        Assert.Equal(200, Status(await Complete(token, grant)));
        Assert.Equal(400, Status(await Complete(token, grant)));
        Assert.Equal(before, JsonSerializer.Serialize(await _store.GetUserDataAsync(_user.Id)));
        await _sessions.Received(1).RevokeUserTokens(_user.Id, null!);
    }

    [Fact]
    public async Task A_failed_send_never_downgrades_and_telegram_can_still_succeed()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        _handler.Status = HttpStatusCode.BadGateway;
        var token = Token();
        Assert.Equal(503, Status(await Send(token)));
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
        Assert.Equal(400, Status(await Complete(token)));
        Assert.Equal(429, Status(await Send(token)));
        _clock.Advance(60);
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        Assert.Equal("4242", _chat);
        var grant = await Grant(token, "telegram", Regex.Match(_telegram!, "[0-9]{6}").Value);
        Assert.Equal(200, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task Removing_a_channel_invalidates_its_pending_code_and_cannot_relax_the_link()
    {
        await EnrollAsync();
        var token = Token();
        await Send(token);
        await _api.ClearRecoveryPhone(_user.Id);
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
        Assert.Equal(400, Status(await Complete(token)));
    }

    [Fact]
    public async Task Five_errors_across_resends_kill_the_link()
    {
        await EnrollAsync();
        var token = Token();
        await Send(token);
        for (var i = 0; i < 5; i++)
        {
            if (i == 3)
            {
                _clock.Advance(61);
                Assert.Equal(200, Status(await Send(token)));
            }
            Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code == "000000" ? "111111" : "000000")));
            Assert.Equal(i < 4, _reset.ValidateToken(token));
        }
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
        Assert.Equal(400, Status(await Complete(token)));
    }

    [Fact]
    public async Task Concurrent_sends_share_one_cooldown_and_codes_expire()
    {
        await EnrollAsync();
        var token = Token();
        _handler.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sends = Enumerable.Range(0, 6).Select(_ => Send(token)).ToArray();
        Assert.All(sends, task => Assert.False(task.IsCompleted));
        _handler.Hold.SetResult();
        var attempts = await Task.WhenAll(sends);
        Assert.Single(attempts, r => Status(r) == 200);
        Assert.Equal(1, _handler.Calls);
        _clock.Advance(301);
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
        Assert.Equal(200, Status(await Send(token)));
        _clock.Advance(60);
        Assert.Equal(200, Status(await Send(token)));
        _clock.Advance(60);
        Assert.Equal(429, Status(await Send(token)));
    }

    [Fact]
    public async Task Totp_uses_the_persisted_login_floor_even_after_the_cache_is_cleared()
    {
        var key = KeyGeneration.GenerateRandomKey(20);
        await _store.MutateAsync(_user.Id, d =>
        {
            d.TotpEnabled = d.TotpVerified = true;
            d.EncryptedTotpSecret = _totp.EncryptSecret(Base32Encoding.ToString(key), _user.Id);
        });
        var token = Token();
        Assert.True(Body(await _api.ValidatePasswordResetToken(token)).GetProperty("totp").GetBoolean());
        var code = new Totp(key).ComputeTotp();
        var grant = await Grant(token, "totp", code);
        Assert.True((await _store.GetUserDataAsync(_user.Id)).LastUsedTotpStep > 0);
        _totp.ResetReplayCache(_user.Id.ToString());
        Assert.Equal(400, Status(await Verify(Token(), "totp", code)));
        Assert.Equal(200, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task Phone_changes_need_step_up_and_confirmation_is_single_use()
    {
        InstallPasswordProvider();
        _config.EmailOtpEnabled = true;
        _config.SetUserEmail(_user.Id.ToString("N"), "test@example.test");
        Assert.Equal(403, Status(await _api.LinkPhone(new() { Phone = Number })));
        Assert.Equal(0, _handler.Calls);
        var proof = _challenges.MintUserStepUpToken(_user.Id);
        Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Number, CurrentPassword = "correct", StepUpToken = proof })));
        Assert.Null((await _store.GetUserDataAsync(_user.Id)).RecoveryPhoneVerifiedAt);
        var code = _handler.Code;
        Assert.Equal(200, Status(await _api.ConfirmPhone(new() { Code = code })));
        Assert.Equal(400, Status(await _api.ConfirmPhone(new() { Code = code })));
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
        Assert.Equal(403, Status(await _api.LinkPhone(new() { Phone = Other, CurrentPassword = "correct", StepUpToken = proof })));
        Assert.Equal(403, Status(await _api.RemovePhone(new())));
        Assert.Equal(200, Status(await _api.RemovePhone(new() { CurrentPassword = "correct", StepUpToken = _challenges.MintUserStepUpToken(_user.Id) })));
        Assert.Null((await _store.GetUserDataAsync(_user.Id)).RecoveryPhoneVerifiedAt);
    }

    [Fact]
    public async Task Admin_actions_require_step_up_and_clearing_cancels_pending_verification()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        await _api.LinkPhone(new() { Phone = Number });
        _config.StepUpLevel = StepUpLevel.AllConfigChanges;
        Assert.Equal(403, Status(await _api.TestSms(new() { Phone = Number })));
        Assert.Equal(403, Status(await _api.ClearRecoveryPhone(_user.Id)));
        _config.StepUpLevel = StepUpLevel.Off;
        Assert.Equal(200, Status(await _api.ClearRecoveryPhone(_user.Id)));
        Assert.Equal(400, Status(await _api.ConfirmPhone(new() { Code = _handler.Code })));
    }

    [Fact]
    public async Task Rolling_quotas_cover_all_sms_including_failures()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        _config.SmsPerPhonePerDay = 1;
        _config.SmsGlobalPerDay = 2;
        _handler.Status = HttpStatusCode.BadGateway;
        Assert.Equal(502, Status(await _api.TestSms(new() { Phone = Number })));
        _clock.Advance(7200);
        Assert.Equal(429, Status(await _api.LinkPhone(new() { Phone = Number })));
        _handler.Status = HttpStatusCode.Accepted;
        Assert.Equal(200, Status(await _api.TestSms(new() { Phone = Other })));
        Assert.Equal(429, Status(await _api.TestSms(new() { Phone = "+15550100050" })));
        _clock.Advance(86400);
        Assert.Equal(200, Status(await _api.TestSms(new() { Phone = Number })));
    }

    [Fact]
    public async Task Responses_and_captured_logs_never_echo_gateway_input_or_errors()
    {
        _handler.Status = HttpStatusCode.BadGateway;
        var response = Assert.IsType<ObjectResult>(await _api.TestSms(new() { Phone = Number }));
        Assert.Equal(502, JsonSerializer.SerializeToElement(response.Value).GetProperty("statusCode").GetInt32());
        var code = _handler.Code;
        _handler.Throw = true;
        var failed = await _api.TestSms(new() { Phone = Number });
        var logs = string.Join("\n", _logger.ReceivedCalls().SelectMany(c => c.GetArguments()));
        Assert.NotEmpty(logs);
        var output = logs + JsonSerializer.Serialize(response.Value) + JsonSerializer.Serialize(((ObjectResult)failed).Value);
        foreach (var value in new[] { Number, Number[1..], "synthetic-value", code, _handler.Code, _handler.Body })
            Assert.DoesNotContain(value, output);
    }

    [Fact]
    public async Task Headers_round_trip_and_only_encrypted_backup_includes_a_full_phone()
    {
        await EnrollAsync();
        var copy = ConfigSecrets.Redact(_config);
        Assert.Equal("X-Test: (saved)", Assert.Single(copy.SmsGatewayHeaders));
        ConfigSecrets.KeepSaved(copy, _config);
        Assert.Equal(_config.SmsGatewayHeaders, copy.SmsGatewayHeaders);
        var plain = JsonSerializer.Serialize(await _export.BuildConfigOnlyExportAsync());
        Assert.DoesNotContain("synthetic-value", plain);
        var full = await _export.BuildFullExportAsync("test passphrase");
        var json = ConfigExportService.DecryptPayloadForTest((string)full.Payload!, "test passphrase");
        Assert.DoesNotContain(Number[1..], plain);
        var restored = JsonSerializer.Deserialize<FullExportPayload>(json)!;
        var saved = Assert.Single(restored.Users);
        Assert.Equal(Number, saved.RecoveryPhone);
        Assert.Equal((await _store.GetUserDataAsync(_user.Id)).RecoveryPhoneVersion, saved.RecoveryPhoneVersion);
        var users = new UserExportService(_store, _users);
        foreach (var value in new[] { await users.BuildSummaryAsync(_user.Id), await users.BuildExportAsync(_user.Id) })
        {
            var serialized = JsonSerializer.SerializeToElement(value);
            Assert.DoesNotContain(Number[1..], serialized.ToString());
            Assert.EndsWith("21", serialized.GetProperty("phoneMasked").GetString());
        }
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
    }

    [Theory]
    [InlineData("http://192.168.1.9", 200)]
    [InlineData("http://127.0.0.1", 200)]
    [InlineData("http://[::1]", 200)]
    [InlineData("http://10.2.3.4", 200)]
    [InlineData("http://[fd00::1]", 200)]
    [InlineData("http://172.32.0.1", 502)]
    [InlineData("http://gateway.example.test", 502)]
    [InlineData("http://169.254.169.254", 502)]
    [InlineData("ftp://127.0.0.1", 502)]
    public async Task Plaintext_requires_a_private_or_loopback_address(string url, int expected)
    {
        _config.AllowPrivateNotificationTargets = true;
        _config.SmsGatewayUrl = url;
        Assert.Equal(expected, Status(await _api.TestSms(new() { Phone = Number })));
        Assert.Equal(expected == 200 ? 1 : 0, _handler.Calls);
    }

    [Theory]
    [InlineData("15550100021")]
    [InlineData("+0123456")]
    [InlineData("+1234567890123456")]
    [InlineData("+12 34")]
    [InlineData("+123\n")]
    [InlineData("+1２３")]
    public async Task Invalid_numbers_never_reach_the_gateway(string number)
    {
        Assert.Equal(400, Status(await _api.LinkPhone(new() { Phone = number })));
        Assert.Equal(400, Status(await _api.TestSms(new() { Phone = number })));
        Assert.Equal(0, _handler.Calls);
    }

    [Fact]
    public async Task Json_form_and_get_escape_both_values()
    {
        _config.SmsMessageTemplate = "\"A&B\"\n{code} {minutes} {server}";
        await _api.TestSms(new() { Phone = Number });
        Assert.Equal("synthetic-value", _handler.Header);
        var json = JsonSerializer.Deserialize<Dictionary<string, string>>(_handler.Body)!;
        Assert.Equal(Number, json["phone"]);
        Assert.StartsWith("\"A&B\"\n", json["message"]);
        Assert.EndsWith("5 Jellyfin", json["message"]);
        _config.SmsGatewayContentType = "application/x-www-form-urlencoded";
        _config.SmsGatewayBodyTemplate = "to={phone}&text={message}";
        await _api.TestSms(new() { Phone = Number });
        Assert.Contains("to=%2B15550100021&text=%22A%26B%22", _handler.Body);
        _config.SmsGatewayMethod = "GET";
        await _api.TestSms(new() { Phone = Number });
        Assert.Contains("?to=%2B15550100021&text=%22A%26B%22", _handler.Body);
    }

    [Fact]
    public async Task A_new_phone_cannot_replace_an_existing_one_without_confirmation()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        await EnrollAsync();
        Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Other })));
        var before = Body(await _api.GetMyPhone());
        Assert.Equal("•••• 21", before.GetProperty("phoneMasked").GetString());
        Assert.DoesNotContain(Number[1..], before.ToString());
        for (var i = 0; i < 5; i++)
        {
            var wrong = _handler.Code == "123456" ? "654321" : "123456";
            Assert.Equal(400, Status(await _api.ConfirmPhone(new() { Code = wrong })));
        }
        Assert.Equal(400, Status(await _api.ConfirmPhone(new() { Code = _handler.Code })));
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
    }

    [Fact]
    public async Task A_full_import_rotates_both_enrollments_and_invalidates_existing_proof()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, data => data.TelegramChatId = "4242");
        var record = await _store.GetUserDataAsync(_user.Id);
        var oldPhone = record.RecoveryPhoneVersion;
        var oldChat = record.TelegramVersion;
        var token = Token();
        await Send(token);
        var grant = await Grant(token, "sms", _handler.Code);
        await _store.ImportUserDataAsync(record);
        var data = await _store.GetUserDataAsync(_user.Id);
        Assert.NotEqual(oldPhone, data.RecoveryPhoneVersion);
        Assert.NotEqual(oldChat, data.TelegramVersion);
        Assert.Equal(400, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task Verification_does_not_extend_the_lifetime_of_the_link()
    {
        await EnrollAsync();
        var token = Token();
        _clock.Advance(1790);
        Assert.Equal(200, Status(await Send(token)));
        var grant = await Grant(token, "sms", _handler.Code);
        _clock.Advance(10);
        Assert.False(Body(await _api.ValidatePasswordResetToken(token)).GetProperty("valid").GetBoolean());
        Assert.Equal(400, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task A_disabled_gateway_does_not_turn_a_verified_phone_into_email_only()
    {
        await EnrollAsync();
        _config.SmsGatewayEnabled = false;
        var token = Token();
        var body = Body(await _api.ValidatePasswordResetToken(token));
        Assert.True(body.GetProperty("secondChannelRequired").GetBoolean());
        Assert.False(body.GetProperty("sms").GetBoolean());
        Assert.Equal(400, Status(await Complete(token)));
        Assert.Equal(0, _handler.Calls);
    }

    [Fact]
    public async Task A_removed_factor_revokes_a_proof_even_after_success()
    {
        await EnrollAsync();
        var token = Token();
        await Send(token);
        var grant = await Grant(token, "sms", _handler.Code);
        Assert.Equal(200, Status(await _api.ClearRecoveryPhone(_user.Id)));
        Assert.Equal(400, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task Missing_or_malformed_links_do_not_disclose_methods_or_trigger_delivery()
    {
        await EnrollAsync();
        var state = Body(await _api.ValidatePasswordResetToken("bad"));
        Assert.All(state.EnumerateObject(), property => Assert.False(property.Value.GetBoolean()));
        Assert.Equal(400, Status(await Send("bad")));
        Assert.Equal(400, Status(await Verify("bad", "sms", "000000")));
        Assert.Equal(0, _handler.Calls);
    }

    public void Dispose()
    {
        _services.Dispose();
        _gateway.Dispose();
        _challenges.Dispose();
        _store.Dispose();
        typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
        Directory.Delete(_sandbox, recursive: true);
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.Accepted;
        public bool Throw { get; set; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource? Hold { get; set; }
        public string? Header { get; private set; }
        public int Calls { get; private set; }
        public string Body { get; private set; } = "";
        public string Code => Regex.Match(Body, @"\b[0-9]{6}\b").Value;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Started.TrySetResult();
            if (Hold != null) await Hold.Task.WaitAsync(cancellationToken);
            Header = request.Headers.GetValues("X-Test").Single();
            Body = request.Content is null ? request.RequestUri!.Query : await request.Content.ReadAsStringAsync(cancellationToken);
            if (Throw) throw new HttpRequestException(Body);
            return new HttpResponseMessage(Status) { Content = new StringContent(Body) };
        }
    }
}
