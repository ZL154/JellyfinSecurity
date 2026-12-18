using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Server.Implementations.Users;
using MediaBrowser.Controller.Authentication;
using Microsoft.AspNetCore.Mvc;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    [Fact]
    public async Task Completion_requires_the_verifying_clients_authorization()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
        await EnrollAsync();
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var response = Body(await Verify(token, "sms", _handler.Code));
        Assert.Equal(400, Status(await Complete(token)));
        var authorization = response.GetProperty("completionToken").GetString();
        Assert.Matches("^[a-f0-9]{64}$", authorization);
        var state = Body(await _api.ValidatePasswordResetToken(token));
        Assert.False(state.TryGetProperty("secondChannelPassed", out _));
        Assert.False(state.TryGetProperty("completionToken", out _));
        Assert.Equal(400, Status(await Complete(Token(), authorization)));
        Assert.Equal(400, Status(await Complete(token, new string('0', 64))));
        _clock.Advance(61);
        Assert.Equal(200, Status(await Send(token)));
        var replacement = await Grant(token, "sms", _handler.Code);
        Assert.NotEqual(authorization, replacement);
        Assert.Equal(400, Status(await Complete(token, authorization)));
        Assert.Equal(200, Status(await Complete(token, replacement)));
        Assert.Equal(400, Status(await Complete(token, replacement)));
    }

    [Theory]
    [InlineData("phone")]
    [InlineData("remove")]
    [InlineData("email")]
    [InlineData("unlink")]
    [InlineData("telegram")]
    public async Task Recovery_contacts_without_factors_require_a_password(string action)
    {
        InstallPasswordProvider();
        _config.EmailOtpEnabled = false;
        _config.WelcomeEmailEnabled = false;
        _config.SetUserEmail(_user.Id.ToString("N"), "owner@example.test");
        await EnrollAsync();
        var result = action switch
        {
            "phone" => await _api.LinkPhone(new() { Phone = Other }),
            "remove" => await _api.RemovePhone(new()),
            "telegram" => await _api.LinkTelegram(new() { ChatId = "4242" }),
            "email" => await _api.SetMyEmail(new() { Email = "other@example.test" }),
            _ => await _api.UnlinkTelegram(),
        };
        Assert.Equal(403, Status(result));
        var body = JsonSerializer.SerializeToElement(((ObjectResult)result).Value);
        Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
        Assert.True(body.GetProperty("passwordRequired").GetBoolean());
        Assert.Equal(0, _handler.Calls);
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
    }

    [Theory]
    [InlineData(SelfServiceStepUpMode.Off, true, false)]
    [InlineData(SelfServiceStepUpMode.UserChoice, false, false)]
    [InlineData(SelfServiceStepUpMode.UserChoice, true, true)]
    [InlineData(SelfServiceStepUpMode.Forced, false, true)]
    public async Task Password_prompt_tracks_the_ordinary_gate_without_consuming_a_token(
        SelfServiceStepUpMode mode, bool optedIn, bool needsFactor)
    {
        var provider = InstallPasswordProvider();
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
        _config.SelfServiceStepUpMode = mode;
        _config.SetUserEmail(_user.Id.ToString("N"), "owner@example.test");
        await _store.MutateAsync(_user.Id, row => row.RequireStepUpForChanges = optedIn);
        var token = _challenges.MintUserStepUpToken(_user.Id);
        foreach (var password in new[] { null, "wrong" })
        {
            var body = ErrorBody(await _api.RemovePhone(new() { CurrentPassword = password, StepUpToken = token }), 403);
            Assert.Equal("Enter your current password to change recovery contacts.", body.GetProperty("message").GetString());
            Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
            Assert.True(body.GetProperty("passwordRequired").GetBoolean());
            Assert.Equal(needsFactor, body.TryGetProperty("twoFactorRequired", out var factor));
            if (needsFactor) Assert.True(factor.GetBoolean());
        }
        Assert.Equal(200, Status(await _api.RemovePhone(new() { CurrentPassword = "correct", StepUpToken = token })));
        Assert.Equal(!needsFactor, _challenges.ConsumeUserStepUpToken(token, _user.Id));
        Assert.Equal(2, provider.Checks);
    }

    [Theory]
    [InlineData("-12345")]
    [InlineData("@example")]
    [InlineData("0")]
    [InlineData("004242")]
    public async Task Only_private_telegram_ids_can_receive_recovery_codes(string chat)
    {
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = chat);
        var token = Token();
        var state = Body(await _api.ValidatePasswordResetToken(token));
        Assert.True(state.GetProperty("secondChannelRequired").GetBoolean());
        Assert.False(state.GetProperty("telegram").GetBoolean());
        Assert.Equal(400, Status(await _api.SendResetTelegram(new() { Token = token })));
        Assert.Null(_chat);
        Assert.Equal(400, Status(await Complete(token)));
    }

    [Fact]
    public async Task Only_one_pending_link_per_user_can_complete()
    {
        var first = Token();
        var second = Token();
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _users.ChangePassword(_user.Id, "changed").Returns(held.Task);
        var a = Complete(first);
        var b = Complete(second);
        held.SetResult();
        Assert.Single(await Task.WhenAll(a, b), r => Status(r) == 200);
        await _users.Received(1).ChangePassword(_user.Id, "changed");
        Assert.False(_reset.ValidateToken(first));
        Assert.False(_reset.ValidateToken(second));
    }

    [Fact]
    public async Task Changing_email_invalidates_old_links_even_if_changed_back()
    {
        var id = _user.Id.ToString("N");
        _config.SetUserEmail(id, "first@example.test");
        var token = Token();
        _config.SetUserEmail(id, "second@example.test");
        _config.SetUserEmail(id, "first@example.test");
        Assert.False(_reset.ValidateToken(token));
        Assert.Equal(400, Status(await Complete(token)));
    }

    [Fact]
    public async Task Reenrolling_the_same_chat_invalidates_pending_codes()
    {
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        var code = Regex.Match(_telegram!, "[0-9]{6}").Value;
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "");
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        Assert.Equal(400, Status(await Verify(token, "telegram", code)));
    }

    [Theory]
    [InlineData("https://192.168.1.9/", false)]
    [InlineData("http://127.0.0.1/", false)]
    [InlineData("https://[::ffff:127.0.0.1]/", false)]
    [InlineData("https://169.254.169.254/", true)]
    [InlineData("https://[::ffff:169.254.10.10]/", true)]
    [InlineData("https://[fe80::1]/", true)]
    [InlineData("https://0.1.2.3/", true)]
    public async Task Gateway_rejects_unsafe_destinations_before_dispatch(string url, bool optIn)
    {
        _config.AllowPrivateNotificationTargets = optIn;
        _config.SmsGatewayUrl = url;
        Assert.Equal(502, Status(await _api.TestSms(new() { Phone = Other })));
        Assert.Equal(0, _handler.Calls);
    }

    [Fact]
    public async Task Shared_import_keeps_sms_disabled_and_warns_the_administrator()
    {
        var envelope = await _export.BuildConfigOnlyExportAsync();
        _config.SmsGatewayEnabled = false;
        var result = await _export.ImportAsync(JsonSerializer.Serialize(envelope), null);
        Assert.True(result.Success, result.Error);
        Assert.False(_config.SmsGatewayEnabled);
        Assert.Contains(result.Warnings!, warning => warning.Contains("SMS gateway disabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Encrypted_backup_restores_the_verified_phone()
    {
        await EnrollAsync();
        var before = await _store.GetUserDataAsync(_user.Id);
        var envelope = await _export.BuildFullExportAsync("test passphrase");
        Assert.Equal(200, Status(await _api.ClearRecoveryPhone(_user.Id)));
        var result = await _export.ImportAsync(JsonSerializer.Serialize(envelope), "test passphrase");
        Assert.True(result.Success, result.Error);
        var after = await _store.GetUserDataAsync(_user.Id);
        Assert.Equal(Number, after.RecoveryPhone);
        Assert.Equal(before.RecoveryPhoneVerifiedAt, after.RecoveryPhoneVerifiedAt);
        Assert.True((await _reset.DescribeAsync(Token()))!.Value.Required);
    }

    [Fact]
    public async Task Telegram_throttling_follows_the_recipient_across_links()
    {
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = Token() })));
        Assert.Equal(429, Status(await _api.SendResetTelegram(new() { Token = Token() })));
        for (var i = 1; i < 10; i++)
        {
            _clock.Advance(60);
            Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = Token() })));
        }
        _clock.Advance(7200);
        Assert.Equal(429, Status(await _api.SendResetTelegram(new() { Token = Token() })));
        _clock.Advance(86400);
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = Token() })));
    }

    [Fact]
    public async Task Password_proof_checks_the_user_without_a_session_and_limits_attempts()
    {
        _user.InvalidLoginAttemptCount = 3;
        _config.EmailOtpEnabled = false;
        _config.WelcomeEmailEnabled = false;
        _config.SetUserEmail(_user.Id.ToString("N"), "initial@example.test");
        var oldLink = Token();
        var builtin = InstallPasswordProvider();
        Assert.Equal(403, Status(await _api.LinkTelegram(new() { ChatId = "4242" })));
        Assert.Equal(403, Status(await _api.RemovePhone(new())));
        Assert.Equal(200, Status(await _api.SetMyEmail(new() { Email = "next@example.test", CurrentPassword = "correct" })));
        Assert.False(_reset.ValidateToken(oldLink));
        for (var i = 0; i < 4; i++)
            Assert.Equal(403, Status(await _api.RemovePhone(new() { CurrentPassword = "wrong" })));
        var limit = ErrorBody(await _api.LinkPhone(new() { Phone = Other, CurrentPassword = "correct" }), 429);
        Assert.Equal("Too many password attempts.", limit.GetProperty("message").GetString());
        Assert.InRange(limit.GetProperty("retryAfterSeconds").GetInt32(), 1, 900);
        Assert.True(limit.GetProperty("stepUpRequired").GetBoolean());
        Assert.True(limit.GetProperty("passwordRequired").GetBoolean());
        Assert.False(limit.TryGetProperty("twoFactorRequired", out _));
        Assert.Equal(5, builtin.Checks);
        Assert.Equal(3, _user.InvalidLoginAttemptCount);
        await _users.DidNotReceiveWithAnyArgs().AuthenticateUser(default!, default!, default!, false);
        Assert.Empty(_sessions.ReceivedCalls());
        Assert.Equal(0, (await _store.GetUserDataAsync(_user.Id)).FailedAttemptCount);
    }

    [Fact]
    public async Task Password_cannot_replace_an_existing_factor_and_off_preserves_legacy_behavior()
    {
        var builtin = InstallPasswordProvider();
        _config.EmailOtpEnabled = true;
        _config.SetUserEmail(_user.Id.ToString("N"), "owner@example.test");
        _config.SelfServiceStepUpMode = SelfServiceStepUpMode.Forced;
        var factor = ErrorBody(await _api.RemovePhone(new() { CurrentPassword = "correct" }), 403);
        Assert.True(factor.GetProperty("twoFactorRequired").GetBoolean());
        Assert.False(factor.TryGetProperty("passwordRequired", out _));
        Assert.Equal(1, builtin.Checks);
        await _users.DidNotReceiveWithAnyArgs().AuthenticateUser(default!, default!, default!, false);
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        Assert.Equal(403, Status(await _api.UnlinkTelegram()));
        Assert.Equal(200, Status(await _api.UnlinkTelegram(stepUpToken: _challenges.MintUserStepUpToken(_user.Id))));
        _config.SelfServiceStepUpMode = SelfServiceStepUpMode.Off;
        Assert.Equal(200, Status(await _api.UnlinkTelegram()));
        Assert.Equal(1, builtin.Checks);
    }

    [Fact]
    public void Connection_requires_a_matching_pin_and_current_target_permission()
    {
        var local = IPAddress.Parse("10.0.0.1");
        var remote = IPAddress.Parse("192.0.2.1");
        var blocked = IPAddress.Parse("::ffff:169.254.169.254");
        Assert.Null(SmsGateway.SelectAddress([local], [remote], true, true));
        Assert.Null(SmsGateway.SelectAddress([local], [local], true, false));
        Assert.Null(SmsGateway.SelectAddress([remote], [remote], false, true));
        Assert.Null(SmsGateway.SelectAddress([blocked], [blocked], true, true));
        Assert.Equal(local, SmsGateway.SelectAddress([local], [local], false, true));
        Assert.Equal(remote, SmsGateway.SelectAddress([remote], [remote], true, false));
    }

    private DefaultAuthenticationProvider InstallPasswordProvider()
    {
        var builtin = new DefaultAuthenticationProvider();
        _user.AuthenticationProviderId = SignInProviderRestore.JellyfinDefaultProviderId;
        _user.Password = "stored";
        builtin.SetPassword(_user, "correct");
        _host.GetExports<IAuthenticationProvider>(false).Returns(new IAuthenticationProvider[] { builtin });
        return builtin;
    }

    [Fact]
    public async Task Password_proof_delegates_only_the_account_password_to_the_builtin_provider()
    {
        var builtin = InstallPasswordProvider();
        _user.AuthenticationProviderId = SignInProviderRestore.PluginProviderId;
        var plugin = new TwoFactorAuthProvider(_host, _store, _challenges, null!, null!, null!,
            null!, new RateLimiter(), null!, null!, null!, null!, null!);
        _host.GetExports<IAuthenticationProvider>(false).Returns(new IAuthenticationProvider[] { plugin, builtin });
        Assert.Equal(403, Status(await _api.RemovePhone(new() { CurrentPassword = "wrong" })));
        Assert.Equal(200, Status(await _api.RemovePhone(new() { CurrentPassword = "correct" })));
        Assert.Equal(2, builtin.Checks);
        await _users.DidNotReceiveWithAnyArgs().AuthenticateUser(default!, default!, default!, false);
        Assert.Equal(0, (await _store.GetUserDataAsync(_user.Id)).FailedAttemptCount);
        Assert.Empty(_sessions.ReceivedCalls());
    }

    [Fact]
    public async Task Reenrolling_the_same_chat_invalidates_a_completion_authorization()
    {
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        var grant = await Grant(token, "telegram", Regex.Match(_telegram!, "[0-9]{6}").Value);
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "");
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        Assert.Equal(400, Status(await Complete(token, grant)));
    }

    [Fact]
    public async Task A_pending_phone_change_cannot_overwrite_a_restored_enrollment()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        await EnrollAsync();
        Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Other })));
        await _store.ImportUserDataAsync(await _store.GetUserDataAsync(_user.Id));
        Assert.Equal(400, Status(await _api.ConfirmPhone(new() { Code = _handler.Code })));
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Telegram_unlink_requires_the_password_in_json_on_both_routes(bool delete)
    {
        var provider = InstallPasswordProvider();
        using var server = new PasskeyDisableSaveApi(_host, _user.Id);
        server.Config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.WhenAvailable;
        server.Config.EmailOtpEnabled = true;
        server.Config.SetUserEmail(server.Admin.ToString("N"), "owner@example.test");
        server.Users.GetUserById(server.Admin).Returns(_user);
        await server.Store.MutateAsync(server.Admin, d => d.TelegramChatId = "4242");
        var path = delete ? "/TwoFactorAuth/Telegram" : "/TwoFactorAuth/Telegram/Unlink";
        var method = delete ? HttpMethod.Delete : HttpMethod.Post;
        using var initial = new HttpRequestMessage(method, path);
        using var probe = await server.Client.SendAsync(initial);
        Assert.Equal(HttpStatusCode.Forbidden, probe.StatusCode);
        var body = await probe.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("passwordRequired").GetBoolean());
        Assert.True(body.GetProperty("twoFactorRequired").GetBoolean());
        var proof = server.Challenges.MintUserStepUpToken(server.Admin);
        using var first = new HttpRequestMessage(method, path) { Content = JsonContent.Create(new { StepUpToken = proof }) };
        using var denied = await server.Client.SendAsync(first);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Equal("4242", (await server.Store.GetUserDataAsync(server.Admin)).TelegramChatId);
        using var retry = new HttpRequestMessage(method, path)
        {
            Content = JsonContent.Create(new { CurrentPassword = "correct", StepUpToken = proof }),
        };
        using var unlink = await server.Client.SendAsync(retry);
        Assert.Equal(HttpStatusCode.OK, unlink.StatusCode);
        Assert.Empty((await server.Store.GetUserDataAsync(server.Admin)).TelegramChatId);
        Assert.Equal(1, provider.Checks);
    }

    [Fact]
    public async Task Admin_saves_revoke_links_only_for_changed_mailboxes()
    {
        using var server = new PasskeyDisableSaveApi();
        server.Config.SetUserEmail(_user.Id.ToString("N"), "owner@example.test");
        var token = Token();
        using var unchanged = await server.SaveAsync(server.Copy());
        Assert.Equal(HttpStatusCode.NoContent, unchanged.StatusCode);
        Assert.True(_reset.ValidateToken(token));
        var updated = server.Copy();
        updated.UserEmails.Single().Email = "second@example.test";
        using var changed = await server.SaveAsync(updated);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);
        Assert.False(_reset.ValidateToken(token));
    }

    [Fact]
    public async Task Failed_revocation_never_reports_a_successful_sign_out()
    {
        _sessions.RevokeUserTokens(_user.Id, null!).Returns(Task.FromException(new InvalidOperationException()));
        Assert.Equal(200, Status(await Complete(Token())));
        var log = string.Join("\n", _resetLog.ReceivedCalls().SelectMany(c => c.GetArguments()));
        Assert.DoesNotContain("sessions signed out", log);
        Assert.Contains("sessions may remain", log);
    }
}
