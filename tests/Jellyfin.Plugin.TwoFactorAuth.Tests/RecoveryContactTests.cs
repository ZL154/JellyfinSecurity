using System.Net;
using System.Reflection;
using System.Text.Json;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using MediaBrowser.Controller.Authentication;
using Microsoft.AspNetCore.Mvc;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    private static JsonElement ErrorBody(IActionResult result, int status)
    {
        Assert.Equal(status, Status(result));
        return JsonSerializer.SerializeToElement(((ObjectResult)result).Value);
    }

    [Theory]
    [InlineData("telegram")]
    [InlineData("recovery")]
    [InlineData("last")]
    public async Task Contact_proof_uses_the_available_factor_even_when_exchanging_the_last_code(string method)
    {
        var builtin = InstallPasswordProvider();
        _config.EmailOtpEnabled = method == "telegram";
        _config.SelfServiceStepUpMode = SelfServiceStepUpMode.Off;
        await EnrollAsync();
        string code;
        if (method == "telegram")
        {
            await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
            code = (await _email.SendStepUpCodeAsync(_user.Id, _user.Username, string.Empty)).Code;
        }
        else
        {
            code = "ABCDE-FGHIJ";
            await _store.MutateAsync(_user.Id, d =>
            {
                d.RecoveryCodes.Add(new() { Hash = RecoveryCodeService.HashCodeV2(RecoveryCodeService.NormalizeForCompare(code)) });
                if (method != "last") d.RecoveryCodes.Add(new() { Hash = RecoveryCodeService.HashCodeV2("KLMNOPQRST") });
            });
        }

        var proof = Body(await _api.UserStepUpCodeVerify(new() { Code = code })).GetProperty("stepUpToken").GetString();
        Assert.False(string.IsNullOrEmpty(proof));
        Assert.Equal(200, Status(await _api.RemovePhone(new() { StepUpToken = proof })));
        Assert.Equal(403, Status(await _api.RemovePhone(new() { StepUpToken = proof })));
        var password = await _api.RemovePhone(new() { CurrentPassword = "correct" });
        Assert.Equal(method == "last" ? 200 : 403, Status(password));
        Assert.Equal(method == "last" ? 1 : 0, builtin.Checks);
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("external")]
    [InlineData("unknown-first")]
    public async Task Unavailable_password_never_starts_a_login(string reason)
    {
        var builtin = InstallPasswordProvider();
        if (reason == "empty") _user.Password = null;
        if (reason == "external") _user.AuthenticationProviderId = "external";
        if (reason == "unknown-first")
        {
            _user.AuthenticationProviderId = SignInProviderRestore.PluginProviderId;
            var external = Substitute.For<IAuthenticationProvider>();
            external.IsEnabled.Returns(true);
            _host.GetExports<IAuthenticationProvider>(false).Returns(new IAuthenticationProvider[] { external, builtin });
        }

        foreach (var input in new[] { null, "correct" })
        {
            var body = ErrorBody(await _api.RemovePhone(new() { CurrentPassword = input }), 403);
            Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
            Assert.True(body.GetProperty("passwordUnavailable").GetBoolean());
            Assert.False(body.TryGetProperty("passwordRequired", out _));
            Assert.Equal("Add a sign-in factor or ask your administrator to change recovery contacts.", body.GetProperty("message").GetString());
        }

        Assert.Equal(0, builtin.Checks);
        await _users.DidNotReceiveWithAnyArgs().AuthenticateUser(default!, default!, default!, false);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_unproven_enrollment_is_dropped_when_the_policy_tightens(bool phone)
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        _config.EmailOtpEnabled = false;
        await EnrollAsync();
        var prior = await _store.GetUserDataAsync(_user.Id);
        if (phone) Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Other })));
        var code = phone ? _handler.Code : _email.GenerateTelegramLinkCode(_user.Id, "4242", prior.TelegramVersion);
        Task<IActionResult> Confirm() => phone
            ? _api.ConfirmPhone(new() { Code = code })
            : _api.ConfirmTelegram(new() { Code = code });

        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
        var error = ErrorBody(await Confirm(), 403);
        Assert.True(error.GetProperty("restartRequired").GetBoolean());
        Assert.Equal("Start the change again to confirm it.", error.GetProperty("message").GetString());
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        Assert.Equal(phone ? 400 : 401, Status(await Confirm()));
        var after = await _store.GetUserDataAsync(_user.Id);
        Assert.Equal(prior.RecoveryPhone, after.RecoveryPhone);
        Assert.Equal(prior.TelegramChatId, after.TelegramChatId);
    }

    [Fact]
    public async Task A_verified_telegram_link_can_be_confirmed_once_after_a_policy_change()
    {
        var prior = await _store.GetUserDataAsync(_user.Id);
        var code = _email.GenerateTelegramLinkCode(_user.Id, "4242", prior.TelegramVersion, proven: true);
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
        Assert.Equal(200, Status(await _api.ConfirmTelegram(new() { Code = code })));
        Assert.Equal(401, Status(await _api.ConfirmTelegram(new() { Code = code })));
        Assert.Equal("4242", (await _store.GetUserDataAsync(_user.Id)).TelegramChatId);
    }

    [Fact]
    public async Task Disabled_otp_and_spent_codes_allow_password_proof_for_a_phone_link()
    {
        var builtin = InstallPasswordProvider();
        _config.EmailOtpEnabled = false;
        await _store.MutateAsync(_user.Id, d =>
        {
            d.TelegramChatId = "4242";
            d.RecoveryCodes.Add(new() { Hash = "spent", Used = true });
        });
        Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Other, CurrentPassword = "correct" })));
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
        Assert.Equal(200, Status(await _api.ConfirmPhone(new() { Code = _handler.Code })));
        Assert.Equal(1, builtin.Checks);
    }

    [Theory]
    [InlineData("unrelated")]
    [InlineData("changed")]
    [InlineData("restored")]
    public async Task Email_proof_rechecks_the_live_mailbox_and_version(string edit)
    {
        InstallPasswordProvider();
        _config.WelcomeEmailEnabled = _config.EmailOtpEnabled = false;
        var id = _user.Id.ToString("N");
        _config.SetUserEmail(id, "owner@example.test");
        var link = Token();
        // Replace configuration during the password check, after the initial read.
        _users.GetUserById(_user.Id).Returns(_ =>
        {
            var updated = ConfigSecrets.Redact(_config);
            updated.RecoveryResendSeconds++;
            if (edit != "unrelated") updated.SetUserEmail(id, "admin@example.test");
            Plugin.Instance!.UpdateConfiguration(updated);
            if (edit == "restored") updated.SetUserEmail(id, "owner@example.test");
            return _user;
        });
        var result = await _api.SetMyEmail(new() { Email = "new@example.test", CurrentPassword = "correct" });
        var live = Plugin.Instance!.Configuration;
        Assert.NotSame(_config, live);
        Assert.Equal(_config.RecoveryResendSeconds + 1, live.RecoveryResendSeconds);
        if (edit == "unrelated")
        {
            Assert.Equal(200, Status(result));
            Assert.Equal("new@example.test", live.GetUserEmail(id));
        }
        else
        {
            var error = ErrorBody(result, 409);
            Assert.Equal("Your settings changed while saving. Try again.", error.GetProperty("message").GetString());
            Assert.Equal(edit == "changed" ? "admin@example.test" : "owner@example.test", live.GetUserEmail(id));
        }

        Assert.False(_reset.ValidateToken(link));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Local_part_case_changes_revoke_links_but_domain_case_preserves_them(bool admin)
    {
        using var server = admin ? new PasskeyDisableSaveApi() : null;
        var config = Plugin.Instance!.Configuration;
        config.WelcomeEmailEnabled = false;
        config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        config.EmailOtpEnabled = false;
        var id = _user.Id.ToString("N");
        config.SetUserEmail(id, "owner@example.test");
        var link = Token();
        async Task Save(string address)
        {
            if (server is null)
            {
                Assert.Equal(200, Status(await _api.SetMyEmail(new() { Email = address })));
                return;
            }

            var updated = server.Copy();
            updated.UserEmails.Single().Email = address;
            using var save = await server.SaveAsync(updated);
            Assert.Equal(HttpStatusCode.NoContent, save.StatusCode);
        }

        await Save("owner@EXAMPLE.test");
        Assert.True(_reset.ValidateToken(link));
        await Save("Owner@example.test");
        Assert.False(_reset.ValidateToken(link));
        Assert.Equal("Owner@example.test", Plugin.Instance.Configuration.GetUserEmail(id));
    }

    [Fact]
    public async Task Completion_locks_are_bounded_across_distinct_accounts()
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        for (var i = 0; i < 80; i++)
        {
            var account = new User($"user{i}", "provider", "reset");
            _users.GetUserById(account.Id).Returns(account);
            Assert.True(await _reset.CompleteResetAsync(_reset.IssueToken(account.Id), "changed"));
        }

        var field = typeof(PasswordResetService).GetField("_completions", BindingFlags.Instance | BindingFlags.NonPublic);
        var stripes = Assert.IsType<SemaphoreSlim[]>(field!.GetValue(_reset));
        Assert.Equal(64, stripes.Length);
        Assert.Equal(64, stripes.Distinct().Count());
        Assert.All(stripes, gate => Assert.Equal(1, gate.CurrentCount));
    }
}
