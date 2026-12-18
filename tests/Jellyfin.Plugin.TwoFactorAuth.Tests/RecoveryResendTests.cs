using System.Net;
using System.Text.RegularExpressions;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    private Task<IActionResult> SendCodeAsync(string token, bool sms)
        => sms ? Send(token) : _api.SendResetTelegram(new() { Token = token });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_send_reports_default_code_lifetime_and_configured_wait(bool sms)
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        _config.RecoveryResendSeconds = 87;

        var body = Body(await SendCodeAsync(Token(), sms));
        Assert.True(body.GetProperty("sent").GetBoolean());
        Assert.Equal(5, body.GetProperty("expiresInMinutes").GetInt32());
        Assert.Equal(300, body.GetProperty("expiresInSeconds").GetInt32());
        Assert.Equal(87, body.GetProperty("resendAfterSeconds").GetInt32());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_send_caps_remaining_seconds_at_link_expiry(bool sms)
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        _clock.Advance(29 * 60);

        var body = Body(await SendCodeAsync(token, sms));
        var code = sms ? _handler.Code : Regex.Match(_telegram!, "[0-9]{6}").Value;
        Assert.Equal(6, code.Length);
        Assert.Equal(5, body.GetProperty("expiresInMinutes").GetInt32());
        Assert.Equal(60, body.GetProperty("expiresInSeconds").GetInt32());
        _clock.Advance(60);
        Assert.False(_reset.ValidateToken(token));
        Assert.Equal(400, Status(await Verify(token, sms ? "sms" : "telegram", code)));
    }

    [Fact]
    public async Task Reset_send_uses_installed_lifetime_and_remaining_wait_after_configuration_change()
    {
        await EnrollAsync();
        var token = Token();
        _handler.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var send = Send(token);
        try
        {
            await _handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            _clock.Advance(7);
            var updated = ConfigSecrets.Redact(_config);
            updated.RecoveryCodeTtlMinutes = 10;
            updated.RecoveryResendSeconds = 120;
            Plugin.Instance!.UpdateConfiguration(updated);
        }
        finally
        {
            _handler.Hold.SetResult();
        }

        var body = Body(await send);
        Assert.Equal(5, body.GetProperty("expiresInMinutes").GetInt32());
        Assert.Equal(300, body.GetProperty("expiresInSeconds").GetInt32());
        Assert.Equal(53, body.GetProperty("resendAfterSeconds").GetInt32());
        Assert.Equal(53, ErrorBody(await Send(token), 429).GetProperty("retryAfterSeconds").GetInt32());
        _clock.Advance(300);
        Assert.True(_reset.ValidateToken(token));
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_refusal_reports_no_delivery_for_invalid_link_or_unavailable_method(bool sms)
    {
        foreach (var token in new[] { "invalid", Token() })
        {
            var body = ErrorBody(await SendCodeAsync(token, sms), 400);
            Assert.Equal("Invalid link or method.", body.GetProperty("message").GetString());
            Assert.False(body.GetProperty("sent").GetBoolean());
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_refusal_reports_no_delivery_when_recovery_is_unavailable(bool sms)
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        _api.HttpContext.RequestServices = services;
        var body = ErrorBody(await SendCodeAsync(Token(), sms), 503);
        Assert.Equal("Password recovery is unavailable.", body.GetProperty("message").GetString());
        Assert.False(body.GetProperty("sent").GetBoolean());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_refusal_reports_no_delivery_on_channel_failure(bool sms)
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        _handler.Status = HttpStatusCode.BadGateway;
        _telegramAccepted = false;

        var body = ErrorBody(await SendCodeAsync(Token(), sms), 503);
        Assert.Equal("Unable to send a verification code.", body.GetProperty("message").GetString());
        Assert.False(body.GetProperty("sent").GetBoolean());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Reset_refusal_reports_no_delivery_and_retry_delay_on_limit(bool sms)
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await SendCodeAsync(token, sms)));

        var body = ErrorBody(await SendCodeAsync(token, sms), 429);
        Assert.Equal("Send limit reached.", body.GetProperty("message").GetString());
        Assert.Equal(60, body.GetProperty("retryAfterSeconds").GetInt32());
        Assert.False(body.GetProperty("sent").GetBoolean());
    }

    [Fact]
    public async Task Resend_failure_preserves_four_wrong_attempts_and_the_fifth_invalidates_the_link()
    {
        await EnrollAsync();
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        Assert.Equal(6, first.Length);
        var wrong = first == "000000" ? "000001" : "000000";
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(400, Status(await Verify(token, "sms", wrong)));
        }

        _clock.Advance(60);
        _handler.Status = HttpStatusCode.BadGateway;
        Assert.Equal(503, Status(await Send(token)));
        Assert.True(_reset.ValidateToken(token));
        Assert.Equal(400, Status(await Verify(token, "sms", wrong)));
        Assert.False(_reset.ValidateToken(token));
        Assert.Equal(400, Status(await Verify(token, "sms", first)));
    }

    [Fact]
    public Task Resend_at_daily_sms_limit_per_phone_keeps_the_first_code()
    {
        _config.SmsPerPhonePerDay = 1;
        return CheckDailySmsLimitAsync();
    }

    [Fact]
    public Task Resend_at_global_daily_sms_limit_keeps_the_first_code()
    {
        _config.SmsGlobalPerDay = 1;
        return CheckDailySmsLimitAsync();
    }

    private async Task CheckDailySmsLimitAsync()
    {
        await EnrollAsync();
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        _clock.Advance(60);

        var limit = ErrorBody(await Send(token), 429);
        Assert.Equal(86400 - 60, limit.GetProperty("retryAfterSeconds").GetInt32());
        Assert.Equal(1, _handler.Calls);
        Assert.Equal(200, Status(await Verify(token, "sms", first)));
    }

    [Fact]
    public async Task Resend_at_daily_telegram_chat_limit_keeps_the_first_code_on_this_link()
    {
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        for (var i = 0; i < 9; i++)
        {
            Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = Token() })));
            _clock.Advance(60);
        }

        var token = Token();
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        var first = Regex.Match(_telegram!, "[0-9]{6}").Value;
        _clock.Advance(60);

        var limit = ErrorBody(await _api.SendResetTelegram(new() { Token = token }), 429);
        Assert.Equal(86400 - 600, limit.GetProperty("retryAfterSeconds").GetInt32());
        Assert.Equal(200, Status(await Verify(token, "telegram", first)));
    }

    [Fact]
    public async Task Resend_rejected_by_sms_gateway_keeps_the_first_code_until_just_before_expiry()
    {
        await EnrollAsync();
        _config.SmsPerResetToken = 2;
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        _clock.Advance(60);

        _handler.Status = HttpStatusCode.BadGateway;
        Assert.Equal(503, Status(await Send(token)));
        Assert.Equal(60, ErrorBody(await Send(token), 429).GetProperty("retryAfterSeconds").GetInt32());
        _clock.Advance(239);
        Assert.Equal(429, Status(await Send(token)));
        Assert.Equal(2, _handler.Calls);
        Assert.Equal(200, Status(await Verify(token, "sms", first)));
    }

    [Fact]
    public async Task Resend_rejected_by_sms_gateway_does_not_extend_the_original_expiry()
    {
        await EnrollAsync();
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        _clock.Advance(60);

        _handler.Status = HttpStatusCode.BadGateway;
        Assert.Equal(503, Status(await Send(token)));
        _clock.Advance(240);
        Assert.Equal(400, Status(await Verify(token, "sms", first)));
        Assert.True(_reset.ValidateToken(token));
    }

    [Fact]
    public async Task Resend_by_sms_after_telegram_delivery_keeps_the_telegram_code_on_gateway_failure()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        var first = Regex.Match(_telegram!, "[0-9]{6}").Value;
        _clock.Advance(60);

        _handler.Status = HttpStatusCode.BadGateway;
        Assert.Equal(503, Status(await Send(token)));
        Assert.Equal(400, Status(await Verify(token, "sms", _handler.Code)));
        Assert.Equal(200, Status(await Verify(token, "telegram", first)));
    }

    [Fact]
    public async Task Resend_by_telegram_holds_verification_until_bot_failure_then_accepts_the_sms_code()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var bot = new TaskCompletionSource<(bool, string?)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var channels = new RecoveryChannels(_store, _totp, _gateway, (_, _) =>
        {
            started.SetResult();
            return bot.Task;
        }, _clock);
        var service = new PasswordResetService(_users, _sessions, _email, _resetLog, channels);
        var token = service.IssueToken(_user.Id);
        Assert.True((await service.SendAsync(token, "sms"))?.Sent);
        var first = _handler.Code;
        _clock.Advance(60);

        var resend = service.SendAsync(token, "telegram");
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var verify = service.VerifyAsync(token, "sms", first);
        Assert.False(verify.IsCompleted);
        bot.SetResult((false, null));
        Assert.False((await resend)?.Sent);
        Assert.NotNull(await verify);
    }

    [Fact]
    public async Task Resend_delivered_by_telegram_replaces_the_pending_sms_code()
    {
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, d => d.TelegramChatId = "4242");
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        _clock.Advance(60);

        Assert.Equal(200, Status(await _api.SendResetTelegram(new() { Token = token })));
        var second = Regex.Match(_telegram!, "[0-9]{6}").Value;
        Assert.Equal(400, Status(await Verify(token, "sms", first)));
        Assert.Equal(200, Status(await Verify(token, "telegram", second)));
    }

    [Fact]
    public async Task Resend_at_per_link_sms_limit_keeps_the_first_code()
    {
        await EnrollAsync();
        _config.SmsPerResetToken = 1;
        var token = Token();
        Assert.Equal(200, Status(await Send(token)));
        var first = _handler.Code;
        _clock.Advance(60);

        var limit = ErrorBody(await Send(token), 429);
        Assert.Equal(1800 - 60, limit.GetProperty("retryAfterSeconds").GetInt32());
        Assert.Equal(1, _handler.Calls);
        Assert.Equal(200, Status(await Verify(token, "sms", first)));
    }
}
