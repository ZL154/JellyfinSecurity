using System.Net;
using System.Text.RegularExpressions;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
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
