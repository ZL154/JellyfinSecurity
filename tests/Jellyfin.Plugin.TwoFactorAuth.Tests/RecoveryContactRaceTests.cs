using System.Reflection;
using System.Xml.Serialization;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OtpNet;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    [Fact]
    public async Task Pending_authenticator_cannot_authorize_a_contact_change_without_the_password()
    {
        InstallPasswordProvider();
        await EnrollAsync();
        Assert.IsType<OkObjectResult>((await _api.SetupTotp()).Result);
        var pending = await _store.GetUserDataAsync(_user.Id);
        Assert.False(pending.TotpVerified);
        var secret = _totp.DecryptSecret(pending.EncryptedTotpSecret!, _user.Id);
        var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp();
        var denied = ErrorBody(await _api.RemovePhone(new() { Code = code }), 403);
        Assert.True(denied.GetProperty("passwordRequired").GetBoolean());
        Assert.False(denied.TryGetProperty("twoFactorRequired", out _));
        var after = await _store.GetUserDataAsync(_user.Id);
        Assert.Equal(Number, after.RecoveryPhone);
        Assert.Equal(0, after.LastUsedTotpStep);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Queued_removal_rechecks_the_password_policy_before_writing(bool phone)
    {
        _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        _config.EmailOtpEnabled = false;
        await EnrollAsync();
        await _store.MutateAsync(_user.Id, row => row.TelegramChatId = "4242");
        Assert.Equal(200, Status(await _api.LinkPhone(new() { Phone = Other })));
        var file = Assert.Single(Directory.GetFiles(_sandbox, $"{_user.Id}.json", SearchOption.AllDirectories));
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddHours(-1));
        var timestamp = File.GetLastWriteTimeUtc(file);
        var before = await _store.GetUserDataAsync(_user.Id);
        var gate = (SemaphoreSlim)typeof(UserTwoFactorStore)
            .GetMethod("GetUserLock", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(_store, [_user.Id])!;
        await gate.WaitAsync();
        Task<IActionResult> request;
        try
        {
            request = phone ? _api.RemovePhone(new()) : _api.UnlinkTelegram();
            Assert.False(request.IsCompleted);
            var next = ConfigSecrets.Redact(_config);
            next.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.WhenAvailable;
            Plugin.Instance!.UpdateConfiguration(next);
        }
        finally
        {
            gate.Release();
        }

        var conflict = ErrorBody(await request, 409);
        Assert.Equal("Your settings changed while saving. Try again.", conflict.GetProperty("message").GetString());
        Assert.Equal(timestamp, File.GetLastWriteTimeUtc(file));
        var after = await _store.GetUserDataAsync(_user.Id);
        Assert.Equal(Number, after.RecoveryPhone);
        Assert.Equal("4242", after.TelegramChatId);
        Assert.Equal(before.RecoveryPhoneVersion, after.RecoveryPhoneVersion);
        Assert.Equal(before.TelegramVersion, after.TelegramVersion);
        Plugin.Instance!.Configuration.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
        Assert.Equal(200, Status(await _api.ConfirmPhone(new() { Code = _handler.Code })));
    }

    [Fact]
    public async Task Gate_sees_email_otp_enabled_during_the_password_check()
    {
        var provider = InstallPasswordProvider();
        _config.EmailOtpEnabled = _config.WelcomeEmailEnabled = false;
        _config.SelfServiceStepUpMode = SelfServiceStepUpMode.Forced;
        var key = _user.Id.ToString("N");
        _config.SetUserEmail(key, "old@example.test");
        _users.GetUserById(_user.Id).Returns(_ =>
        {
            var next = ConfigSecrets.Redact(_config);
            next.EmailOtpEnabled = true;
            Plugin.Instance!.UpdateConfiguration(next);
            return _user;
        });
        var denied = ErrorBody(await _api.SetMyEmail(new() { Email = "next@example.test", CurrentPassword = "correct" }), 403);
        Assert.True(denied.GetProperty("twoFactorRequired").GetBoolean());
        Assert.False(denied.TryGetProperty("passwordRequired", out _));
        Assert.Equal("old@example.test", Plugin.Instance!.Configuration.GetUserEmail(key));
        Assert.Equal(1, provider.Checks);
    }

    [Theory]
    [InlineData("old@example.test", "new@example.test")]
    [InlineData("old@example.test", "")]
    [InlineData("", "new@example.test")]
    public async Task Failed_email_save_restores_the_previous_version_and_retry_survives_reload(string old, string next)
    {
        var paths = TestApplicationPaths.Create(out var folder);
        try
        {
            var serializer = Substitute.For<IXmlSerializer>();
            var xml = new XmlSerializer(typeof(PluginConfiguration));
            var key = _user.Id.ToString("N");
            var original = new PluginConfiguration { WelcomeEmailEnabled = false, EmailOtpEnabled = false };
            original.SetUserEmail(key, old);
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(original);
            var plugin = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance);
            var previous = plugin.Configuration.UserEmails;
            var version = plugin.Configuration.FindUserEmail(key)?.Version;
            var attempts = 0;
            serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>())).Do(call =>
            {
                if (++attempts == 1) throw new IOException("Synthetic write failure");
                using var output = File.Create(call.ArgAt<string>(1));
                xml.Serialize(output, call[0]);
            });

            Task<IActionResult> Save() => _api.SetMyEmail(new() { Email = next });
            await Assert.ThrowsAsync<IOException>(Save);
            Assert.Same(previous, plugin.Configuration.UserEmails);
            Assert.Equal(version, plugin.Configuration.FindUserEmail(key)?.Version);
            Assert.Equal(old, plugin.Configuration.GetUserEmail(key) ?? string.Empty);
            Assert.Equal(200, Status(await Save()));
            Assert.Equal(2, attempts);
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(call =>
            {
                using var input = File.OpenRead(call.ArgAt<string>(1));
                return xml.Deserialize(input)!;
            });
            var reloaded = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance);
            Assert.NotSame(plugin.Configuration, reloaded.Configuration);
            Assert.Equal(next, reloaded.Configuration.GetUserEmail(key) ?? string.Empty);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Empty_mailbox_detects_an_intervening_add_and_remove_for_the_same_account(bool sameAccount)
    {
        InstallPasswordProvider();
        _config.EmailOtpEnabled = _config.WelcomeEmailEnabled = false;
        var key = _user.Id.ToString("N");
        var edited = sameAccount ? key : Guid.NewGuid().ToString("N");
        _users.GetUserById(_user.Id).Returns(_ =>
        {
            var added = ConfigSecrets.Redact(_config);
            added.SetUserEmail(edited, "added@example.test");
            Plugin.Instance!.UpdateConfiguration(added);
            var cleared = ConfigSecrets.Redact(added);
            cleared.SetUserEmail(edited, null);
            Plugin.Instance.UpdateConfiguration(cleared);
            Plugin.Instance.UpdateConfiguration(ConfigSecrets.Redact(cleared));
            return _user;
        });
        var result = await _api.SetMyEmail(new() { Email = "candidate@example.test", CurrentPassword = "correct" });
        Assert.Equal(sameAccount ? 409 : 200, Status(result));
        Assert.Equal(sameAccount ? null : "candidate@example.test", Plugin.Instance!.Configuration.GetUserEmail(key));
    }

    [Theory]
    [InlineData(SelfServiceStepUpMode.Off, 200)]
    [InlineData(SelfServiceStepUpMode.Forced, 403)]
    public async Task Disabled_oidc_link_never_skips_password_validation(SelfServiceStepUpMode mode, int expected)
    {
        var provider = InstallPasswordProvider();
        _config.SelfServiceStepUpMode = mode;
        _config.EmailOtpEnabled = false;
        _config.OidcProviders.Add(new() { Id = "disabled", Enabled = false });
        await _store.MutateAsync(_user.Id, row => row.SsoLinks.Add(new() { ProviderId = "disabled", Subject = "sample" }));
        var result = await _api.RemovePhone(new() { CurrentPassword = "correct" });
        Assert.Equal(1, provider.Checks);
        Assert.Equal(expected, Status(result));
        if (expected == 403) Assert.True(ErrorBody(result, 403).GetProperty("twoFactorRequired").GetBoolean());
    }
}
