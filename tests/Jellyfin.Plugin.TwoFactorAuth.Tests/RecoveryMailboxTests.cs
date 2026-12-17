using System.Text.Json;
using System.Xml.Serialization;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Model.Serialization;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    [Fact]
    public async Task Failed_admin_save_requires_a_real_self_service_write_that_survives_reload()
    {
        InstallPasswordProvider();
        var paths = TestApplicationPaths.Create(out var folder);
        try
        {
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
            var xml = new XmlSerializer(typeof(PluginConfiguration));
            var writes = 0;
            serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>())).Do(call =>
            {
                if (++writes == 2) throw new IOException("Synthetic admin write failure");
                using var output = File.Create(call.ArgAt<string>(1));
                xml.Serialize(output, call[0]);
            });
            var plugin = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance);
            var original = plugin.Configuration;
            original.EmailOtpEnabled = original.WelcomeEmailEnabled = false;
            original.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
            var key = _user.Id.ToString("N");
            original.SetUserEmail(key, "prior@example.test");
            var empty = Guid.NewGuid().ToString("N");
            original.SetUserEmail(empty, "removed@example.test");
            original.SetUserEmail(empty, null);
            var prior = original.MailboxSnapshot(key);
            var absent = original.MailboxSnapshot(empty);
            plugin.SaveConfiguration();

            var next = ConfigSecrets.Redact(original);
            next.SetUserEmail(key, "next@example.test");
            next.SetUserEmail(empty, "added@example.test");
            next.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
            Assert.Throws<IOException>(() => plugin.UpdateConfiguration(next));
            var afterFailure = plugin.Configuration;
            var snapshot = afterFailure.MailboxSnapshot(key);
            var status = Status(await _api.SetMyEmail(new() { Email = "next@example.test", CurrentPassword = "correct" }));
            Assert.Equal(200, status);
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(call =>
            {
                using var input = File.OpenRead(call.ArgAt<string>(1));
                return xml.Deserialize(input)!;
            });
            var reloaded = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance).Configuration;
            Assert.NotSame(afterFailure, reloaded);
            Assert.Equal("next@example.test", reloaded.GetUserEmail(key));
            Assert.Null(reloaded.GetUserEmail(empty));
            Assert.Equal(PasswordRecoverySecondChannel.Required, reloaded.PasswordRecoverySecondChannel);
            Assert.Equal(3, writes);
            Assert.Same(original, afterFailure);
            Assert.Equal(prior, snapshot);
            Assert.NotEqual(prior.Version, afterFailure.MailboxSnapshot(key).Version);
            Assert.Equal(absent, afterFailure.MailboxSnapshot(empty));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void A_failed_notification_keeps_the_successfully_saved_configuration()
    {
        var plugin = Plugin.Instance!;
        var next = ConfigSecrets.Redact(_config);
        next.SetUserEmail(_user.Id.ToString("N"), "next@example.test");
        plugin.ConfigurationChanged = (_, saved) =>
        {
            Assert.Same(next, saved);
            Assert.Same(next, plugin.Configuration);
            throw new IOException("Synthetic notification failure");
        };
        Assert.Throws<IOException>(() => plugin.UpdateConfiguration(next));
        Assert.Same(next, plugin.Configuration);
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(false, false, false)]
    [InlineData(true, false, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, true)]
    [InlineData(false, true, false)]
    public async Task Import_during_password_proof_tracks_only_the_edited_mailbox(bool fullAdd, bool fullClear, bool sameAccount)
    {
        InstallPasswordProvider();
        _config.EmailOtpEnabled = _config.WelcomeEmailEnabled = false;
        var key = _user.Id.ToString("N");
        var edited = sameAccount ? key : Guid.NewGuid().ToString("N");
        const string passphrase = "synthetic local test";
        var clean = JsonSerializer.Serialize(fullClear
            ? await _export.BuildFullExportAsync(passphrase)
            : await _export.BuildConfigOnlyExportAsync());
        _config.SetUserEmail(edited, "prior@example.test");
        var add = JsonSerializer.Serialize(fullAdd
            ? await _export.BuildFullExportAsync(passphrase)
            : new ExportEnvelope { Payload = new ConfigExportPayload { Configuration = _config } });
        _config.SetUserEmail(edited, null);

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var resume = new ManualResetEventSlim();
        _users.GetUserById(_user.Id).Returns(_ =>
        {
            entered.TrySetResult();
            if (!resume.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return _user;
        });
        var save = Task.Run(() => _api.SetMyEmail(new() { Email = "candidate@example.test", CurrentPassword = "correct" }));
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True((await _export.ImportAsync(add, fullAdd ? passphrase : null)).Success);
            Assert.Equal("prior@example.test", _config.GetUserEmail(edited));
            Assert.True((await _export.ImportAsync(clean, fullClear ? passphrase : null)).Success);
            Assert.Null(_config.GetUserEmail(edited));
            Assert.Same(_config, Plugin.Instance!.Configuration);
        }
        finally
        {
            resume.Set();
        }

        Assert.Equal(sameAccount ? 409 : 200, Status(await save));
        Assert.Equal(sameAccount ? null : "candidate@example.test", _config.GetUserEmail(key));
    }

    [Fact]
    public async Task Import_refuses_to_apply_to_a_replaced_configuration()
    {
        var clean = JsonSerializer.Serialize(await _export.BuildConfigOnlyExportAsync());
        var key = _user.Id.ToString("N");
        _config.SetUserEmail(key, "owner@example.test");
        var next = ConfigSecrets.Redact(_config);
        Plugin.Instance!.UpdateConfiguration(next);
        // This fixture's accessor still holds the original instance.
        var result = await _export.ImportAsync(clean, null);
        Assert.False(result.Success);
        Assert.Same(next, Plugin.Instance.Configuration);
        Assert.Equal("owner@example.test", next.GetUserEmail(key));
        Assert.Equal("owner@example.test", _config.GetUserEmail(key));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_import_keeps_settings_and_mailbox_versions(bool full)
    {
        var paths = TestApplicationPaths.Create(out var folder);
        try
        {
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(_config);
            var plugin = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance);
            Assert.Same(_config, plugin.Configuration);
            const string passphrase = "synthetic local test";
            _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
            var clean = JsonSerializer.Serialize(full
                ? await _export.BuildFullExportAsync(passphrase)
                : await _export.BuildConfigOnlyExportAsync());
            _config.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Required;
            var key = _user.Id.ToString("N");
            _config.SetUserEmail(key, "owner@example.test");
            var before = _config.MailboxSnapshot(key);
            var empty = _config.EmptyMailboxVersions;
            serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>()))
                .Do(_ => throw new IOException("Synthetic import failure"));

            await Assert.ThrowsAsync<IOException>(() => _export.ImportAsync(clean, full ? passphrase : null));
            Assert.Same(_config, plugin.Configuration);
            Assert.Equal(before, _config.MailboxSnapshot(key));
            Assert.Same(empty, _config.EmptyMailboxVersions);
            Assert.Equal(PasswordRecoverySecondChannel.Required, _config.PasswordRecoverySecondChannel);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task Correct_password_and_wrong_code_return_only_the_step_up_challenge()
    {
        var body = await RejectCombinedProofAsync("correct");
        Assert.False(body.TryGetProperty("passwordRequired", out _));
        Assert.Equal("A current authenticator or recovery code is required to modify two-factor settings.",
            body.GetProperty("message").GetString());
        Assert.Equal(1, (await _store.GetUserDataAsync(_user.Id)).FailedAttemptCount);
    }

    [Fact]
    public async Task Wrong_password_returns_the_password_challenge_before_checking_the_code()
    {
        var body = await RejectCombinedProofAsync("wrong");
        Assert.True(body.GetProperty("passwordRequired").GetBoolean());
        Assert.Equal("Enter your current password to change recovery contacts.", body.GetProperty("message").GetString());
        Assert.Equal(0, (await _store.GetUserDataAsync(_user.Id)).FailedAttemptCount);
    }

    private async Task<JsonElement> RejectCombinedProofAsync(string password)
    {
        InstallPasswordProvider();
        await EnrollAsync();
        _config.SelfServiceStepUpMode = SelfServiceStepUpMode.Forced;
        _config.EmailOtpEnabled = true;
        _config.SetUserEmail(_user.Id.ToString("N"), "owner@example.test");
        var body = ErrorBody(await _api.RemovePhone(new() { CurrentPassword = password, Code = "123456" }), 403);
        Assert.True(body.GetProperty("stepUpRequired").GetBoolean());
        Assert.True(body.GetProperty("twoFactorRequired").GetBoolean());
        Assert.Equal(Number, (await _store.GetUserDataAsync(_user.Id)).RecoveryPhone);
        return body;
    }
}
