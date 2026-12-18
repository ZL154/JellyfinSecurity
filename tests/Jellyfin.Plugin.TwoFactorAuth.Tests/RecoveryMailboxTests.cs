using System.Text.Json;
using System.Xml.Serialization;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Providers;
using MediaBrowser.Model.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed partial class RecoveryChannelTests
{
    private Plugin CreatePlugin(out IXmlSerializer serializer)
    {
        var paths = Substitute.For<MediaBrowser.Common.Configuration.IApplicationPaths>();
        paths.PluginConfigurationsPath.Returns(_sandbox);
        serializer = Substitute.For<IXmlSerializer>();
        serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(_config);
        return new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance);
    }

    [Theory]
    [InlineData("RequireAdminStepUp")]
    [InlineData("ChangeLanguage")]
    [InlineData("CreateProvider")]
    [InlineData("DisableProvider")]
    [InlineData("DeleteProvider")]
    public async Task Admin_change_during_general_save_survives_in_memory_and_in_xml(string action)
    {
        var plugin = CreatePlugin(out var serializer);
        const string discovery = "https://idp.example.test/discovery";
        _config.PublicBaseUrl = "https://jf.example.test";
        _config.WelcomeEmailEnabled = false;
        _config.OidcProviders.Add(new OidcProvider
        {
            Id = "idp",
            DisplayName = "IdP",
            ClientId = "test",
            DiscoveryUrl = discovery,
            Enabled = true,
        });
        var incoming = ConfigSecrets.Redact(plugin.Configuration);
        incoming.WelcomeEmailEnabled = true;
        var server = Substitute.For<IServerConfigurationManager>();
        using var oidc = new OidcService(_store, _users, NullLogger<OidcService>.Instance,
            Substitute.For<IProviderManager>(), server, Substitute.For<ILibraryManager>());
        var security = new SecurityController(
            oidc, oidcBridge: null!, bans: null!, allowlist: null!, store: _store, passkeys: null!,
            passkeyChallenges: null!, userManager: _users, rateLimiter: new RateLimiter(),
            stepUp: new StepUpService(_totp, _challenges, NullLogger<StepUpService>.Instance),
            challenges: _challenges, onboardingProofs: null!, sessionManager: _sessions,
            externalUrls: new ExternalUrlResolver(server, NullLogger<ExternalUrlResolver>.Instance),
            selfServiceStepUp: null!, logger: NullLogger<SecurityController>.Instance)
        {
            ControllerContext = _api.ControllerContext,
        };

        bool Applied(PluginConfiguration config) => action switch
        {
            "RequireAdminStepUp" => config.StepUpLevel == StepUpLevel.AllConfigChanges,
            "ChangeLanguage" => config.DefaultLanguage == "pt",
            "CreateProvider" => config.OidcProviders.Count == 2,
            "DisableProvider" => !config.OidcProviders[0].Enabled,
            "DeleteProvider" => config.OidcProviders.Count == 0,
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };

        Assert.False(Applied(_config));
        Assert.False(Applied(incoming));
        var xml = new XmlSerializer(typeof(PluginConfiguration));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var resume = new ManualResetEventSlim();
        var writes = 0;
        var events = 0;
        plugin.ConfigurationChanged = (sender, saved) =>
        {
            Assert.Same(plugin, sender);
            Assert.Same(incoming, saved);
            Assert.Same(saved, plugin.Configuration);
            events++;
        };
        serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>())).Do(call =>
        {
            using (var file = File.Create(call.ArgAt<string>(1))) xml.Serialize(file, call[0]);
            if (++writes != 1) return;
            entered.TrySetResult();
            if (!resume.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
        });

        var general = Task.Run(() => plugin.UpdateConfiguration(incoming));
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var focused = Task.Run<IActionResult>(async () => action switch
        {
            "RequireAdminStepUp" => _api.SaveHardeningConfig(new() { StepUpLevel = StepUpLevel.AllConfigChanges }),
            "ChangeLanguage" => _api.SetDefaultLanguage(new() { DefaultLanguage = "pt" }),
            "CreateProvider" => (await security.CreateProvider(new()
            {
                DisplayName = "Secondary",
                ClientId = "test",
                DiscoveryUrl = "https://second.example.test/discovery",
            })).Result!,
            "DisableProvider" => await security.UpdateProvider("idp", new()
            {
                DisplayName = "IdP",
                ClientId = "test",
                DiscoveryUrl = discovery,
                Enabled = false,
            }),
            "DeleteProvider" => await security.DeleteProvider("idp"),
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        });
        // The controller mutates the object before its save can acquire the host's write lock.
        var overlapped = SpinWait.SpinUntil(() => Applied(_config) || Applied(incoming) || focused.IsCompleted,
            TimeSpan.FromSeconds(5));
        resume.Set();
        await Task.WhenAll(general, focused);
        Assert.True(overlapped);
        Assert.Equal(200, Assert.IsAssignableFrom<IStatusCodeActionResult>(await focused).StatusCode);
        Assert.Equal(2, writes);
        Assert.Equal(1, events);
        Assert.True(plugin.Configuration.WelcomeEmailEnabled);
        using var input = File.OpenRead(plugin.ConfigurationFilePath);
        var persisted = Assert.IsType<PluginConfiguration>(xml.Deserialize(input));
        Assert.True(persisted.WelcomeEmailEnabled);
        Assert.True(Applied(plugin.Configuration) && Applied(persisted),
            $"Action: {action}, live: {Applied(plugin.Configuration)}, persisted: {Applied(persisted)}");
    }

    [Fact]
    public void Admin_save_publishes_before_serialization_and_notifies_once_afterwards()
    {
        var plugin = CreatePlugin(out var serializer);
        var incoming = ConfigSecrets.Redact(plugin.Configuration);
        var writes = 0;
        var events = 0;
        serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>())).Do(call =>
        {
            Assert.Same(incoming, call[0]);
            Assert.Same(incoming, plugin.Configuration);
            Assert.Equal(0, events);
            writes++;
        });
        plugin.ConfigurationChanged = (sender, saved) =>
        {
            Assert.Same(plugin, sender);
            Assert.Same(incoming, saved);
            Assert.Same(saved, plugin.Configuration);
            Assert.Equal(1, writes);
            events++;
        };

        plugin.UpdateConfiguration(incoming);
        Assert.Equal(1, events);
    }

    [Fact]
    public async Task Same_mailbox_after_failed_admin_write_preserves_the_entry_and_survives_reload()
    {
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
                if (writes == 3) Assert.True(Monitor.IsEntered(Plugin.MailboxLock));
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
            plugin.SaveConfiguration();

            var next = ConfigSecrets.Redact(original);
            next.SetUserEmail(key, "next@example.test");
            next.SetUserEmail(empty, "added@example.test");
            next.PasswordRecoverySecondChannel = PasswordRecoverySecondChannel.Off;
            Assert.Throws<IOException>(() => plugin.UpdateConfiguration(next));
            Assert.Same(next, plugin.Configuration);
            var link = Token();
            var entry = Assert.IsType<UserEmailEntry>(next.FindUserEmail(key));
            var snapshot = next.MailboxSnapshot(key);
            Assert.NotEqual(prior.Version, snapshot.Version);
            Assert.Equal(200, Status(await _api.SetMyEmail(new() { Email = "next@example.test" })));
            Assert.True(_reset.ValidateToken(link));
            Assert.Same(entry, next.FindUserEmail(key));
            Assert.Equal(snapshot, next.MailboxSnapshot(key));
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(call =>
            {
                using var input = File.OpenRead(call.ArgAt<string>(1));
                return xml.Deserialize(input)!;
            });
            var reloaded = new Plugin(paths, serializer, _host, NullLogger<Plugin>.Instance).Configuration;
            Assert.NotSame(next, reloaded);
            Assert.Equal("next@example.test", reloaded.GetUserEmail(key));
            Assert.Equal("added@example.test", reloaded.GetUserEmail(empty));
            Assert.Equal(PasswordRecoverySecondChannel.Off, reloaded.PasswordRecoverySecondChannel);
            Assert.Equal(3, writes);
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
        var accessor = Substitute.For<Func<PluginConfiguration>>();
        accessor().Returns(_config, next);
        var service = new ConfigExportService(_store, null!, NullLogger<ConfigExportService>.Instance, accessor);
        var result = await service.ImportAsync(clean, null);
        Assert.False(result.Success);
        Assert.Same(_config, Plugin.Instance!.Configuration);
        Assert.Equal("owner@example.test", next.GetUserEmail(key));
        Assert.Equal("owner@example.test", _config.GetUserEmail(key));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_import_leaves_the_applied_settings_and_removal_revision_in_memory(bool full)
    {
        var plugin = CreatePlugin(out var serializer);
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
        serializer.When(s => s.SerializeToFile(Arg.Any<object>(), Arg.Any<string>())).Do(call =>
        {
            Assert.Same(_config, call[0]);
            Assert.True(Monitor.IsEntered(Plugin.MailboxLock));
            throw new IOException("Synthetic import failure");
        });

        await Assert.ThrowsAsync<IOException>(() => _export.ImportAsync(clean, full ? passphrase : null));
        Assert.Same(_config, plugin.Configuration);
        Assert.Null(_config.GetUserEmail(key));
        Assert.NotEqual(before.Version, _config.EmptyMailboxVersions[key]);
        Assert.Equal(PasswordRecoverySecondChannel.Off, _config.PasswordRecoverySecondChannel);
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

[Collection("SignInPolicy")]
public sealed class IsolatedImportTests
{
    [Fact]
    public Task Local_import_applies_settings_without_a_plugin()
    {
        Assert.Null(Plugin.Instance);
        return ImportLocalSettingsAsync();
    }

    [Fact]
    public async Task Local_import_applies_settings_without_changing_the_standalone_portal()
    {
        using var portal = new StandalonePortalDisablePasswordLoginTests();
        var settings = Plugin.Instance!.Configuration;
        settings.EnforcementScope = EnforcementScope.Optional;
        await ImportLocalSettingsAsync();
        Assert.Same(settings, Plugin.Instance.Configuration);
        Assert.Equal(EnforcementScope.Optional, settings.EnforcementScope);
    }

    private static async Task ImportLocalSettingsAsync()
    {
        var service = ConfigExportTestHarness.Build(out var local);
        Assert.NotSame(local, Plugin.Instance?.Configuration);
        local.EnforcementScope = EnforcementScope.Optional;
        var envelope = JsonSerializer.Serialize(new ExportEnvelope
        {
            FormatVersion = 1,
            Payload = new ConfigExportPayload
            {
                Configuration = new PluginConfiguration { EnforcementScope = EnforcementScope.All },
            },
        });

        var result = await service.ImportAsync(envelope, null);
        Assert.True(result.Success, result.Error);
        Assert.Equal(EnforcementScope.All, local.EnforcementScope);
    }
}
