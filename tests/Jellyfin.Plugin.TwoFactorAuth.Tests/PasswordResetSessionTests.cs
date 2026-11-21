using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Jellyfin.Plugin.TwoFactorAuth.Tests.Helpers;
using MediaBrowser.Common;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Serialization;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

// The reset service reads Plugin.Instance. Keep its temporary configuration
// away from every other collection and restore the singleton afterwards.
[CollectionDefinition("Password reset", DisableParallelization = true)]
public sealed class PasswordResetCollection;

[Collection("Password reset")]
public sealed class PasswordResetSessionTests
{
    [Fact]
    public async Task A_completed_reset_signs_out_every_session_after_the_password_changes()
    {
        using var fixture = new Fixture();
        var token = fixture.Service.IssueToken(fixture.User.Id);

        Assert.True(await fixture.Service.CompleteResetAsync(token, "new-password"));

        Received.InOrder(() =>
        {
            fixture.Users.ChangePassword(fixture.User.Id, "new-password");
            fixture.Sessions.RevokeUserTokens(fixture.User.Id, null!);
        });
    }

    [Fact]
    public async Task An_unknown_link_changes_nothing_and_signs_nobody_out()
    {
        using var fixture = new Fixture();
        fixture.Service.IssueToken(fixture.User.Id);

        Assert.False(await fixture.Service.CompleteResetAsync("not-a-token", "new-password"));

        await fixture.Users.DidNotReceiveWithAnyArgs().ChangePassword(default(Guid), default!);
        await fixture.Sessions.DidNotReceiveWithAnyArgs().RevokeUserTokens(default, default!);
    }

    [Fact]
    public async Task A_link_works_once()
    {
        using var fixture = new Fixture();
        var token = fixture.Service.IssueToken(fixture.User.Id);

        Assert.True(await fixture.Service.CompleteResetAsync(token, "first"));
        Assert.False(await fixture.Service.CompleteResetAsync(token, "second"));

        await fixture.Users.Received(1).ChangePassword(fixture.User.Id, Arg.Any<string>());
        await fixture.Users.DidNotReceive().ChangePassword(fixture.User.Id, "second");
    }

    [Fact]
    public async Task Two_submits_of_one_link_at_the_same_time_change_the_password_once()
    {
        using var fixture = new Fixture();
        var token = fixture.Service.IssueToken(fixture.User.Id);

        var results = await Task.WhenAll(Enumerable.Range(0, 8)
            .Select(i => Task.Run(() => fixture.Service.CompleteResetAsync(token, "password-" + i))));

        Assert.Single(results, ok => ok);
        await fixture.Users.Received(1).ChangePassword(fixture.User.Id, Arg.Any<string>());
    }

    [Fact]
    public async Task A_failed_sign_out_still_reports_the_completed_reset()
    {
        using var fixture = new Fixture();
        fixture.Sessions.RevokeUserTokens(fixture.User.Id, null!).ThrowsAsync(new InvalidOperationException("boom"));
        var token = fixture.Service.IssueToken(fixture.User.Id);

        // The password has changed by then; telling the user the link failed
        // would send them round again with a spent token.
        Assert.True(await fixture.Service.CompleteResetAsync(token, "new-password"));
        await fixture.Users.Received(1).ChangePassword(fixture.User.Id, "new-password");
    }

    private sealed class Fixture : IDisposable
    {
        private readonly string _sandbox;
        private readonly Plugin? _previous = Plugin.Instance;

        public Fixture()
        {
            var paths = TestApplicationPaths.Create(out _sandbox);
            var serializer = Substitute.For<IXmlSerializer>();
            serializer.DeserializeFromFile(typeof(PluginConfiguration), Arg.Any<string>()).Returns(new PluginConfiguration());
            var plugin = new Plugin(paths, serializer, Substitute.For<IApplicationHost>(), Substitute.For<ILogger<Plugin>>());
            plugin.Configuration.EnablePasswordRecovery = true;
            plugin.Configuration.SmtpHost = "smtp.example.test";
            plugin.Configuration.SmtpFromAddress = "jellyfin@example.test";

            Users.GetUserById(User.Id).Returns(User);
            Service = new PasswordResetService(
                Users,
                Sessions,
                new EmailOtpService(Substitute.For<ILogger<EmailOtpService>>(), () => plugin.Configuration),
                Substitute.For<ILogger<PasswordResetService>>());
        }

        public User User { get; } = new("reset-user", "provider", "reset");

        public IUserManager Users { get; } = Substitute.For<IUserManager>();

        public ISessionManager Sessions { get; } = Substitute.For<ISessionManager>();

        public PasswordResetService Service { get; }

        public void Dispose()
        {
            typeof(Plugin).GetProperty(nameof(Plugin.Instance))!.SetValue(null, _previous);
            Directory.Delete(_sandbox, recursive: true);
        }
    }
}
