using System;
using System.Collections.Concurrent;
using System.Reflection;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public class ChallengeStoreStepUpTests
{
    private const string Session = "session-token-a";

    [Fact]
    public void StepUp_mark_then_verified_true()
    {
        using var store = new ChallengeStore();
        var user = Guid.NewGuid();
        Assert.False(store.IsStepUpVerified(user, Session));
        store.MarkStepUpVerified(user, Session);
        Assert.True(store.IsStepUpVerified(user, Session));
    }

    [Fact]
    public void StepUp_is_scoped_per_user()
    {
        using var store = new ChallengeStore();
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        store.MarkStepUpVerified(a, Session);
        Assert.True(store.IsStepUpVerified(a, Session));
        Assert.False(store.IsStepUpVerified(b, Session));
    }

    [Fact]
    public void StepUp_clear_removes_mark()
    {
        using var store = new ChallengeStore();
        var user = Guid.NewGuid();
        store.MarkStepUpVerified(user, Session);
        store.ClearStepUp(user);
        Assert.False(store.IsStepUpVerified(user, Session));
    }

    // SECURITY: the grant used to be keyed by user id alone, so a step-up in
    // one session opened the window for every other session of that admin.
    [Fact]
    public void StepUp_in_one_session_does_not_verify_another_session_of_the_same_user()
    {
        using var store = new ChallengeStore();
        var user = Guid.NewGuid();
        store.MarkStepUpVerified(user, "token-of-the-tab-that-stepped-up");

        Assert.True(store.IsStepUpVerified(user, "token-of-the-tab-that-stepped-up"));
        Assert.False(store.IsStepUpVerified(user, "token-of-a-stolen-session"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void StepUp_without_a_session_token_is_never_recorded_or_verified(string? token)
    {
        using var store = new ChallengeStore();
        var user = Guid.NewGuid();
        store.MarkStepUpVerified(user, token);
        store.MarkStepUpVerified(user, Session);

        Assert.False(store.IsStepUpVerified(user, token));
        Assert.Single(Grants(store));
    }

    [Fact]
    public void StepUp_clear_removes_the_grants_of_every_session_and_only_that_user()
    {
        using var store = new ChallengeStore();
        var user = Guid.NewGuid();
        var other = Guid.NewGuid();
        store.MarkStepUpVerified(user, "tab-1");
        store.MarkStepUpVerified(user, "tab-2");
        store.MarkStepUpVerified(other, "tab-1");

        store.ClearStepUp(user);

        Assert.False(store.IsStepUpVerified(user, "tab-1"));
        Assert.False(store.IsStepUpVerified(user, "tab-2"));
        Assert.True(store.IsStepUpVerified(other, "tab-1"));
    }

    [Fact]
    public void StepUp_keeps_a_hash_of_the_session_token_not_the_token()
    {
        using var store = new ChallengeStore();
        const string Token = "0123456789abcdef0123456789abcdef";
        store.MarkStepUpVerified(Guid.NewGuid(), Token);

        var key = Assert.Single(Grants(store)).Key;
        Assert.DoesNotContain(Token, key, StringComparison.OrdinalIgnoreCase);
    }

    private static ConcurrentDictionary<string, DateTime> Grants(ChallengeStore store)
        => (ConcurrentDictionary<string, DateTime>)typeof(ChallengeStore)
            .GetField("_stepUpVerified", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(store)!;
}
