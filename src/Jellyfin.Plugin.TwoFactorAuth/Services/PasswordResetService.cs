using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// [v2.5.11] (issue #71, ZEROX7) Self-service password recovery by email.
///
/// Premium reset-link flow: a request emails a one-time, expiring, single-use
/// link; the user sets a new password on the reset page. Designed to be safe:
/// <list type="bullet">
/// <item>No account/email enumeration — <see cref="RequestResetAsync"/> always
/// completes the same way whether or not the account exists or has an email.</item>
/// <item>Rate-limited per source IP and per identifier to stop email bombing.</item>
/// <item>SMTP-gated — does nothing unless the admin enabled it AND SMTP is set.</item>
/// <item>Tokens are 256-bit random, stored only as a SHA-256 hash, single-use,
/// and expire after <see cref="TokenTtlMinutes"/> minutes. In-memory only — a
/// restart invalidating pending resets is acceptable and safer than persisting
/// password-reset tokens to disk.</item>
/// </list>
/// </summary>
public class PasswordResetService
{
    private const int TokenTtlMinutes = 30;
    private const int TokenBytes = 32; // 256-bit

    private readonly IUserManager _userManager;
    private readonly ISessionManager _sessionManager;
    private readonly EmailOtpService _email;
    private readonly ILogger<PasswordResetService> _logger;

    // tokenHash(hex) -> entry.
    private readonly ConcurrentDictionary<string, Entry> _tokens = new(StringComparer.Ordinal);
    // Fixed for the lifetime of the service. Colliding accounts queue on
    // the same stripe, always acquired before the individual link gate.
    private readonly SemaphoreSlim[] _completions = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    private readonly RateLimiter _ipLimiter = new();
    private readonly RateLimiter _idLimiter = new();

    private readonly RecoveryChannels? _channels;

    public PasswordResetService(IUserManager userManager, ISessionManager sessionManager, EmailOtpService email,
        ILogger<PasswordResetService> logger, RecoveryChannels? channels = null)
    {
        _userManager = userManager;
        _sessionManager = sessionManager;
        _email = email;
        _logger = logger;
        _channels = channels;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable",
        Justification = "Only asynchronous waits, no native wait handle. Disposing at removal would race queued requests.")]
    private sealed class Entry
    {
        public Guid UserId;
        public DateTimeOffset ExpiresAt;
        public readonly SemaphoreSlim Gate = new(1, 1);
        public bool Required;
        public Guid MailboxVersion;
        public Proof? VerifiedEnrollment;
        public byte[]? CompletionHash;
        public Proof? Target;
        public DeliveryCode? Challenge;
        public int Failures;
        public int SmsCount;
        public DateTimeOffset NextSend;
    }

    /// <summary>True only when the admin enabled recovery AND SMTP is configured.
    /// Also gates the login-page "Forgot password?" link via public-config.</summary>
    public bool IsEnabled()
    {
        var c = Plugin.Instance?.Configuration;
        return c is { EnablePasswordRecovery: true }
            && !string.IsNullOrEmpty(c.SmtpHost)
            && !string.IsNullOrEmpty(c.SmtpFromAddress);
    }

    /// <summary>Request a reset link. Always returns without revealing whether
    /// the account exists or has an email (anti-enumeration). <paramref name="rateKey"/>
    /// is the client IP.</summary>
    public async Task RequestResetAsync(string? usernameOrEmail, string origin, string rateKey)
    {
        if (!IsEnabled() || string.IsNullOrWhiteSpace(usernameOrEmail))
        {
            return;
        }

        // Rate limit: 5 per 15 min per IP, 3 per 15 min per identifier. Both
        // independent so one user can't exhaust the whole IP budget and an
        // attacker can't bomb one inbox.
        if (!_ipLimiter.CheckAndRecord("pwreset-ip:" + rateKey, 5, TimeSpan.FromMinutes(15)).allowed)
        {
            return;
        }

        if (!_idLimiter.CheckAndRecord("pwreset-id:" + usernameOrEmail.Trim().ToLowerInvariant(), 3, TimeSpan.FromMinutes(15)).allowed)
        {
            return;
        }

        try
        {
            var user = ResolveUser(usernameOrEmail.Trim());
            if (user is null)
            {
                return; // generic — no enumeration
            }

            var cfg = Plugin.Instance?.Configuration;
            var mailbox = cfg?.FindUserEmail(user.Id.ToString("N"));
            var email = mailbox?.Email;
            if (string.IsNullOrWhiteSpace(email))
            {
                _logger.LogInformation("[2FA] Password-reset requested for {User} but no email is on file — skipping.", user.Username);
                return;
            }

            var raw = IssueToken(user.Id, mailbox!.Version);
            if (await DescribeAsync(raw).ConfigureAwait(false) is null) return;

            // [#318] The email and the page it links to are in the account
            // owner's language, whoever asked for the reset.
            var language = await _email.ResolveRecipientLanguageAsync(user.Id).ConfigureAwait(false);
            await _email.SendPasswordResetAsync(email!, user.Username, BuildResetLink(origin, raw, language), TokenTtlMinutes, language).ConfigureAwait(false);
            _logger.LogInformation("[2FA] Password-reset link emailed for {User}", user.Username);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[2FA] Password-reset request failed");
        }
    }

    /// <summary>[#318] The link in the reset email. <paramref name="language"/>
    /// is a bundled language code, which the reset page reads from ?lang=.</summary>
    internal static string BuildResetLink(string origin, string rawToken, string language)
        => origin.TrimEnd('/') + "/TwoFactorAuth/PasswordReset?token=" + Uri.EscapeDataString(rawToken)
            + "&lang=" + Uri.EscapeDataString(language);

    /// <summary>Validate a token without consuming it (the reset page GET uses
    /// this to decide whether to show the form or an "expired link" message).</summary>
    public bool ValidateToken(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return false;
        }

        return _tokens.TryGetValue(Hash(rawToken), out var e) && e.ExpiresAt > Now
            && e.MailboxVersion == MailboxVersion(e.UserId);
    }

    private DateTimeOffset Now => _channels?.Now ?? DateTimeOffset.UtcNow;

    internal readonly record struct Options(bool Required, bool Sms, bool Telegram, bool Totp);

    private sealed record Proof(string Method, string Binding, Guid Version = default)
    {
        internal static Proof? For(string? method, UserTwoFactorData? data)
        {
            if (data is null) return null;
            return method switch
            {
                "sms" when RecoveryChannels.HasPhone(data) =>
                    new Proof(method, Hash(data.RecoveryPhone + ":" + data.RecoveryPhoneVerifiedAt!.Value.Ticks.ToString(CultureInfo.InvariantCulture)), data.RecoveryPhoneVersion),
                "telegram" when RecoveryChannels.IsPrivateChat(data.TelegramChatId) =>
                    new Proof(method, Hash(data.TelegramChatId), data.TelegramVersion),
                "totp" when data.TotpEnabled && data.TotpVerified && !string.IsNullOrEmpty(data.EncryptedTotpSecret) =>
                    new Proof(method, Hash(data.EncryptedTotpSecret)),
                _ => null,
            };
        }
    }

    // Recheck under the token lock on every action, including direct Complete.
    // A removed factor, disabled gateway or failed delivery must never make a
    // link that needed a proof usable with email alone.
    private async Task<T> WithTokenAsync<T>(string? token, T invalid,
        Func<Entry, PluginConfiguration, UserTwoFactorData?, Task<T>> action)
    {
        if (token is not { Length: TokenBytes * 2 } || !IsEnabled()) return invalid;
        var key = Hash(token);
        if (!_tokens.TryGetValue(key, out var entry)) return invalid;
        await entry.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var config = Plugin.Instance?.Configuration;
            if (config is null || !IsEnabled() || !_tokens.ContainsKey(key) || entry.ExpiresAt <= Now) return invalid;
            if (entry.MailboxVersion != MailboxVersion(entry.UserId))
            {
                _tokens.TryRemove(key, out _);
                return invalid;
            }
            UserTwoFactorData? data = null;
            if (config.PasswordRecoverySecondChannel != PasswordRecoverySecondChannel.Off || entry.Required)
            {
                if (_channels is null) return invalid;
                try
                {
                    data = await _channels.ReadAsync(entry.UserId).ConfigureAwait(false);
                }
                catch (InvalidOperationException)
                {
                    _tokens.TryRemove(key, out _);
                    _logger.LogWarning("Could not read the recovery factors. Reset link invalidated.");
                    return invalid;
                }

                if (data.UserId != entry.UserId) return invalid;
                entry.Required |= config.PasswordRecoverySecondChannel != PasswordRecoverySecondChannel.WhenAvailable
                    || RecoveryChannels.HasPhone(data) || !string.IsNullOrWhiteSpace(data.TelegramChatId)
                    || (data.TotpEnabled && data.TotpVerified);
                if (entry.VerifiedEnrollment is { } proof && Proof.For(proof.Method, data) != proof)
                {
                    entry.VerifiedEnrollment = null;
                    entry.CompletionHash = null;
                }
            }

            if (entry.ExpiresAt <= Now) return invalid;
            var result = await action(entry, config, data).ConfigureAwait(false);
            if (entry.Failures >= 5) _tokens.TryRemove(key, out _);
            return entry.ExpiresAt <= Now ? invalid : result;
        }
        finally
        {
            entry.Gate.Release();
        }
    }

    internal Task<Options?> DescribeAsync(string? token)
        => WithTokenAsync<Options?>(token, null, (entry, config, data) =>
            Task.FromResult<Options?>(new Options(entry.Required,
                config.SmsGatewayEnabled && Proof.For("sms", data) != null,
                !string.IsNullOrWhiteSpace(config.TelegramBotToken) && Proof.For("telegram", data) != null,
                Proof.For("totp", data) != null)));

    internal Task<Delivery?> SendAsync(string? token, string method)
        => WithTokenAsync<Delivery?>(token, null, async (entry, config, data) =>
        {
            if (method is not ("sms" or "telegram")
                || Proof.For(method, data) is not { } target) return null;
            if (entry.NextSend > Now) return Delivery.Limited((int)Math.Ceiling((entry.NextSend - Now).TotalSeconds));
            if (method == "sms" && entry.SmsCount >= config.SmsPerResetToken)
                return Delivery.Limited((int)Math.Ceiling((entry.ExpiresAt - Now).TotalSeconds));

            if (method == "sms") entry.SmsCount++;
            entry.NextSend = Now.AddSeconds(RecoveryChannels.Cooldown(config));
            var minutes = RecoveryChannels.Minutes(config);
            var code = DeliveryCode.Generate();
            var result = await _channels!.SendAsync(config, data!, method, code).ConfigureAwait(false);
            if (result.Sent)
            {
                var now = Now;
                var expires = now.AddMinutes(minutes);
                entry.Challenge = new DeliveryCode(code, expires);
                entry.Target = target;
                var deadline = expires < entry.ExpiresAt ? expires : entry.ExpiresAt;
                return result with
                {
                    ExpiresInMinutes = minutes,
                    ExpiresInSeconds = Math.Max(0, (int)(deadline - now).TotalSeconds),
                    ResendAfterSeconds = Math.Max(0, (int)Math.Ceiling((entry.NextSend - now).TotalSeconds)),
                };
            }
            return result;
        });

    internal Task<string?> VerifyAsync(string? token, string? method, string? code)
        => WithTokenAsync<string?>(token, null, async (entry, _, data) =>
        {
            if (!entry.Required) return null;
            var target = Proof.For(method, data);
            var valid = target != null && (method == "totp"
                ? await _channels!.VerifyTotpAsync(data!, code).ConfigureAwait(false)
                : target == entry.Target && entry.Challenge?.Matches(code, Now) == true);
            if (!valid)
            {
                entry.Failures++;
                return null;
            }

            // Only the client that supplied the code learns this capability.
            // Reverification after a reload replaces the previous grant.
            entry.Challenge = null;
            entry.VerifiedEnrollment = target;
            var grant = GenerateToken();
            entry.CompletionHash = SHA256.HashData(Encoding.UTF8.GetBytes(grant));
            return grant;
        });

    private static bool Authorized(Entry entry, string? grant)
        => !entry.Required || (entry.VerifiedEnrollment != null && entry.CompletionHash != null
            && grant is { Length: TokenBytes * 2 }
            && CryptographicOperations.FixedTimeEquals(entry.CompletionHash, SHA256.HashData(Encoding.UTF8.GetBytes(grant))));

    /// <summary>Serialize different links for the same user, checking the
    /// proof and mailbox again after any preceding completion finishes.</summary>
    public async Task<bool> CompleteResetAsync(string? rawToken, string newPassword, string? completionToken = null)
    {
        if (rawToken is not { Length: TokenBytes * 2 } || string.IsNullOrEmpty(newPassword)) return false;
        var key = Hash(rawToken);
        if (!_tokens.TryGetValue(key, out var entry)) return false;
        var gate = _completions[(uint)entry.UserId.GetHashCode() % _completions.Length];
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var consumed = await WithTokenAsync(rawToken, false, (current, _, _) =>
                Task.FromResult(Authorized(current, completionToken)
                    && current.MailboxVersion == MailboxVersion(current.UserId)
                    && _tokens.TryRemove(key, out _))).ConfigureAwait(false);
            if (!consumed) return false;
            var user = _userManager.GetUserById(entry.UserId);
            if (user is null) return false;

            await _userManager.ChangePassword(user.Id, newPassword).ConfigureAwait(false);
            foreach (var pending in _tokens)
            {
                if (pending.Value.UserId == user.Id) _tokens.TryRemove(pending);
            }

            try
            {
                await _sessionManager.RevokeUserTokens(user.Id, null!).ConfigureAwait(false);
                _logger.LogInformation("[2FA] Password reset completed for {UserId}, existing sessions signed out", user.Id);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[2FA] Password reset completed for {UserId}, revocation failed and sessions may remain active", user.Id);
            }

            return true;
        }
        finally
        {
            gate.Release();
        }
    }

    private static Guid MailboxVersion(Guid id)
        => Plugin.Instance?.Configuration.FindUserEmail(id.ToString("N"))?.Version ?? Guid.Empty;

    /// <summary>Mints a reset token for <paramref name="userId"/> and returns
    /// the raw value that goes in the link. Only its hash is kept.</summary>
    internal string IssueToken(Guid userId) => IssueToken(userId, MailboxVersion(userId));

    private string IssueToken(Guid userId, Guid version)
    {
        var raw = GenerateToken();
        _tokens[Hash(raw)] = new Entry { UserId = userId, MailboxVersion = version, ExpiresAt = Now.AddMinutes(TokenTtlMinutes) };
        PruneExpired();
        return raw;
    }

    /// <summary>Resolve by username first, then by the plugin's per-user email
    /// map (avoids the version-sensitive IUserManager.Users enumeration).</summary>
    private User? ResolveUser(string identifier)
    {
        try
        {
            var byName = _userManager.GetUserByName(identifier);
            if (byName is not null)
            {
                return byName;
            }

            if (identifier.Contains('@', StringComparison.Ordinal))
            {
                var cfg = Plugin.Instance?.Configuration;
                var entry = cfg?.UserEmails.FirstOrDefault(e =>
                    string.Equals(e.Email, identifier, StringComparison.OrdinalIgnoreCase));
                if (entry is not null && Guid.TryParseExact(entry.UserId, "N", out var uid))
                {
                    return _userManager.GetUserById(uid);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[2FA] password-reset user resolve failed (treated as no-match)");
        }

        return null;
    }

    private static string GenerateToken()
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(TokenBytes)).ToLowerInvariant();

    private static string Hash(string raw)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private void PruneExpired()
    {
        if (_tokens.Count < 256)
        {
            return;
        }

        var now = Now;
        foreach (var kv in _tokens)
        {
            if (kv.Value.ExpiresAt <= now)
            {
                _tokens.TryRemove(kv.Key, out _);
            }
        }
    }
}
