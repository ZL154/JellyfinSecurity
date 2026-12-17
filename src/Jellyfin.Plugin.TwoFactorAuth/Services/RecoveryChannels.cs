using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

internal sealed class DeliveryCode
{
    private readonly byte[] _hash;
    private readonly DateTimeOffset _expires;

    internal DeliveryCode(string code, DateTimeOffset expires)
    {
        _hash = Digest(code);
        _expires = expires;
    }

    internal static string Generate() => RandomNumberGenerator.GetInt32(1_000_000).ToString("D6", CultureInfo.InvariantCulture);

    private static byte[] Digest(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    internal bool Matches(string? input, DateTimeOffset now)
        => now < _expires && input is { Length: 6 } && CryptographicOperations.FixedTimeEquals(_hash, Digest(input));
}

/// <summary>Recovery-only delivery and verified phone enrollment. Nothing
/// here adds a method to a normal sign-in or step-up challenge.</summary>
public sealed class RecoveryChannels
{
    private readonly UserTwoFactorStore _store;
    private readonly TotpService _totp;
    private readonly SmsGateway _sms;
    private readonly Func<string, string, Task<(bool Sent, string? Error)>> _telegram;
    private readonly TimeProvider _clock;
    private readonly ConcurrentDictionary<Guid, PendingPhone> _pending = new();
    private readonly RateLimiter _links = new();

    private readonly Dictionary<string, Queue<DateTimeOffset>> _chatSends = new(StringComparer.Ordinal);

    internal enum Confirmation { Invalid, Restart, Accepted }

    internal static bool RequiresRestart(bool proven)
        => !proven && Plugin.Instance?.Configuration.PasswordRecoverySecondChannel != PasswordRecoverySecondChannel.Off;

    private sealed class PendingPhone(string phone, DeliveryCode code, DateTimeOffset expires, Guid version, bool proven)
    {
        internal string Phone { get; } = phone;
        internal Guid Version { get; } = version;
        internal bool Proven { get; } = proven;
        internal DeliveryCode Code { get; } = code;
        internal DateTimeOffset Expires { get; } = expires;
        internal bool Delivered { get; set; }
        internal int Failures { get; set; }
    }

    public RecoveryChannels(UserTwoFactorStore store, TotpService totp, SmsGateway sms, NotificationService notifications)
        : this(store, totp, sms, notifications.SendTelegramDirectAsync, TimeProvider.System)
    {
    }

    internal RecoveryChannels(UserTwoFactorStore store, TotpService totp, SmsGateway sms,
        Func<string, string, Task<(bool Sent, string? Error)>> telegram, TimeProvider clock)
    {
        _store = store;
        _totp = totp;
        _sms = sms;
        _telegram = telegram;
        _clock = clock;
    }

    internal DateTimeOffset Now => _clock.GetUtcNow();
    internal static int Minutes(PluginConfiguration config) => Math.Clamp(config.RecoveryCodeTtlMinutes, 1, 30);
    internal static int Cooldown(PluginConfiguration config) => Math.Clamp(config.RecoveryResendSeconds, 1, 1800);

    internal static bool HasPhone(UserTwoFactorData user)
        => user.RecoveryPhoneVerifiedAt.HasValue && SmsGateway.ValidNumber(user.RecoveryPhone);

    internal static string Mask(UserTwoFactorData user) => HasPhone(user) ? "•••• " + user.RecoveryPhone[^2..] : string.Empty;

    internal Task<UserTwoFactorData> ReadAsync(Guid id) => _store.GetUserDataAsync(id);

    internal Task<Delivery> TestAsync(PluginConfiguration config, string phone)
        => _sms.SendAsync(config, phone, DeliveryCode.Generate());

    internal async Task<Delivery> LinkAsync(Guid id, PluginConfiguration config, string phone, bool proven)
    {
        var limit = _links.CheckAndRecord(id.ToString("N"), 1, TimeSpan.FromSeconds(Cooldown(config)));
        if (!limit.allowed) return Delivery.Limited(limit.retryAfterSeconds);

        foreach (var pair in _pending)
        {
            if (pair.Value.Expires <= Now) _pending.TryRemove(pair);
        }

        var code = DeliveryCode.Generate();
        var expires = Now.AddMinutes(Minutes(config));
        var user = await ReadAsync(id).ConfigureAwait(false);
        var pending = new PendingPhone(phone, new DeliveryCode(code, expires), expires, user.RecoveryPhoneVersion, proven);
        _pending[id] = pending;
        var result = await _sms.SendAsync(config, phone, code).ConfigureAwait(false);
        // A clear or a newer link during the HTTP request wins.
        if (!result.Sent)
        {
            _pending.TryRemove(new KeyValuePair<Guid, PendingPhone>(id, pending));
        }
        else
        {
            lock (pending) pending.Delivered = true;
        }
        return result;
    }

    internal async Task<Confirmation> ConfirmAsync(Guid id, string? input)
    {
        if (!_pending.TryGetValue(id, out var pending)) return Confirmation.Invalid;
        lock (pending)
        {
            if (RequiresRestart(pending.Proven))
            {
                _pending.TryRemove(new KeyValuePair<Guid, PendingPhone>(id, pending));
                return Confirmation.Restart;
            }

            if (!pending.Delivered) return Confirmation.Invalid;
            if (!pending.Code.Matches(input, Now))
            {
                if (++pending.Failures >= 5 || pending.Expires <= Now)
                    _pending.TryRemove(new KeyValuePair<Guid, PendingPhone>(id, pending));
                return Confirmation.Invalid;
            }
        }

        // Consume under the same user lock as clear, so two confirmations
        // cannot both succeed or put a cleared number back.
        var result = Confirmation.Invalid;
        await _store.MutateAsync(id, user =>
        {
            if (!_pending.TryRemove(new KeyValuePair<Guid, PendingPhone>(id, pending)) || pending.Expires <= Now) return;
            if (RequiresRestart(pending.Proven))
            {
                result = Confirmation.Restart;
                return;
            }

            if (user.RecoveryPhoneVersion != pending.Version) return;
            user.RecoveryPhoneVersion = Guid.NewGuid();
            user.RecoveryPhone = pending.Phone;
            user.RecoveryPhoneVerifiedAt = Now.UtcDateTime;
            result = Confirmation.Accepted;
        }).ConfigureAwait(false);
        return result;
    }

    internal Task<bool> TryClearAsync(Guid id, bool passwordVerified) => _store.TryMutateAsync(id, user =>
    {
        if (RequiresRestart(passwordVerified)) return false;
        ClearPhone(id, user);
        return true;
    });

    internal Task ClearAsync(Guid id) => _store.MutateAsync(id, user => ClearPhone(id, user));

    private void ClearPhone(Guid id, UserTwoFactorData user)
    {
        _pending.TryRemove(id, out _);
        user.RecoveryPhoneVersion = Guid.NewGuid();
        user.RecoveryPhone = string.Empty;
        user.RecoveryPhoneVerifiedAt = null;
    }

    // A confirmed private Telegram chat has a positive, stable user ID.
    // Groups, channels and public handles remain ineligible for recovery.
    internal static bool IsPrivateChat(string? chat)
        => chat is { Length: > 0 and <= 16 } && chat[0] != '0'
            && long.TryParse(chat, NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            && id is > 0 and < (1L << 52) && id.ToString(CultureInfo.InvariantCulture) == chat;

    private int ReserveChat(string chat, int cooldown)
    {
        lock (_chatSends)
        {
            var now = Now;
            var cutoff = now.AddDays(-1);
            foreach (var pair in _chatSends)
            {
                while (pair.Value.TryPeek(out var sent) && sent <= cutoff) pair.Value.Dequeue();
                if (pair.Value.Count == 0) _chatSends.Remove(pair.Key);
            }

            if (!_chatSends.TryGetValue(chat, out var sends))
            {
                sends = new Queue<DateTimeOffset>();
                _chatSends.Add(chat, sends);
            }

            if (sends.Count >= 10) return (int)Math.Ceiling((sends.Peek().AddDays(1) - now).TotalSeconds);
            if (sends.Count > 0 && sends.Last().AddSeconds(cooldown) > now)
                return (int)Math.Ceiling((sends.Last().AddSeconds(cooldown) - now).TotalSeconds);
            sends.Enqueue(now);
            return 0;
        }
    }

    internal async Task<Delivery> SendAsync(PluginConfiguration config, UserTwoFactorData user, string method, string code)
    {
        if (method == "sms") return await _sms.SendAsync(config, user.RecoveryPhone, code).ConfigureAwait(false);
        if (method != "telegram" || !IsPrivateChat(user.TelegramChatId)) return new Delivery(null);
        var retry = ReserveChat(user.TelegramChatId, Cooldown(config));
        if (retry > 0) return Delivery.Limited(retry);
        var text = FormattableString.Invariant($"Jellyfin password reset code: {code}. Expires in {Minutes(config)} minutes.");
        var result = await _telegram(user.TelegramChatId, text).ConfigureAwait(false);
        return new Delivery(result.Sent ? 200 : null);
    }

    internal async Task<bool> VerifyTotpAsync(UserTwoFactorData user, string? code)
    {
        if (code is not { Length: 6 } || string.IsNullOrEmpty(user.EncryptedTotpSecret)) return false;
        long step;
        try
        {
            var secret = _totp.DecryptSecret(user.EncryptedTotpSecret, user.UserId);
            if (!_totp.ValidateCode(secret, code, user.UserId.ToString(), user.LastUsedTotpStep, out step)) return false;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }

        var accepted = false;
        await _store.MutateAsync(user.UserId, current =>
        {
            if (!current.TotpEnabled || !current.TotpVerified || step <= current.LastUsedTotpStep
                || current.EncryptedTotpSecret != user.EncryptedTotpSecret) return;
            UserDataUpdates.RaiseReplayFloor(current, step);
            accepted = true;
        }).ConfigureAwait(false);
        return accepted;
    }
}
