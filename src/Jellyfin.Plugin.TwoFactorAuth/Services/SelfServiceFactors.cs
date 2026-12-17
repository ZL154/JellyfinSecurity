using System.Linq;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>Ordinary self-service changes and app passwords share the
/// enrollment rules. Protected recovery contacts use every proof the
/// step-up gate can verify, including a remaining recovery code.</summary>
internal static class SelfServiceFactors
{
    internal static bool HasAny(UserTwoFactorData data, PluginConfiguration config, bool recoveryContact = false)
        => (recoveryContact ? !string.IsNullOrEmpty(data.EncryptedTotpSecret) : data.TotpEnabled && data.TotpVerified)
           || PasskeyPolicy.HasUsable(data, config)
           || data.SsoLinks.Any(l => !l.IsRetired)
           || (recoveryContact && data.RecoveryCodes.Any(c => !c.Used && !string.IsNullOrEmpty(c.Hash)))
           || (config.EmailOtpEnabled && HasOtpFactor(data, config.GetUserEmail(data.UserId.ToString("N")), recoveryContact));

    private static bool HasOtpFactor(UserTwoFactorData data, string? email, bool recoveryContact)
        => recoveryContact ? HasCodeDestination(data, email) : data.EmailOtpPreferred || !string.IsNullOrEmpty(email);

    internal static bool HasCodeDestination(UserTwoFactorData data, string? email)
        => !string.IsNullOrEmpty(email) || !string.IsNullOrEmpty(data.TelegramChatId);
}
