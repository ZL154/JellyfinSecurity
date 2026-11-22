using System;
using System.Security.Claims;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>Admin actions that may require step-up re-auth, grouped by the
/// minimum StepUpLevel that gates them.</summary>
public enum StepUpAction
{
    // Destructive (level >= 1)
    DisableEnforcement,
    ResetOtherUser2fa,
    ExportWithSecrets,
    UnbanAll,
    ExportFullConfig,
    // AllConfigChanges (level >= 2)
    ConfigChange,
    Unban,
    ConfigImport,
    ImportConfig,
    // Everything (level >= 3)
    ViewAuditLog,
}

/// <summary>v2.5.0: verifies a fresh 2FA code for step-up / disable-guard, and
/// classifies which admin actions require step-up at the configured level.</summary>
public class StepUpService
{
    private readonly TotpService _totp;
    private readonly ChallengeStore _challenges;
    private readonly ILogger<StepUpService> _logger;

    public StepUpService(TotpService totp, ChallengeStore challenges, ILogger<StepUpService> logger)
    {
        _totp = totp;
        _challenges = challenges;
        _logger = logger;
    }

    /// <summary>Verify a submitted TOTP or recovery code against this user's
    /// 2FA state. If a recovery code matches, it is marked Used on
    /// <paramref name="userData"/> — the CALLER MUST PERSIST userData (e.g.
    /// inside a UserTwoFactorStore.MutateAsync block) when this returns true.</summary>
    /// <summary>[#194] Proof of possession for the admin step-up window.
    /// Accepts what the self-service step-up accepts: a TOTP or recovery
    /// code (<see cref="VerifyUserCode"/>), an emailed step-up code
    /// (validated by <paramref name="validateEmailCode"/>, which consumes it),
    /// or a single-use token minted by the passkey assertion endpoints
    /// (<see cref="ChallengeStore.ConsumeUserStepUpToken"/>, bound to
    /// <paramref name="userId"/>). A token is tried first when present, so a
    /// stale code in the field cannot turn a valid assertion into a refusal.
    /// Every proof is single use, so a refusal never leaves anything
    /// reusable behind.</summary>
    public bool VerifyAdminProof(
        UserTwoFactorData userData,
        Guid userId,
        string? code,
        string? stepUpToken,
        Func<string, bool> validateEmailCode)
    {
        ArgumentNullException.ThrowIfNull(validateEmailCode);

        if (!string.IsNullOrWhiteSpace(stepUpToken))
        {
            return _challenges.ConsumeUserStepUpToken(stepUpToken, userId);
        }

        if (string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        if (VerifyUserCode(userData, code))
        {
            return true;
        }

        return validateEmailCode(code);
    }

    public bool VerifyUserCode(UserTwoFactorData userData, string code)
    {
        if (userData is null || string.IsNullOrWhiteSpace(code)) return false;

        // 1. TOTP
        if (!string.IsNullOrEmpty(userData.EncryptedTotpSecret))
        {
            try
            {
                var secret = _totp.DecryptSecret(userData.EncryptedTotpSecret, userData.UserId);
                // SECURITY [v2.5.5] (Finding 23): use the 4-arg ValidateCode
                // overload so the matched time-step gets persisted as the
                // replay floor. Prior versions used the 3-arg convenience
                // with persistedFloor=0 — an attacker who observed a step-up
                // code (shoulder-surf, screen share) could replay it within
                // the same 30s window from another session, or across a
                // process restart that flushed the in-memory dedup.
                if (_totp.ValidateCode(secret, code, userData.UserId.ToString(),
                        persistedFloor: userData.LastUsedTotpStep, out var matchedStep))
                {
                    if (matchedStep > userData.LastUsedTotpStep)
                    {
                        userData.LastUsedTotpStep = matchedStep;
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[2FA] step-up TOTP decrypt/validate failed; trying recovery");
            }
        }

        // 2. Recovery codes — single use, constant-time-ish (no early return on match)
        var normalized = RecoveryCodeService.NormalizeForCompare(code);
        int found = -1;
        for (int i = 0; i < userData.RecoveryCodes.Count; i++)
        {
            if (userData.RecoveryCodes[i].Used) continue;
            if (RecoveryCodeService.Verify(normalized, userData.RecoveryCodes[i].Hash) && found < 0)
            {
                found = i;
            }
        }
        if (found >= 0)
        {
            userData.RecoveryCodes[found].Used = true;
            return true;
        }
        return false;
    }

    /// <summary>Pure classifier: does <paramref name="action"/> require step-up
    /// at the given <paramref name="level"/>? Static + parameterized so it's
    /// unit-testable without Plugin.Instance.</summary>
    public static bool RequiresStepUp(StepUpLevel level, StepUpAction action)
    {
        if (level == StepUpLevel.Off) return false;
        var minLevel = action switch
        {
            StepUpAction.DisableEnforcement or StepUpAction.ResetOtherUser2fa
                or StepUpAction.ExportWithSecrets or StepUpAction.UnbanAll
                or StepUpAction.ExportFullConfig => StepUpLevel.Destructive,
            StepUpAction.ConfigChange or StepUpAction.Unban or StepUpAction.ConfigImport
                or StepUpAction.ImportConfig => StepUpLevel.AllConfigChanges,
            StepUpAction.ViewAuditLog => StepUpLevel.Everything,
            _ => StepUpLevel.Destructive,
        };
        return (int)level >= (int)minLevel;
    }

    /// <summary>The claim Jellyfin's CustomAuthenticationHandler puts the
    /// request's access token in (Jellyfin.Api.Constants.InternalClaimTypes.Token,
    /// the same value on 10.11 and 12). Jellyfin.Api ships no NuGet package,
    /// so the literal is repeated here, as "Jellyfin-UserId" is elsewhere.</summary>
    internal const string SessionTokenClaim = "Jellyfin-Token";

    /// <summary>The access token Jellyfin authenticated this request with,
    /// or null when the principal carries none.</summary>
    public static string? SessionToken(ClaimsPrincipal? user)
    {
        var token = user?.FindFirst(SessionTokenClaim)?.Value;
        return string.IsNullOrWhiteSpace(token) ? null : token;
    }

    /// <summary>Config-reading wrapper for controllers. Returns true if the
    /// action requires step-up AND the admin's current session (identified
    /// by <paramref name="sessionToken"/>) holds no valid step-up grant. A
    /// missing token never counts as verified.</summary>
    public bool NeedsStepUpToken(Guid adminUserId, string? sessionToken, StepUpAction action)
    {
        var level = Plugin.Instance?.Configuration?.StepUpLevel ?? StepUpLevel.Off;
        if (!RequiresStepUp(level, action)) return false;
        return !_challenges.IsStepUpVerified(adminUserId, sessionToken);
    }
}
