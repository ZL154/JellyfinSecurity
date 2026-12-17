using System;
using System.Linq;
using System.Threading.Tasks;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>SECURITY [v2.5.6] (ext review self-service-takeover, round-5
/// fix D): user-self step-up gate. Prevents a stolen logged-in session
/// from silently taking over the account by adding/replacing the
/// attacker's own 2FA factor. Honors the tri-state
/// <see cref="PluginConfiguration.SelfServiceStepUpMode"/>:
///   * Off → allow (legacy, accepted risk).
///   * UserChoice → enforce only if the user has opted in via
///     <see cref="Models.UserTwoFactorData.RequireStepUpForChanges"/>.
///   * Forced → always enforce when user has existing 2FA.
/// Users with no existing 2FA are exempt under every mode — first-time
/// enrollment has no prior factor to step up from.
/// Reducing sign-in protection sets requireProof to enforce fresh proof
/// regardless of mode or the current factor inventory.
/// SECURITY: shared by every self-service factor change, on both
/// controllers, so linking an identity provider cannot drift from the
/// rules, the "stepup_self:" bucket or the failure counting the other
/// changes use.</summary>
public class SelfServiceStepUpGate
{
    private readonly UserTwoFactorStore _store;
    private readonly ChallengeStore _challengeStore;
    private readonly RateLimiter _rateLimiter;
    private readonly StepUpService _stepUp;
    private readonly EmailOtpService _emailOtpService;

    public SelfServiceStepUpGate(
        UserTwoFactorStore store,
        ChallengeStore challengeStore,
        RateLimiter rateLimiter,
        StepUpService stepUp,
        EmailOtpService emailOtpService)
    {
        _store = store;
        _challengeStore = challengeStore;
        _rateLimiter = rateLimiter;
        _stepUp = stepUp;
        _emailOtpService = emailOtpService;
    }

    /// <summary>Returns null when allowed, or a 403/429 result to short-circuit.</summary>
    public async Task<ActionResult?> EnforceAsync(Guid userId, string? code, string? stepUpToken = null, bool requireProof = false)
        => (await EnforceWithProofAsync(userId, code, stepUpToken, requireProof, null).ConfigureAwait(false)).Error;

    // Distinguish a verified change from an exemption. A pending enrollment
    // must retain the decision made here even if policy changes during delivery.
    internal async Task<(ActionResult? Error, bool Proven)> EnforceWithProofAsync(
        Guid userId, string? code, string? stepUpToken, bool requireProof, Func<Task<ActionResult?>>? contactPassword)
    {
        var config = Plugin.Instance?.Configuration;
        var protectContact = contactPassword is not null && config?.PasswordRecoverySecondChannel != PasswordRecoverySecondChannel.Off;
        requireProof |= protectContact;
        if (config is null && !requireProof) return (null, false);
        config ??= new PluginConfiguration();

        var userData = await _store.GetUserDataAsync(userId).ConfigureAwait(false);
        // SECURITY [v2.5.9]: "existing 2FA" must count EVERY factor that
        // currently protects the account, not just TOTP/passkeys. v2.5.7
        // added OIDC step-up but this gate didn't recognise OIDC-only or
        // email-only users, so a hijacked session for those users could
        // add/replace the attacker's own factor with no step-up. The list
        // (SSO/OIDC links and email OTP included) lives in
        // SelfServiceFactors.HasAny [#248], which app password creation
        // shares.
        if (!requireProof && !SelfServiceFactors.HasAny(userData, config)) return (null, false);

        var modeRequiresStepUp = config.SelfServiceStepUpMode switch
        {
            SelfServiceStepUpMode.Off => false,
            SelfServiceStepUpMode.UserChoice => userData.RequireStepUpForChanges,
            SelfServiceStepUpMode.Forced => true,
            _ => true,
        };
        if (!requireProof && !modeRequiresStepUp) return (null, false);

        // [v2.5.6] (round-5c): single-use step-up token path. The UI calls
        // /StepUp/UserCodeVerify or /StepUp/UserPasskeyVerify to exchange a
        // fresh factor proof for a 60-second token, then submits the token
        // here. Lets the prompt offer "TOTP / recovery code / passkey" as
        // alternative verification methods.
        // Exchanging the last recovery code already marked it used.
        // Consume its token before consulting the remaining inventory.
        if (_challengeStore.ConsumeUserStepUpToken(stepUpToken, userId)) return (null, true);

        if (protectContact && !SelfServiceFactors.HasAny(userData, config, recoveryContact: true))
        {
            var error = await contactPassword!().ConfigureAwait(false);
            return (error, error is null);
        }

        // [v2.5.6] (round-5d): also accept an email step-up code submitted
        // directly in `code` after the UI clicked "Send code by email".
        // EmailOtpService.ValidateStepUpCode does the single-use consume so
        // an attacker can't replay the same email OTP.
        // SECURITY [v2.5.9] (audit medium): rate-limit the user-self step-up
        // CODE path. The admin StepUp/Verify and the login verify path each
        // have a per-user limiter; this gate didn't — letting a hijacked
        // (non-elevated) session brute-force the 6-digit TOTP step-up code to
        // mint factor changes without ever tripping a limiter or lockout.
        // 15 attempts / 15 min per user, mirroring "verify_user:".
        if (!string.IsNullOrWhiteSpace(code))
        {
            var ssRl = _rateLimiter.CheckAndRecord("stepup_self:" + userId.ToString("N"), 15, TimeSpan.FromMinutes(15));
            if (!ssRl.allowed)
            {
                return (new ObjectResult(new
                {
                    message = $"Too many verification attempts. Try again in {ssRl.retryAfterSeconds} seconds.",
                    stepUpRequired = true,
                })
                {
                    StatusCode = StatusCodes.Status429TooManyRequests,
                }, false);
            }
        }

        var ok = !string.IsNullOrWhiteSpace(code)
                 && (_stepUp.VerifyUserCode(userData, code!) || _emailOtpService.ValidateStepUpCode(userId, code!));
        if (!ok)
        {
            // The UI first asks whether step-up is needed without submitting proof.
            // Missing proof or a stale token is not a failed code verification.
            if (!string.IsNullOrWhiteSpace(code))
            {
                await _store.RecordFailedAttemptAsync(userId).ConfigureAwait(false);
            }
            return (new ObjectResult(new
            {
                message = "A current authenticator or recovery code is required to modify two-factor settings.",
                stepUpRequired = true,
                twoFactorRequired = true,
            })
            {
                StatusCode = StatusCodes.Status403Forbidden,
            }, false);
        }

        // Success — clear the step-up attempt counter for this user.
        _rateLimiter.Reset("stepup_self:" + userId.ToString("N"));

        // VerifyUserCode may have marked a recovery code as Used on the
        // local clone (and bumped LastUsedTotpStep). Persist atomically so
        // a second concurrent step-up can't replay the same code.
        await _store.MutateAsync(userId, ud =>
        {
            foreach (var cloneCode in userData.RecoveryCodes)
            {
                if (!cloneCode.Used) continue;
                if (string.IsNullOrEmpty(cloneCode.Hash)) continue;
                var match = ud.RecoveryCodes.FirstOrDefault(c =>
                    string.Equals(c.Hash, cloneCode.Hash, StringComparison.Ordinal) && !c.Used);
                if (match is not null)
                {
                    match.Used = true;
                    match.UsedAt = cloneCode.UsedAt ?? DateTime.UtcNow;
                }
            }
            if (userData.LastUsedTotpStep > ud.LastUsedTotpStep)
            {
                ud.LastUsedTotpStep = userData.LastUsedTotpStep;
            }
        }).ConfigureAwait(false);

        return (null, true);
    }
}
