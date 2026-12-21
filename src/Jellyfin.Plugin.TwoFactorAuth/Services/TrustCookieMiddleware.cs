using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// Validates the __2fa_trust cookie on auth endpoints. Valid cookie => mark the
/// specific (user, device) pair pre-verified so the session skips 2FA.
///
/// Cookie format (v2): userId.trustRecordId.deviceIdB64.expiryUnix.hmac
///   - deviceId is signed into the payload so a stolen cookie cannot be
///     replayed with an attacker-chosen X-Emby-Device-Id header (device
///     substitution attack).
///   - expiryUnix is signed so an attacker who tampers with the trust record
///     file cannot extend the window.
///   - Format v1 (userId.trustRecordId.hmac) is accepted read-only for 30 days
///     post-upgrade so existing users don't get forcibly re-prompted, then
///     stripped. v1 cookies are treated as single-use: the next valid sign-in
///     upgrades them to v2 automatically via rotation.
/// </summary>
public class TrustCookieMiddleware
{
    // SECURITY [v2.5.6] (A8): anchored on a / boundary so nested paths like
    // /Admin/Proxy/AuthenticateByName do not match. Uses NonBacktracking with
    // InfiniteMatchTimeout because IsTrustAuthPath caps input at 256 chars and
    // NonBacktracking runs in linear time; a wall-clock timeout can still trip
    // during a GC pause, CPU throttling, or first-call JIT (#383).
    private static readonly System.Text.RegularExpressions.Regex _trustAuthPathRegex =
        new(@"(?:^|/+)(?:Users/(?:AuthenticateByName|AuthenticateWithQuickConnect|[0-9a-fA-F-]{32,36}/Authenticate)|TwoFactorAuth/Authenticate|QuickConnect/Authorize)(?:/|$|\?)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase
                | System.Text.RegularExpressions.RegexOptions.NonBacktracking
                | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
            System.Text.RegularExpressions.Regex.InfiniteMatchTimeout);

    /// <summary>[v2.5.22] Testable seam for the auth-path predicate above.
    /// Exposed because the by-id endpoint was missing from this regex — the same
    /// omission that produced the v2.5.22 DisablePasswordLogin bypass. Here it
    /// failed CLOSED (no trust cookie issued, so more restrictive rather than
    /// less), but it is pinned by tests now so the two predicates cannot drift
    /// apart again.</summary>
    internal static bool IsTrustAuthPath(string? path)
        => !string.IsNullOrEmpty(path) && path.Length <= 256 && _trustAuthPathRegex.IsMatch(path);

    private readonly RequestDelegate _next;
    private readonly UserTwoFactorStore _store;
    private readonly ChallengeStore _challengeStore;
    private readonly CookieSigner _cookieSigner;
    private readonly ILogger<TrustCookieMiddleware> _logger;

    public TrustCookieMiddleware(
        RequestDelegate next,
        UserTwoFactorStore store,
        ChallengeStore challengeStore,
        CookieSigner cookieSigner,
        ILogger<TrustCookieMiddleware> logger)
    {
        _next = next;
        _store = store;
        _challengeStore = challengeStore;
        _cookieSigner = cookieSigner;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? string.Empty;
        // SECURITY [v2.5.6] (A8): tighten the path predicate with a leading /
        // anchor and a 256-character cap so nested paths like
        // /Admin/Proxy/AuthenticateByName do not match.
        var isAuthPath = IsTrustAuthPath(path);

        if (!isAuthPath)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var cookie = context.Request.Cookies["__2fa_trust"];
        if (string.IsNullOrEmpty(cookie))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        try
        {
            var parts = cookie.Split('.');
            if (parts.Length < 3 || !Guid.TryParse(parts[0], out var userId))
            {
                await _next(context).ConfigureAwait(false);
                return;
            }

            // v2: userId.trustRecordId.deviceIdB64.expiryUnix.hmac
            if (parts.Length == 5)
            {
                var payload = $"{parts[0]}.{parts[1]}.{parts[2]}.{parts[3]}";
                if (!_cookieSigner.Verify(payload, parts[4]))
                {
                    _logger.LogWarning("[2FA] Trust cookie v2 signature mismatch for {UserId}", userId);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                if (!long.TryParse(parts[3], out var expiryUnix))
                {
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                // v2.5.0: actual expiry enforcement is deferred until we've
                // located the trust record, so we can skip the expiry check
                // for records flagged IndefiniteTrust=true (belt-and-suspenders:
                // the cookie was issued with ~100yr expiry, but if a client
                // clears the cookie expiry the server still honors it).
                var expired = DateTimeOffset.FromUnixTimeSeconds(expiryUnix) <= DateTimeOffset.UtcNow;

                string? signedDeviceId;
                try
                {
                    signedDeviceId = System.Text.Encoding.UTF8.GetString(Base64UrlDecode(parts[2]));
                }
                catch
                {
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                var requestDeviceId = context.Request.Headers["X-Emby-Device-Id"].FirstOrDefault()
                    ?? context.Request.Headers["X-Emby-DeviceId"].FirstOrDefault()
                    ?? TwoFactorEnforcementMiddleware.ParseEmbyAuth(
                        context.Request.Headers["X-Emby-Authorization"].FirstOrDefault(), "DeviceId");

                if (string.IsNullOrEmpty(requestDeviceId)
                    || !string.Equals(requestDeviceId, signedDeviceId, StringComparison.Ordinal))
                {
                    // Device substitution attempt, or legitimately the same user on a
                    // different device. Either way, the trust does not apply.
                    _logger.LogWarning("[2FA] Trust cookie device mismatch for {UserId} — ignoring", userId);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                var userData = await _store.GetUserDataAsync(userId).ConfigureAwait(false);
                var trustRecord = userData.TrustedDevices.FirstOrDefault(t =>
                    string.Equals(t.Id, parts[1], StringComparison.Ordinal));
                if (trustRecord is null)
                {
                    _logger.LogInformation("[2FA] Trust cookie references revoked record {Id}", parts[1]);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                // v2.5.0: honor IndefiniteTrust by bypassing the expiry check.
                if (expired && !trustRecord.IndefiniteTrust)
                {
                    _logger.LogDebug("[2FA] Trust cookie expired for {UserId}", userId);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                // SECURITY [v2.5.5] (F16): persist LastUsedAt FIRST, then mark
                // pre-verified, then issue the rotated cookie. If any step
                // throws, the user is left in a state where the request
                // either completes the existing 2FA challenge naturally or
                // retries — never a "pre-verified but no cookie issued"
                // window where the in-memory bypass exists but the cookie
                // has not yet been sent to the client. Defense in depth:
                // not exploitable (the legitimate user's retry just re-runs
                // through this same path) but eliminates the inconsistency
                // window flagged by the audit.
                // The use is recorded on the stored record, under the store's
                // lock. Saving the copy read above would undo whatever another
                // request changed since then, and would write this record back
                // if the user revoked it in the meantime. A record that is gone
                // by now is not trusted, like a revoked one above.
                var recordStillExists = false;
                var usedAt = DateTime.UtcNow;
                try
                {
                    await _store.MutateAsync(userId, ud =>
                    {
                        recordStillExists = UserDataUpdates.TouchTrustedDevice(ud, trustRecord.Id, usedAt);
                    }).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    // Save failed: do NOT pre-verify. Let the request fall
                    // through to the normal 2FA challenge path; the user
                    // retries with a fresh cookie next round.
                    _logger.LogWarning(ex, "[2FA] Trust cookie save failed; falling through to challenge for {UserId}", userId);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                if (!recordStillExists)
                {
                    _logger.LogInformation("[2FA] Trust cookie record {Id} was revoked during sign-in", trustRecord.Id);
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                _challengeStore.MarkDevicePreVerified(userId, signedDeviceId);
                _challengeStore.UnblockDevice(userId, signedDeviceId);

                // Rotate cookie on use — short grace via overlapping expiry, old
                // cookie's HMAC still valid until TTL but LastUsedAt was just
                // updated so theft is bounded. The new cookie's expiry is a fresh
                // 30-day window (sliding session) — or ~100yr if IndefiniteTrust.
                IssueTrustCookie(context, userId, trustRecord.Id, signedDeviceId, trustRecord.IndefiniteTrust);

                // FUNCTIONAL FIX [v2.5.6]: continue the pipeline so the actual
                // auth endpoint (/Users/AuthenticateByName, /TwoFactorAuth/
                // Authenticate, /QuickConnect/Authorize) runs and signs the
                // user in. Prior code returned here without calling _next,
                // which set the Set-Cookie header + the in-memory pre-verify
                // flag but never let the downstream auth happen — trusted
                // sign-in was effectively broken when a valid trust cookie
                // was present on an auth path request. The pre-verify mark
                // is consulted by SessionStarted inside the downstream
                // AuthenticateNewSession call.
                await _next(context).ConfigureAwait(false);
                return;
            }

            // v1 legacy: userId.trustRecordId.hmac — treat as unsigned device, do
            // NOT pre-verify. Force the user through a fresh 2FA so we can issue
            // a v2 cookie bound to the correct deviceId.
            if (parts.Length == 3)
            {
                _logger.LogInformation("[2FA] Legacy trust cookie for {UserId} — ignored, user will re-verify to upgrade", userId);
                // Strip the stale cookie so the browser doesn't keep sending it.
                context.Response.Cookies.Delete("__2fa_trust");

                // SEC v2.4 M4: surface this as an audit-log event so admins
                // reviewing for compromise see it. A v1 cookie surviving past
                // a v2 upgrade is benign for typical users (they just hadn't
                // signed in for a while) but it's also the signature of a
                // restored backup or a copied cookie — admins should be able
                // to spot the pattern.
                var remoteIp = BypassEvaluator.ResolveClientIp(context)
                    ?? context.Connection.RemoteIpAddress?.ToString()
                    ?? string.Empty;
                try
                {
                    await _store.AddAuditEntryAsync(new Models.AuditEntry
                    {
                        Timestamp = DateTime.UtcNow,
                        UserId = userId,
                        Username = string.Empty,
                        RemoteIp = remoteIp,
                        DeviceId = string.Empty,
                        DeviceName = string.Empty,
                        Result = Models.AuditResult.ConfigChanged,
                        Method = "trust_cookie_v1_stripped",
                    }).ConfigureAwait(false);
                }
                catch (Exception auditEx)
                {
                    _logger.LogDebug(auditEx, "[2FA] Failed to write audit entry for trust cookie v1 strip");
                }

                await _next(context).ConfigureAwait(false);
                return;
            }

            await _next(context).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[2FA] Trust cookie validation failed");
            await _next(context).ConfigureAwait(false);
        }
    }

    internal void IssueTrustCookie(HttpContext context, Guid userId, string trustRecordId, string deviceId, bool indefinite = false)
    {
        DateTimeOffset expiresAt;
        if (indefinite)
        {
            // v2.5.0: indefinite trust — push the cookie expiry ~100 years out.
            // The corresponding server-side TrustedDevice record carries
            // IndefiniteTrust=true so validation also skips the expiry check.
            expiresAt = DateTimeOffset.UtcNow.AddYears(100);
        }
        else
        {
            var ttlDays = Math.Clamp(
                Plugin.Instance?.Configuration?.TrustCookieTtlDays ?? 30, 1, 90);
            expiresAt = DateTimeOffset.UtcNow.AddDays(ttlDays);
        }
        var expiryUnix = expiresAt.ToUnixTimeSeconds();
        var deviceB64 = Base64UrlEncode(System.Text.Encoding.UTF8.GetBytes(deviceId ?? string.Empty));
        var payload = $"{userId:N}.{trustRecordId}.{deviceB64}.{expiryUnix}";
        var hmac = _cookieSigner.Sign(payload);
        context.Response.Cookies.Append("__2fa_trust", $"{payload}.{hmac}", new CookieOptions
        {
            HttpOnly = true,
            // SEC-H1: IsHttps reads only the direct TCP scheme. Behind a TLS-
            // terminating reverse proxy (Cloudflare, Caddy, nginx, Traefik) the
            // peer connection is plain HTTP even though the browser-facing
            // origin is HTTPS, and IsHttps would return false — silently
            // dropping the Secure flag in production. BypassEvaluator.IsSecureRequest
            // honours X-Forwarded-Proto only when the direct peer is in
            // TrustedProxyCidrs, so it cannot be spoofed.
            Secure = BypassEvaluator.IsSecureRequest(context),
            SameSite = SameSiteMode.Strict,
            Expires = expiresAt,
            Path = "/",
            IsEssential = true,
        });
    }

    private static string Base64UrlEncode(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string s)
    {
        var padded = s.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
