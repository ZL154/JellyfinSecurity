using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// Blocks authenticated requests from users who logged in without completing 2FA.
/// v2.4.12: returns 403 (was 401 pre-v2.4.12). 403 is more semantically correct
/// — we DO know who the caller is, they just lack permission until 2FA completes
/// — and crucially SWAG's default nginx-unauthorized fail2ban jail (and similar
/// nginx-only-watches-401 setups) does not count 403s, so a single legitimate
/// 2FA login no longer trips a brute-force ban on the reverse proxy. The injected
/// inject.js still recognises the response shape (twoFactorRequired:true) and
/// short-circuits subsequent in-flight API calls so the browser stops hammering
/// the server while the user completes the challenge. Issue #36 (Wibbles42).
/// Our own /TwoFactorAuth/* paths are always allowed through so users can reach /Login.
///
/// Since we run before Jellyfin's auth middleware in the pipeline, we invoke
/// authentication manually via context.AuthenticateAsync to get the user claims.
/// </summary>
public class RequestBlockerMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ChallengeStore _challengeStore;
    private readonly ILogger<RequestBlockerMiddleware> _logger;

    public RequestBlockerMiddleware(
        RequestDelegate next,
        ChallengeStore challengeStore,
        ILogger<RequestBlockerMiddleware> logger)
    {
        _next = next;
        _challengeStore = challengeStore;
        _logger = logger;
    }

    // Specific endpoints needed for a blocked user to complete 2FA — must NOT be blocked.
    // We deliberately do NOT exempt the entire /TwoFactorAuth/* prefix; admin endpoints
    // under that prefix require admin auth and should also be blocked while mid-2FA.
    private static readonly string[] AlwaysAllowedPaths = new[]
    {
        "/TwoFactorAuth/Login",
        "/TwoFactorAuth/Setup",
        "/TwoFactorAuth/Authenticate",
        "/TwoFactorAuth/Verify",
        "/TwoFactorAuth/Email/Send",
        "/TwoFactorAuth/Challenge",
        "/TwoFactorAuth/inject.js",
        "/TwoFactorAuth/PairConfirm",
    };

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? string.Empty;
        // SEC v2.4 L3: tolerate trailing-slash variants. Some clients / reverse
        // proxies (especially Caddy on directory rewrites) append a trailing
        // slash to GETs — without this, `/TwoFactorAuth/Login/` wouldn't match
        // the `/TwoFactorAuth/Login` exempt entry and would 401 the user mid-2FA.
        var normalizedPath = NormalizePluginPath(path);

        foreach (var allowed in AlwaysAllowedPaths)
        {
            if (normalizedPath.Equals(allowed, StringComparison.OrdinalIgnoreCase))
            {
                await _next(context).ConfigureAwait(false);
                return;
            }
        }

        var config = Plugin.Instance?.Configuration;
        if (config is null || !config.Enabled)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // Does this request carry anything Jellyfin would read as a credential?
        // GetAccessToken can miss a token Jellyfin still accepts (its header
        // precedence and spacing differ), so the mere presence of an auth
        // indicator — not our own parse — decides whether we must consult
        // Jellyfin's authentication. A request with none carries no token at
        // all, so Jellyfin has nothing to authenticate either.
        if (!HasAuthIndicator(context))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // Ask Jellyfin's CustomAuthentication handler to resolve this request.
        AuthenticateResult? authResult = null;
        try
        {
            authResult = await context.AuthenticateAsync("CustomAuthentication").ConfigureAwait(false);
        }
        catch
        {
            // Swallow: fail closed below on any blocked token we can still see.
        }

        var principal = authResult is { Succeeded: true, Principal: not null } ? authResult.Principal : null;

        Guid userId = Guid.Empty;
        string? authenticatedToken = null;
        if (principal is not null)
        {
            var claim = principal.FindFirst("Jellyfin-UserId") ?? principal.FindFirst(ClaimTypes.NameIdentifier);
            if (claim is not null)
            {
                _ = Guid.TryParse(claim.Value, out userId);
            }

            // The token Jellyfin actually authenticated. On Jellyfin 12 with
            // legacy authorization off this can differ from GetAccessToken's
            // pick when a request carries several — the whole point of the
            // bypass this guards against.
            authenticatedToken = principal.FindFirst("Jellyfin-Token")?.Value;
        }

        // A successful ticket is authoritative. Refuse a ticket whose token
        // cannot be identified. For an unauthenticated request, preserve public
        // endpoints while checking each supplied credential independently.
        var blocked = principal is not null
            ? string.IsNullOrWhiteSpace(authenticatedToken) || _challengeStore.IsTokenBlocked(authenticatedToken)
            : HasBlockedCredential(context.Request);

        if (blocked)
        {
            _logger.LogInformation("[2FA] BLOCKED {Path} user={UserId} (token-scoped) — 2FA not completed",
                path, userId);
            // v2.4.12 issue #36: 403 instead of 401. fail2ban's nginx-unauthorized
            // jail (SWAG default) matches the literal status 401 in the access log
            // and trips after 5 occurrences. A legitimate 2FA login generates
            // ~15 blocked-token responses (every post-login API call from the
            // browser is gated until the user verifies), so every clean login
            // tripped the jail and banned the reverse proxy / Cloudflare / Docker
            // gateway, breaking all services behind it. 403 communicates the
            // same "not allowed" outcome without the brute-force semantics.
            // The "twoFactorRequired" marker in the body is what inject.js's
            // client-side short-circuit looks for to set its tfaPending flag.
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                "{\"message\":\"Two-factor authentication required. Visit /TwoFactorAuth/Login to complete sign in.\",\"twoFactorRequired\":true}"
            ).ConfigureAwait(false);
            return;
        }

        // When a 2FA-verified user approves a Quick Connect code on this device,
        // the INCOMING (TV) session has a different deviceId. Use a single-consume
        // user-scoped flag so the next SessionStarted for this user gets through.
        if (userId != Guid.Empty && path.Contains("/QuickConnect/Authorize", StringComparison.OrdinalIgnoreCase))
        {
            _challengeStore.MarkQuickConnectPending(userId, authenticatedToken is not null && _challengeStore.IsTokenVerified(authenticatedToken));
            _logger.LogInformation("[2FA] Quick Connect authorization requested by {UserId}", userId);
        }

        await _next(context).ConfigureAwait(false);
    }

    // True when the request carries anything Jellyfin may treat as a credential.
    // Presence, not a successful parse: GetAccessToken can miss a token Jellyfin
    // still reads, so this decides when authentication must be consulted.
    internal static bool HasAuthIndicator(HttpContext ctx)
    {
        var h = ctx.Request.Headers;
        if (h["X-Emby-Token"].Count > 0
            || h["X-MediaBrowser-Token"].Count > 0
            || h["Authorization"].Count > 0
            || h["X-Emby-Authorization"].Count > 0)
        {
            return true;
        }

        var q = ctx.Request.Query;
        return q.ContainsKey("api_key") || q.ContainsKey("ApiKey");
    }

    private bool HasBlockedCredential(HttpRequest request)
    {
        var headers = request.Headers;
        bool IsBlocked(string? value) => !string.IsNullOrWhiteSpace(value) && _challengeStore.IsTokenBlocked(value);

        if (headers["X-Emby-Token"].Any(IsBlocked) || headers["X-MediaBrowser-Token"].Any(IsBlocked)
            || request.Query["api_key"].Any(IsBlocked) || request.Query["ApiKey"].Any(IsBlocked))
        {
            return true;
        }

        return headers["Authorization"].Any(ContainsBlockedToken)
            || headers["X-Emby-Authorization"].Any(ContainsBlockedToken);

        bool ContainsBlockedToken(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            if (value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return IsBlocked(value["Bearer ".Length..].Trim());

            foreach (var field in value.Split(','))
            {
                var equals = field.IndexOf('=');
                if (equals < 0) continue;
                var name = field[..equals].Trim();
                var space = name.LastIndexOf(' ');
                if (name[(space + 1)..].Equals("Token", StringComparison.OrdinalIgnoreCase)
                    && IsBlocked(field[(equals + 1)..].Trim().Trim('"')))
                {
                    return true;
                }
            }
            return false;
        }
    }

    internal static string NormalizePluginPath(string path)
    {
        var normalized = path.Length > 1 ? path.TrimEnd('/') : path;
        // Jellyfin's configured BaseUrl remains in Request.Path on 10.11.x.
        // Strip only the prefix before our unambiguous controller route so
        // completion endpoints remain reachable while a token is blocked.
        var pluginRoute = normalized.IndexOf("/TwoFactorAuth", StringComparison.OrdinalIgnoreCase);
        return pluginRoute > 0 ? normalized[pluginRoute..] : normalized;
    }

    internal static string? GetAccessToken(HttpContext ctx)
    {
        var token = ctx.Request.Headers["X-Emby-Token"].FirstOrDefault();
        if (!string.IsNullOrEmpty(token)) return token;

        // Jellyfin accepts this legacy header too; without it here a token
        // sent this way would skip every check below.
        token = ctx.Request.Headers["X-MediaBrowser-Token"].FirstOrDefault();
        if (!string.IsNullOrEmpty(token)) return token;

        var apiKeyQ = ctx.Request.Query["api_key"].FirstOrDefault()
            ?? ctx.Request.Query["ApiKey"].FirstOrDefault();
        if (!string.IsNullOrEmpty(apiKeyQ)) return apiKeyQ;

        // X-Emby-Authorization is a metadata header carrying Client=, Device=,
        // DeviceId=, Version= even on UNAUTHENTICATED login attempts. Only use
        // it if it actually contains a token=... segment.
        var embyAuth = ctx.Request.Headers["X-Emby-Authorization"].FirstOrDefault()
            ?? ctx.Request.Headers["Authorization"].FirstOrDefault();
        var headerToken = TwoFactorEnforcementMiddleware.ParseEmbyAuth(embyAuth, "Token");
        if (!string.IsNullOrEmpty(headerToken))
        {
            return headerToken;
        }

        if (!string.IsNullOrWhiteSpace(embyAuth)
            && embyAuth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return embyAuth.Substring("Bearer ".Length).Trim();
        }

        return null;
    }
}
