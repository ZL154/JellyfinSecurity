using System;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using MediaBrowser.Controller.Library;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Formatters;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// [v2.5.10] (issue #55) Surfaces account lockout at the LOGIN step so the user
/// sees a clear "temporarily locked" message instead of Jellyfin's generic
/// "Invalid username or password".
///
/// The provider (TwoFactorAuthProvider) enforces the lockout by throwing an
/// AuthenticationException, but Jellyfin's ExceptionMiddleware strips the
/// message in production and returns a generic 401 ("Error processing
/// request."), so the web client can't distinguish a lockout from a wrong
/// password. This middleware checks lockout for the submitted username on
/// POST /Users/AuthenticateByName and, when locked, short-circuits with a
/// recognizable 401 JSON body ({"accountLocked":true,...}). inject.js detects
/// that marker (the same way it detects twoFactorRequired) and shows a toast.
///
/// Fails OPEN: any error in the pre-check lets the request flow to the normal
/// pipeline, so a bug here can never block legitimate logins. IsLockedOutAsync
/// honours the admin exemption, so an exempt administrator is never blocked.
///
/// The name and password every check here judges are read from the body the
/// way Jellyfin binds it (<see cref="ReadCredentials"/>). A body read any other
/// way let a sign-in reach Jellyfin with a password these gates never saw, or
/// with a name the lockout never counted; one too long to read is refused for
/// the same reason.
/// </summary>
public class LockoutMessageMiddleware
{
    // "blank", not "empty": OWASP CRS rule 953101 reads "empty password" in a
    // response body as a leaked PHP error (#320).
    internal const string BlankSignInRefusalJson =
        "{\"message\":\"Signing in with a blank password is not allowed. Please enter your password.\",\"emptyPasswordBlocked\":true}";

    private readonly RequestDelegate _next;
    private readonly UserTwoFactorStore _store;
    private readonly IUserManager _userManager;
    private readonly OidcLoginTokenStore _bridgeTokens;
    private readonly AppPasswordService _appPasswords;
    private readonly RateLimiter _rateLimiter;
    private readonly ILogger<LockoutMessageMiddleware> _logger;

    public LockoutMessageMiddleware(
        RequestDelegate next,
        UserTwoFactorStore store,
        IUserManager userManager,
        OidcLoginTokenStore bridgeTokens,
        AppPasswordService appPasswords,
        RateLimiter rateLimiter,
        ILogger<LockoutMessageMiddleware> logger)
    {
        _next = next;
        _store = store;
        _userManager = userManager;
        _bridgeTokens = bridgeTokens;
        _appPasswords = appPasswords;
        _rateLimiter = rateLimiter;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var config = Plugin.Instance?.Configuration;

        // Only instrument Jellyfin's password sign-in endpoints. Everything
        // else flows straight through untouched.
        if (!TryMatchPasswordAuthEndpoint(context, out var routeUserId) || config?.Enabled != true)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // Read the submitted credentials once (best-effort; nulls = unreadable
        // body → behave as a pass-through). The two endpoints carry them
        // differently: AuthenticateByName posts a JSON body, while the obsolete
        // by-id form takes ?pw= and names the account by route GUID instead of
        // by username.
        string? username;
        string? password;
        Jellyfin.Database.Implementations.Entities.User? user;
        if (routeUserId != Guid.Empty)
        {
            // StringValues.ToString() joins duplicates with ',', which can only
            // ever differ from what Jellyfin's model binder resolves in the
            // direction of NOT matching a real password or a real bridge token
            // -- i.e. it fails closed, never open.
            var queryPw = context.Request.Query["pw"].ToString();
            password = string.IsNullOrEmpty(queryPw) ? null : queryPw;
            user = ResolveUserByIdSafe(routeUserId);
            username = user?.Username;
        }
        else
        {
            // A body longer than any sign-in sends can't be judged here, and
            // passed on unread it went past every gate below and the lockout.
            if (await IsBodyTooLargeAsync(context.Request).ConfigureAwait(false))
            {
                _logger.LogWarning("[2FA] Sign-in refused: request body longer than {Max} bytes.", MaxCredentialsBodyBytes);
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync("{\"message\":\"The sign-in request is too large.\"}").ConfigureAwait(false);
                return;
            }

            (username, password) = await PeekCredentialsAsync(context.Request).ConfigureAwait(false);
            user = ResolveUserSafe(username);
        }

        // 0. EMPTY-PASSWORD GATE [v2.5.10] (issue #68, CWabbity). The provider
        //    enforces BlockEmptyPasswordLogin too, but ONLY for plugin-routed
        //    users (OIDC/passkey). Normal default-provider users never reach it,
        //    so a null-hash account could still be signed into with a blank
        //    password via this endpoint. Enforce it here for EVERY sign-in. OIDC
        //    bridge tokens are non-empty, so this never blocks SSO.
        if (config.BlockEmptyPasswordLogin && string.IsNullOrWhiteSpace(password))
        {
            _logger.LogWarning("[2FA] Login refused: empty password blocked (BlockEmptyPasswordLogin) for '{User}'.", username ?? "(unknown)");
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(BlankSignInRefusalJson).ConfigureAwait(false);
            return;
        }

        // 0b. DISABLE-PASSWORD-LOGIN GATE [v2.5.11] (issue #69, ZEROX7). When the
        //     admin has turned off password sign-in, refuse it here so only
        //     OIDC/SSO + Quick Connect remain. Three things are NEVER blocked:
        //     (a) OIDC bridge tokens — SSO completes via this same endpoint with
        //         a one-time token as the "password", so a token this server
        //         actually minted is let through. (Quick Connect uses a
        //         different endpoint entirely and is never matched here.)
        //         [v2.5.22] This asks the store (IsKnownBridgeToken) rather than
        //         testing the "oidcbr_" prefix. The prefix test meant any user
        //         could opt out of this server-wide policy simply by choosing a
        //         password that starts with that string.
        //     (b) the configured escape hatches (admin / LAN / exempt CIDRs).
        //     (c) [#248] an app password, when the admin allowed it.
        //     The plugin's own /TwoFactorAuth/Login page is unaffected either way.
        if (config.DisablePasswordLogin
            && !_bridgeTokens.IsKnownBridgeToken(password)
            && !IsPasswordLoginExempt(context, config, user)
            && !await AppPasswordPassesGateAsync(context, config, user, username, password).ConfigureAwait(false))
        {
            _logger.LogWarning("[2FA] Password sign-in refused (DisablePasswordLogin) for '{User}'.", username ?? "(unknown)");
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                "{\"message\":\"Password sign-in is disabled on this server. Please sign in with your identity provider.\",\"passwordLoginDisabled\":true}")
                .ConfigureAwait(false);
            return;
        }

        // 1. PRE-CHECK: a locked account is refused BEFORE the password is even
        //    checked, with a recognizable body so inject.js can show a
        //    "temporarily locked" message (Jellyfin strips the provider's
        //    AuthenticationException message in production). IsLockedOutAsync
        //    honours the admin exemption, so an exempt admin is never blocked.
        if (user is not null && await IsLockedSafeAsync(user.Id).ConfigureAwait(false))
        {
            _logger.LogWarning("[2FA] Login refused for locked account '{User}'.", user.Username);
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                "{\"message\":\"Your account is temporarily locked due to too many failed sign-in attempts. Please try again later.\",\"accountLocked\":true}")
                .ConfigureAwait(false);
            return;
        }

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch (MediaBrowser.Controller.Authentication.AuthenticationException)
        {
            // Bad credentials surface as a thrown AuthenticationException here
            // when this middleware sits INSIDE Jellyfin's exception handler
            // (the common ordering). Record the failed attempt, then let it
            // propagate so the normal 401 is produced. We do NOT also run the
            // status-based branch below in this case (we re-throw), so there's
            // no double count.
            if (user is not null)
            {
                try
                {
                    await _store.RecordFailedAttemptAsync(user.Id).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[2FA] lockout record (exception path) failed (non-fatal)");
                }
            }

            throw;
        }

        // 2. POST: record the outcome so the per-account lockout actually tracks
        //    PASSWORD attempts. The plugin's IAuthenticationProvider is NOT
        //    invoked for users on Jellyfin's default password provider (only
        //    OIDC/passkey users are routed to it), so this middleware is the
        //    single universal hook for "wrong password -> lockout". This branch
        //    covers pipeline orderings where the auth failure arrives as a 401
        //    status rather than a thrown exception. Admin accounts are exempt
        //    inside RecordFailedAttemptAsync (the counter still increments for
        //    visibility, but LockoutEnd is never set).
        if (user is null)
        {
            return;
        }

        try
        {
            var status = context.Response.StatusCode;
            if (status is >= 200 and < 300)
            {
                await _store.ResetFailedAttemptsAsync(user.Id).ConfigureAwait(false);
            }
            else if (IsFailedSignIn(context))
            {
                await _store.RecordFailedAttemptAsync(user.Id).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[2FA] lockout record/reset after login failed (non-fatal)");
        }
    }

    /// <summary>A 401 is a failed sign-in, except the 2FA challenge, which
    /// TwoFactorEnforcementMiddleware only answers with after Jellyfin accepted
    /// the password. The count stays as it is then, neither raised nor reset:
    /// completing the challenge resets it, a wrong code raises it, and signing
    /// in again with the password can't wipe it.</summary>
    internal static bool IsFailedSignIn(HttpContext context)
        => context.Response.StatusCode == StatusCodes.Status401Unauthorized
           && !TwoFactorEnforcementMiddleware.IssuedChallenge(context);

    /// <summary>[v2.5.11] (#69) true when password login should still be allowed
    /// for this request despite DisablePasswordLogin — via the admin, LAN, or
    /// explicit-CIDR escape hatches. Fails OPEN (returns true) on any error so a
    /// bug here can never lock everyone out of password sign-in.</summary>
    internal static bool IsPasswordLoginExempt(HttpContext context, PluginConfiguration config, Jellyfin.Database.Implementations.Entities.User? user)
    {
        try
        {
            // Admin escape hatch (toggleable).
            if (config.AllowAdminPasswordLogin && user is not null
                && user.HasPermission(PermissionKind.IsAdministrator))
            {
                return true;
            }

            var clientIp = BypassEvaluator.ResolveClientIp(context);
            if (string.IsNullOrEmpty(clientIp))
            {
                return false;
            }

            // LAN escape hatch (toggleable) — "disable for remote users only".
            if (config.AllowPasswordLoginOnLan && config.LanBypassCidrs is { Length: > 0 })
            {
                foreach (var cidr in config.LanBypassCidrs)
                {
                    if (BypassEvaluator.IsIpInCidr(clientIp, cidr))
                    {
                        return true;
                    }
                }
            }

            // Explicit exempt CIDRs.
            if (config.PasswordLoginExemptCidrs is { Length: > 0 })
            {
                foreach (var cidr in config.PasswordLoginExemptCidrs)
                {
                    if (BypassEvaluator.IsIpInCidr(clientIp, cidr))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        catch
        {
            // Fail OPEN: a bug in the exemption check must never lock everyone
            // out of password sign-in. (Static so the standalone portal shares
            // this exact decision — GHSA-xg22.)
            return true;
        }
    }

    /// <summary>[#248] With AllowAppPasswordsWhenPasswordLoginDisabled on, one of
    /// the account's app passwords still gets past the gate; the account
    /// password does not. The provider checks it again and does the sign-in, so
    /// this only decides whether the gate steps aside. The PBKDF2 work is
    /// rate-limited per address first, like the provider's own app password
    /// check. Fails CLOSED, unlike the escape hatches above: on any error the
    /// gate refuses, as it did before this setting existed.</summary>
    private async Task<bool> AppPasswordPassesGateAsync(HttpContext context, PluginConfiguration config, Jellyfin.Database.Implementations.Entities.User? user, string? username, string? password)
    {
        if (!config.AllowAppPasswordsWhenPasswordLoginDisabled || user is null || string.IsNullOrEmpty(password))
        {
            return false;
        }

        try
        {
            var ip = BypassEvaluator.ResolveClientIp(context) ?? "unknown";
            if (!_rateLimiter.CheckAndRecord("ap_gate:" + ip, 10, TimeSpan.FromMinutes(1)).allowed)
            {
                return false;
            }

            var data = await _store.GetUserDataAsync(user.Id).ConfigureAwait(false);
            if (!AppPasswordMayPass(config, data, password, _appPasswords))
            {
                return false;
            }

            _logger.LogInformation("[2FA] App password let through for '{User}' while password sign-in is disabled (AllowAppPasswordsWhenPasswordLoginDisabled).", username ?? "(unknown)");
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[2FA] App password check at the password sign-in gate failed; refusing");
            return false;
        }
    }

    /// <summary>[#248] The decision inside <see cref="AppPasswordPassesGateAsync"/>,
    /// without the rate limit and the store lookup.</summary>
    internal static bool AppPasswordMayPass(PluginConfiguration config, UserTwoFactorData data, string? password, AppPasswordService appPasswords)
        => config.AllowAppPasswordsWhenPasswordLoginDisabled
           && !string.IsNullOrEmpty(password)
           && appPasswords.FindMatch(password, data.AppPasswords) is not null;

    /// <summary>Jellyfin's obsolete by-id password endpoint:
    /// POST /Users/{userId}/Authenticate?pw=... . Tolerates a configured Jellyfin
    /// BaseUrl prefix, which 10.11.x leaves in Request.Path.
    ///
    /// SECURITY [GHSA-hrg3]: capture the WHOLE id segment and let
    /// <see cref="Guid.TryParse"/> decide, instead of pre-filtering to the N/D
    /// GUID characters. ASP.NET's :guid model binder also accepts the brace
    /// ("B", <c>{...}</c>), parenthesis ("P", <c>(...)</c>) and hex ("X") forms,
    /// so the endpoint routes for every one of them. A narrower character class
    /// let the braced form (and the others) slip past this gate while Jellyfin
    /// still bound and authenticated it — password sign-in stayed reachable with
    /// DisablePasswordLogin on. Any non-GUID segment fails TryParse and passes
    /// through; Jellyfin would not bind it either.</summary>
    private static readonly Regex ObsoleteByIdAuthPath = new(
        @"/Users/([^/]+)/Authenticate$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(250));

    /// <summary>[v2.5.22] True when this request is one of Jellyfin's TWO
    /// password sign-in endpoints. <paramref name="routeUserId"/> comes back as
    /// the route GUID on the obsolete by-id form and Guid.Empty on
    /// AuthenticateByName, which is how the caller knows where to read the
    /// submitted password from.
    ///
    /// SECURITY: matching only AuthenticateByName left a real hole, not a
    /// theoretical one. Jellyfin's UserController still routes
    /// POST /Users/{userId}/Authenticate?pw=..., it carries no [Authorize]
    /// exactly like AuthenticateByName, and it reaches the same authentication
    /// code as an in-process METHOD call — so no path-matching middleware ever
    /// sees a second request. Everything enforced here (DisablePasswordLogin,
    /// BlockEmptyPasswordLogin, and per-account lockout INCLUDING the failure
    /// counter, which for default-provider users has no other hook) was skipped
    /// on it, leaving an unthrottled and unaudited password-guessing path. It is
    /// [ApiExplorerSettings(IgnoreApi = true)] so it never shows up in the
    /// OpenAPI document, and GET /Users/Public hands out the GUIDs it needs
    /// anonymously.
    ///
    /// Quick Connect is deliberately NOT matched: it is not password sign-in and
    /// has to keep working while DisablePasswordLogin is on.</summary>
    internal static bool TryMatchPasswordAuthEndpoint(HttpContext context, out Guid routeUserId)
    {
        routeUserId = Guid.Empty;
        return HttpMethods.IsPost(context.Request.Method)
            && TryMatchPasswordAuthPath(context.Request.Path.Value, out routeUserId);
    }

    /// <summary>Path-only half, split out so the routing contract can be tested
    /// without standing up an HttpContext.</summary>
    internal static bool TryMatchPasswordAuthPath(string? rawPath, out Guid routeUserId)
    {
        routeUserId = Guid.Empty;
        var path = (rawPath ?? string.Empty).TrimEnd('/');
        if (path.EndsWith("/Users/AuthenticateByName", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var match = ObsoleteByIdAuthPath.Match(path);
        return match.Success && Guid.TryParse(match.Groups[1].Value, out routeUserId);
    }

    private async Task<bool> IsLockedSafeAsync(Guid userId)
    {
        try
        {
            return await _store.IsLockedOutAsync(userId).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Fail OPEN — never block a login because the lockout check threw.
            _logger.LogDebug(ex, "[2FA] lockout pre-check threw; passing the request through");
            return false;
        }
    }

    private Jellyfin.Database.Implementations.Entities.User? ResolveUserByIdSafe(Guid userId)
    {
        try
        {
            return _userManager.GetUserById(userId);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[2FA] could not resolve attempted login user by id; passing through");
            return null;
        }
    }

    private Jellyfin.Database.Implementations.Entities.User? ResolveUserSafe(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return null;
        }

        try
        {
            return _userManager.GetUserByName(username);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[2FA] could not resolve attempted login user; passing through");
            return null;
        }
    }

    /// <summary>Longest AuthenticateByName body read here. A sign-in sends a
    /// few dozen bytes; anything longer is refused (<see cref="IsBodyTooLargeAsync"/>).</summary>
    internal const int MaxCredentialsBodyBytes = 8192;

    /// <summary>Read the JSON body's Username + Pw the way Jellyfin binds them,
    /// without consuming the body for the downstream pipeline (EnableBuffering
    /// + rewind): UTF-8, or UTF-16 when the request says so, the two encodings
    /// MVC reads, with a leading byte order mark skipped, then
    /// <see cref="ReadCredentials"/>. Returns (null, null) on any error, on a
    /// body Jellyfin doesn't bind either, and on one longer than
    /// <see cref="MaxCredentialsBodyBytes"/>, which the caller refuses
    /// beforehand. [#312] CodeAfterPasswordMiddleware reads the body with this
    /// too, so it splits the same password these gates judged.</summary>
    internal static async Task<(string? Username, string? Password)> PeekCredentialsAsync(HttpRequest request)
    {
        try
        {
            var encoding = request.ContentType is { } contentType ? MediaType.GetEncoding(contentType) : null;
            var utf16 = encoding is not null && IsEncoding(encoding, Encoding.Unicode);
            if (encoding is not null && !utf16 && !IsEncoding(encoding, Encoding.UTF8))
            {
                // MVC answers 415 for any other charset: no one signs in.
                return (null, null);
            }

            var body = await ReadBodyAsync(request).ConfigureAwait(false);
            if (body is null)
            {
                return (null, null);
            }

            if (utf16)
            {
                // MVC transcodes UTF-16 to UTF-8 before deserializing.
                body = Encoding.UTF8.GetBytes(Encoding.Unicode.GetString(body));
            }

            ReadOnlyMemory<byte> json = body;
            if (json.Span.StartsWith(Encoding.UTF8.Preamble))
            {
                json = json[Encoding.UTF8.Preamble.Length..];
            }

            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                ? ReadCredentials(doc.RootElement)
                : (null, null);
        }
        catch
        {
            return (null, null);
        }
    }

    /// <summary>The Username and Pw Jellyfin binds from the body; its DTO has
    /// only those two (Jellyfin.Api AuthenticateUserByName). As in Jellyfin's
    /// MVC JSON options, names are compared without regard to case and the
    /// last copy of each wins; as Jellyfin's JsonStringConverter does, a number
    /// or true/false is read as its raw text. Null, an object or an array read
    /// as absent: Jellyfin binds null as no value and answers 400 for the
    /// other two. Aliases such as "Password" or "Name" are not read, since
    /// Jellyfin ignores them.</summary>
    internal static (string? Username, string? Password) ReadCredentials(JsonElement root)
    {
        string? username = null;
        string? password = null;
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, "Username", StringComparison.OrdinalIgnoreCase))
            {
                username = ScalarText(property.Value);
            }
            else if (string.Equals(property.Name, "Pw", StringComparison.OrdinalIgnoreCase))
            {
                password = ScalarText(property.Value);
            }
        }

        return (username, password);
    }

    /// <summary>True when the body is longer than any sign-in sends, with or
    /// without a Content-Length. Such a body went on unread, and with it past
    /// these gates and the account's lockout, so the caller refuses it. Leaves
    /// the body rewound.</summary>
    internal static async Task<bool> IsBodyTooLargeAsync(HttpRequest request)
    {
        try
        {
            return request.ContentLength is > MaxCredentialsBodyBytes
                || await ReadBodyAsync(request).ConfigureAwait(false) is null;
        }
        catch
        {
            // The client went away mid-body: Jellyfin can't read it either.
            return false;
        }
    }

    /// <summary>The body, rewound for the downstream pipeline, or null when it
    /// is longer than <see cref="MaxCredentialsBodyBytes"/>.</summary>
    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request)
    {
        if (request.ContentLength is > MaxCredentialsBodyBytes)
        {
            return null;
        }

        request.EnableBuffering();
        var buffer = new byte[MaxCredentialsBodyBytes + 1];
        var total = 0;
        int read;
        while (total < buffer.Length
            && (read = await request.Body.ReadAsync(buffer.AsMemory(total)).ConfigureAwait(false)) > 0)
        {
            total += read;
        }

        request.Body.Position = 0;
        return total > MaxCredentialsBodyBytes ? null : buffer[..total];
    }

    private static bool IsEncoding(Encoding encoding, Encoding expected)
        => string.Equals(encoding.WebName, expected.WebName, StringComparison.OrdinalIgnoreCase);

    private static string? ScalarText(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString(),
        JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.GetRawText(),
        _ => null,
    };
}
