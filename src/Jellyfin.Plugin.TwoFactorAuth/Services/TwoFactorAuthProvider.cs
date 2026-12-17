using System;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using MediaBrowser.Common;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Library;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// Jellyfin authentication provider that enforces two-factor authentication.
/// It delegates primary password validation to the default Jellyfin auth provider,
/// then gates access behind TOTP / email-OTP when 2FA is enabled for the user.
/// </summary>
public class TwoFactorAuthProvider : IAuthenticationProvider
{
    private static readonly object AcceptedBridgeUser = new();

    // Scoped to the asynchronous user-manager call below. It cannot be set
    // by a request header or by a concurrent login for the same user.
    private static readonly AsyncLocal<Guid?> ContactCheck = new();

    internal static async Task<bool> CheckContactPasswordAsync(IUserManager users, Guid userId, string password, string? address)
    {
        var user = users.GetUserById(userId);
        if (user is null || string.IsNullOrEmpty(user.Password) || password.Length is 0 or > 1024) return false;
        var previous = ContactCheck.Value;
        try
        {
            ContactCheck.Value = userId;
            var authenticated = await users.AuthenticateUser(user.Username, password, address ?? string.Empty, isUserSession: false)
                .ConfigureAwait(false);
            return authenticated?.Id == userId;
        }
        catch (Exception)
        {
            // Provider failures must neither reveal credentials nor grant access.
            return false;
        }
        finally
        {
            ContactCheck.Value = previous;
        }
    }

    private Task<ProviderAuthenticationResult> AuthenticateContactAsync(Guid id, string username, string password)
    {
        // The plugin also accepts bridge tokens, paired devices and app
        // passwords for login. Only the account password can prove a change.
        var user = UserManager.GetUserById(id);
        var providers = _appHost.GetExports<IAuthenticationProvider>(false).ToList();
        var index = CodeAfterPasswordMiddleware.PasswordProviderIndex(user?.AuthenticationProviderId,
            providers.Select(p => (p.GetType().FullName, p.IsEnabled)).ToList());
        if (user is null || string.IsNullOrEmpty(user.Password) || !string.Equals(user.Username, username, StringComparison.Ordinal)
            || index < 0 || providers[index] is not IRequiresResolvedUser provider)
            throw new AuthenticationException("Current password unavailable.");

        return provider.Authenticate(username, password, user);
    }

    internal static bool AcceptedBridgeFor(HttpContext context, Guid userId)
        => context.Items.TryGetValue(AcceptedBridgeUser, out var value) && value is Guid id && id == userId;

    private readonly IApplicationHost _appHost;
    private readonly UserTwoFactorStore _store;
    private readonly ChallengeStore _challengeStore;
    private readonly BypassEvaluator _bypassEvaluator;
    private readonly NotificationService _notificationService;
    private readonly AppPasswordService _appPasswordService;
    private readonly PendingPairingService _pendingPairings;
    private readonly RateLimiter _rateLimiter;
    private readonly OidcLoginTokenStore _oidcBridge;
    private readonly IpBanService _ipBans;
    private readonly IpAllowlistService _allowlist;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ILogger<TwoFactorAuthProvider> _logger;

    // IUserManager is NOT constructor-injected: UserManager itself takes
    // IEnumerable<IAuthenticationProvider>, so injecting it here creates a
    // circular dependency (verified by reading the DI crash log on v1.3.2).
    // We resolve it lazily from IApplicationHost when we actually need it,
    // matching the pattern used by the Jellyfin LDAP-Auth plugin.
    private IUserManager UserManager => _appHost.Resolve<IUserManager>();

    public TwoFactorAuthProvider(
        IApplicationHost appHost,
        UserTwoFactorStore store,
        ChallengeStore challengeStore,
        BypassEvaluator bypassEvaluator,
        NotificationService notificationService,
        AppPasswordService appPasswordService,
        PendingPairingService pendingPairings,
        RateLimiter rateLimiter,
        OidcLoginTokenStore oidcBridge,
        IpBanService ipBans,
        IpAllowlistService allowlist,
        IHttpContextAccessor httpContextAccessor,
        ILogger<TwoFactorAuthProvider> logger)
    {
        _appHost = appHost;
        _store = store;
        _challengeStore = challengeStore;
        _bypassEvaluator = bypassEvaluator;
        _notificationService = notificationService;
        _appPasswordService = appPasswordService;
        _pendingPairings = pendingPairings;
        _rateLimiter = rateLimiter;
        _oidcBridge = oidcBridge;
        _ipBans = ipBans;
        _allowlist = allowlist;
        _httpContextAccessor = httpContextAccessor;
        _logger = logger;
    }

    /// <inheritdoc />
    public string Name => "Two-Factor Authentication";

    /// <inheritdoc />
    public bool IsEnabled => true;

    /// <inheritdoc />
    public async Task<ProviderAuthenticationResult> Authenticate(string username, string password)
    {
        if (ContactCheck.Value is Guid id)
            return await AuthenticateContactAsync(id, username, password).ConfigureAwait(false);

        var context = _httpContextAccessor.HttpContext;
        context?.Items.Remove(AcceptedBridgeUser);
        var config = Plugin.Instance?.Configuration;
        var authIp = GetRemoteIp();
        if (!string.IsNullOrEmpty(authIp) && _ipBans.CheckBanned(authIp) is { } ban)
        {
            _logger.LogWarning("[2FA] Authentication refused for {User}: IP {Ip} is banned until {ExpiresAt}",
                username, authIp, ban.ExpiresAt);
            throw new AuthenticationException("This IP address is temporarily blocked.");
        }

        // ------------------------------------------------------------------
        // SECURITY [v2.5.5] — Empty-password rejection (CVE pending).
        //
        // Jellyfin's DefaultAuthenticationProvider treats users with a null /
        // empty stored password hash as "any submitted password matches",
        // including the empty string. That behaviour exists for the in-product
        // "first sign-in sets your password" flow AND for the kiosk-style
        // "tap a user tile to sign in" landing page used on family / shared
        // Jellyfin installs. It also interacts badly with OIDC auto-
        // provisioning: a passive attacker who learns a UPN can POST that
        // UPN with an empty Pw to /Users/AuthenticateByName and is logged
        // in as that user.
        //
        // GATED ON Configuration.BlockEmptyPasswordLogin so admins running
        // legitimate kiosk-mode installs (where empty-password tile-click
        // login is the intended UX for family members / guests) are not
        // surprise-broken on upgrade. Default is FALSE for v2.5.4 → v2.5.5
        // upgrade compatibility; the startup EmptyPasswordAuditService
        // log on every restart makes the impact visible so admins can
        // flip the flag to TRUE once they've decided how to handle their
        // passwordless users. New OIDC users are ALWAYS hardened at
        // creation time (see OidcService.HardenNewUserPasswordAsync) —
        // this gate is the layer that protects pre-existing accounts.
        //
        // Bridge tokens are non-empty (LooksLikeBridgeToken requires a prefix
        // + length) so this never blocks the OIDC bridge fast-path below.
        // ------------------------------------------------------------------
        if (ShouldBlockEmptyPassword(config?.BlockEmptyPasswordLogin == true, password))
        {
            _logger.LogWarning("[2FA] AUTH REJECTED: empty password for user '{User}' from {Ip}",
                username, authIp ?? "(unknown)");
            _ipBans.RecordFailure(authIp ?? string.Empty);

            // Forensic audit entry — record the attempted UPN so admins can
            // see empty-password probing in the audit log. Best-effort lookup
            // of the user record so we get a UserId when possible.
            try
            {
                var probedUser = UserManager.GetUserByName(username);
                // SECURITY [v2.5.5] (N-A4): cap username at 256 chars before
                // persisting. /Users/AuthenticateByName's model-binder cap
                // is upstream; without our own cap, a 10MB username inflates
                // the audit JSON on every probe.
                var loggedUsername = probedUser?.Username ?? username ?? string.Empty;
                if (loggedUsername.Length > 256) loggedUsername = loggedUsername[..256];
                await _store.AddAuditEntryAsync(new AuditEntry
                {
                    Timestamp = DateTime.UtcNow,
                    UserId = probedUser?.Id ?? Guid.Empty,
                    Username = loggedUsername,
                    RemoteIp = authIp ?? string.Empty,
                    DeviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId") ?? string.Empty,
                    DeviceName = GetDeviceHeader("X-Emby-Device-Name", "Device") ?? string.Empty,
                    Result = AuditResult.Failed,
                    Method = "empty_password",
                }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[2FA] Empty-password audit entry write failed (non-fatal)");
            }

            // Generic message — never reveal whether the username exists.
            throw new AuthenticationException("Invalid username or password.");
        }

        // ------------------------------------------------------------------
        // -1. OIDC BRIDGE TOKEN FAST PATH — when the password starts with the
        //     bridge prefix, this is a Jellyfin login form auto-submitted on
        //     behalf of an OIDC callback. The token was minted server-side
        //     after a fully verified id_token; nothing else needs checking.
        //     Single-use + 60s TTL means stolen tokens are useless within
        //     seconds. We skip the default provider and 2FA entirely (the
        //     IdP already authenticated; per provider config, 2FA is bypassed).
        // ------------------------------------------------------------------
        if (!string.IsNullOrEmpty(password) && OidcLoginTokenStore.LooksLikeBridgeToken(password))
        {
            _logger.LogInformation("[2FA] OIDC bridge-token auth attempt for user {User}", username);
            var consumed = _oidcBridge.Consume(password, username);
            if (consumed is null)
            {
                _logger.LogWarning("[2FA] OIDC bridge token rejected for user {User}", username);
                _ipBans.RecordFailure(authIp ?? string.Empty);
                throw new AuthenticationException("Invalid or expired sign-in token.");
            }
            if (consumed.Value.ProviderId == "passkey" && config?.PasskeysEnabled == false)
            {
                throw new AuthenticationException(PasskeyPolicy.DisabledMessage);
            }
            var bridgeUser = UserManager.GetUserById(consumed.Value.UserId);
            if (bridgeUser is null)
            {
                _ipBans.RecordFailure(authIp ?? string.Empty);
                throw new AuthenticationException("Linked Jellyfin account no longer exists.");
            }

            if (!await _allowlist.IsAllowedAsync(bridgeUser.Id, authIp).ConfigureAwait(false))
            {
                _ipBans.RecordFailure(authIp ?? string.Empty);
                throw new AuthenticationException("Sign-in is not allowed from this network.");
            }

            // Pre-verify so SessionStarted → AuthenticationEventHandler doesn't
            // issue a 2FA challenge on top of the already-authenticated OIDC
            // session. Same shape as the LAN-bypass path below.
            var oidcDeviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId");
            if (consumed.Value.BypassPluginTwoFa)
            {
                _challengeStore.MarkDevicePreVerified(bridgeUser.Id, oidcDeviceId);
            }

            await _store.AddAuditEntryAsync(new AuditEntry
            {
                Timestamp = DateTime.UtcNow,
                UserId = bridgeUser.Id,
                Username = bridgeUser.Username ?? username,
                RemoteIp = GetRemoteIp() ?? string.Empty,
                DeviceId = oidcDeviceId ?? string.Empty,
                DeviceName = GetDeviceHeader("X-Emby-Device-Name", "Device") ?? string.Empty,
                Result = consumed.Value.BypassPluginTwoFa ? AuditResult.Bypassed : AuditResult.Success,
                Method = BridgeAuditMethod(consumed.Value.ProviderId, consumed.Value.BypassPluginTwoFa),
            }).ConfigureAwait(false);

            // [#216] The device-flow half of this fast path: the token was
            // picked up by a client polling while someone approved the consent
            // on another screen, so the device on this end is one the user
            // deliberately let in. Remember it when the admin asked for that.
            // A browser callback lands in the same fast path and is
            // deliberately left out: an ordinary desktop sign-in already has
            // the signed trusted-device cookie, and pairing it would put a
            // browser on the bare-DeviceId list instead.
            if (consumed.Value.ViaDeviceFlow)
            {
                await SecondScreenPairing.RecordAsync(
                    _store,
                    Plugin.Instance?.Configuration,
                    bridgeUser.Id,
                    bridgeUser.Username ?? username,
                    oidcDeviceId,
                    GetDeviceHeader("X-Emby-Device-Name", "Device"),
                    GetHeader("X-Emby-Client") ?? ParseClientFromEmbyAuth(GetHeader("X-Emby-Authorization")),
                    GetRemoteIp(),
                    SecondScreenPairing.SourceOidc,
                    _logger).ConfigureAwait(false);
            }

            _ipBans.RecordSuccess(authIp ?? string.Empty);
            _logger.LogInformation("[2FA] OIDC sign-in for {User} via {Provider}",
                bridgeUser.Username, consumed.Value.ProviderId);
            // Only the origin is recorded. The response still applies account policy.
            if (context is not null) context.Items[AcceptedBridgeUser] = bridgeUser.Id;
            return new ProviderAuthenticationResult { Username = bridgeUser.Username ?? username };
        }

        // ------------------------------------------------------------------
        // 0. APP PASSWORD FAST PATH — check if the submitted password is a
        //    PBKDF2-hashed app password for this user. If so, we synthesize a
        //    successful result without calling the default provider.
        //
        //    SECURITY: Rate-limited per IP (10/min) and gated by lockout to
        //    prevent brute force. Deviceless requests (no X-Emby-Device-Id)
        //    do NOT get pre-verified device scoping — they must still pass
        //    the default provider flow below.
        // ------------------------------------------------------------------
        var earlyUser = UserManager.GetUserByName(username);
        if (earlyUser is not null && !string.IsNullOrEmpty(password))
        {
            // Lockout always takes precedence — if the account is locked, we
            // don't even check app passwords. Matches the fail-closed posture
            // the default provider would produce.
            if (await _store.IsLockedOutAsync(earlyUser.Id).ConfigureAwait(false))
            {
                _logger.LogWarning("[2FA] App-password attempt refused; user {User} is locked out", username);
                throw new AuthenticationException("Account is temporarily locked due to too many failed attempts");
            }

            // Rate-limit BEFORE any PBKDF2 work so attackers can't spin the CPU.
            var apIp = GetRemoteIp() ?? "unknown";
            var apRl = _rateLimiter.CheckAndRecord("ap_provider:" + apIp, 10, TimeSpan.FromMinutes(1));
            if (!apRl.allowed)
            {
                _logger.LogWarning("[2FA] App-password attempt rate-limited for IP {Ip}", apIp);
                throw new AuthenticationException("Too many attempts. Try again later.");
            }

            if (!await _allowlist.IsAllowedAsync(earlyUser.Id, authIp).ConfigureAwait(false))
            {
                _ipBans.RecordFailure(authIp ?? string.Empty);
                throw new AuthenticationException("Sign-in is not allowed from this network.");
            }

            var earlyData = await _store.GetUserDataAsync(earlyUser.Id).ConfigureAwait(false);
            var matched = _appPasswordService.FindMatch(password, earlyData.AppPasswords);
            if (matched is not null)
            {
                // [#244] App passwords are for apps that cannot show the 2FA
                // challenge. The web interface can, so an app password typed
                // there is refused before it pre-verifies anything; the browser
                // signs in with the account password and the challenge.
                var apClient = AppPasswordClientPolicy.ResolveClientName(
                    GetHeader("Authorization"),
                    GetHeader("X-Emby-Authorization"),
                    GetHeader("X-Emby-Client"));
                if (AppPasswordClientPolicy.IsRefused(apClient))
                {
                    _logger.LogWarning("[2FA] App password '{Label}' refused for {User}: the {Client} client signs in with the account password and 2FA",
                        matched.Label, username, apClient);
                    await _store.AddAuditEntryAsync(new AuditEntry
                    {
                        Timestamp = DateTime.UtcNow,
                        UserId = earlyUser.Id,
                        Username = username,
                        RemoteIp = GetRemoteIp() ?? string.Empty,
                        DeviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId") ?? string.Empty,
                        DeviceName = GetDeviceHeader("X-Emby-Device-Name", "Device") ?? string.Empty,
                        Result = AuditResult.Failed,
                        Method = "app_password_web:" + TwoFactorEnforcementMiddleware.SanitizeLabel(matched.Label),
                    }).ConfigureAwait(false);
                    _ipBans.RecordFailure(authIp ?? string.Empty);
                    throw new AuthenticationException("Invalid credentials");
                }

                var apDeviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId") ?? string.Empty;
                var apDeviceName = GetHeader("X-Emby-Device-Name") ?? "Unknown";
                var apRemoteIp = GetRemoteIp() ?? string.Empty;
                var matchedId = matched.Id;
                var racedOut = false;

                // Re-verify inside the mutate to close the "revoked between
                // read and write" race. If the entry is gone, reject.
                await _store.MutateAsync(earlyUser.Id, ud =>
                {
                    var ap = ud.AppPasswords.FirstOrDefault(x => x.Id == matchedId);
                    if (ap is null) { racedOut = true; return; }
                    // [#270] An entry that expired in the window between the
                    // match and this write must not sign anyone in.
                    if (ap.ExpiresAt is not null && ap.ExpiresAt.Value <= DateTime.UtcNow)
                    {
                        racedOut = true;
                        return;
                    }

                    // [#270] A one-time code is spent on first use: remove it so
                    // it can never sign a second session in.
                    if (ap.OneTime)
                    {
                        ud.AppPasswords.Remove(ap);
                        return;
                    }

                    ap.LastUsedAt = DateTime.UtcNow;
                    ap.LastDeviceId = apDeviceId;
                    ap.LastDeviceName = apDeviceName;
                }).ConfigureAwait(false);

                if (racedOut)
                {
                    _logger.LogWarning("[2FA] App password '{Label}' was revoked mid-auth for {User}",
                        matched.Label, username);
                    _ipBans.RecordFailure(authIp ?? string.Empty);
                    throw new AuthenticationException("Invalid credentials");
                }

                // Pre-verify (user, device). Skip for empty deviceId — the
                // IsDevicePreVerified fallback would otherwise grant bypass
                // to every device of this user for 2 minutes.
                if (!string.IsNullOrEmpty(apDeviceId))
                {
                    _challengeStore.MarkDevicePreVerified(earlyUser.Id, apDeviceId);
                }

                // [v2.5.17] (#107, #102) Also arm the user-scoped one-shot flag so
                // the session Jellyfin creates for this app-password login is
                // recognised as 2FA-satisfied even when its assigned deviceId
                // differs from the one on the auth request (Symfonium, Seerr and
                // other native clients). Without this the new token gets blocked by
                // RequestBlockerMiddleware and every follow-up call (e.g.
                // /System/Info) returns 403 "Two-factor authentication required".
                _challengeStore.MarkAppPasswordPending(earlyUser.Id);

                await _store.AddAuditEntryAsync(new AuditEntry
                {
                    Timestamp = DateTime.UtcNow,
                    UserId = earlyUser.Id,
                    Username = username,
                    RemoteIp = apRemoteIp,
                    DeviceId = apDeviceId,
                    DeviceName = apDeviceName,
                    Result = AuditResult.Bypassed,
                    Method = "app_password:" + matched.Label,
                }).ConfigureAwait(false);

                _logger.LogInformation("[2FA] App password '{Label}' matched for {User} — skipping default provider",
                    matched.Label, username);

                _ipBans.RecordSuccess(authIp ?? string.Empty);
                return new ProviderAuthenticationResult
                {
                    Username = earlyUser.Username,
                };
            }
        }

        // ------------------------------------------------------------------
        // 1. Resolve the user first (needed for IRequiresResolvedUser delegation).
        // ------------------------------------------------------------------
        var jellyfinUser = UserManager.GetUserByName(username);

        // ------------------------------------------------------------------
        // 2. Find the default (password) provider and delegate credential
        //    validation to it, making sure we don't recurse into ourselves.
        //    Jellyfin 10.11's DefaultAuthenticationProvider only implements
        //    IRequiresResolvedUser.Authenticate(username, password, user) —
        //    the plain Authenticate(username, password) overload throws
        //    NotImplementedException. We must call the user-aware overload.
        // ------------------------------------------------------------------
        var defaultProvider = _appHost
            .GetExports<IAuthenticationProvider>(false)
            .FirstOrDefault(p => p is not TwoFactorAuthProvider && p.IsEnabled);

        if (defaultProvider is null)
        {
            _logger.LogError("No default authentication provider found — cannot validate credentials");
            throw new AuthenticationException("Authentication provider not available");
        }

        ProviderAuthenticationResult baseResult;
        try
        {
            EnsureResolvedUserAvailable(
                defaultProvider is MediaBrowser.Controller.Authentication.IRequiresResolvedUser,
                jellyfinUser is not null);

            if (defaultProvider is MediaBrowser.Controller.Authentication.IRequiresResolvedUser resolvedProvider)
            {
                // Jellyfin 10.11's two-argument overload deliberately throws
                // NotImplementedException on providers that require a resolved
                // user. An unknown username must remain an ordinary generic
                // authentication failure, not escape as HTTP 500.
                baseResult = await resolvedProvider
                    .Authenticate(username, password, jellyfinUser!)
                    .ConfigureAwait(false);
            }
            else
            {
                baseResult = await defaultProvider
                    .Authenticate(username, password)
                    .ConfigureAwait(false);
            }
        }
        catch (AuthenticationException)
        {
            _ipBans.RecordFailure(authIp ?? string.Empty);
            throw;
        }

        // ------------------------------------------------------------------
        // 3. If the plugin is disabled, return the base result immediately.
        // ------------------------------------------------------------------
        if (config is null || !config.Enabled)
        {
            _ipBans.RecordSuccess(authIp ?? string.Empty);
            return baseResult;
        }

        // ------------------------------------------------------------------
        // 4. Confirm the user was resolvable.
        // ------------------------------------------------------------------
        if (jellyfinUser is null)
        {
            // User authenticated but not found in manager — pass through.
            _logger.LogWarning("User '{Username}' authenticated but not found in IUserManager", username);
            _ipBans.RecordSuccess(authIp ?? string.Empty);
            return baseResult;
        }

        var userId = jellyfinUser.Id;

        // ------------------------------------------------------------------
        // 4. Load the user's 2FA configuration.
        // ------------------------------------------------------------------
        var userData = await _store.GetUserDataAsync(userId).ConfigureAwait(false);
        if (!await _allowlist.IsAllowedAsync(userId, authIp).ConfigureAwait(false))
        {
            _ipBans.RecordFailure(authIp ?? string.Empty);
            throw new AuthenticationException("Sign-in is not allowed from this network.");
        }

        // v2.4.1: gate on a fully-enrolled second factor (verified TOTP or
        // a passkey) and on the per-user enforcement scope, not on the bare
        // TotpEnabled flag. SetupTotp no longer pre-sets TotpEnabled, but
        // any half-enrolled rows left over from v2.4.0 (TotpEnabled=true,
        // TotpVerified=false) are rescued here too — they read as "no 2FA"
        // and pass straight through when policy doesn't require enrollment.
        // Re-fetch via GetUserById to get the same User shape the controller
        // uses (where HasPermission resolves). GetUserByName here may hand
        // back the legacy IRequiresResolvedUser shape that lacks it.
        var providerUserEntity = UserManager.GetUserById(jellyfinUser.Id);
        var providerIsAdmin = providerUserEntity is not null
            && providerUserEntity.HasPermission(PermissionKind.IsAdministrator);
        bool userNeeds2Fa = SignInChallengePolicy.RequiresChallenge(userData, config, providerIsAdmin, accountPasswordSignInUnavailable: false);

        if (!userNeeds2Fa)
        {
            _ipBans.RecordSuccess(authIp ?? string.Empty);
            return baseResult;
        }

        // ------------------------------------------------------------------
        // 5. Check lockout before doing anything else.
        // ------------------------------------------------------------------
        if (await _store.IsLockedOutAsync(userId).ConfigureAwait(false))
        {
            _logger.LogWarning("User '{Username}' is locked out", username);

            await _store.AddAuditEntryAsync(new AuditEntry
            {
                Timestamp = DateTime.UtcNow,
                UserId = userId,
                Username = username,
                RemoteIp = GetRemoteIp() ?? string.Empty,
                DeviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId") ?? string.Empty,
                DeviceName = GetDeviceHeader("X-Emby-Device-Name", "Device") ?? string.Empty,
                Result = AuditResult.Locked,
                Method = "login",
                Details = "Account locked out during 2FA gate"
            }).ConfigureAwait(false);

            throw new AuthenticationException("Account is temporarily locked due to too many failed attempts");
        }

        // [#312] The authenticator code came after the password, and
        // CodeAfterPasswordMiddleware checked both for this very request: no
        // challenge, and the SessionStarted handler approves the session.
        if (CodeAfterPasswordMiddleware.WasVerifiedFor(_httpContextAccessor.HttpContext, userId))
        {
            _ipBans.RecordSuccess(authIp ?? string.Empty);
            return baseResult;
        }

        // ------------------------------------------------------------------
        // 6. Extract request context (IP, headers, device info).
        // ------------------------------------------------------------------
        var remoteIp = authIp;
        var forwardedFor = GetHeader("X-Forwarded-For");
        var twoFactorToken = GetHeader("X-TwoFactor-Token");
        var embyToken = GetHeader("X-Emby-Token") ?? GetHeader("X-MediaBrowser-Token");
        var deviceId = GetDeviceHeader("X-Emby-Device-Id", "DeviceId");
        var deviceName = GetDeviceHeader("X-Emby-Device-Name", "Device") ?? string.Empty;

        // ------------------------------------------------------------------
        // 7. Evaluate bypass rules.
        // ------------------------------------------------------------------
        var apiKeys = await _store.GetApiKeysAsync().ConfigureAwait(false);

        // SECURITY [v2.5.6] (third-audit F6): apply registered-device
        // expiry filter before passing the list to BypassEvaluator. The
        // v2.5.5 batch-3 release added the expiry feature in
        // AuthenticationEventHandler only — this provider's auth path
        // was passing the raw unfiltered list, silently disabling the
        // feature on this enforcement codepath.
        var maxAgeDaysProv = config.RegisteredDeviceMaxAgeDays;
        var activeRegisteredIdsProv = maxAgeDaysProv > 0
            ? AuthenticationEventHandler.FilterActiveRegisteredDeviceIds(
                userData.RegisteredDeviceIds, userData.RegisteredDeviceEntries, maxAgeDaysProv)
            : userData.RegisteredDeviceIds;

        var bypassResult = _bypassEvaluator.Evaluate(
            remoteIp,
            forwardedFor,
            twoFactorToken,
            deviceId,
            embyToken,
            userData.TrustedDevices,
            activeRegisteredIdsProv,
            apiKeys);

        if (bypassResult.IsBypassed)
        {
            _logger.LogInformation(
                "2FA bypassed for '{Username}' — reason: {Reason}",
                username,
                bypassResult.Reason);

            await _store.AddAuditEntryAsync(new AuditEntry
            {
                Timestamp = DateTime.UtcNow,
                UserId = userId,
                Username = username,
                RemoteIp = remoteIp ?? string.Empty,
                DeviceId = deviceId ?? string.Empty,
                DeviceName = deviceName,
                Result = AuditResult.Bypassed,
                Method = bypassResult.Reason ?? "bypass",
                Details = $"2FA bypassed: {bypassResult.Reason}"
            }).ConfigureAwait(false);

            // Fire-and-forget notification; don't let it fail the auth.
            if (_challengeStore.TryBeginLoginNotification(userId, deviceId, deviceName))
            {
                _ = SafeNotifyAsync(() =>
                    _notificationService.NotifyLoginAttemptAsync(username, remoteIp ?? "unknown", deviceName, false));
            }

            // Mark device pre-verified so SessionStarted accepts it without challenge.
            _challengeStore.MarkDevicePreVerified(userId, deviceId);
            _ipBans.RecordSuccess(authIp ?? string.Empty);
            return baseResult;
        }

        // Paired-device bypass: user has explicitly approved this device ID before.
        // SECURITY [v2.5.6] (ext review bare-DeviceId): gated on
        // BareDeviceIdBypassEnabled (default false). The paired-device entry
        // stores only a DeviceId (no signed token), so a stolen password
        // + a known DeviceId would otherwise bypass 2FA here. Admins re-enable
        // for TV/native-client convenience when the trade-off is acceptable.
        if (config.BareDeviceIdBypassEnabled && !string.IsNullOrEmpty(deviceId))
        {
            var paired = userData.PairedDevices.FirstOrDefault(p =>
                BypassEvaluator.DeviceIdMatches(p.DeviceId, deviceId));
            if (paired is not null)
            {
                _logger.LogInformation("2FA paired-device bypass for '{Username}' device={Device}",
                    username, paired.DeviceName);
                var capDev = deviceId;
                var capIp = remoteIp ?? string.Empty;
                await _store.MutateAsync(userId, ud =>
                {
                    var p = ud.PairedDevices.FirstOrDefault(x =>
                        BypassEvaluator.DeviceIdMatches(x.DeviceId, capDev));
                    if (p is not null) { p.LastUsedAt = DateTime.UtcNow; p.LastIp = capIp; }
                }).ConfigureAwait(false);
                await _store.AddAuditEntryAsync(new AuditEntry
                {
                    Timestamp = DateTime.UtcNow,
                    UserId = userId,
                    Username = username,
                    RemoteIp = capIp,
                    DeviceId = deviceId,
                    DeviceName = deviceName,
                    Result = AuditResult.Bypassed,
                    Method = "paired_device",
                }).ConfigureAwait(false);
                _challengeStore.MarkDevicePreVerified(userId, deviceId);
                _ipBans.RecordSuccess(authIp ?? string.Empty);
                return baseResult;
            }
        }

        // No bypass matched. This is a password-OK login that hit the 2FA wall.
        // Record as a pending pairing so the user can approve it from Setup.
        if (!string.IsNullOrEmpty(deviceId))
        {
            var clientName = GetHeader("X-Emby-Client")
                ?? ParseClientFromEmbyAuth(GetHeader("X-Emby-Authorization"))
                ?? string.Empty;
            _pendingPairings.Record(userId, deviceId, deviceName, clientName, remoteIp ?? string.Empty);
        }

        // ------------------------------------------------------------------
        // 8. 2FA is required and no bypass applies — build the available
        //    methods list and issue a challenge token.
        // ------------------------------------------------------------------
        var methods = SignInFactors.ForChallenge(userData, config, SignInFactors.Entry.Provider,
            config.ShouldEnforceFor(providerIsAdmin), out var enrollmentRequired);

        var challenge = _challengeStore.CreateChallenge(
            userId,
            username,
            methods,
            deviceId,
            deviceName,
            remoteIp,
            enrollmentRequired);

        _logger.LogInformation(
            "2FA challenge issued for '{Username}' — methods: {Methods}",
            username,
            string.Join(", ", methods));

        await _store.AddAuditEntryAsync(new AuditEntry
        {
            Timestamp = DateTime.UtcNow,
            UserId = userId,
            Username = username,
            RemoteIp = remoteIp ?? string.Empty,
            DeviceId = deviceId ?? string.Empty,
            DeviceName = deviceName,
            Result = AuditResult.ChallengeIssued,
            Method = string.Join(",", methods),
            Details = "Challenge issued"
        }).ConfigureAwait(false);

        if (_challengeStore.TryBeginLoginNotification(userId, deviceId, deviceName))
        {
            _ = SafeNotifyAsync(() =>
                _notificationService.NotifyLoginAttemptAsync(username, remoteIp ?? "unknown", deviceName, true));
        }

        // ------------------------------------------------------------------
        // 9. Let the auth request SUCCEED (password was valid). The
        //    TwoFactorEnforcementMiddleware intercepts the 200 response to
        //    /Users/AuthenticateByName, sees the challenge exists for this
        //    user+device in ChallengeStore, and REPLACES the response body
        //    with a 401 + TwoFactorRequired JSON — inject.js then redirects.
        //
        //    Earlier versions of this provider threw an AuthenticationException
        //    carrying the challenge JSON as its Message — but Jellyfin's
        //    UserManager eats the exception and returns a generic "Invalid
        //    username or password" to the client, never giving inject.js the
        //    payload. The throw path only worked when this provider was NOT
        //    the user's assigned provider (i.e. never ran). Now that v2 may
        //    reassign users to us for the OIDC bridge, we MUST go through the
        //    middleware path, not the throw path.
        // ------------------------------------------------------------------
        return baseResult;
    }

    /// <inheritdoc />
    /// <remarks>
    /// We always report that a password is set; the underlying default provider
    /// handles the real password check in <see cref="Authenticate"/>.
    /// </remarks>
    public bool HasPassword(User user) => true;

    /// <inheritdoc />
    /// <remarks>
    /// Password changes are delegated to Jellyfin's default provider. This
    /// provider only concerns itself with the 2FA gate.
    /// </remarks>
    public Task ChangePassword(User user, string newPassword)
    {
        // Locate the default provider and delegate, same as in Authenticate.
        var defaultProvider = _appHost
            .GetExports<IAuthenticationProvider>(false)
            .FirstOrDefault(p => p is not TwoFactorAuthProvider && p.IsEnabled);

        if (defaultProvider is null)
        {
            _logger.LogError("No default authentication provider found — cannot change password");
            return Task.CompletedTask;
        }

        return defaultProvider.ChangePassword(user, newPassword);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /// <summary>Audit method for a bridge-token sign-in. [#298] The proxy
    /// header sign-in is labelled as such, not as an OIDC provider; every
    /// other bridge keeps its existing label.</summary>
    internal static string BridgeAuditMethod(string providerId, bool bypassPluginTwoFa)
    {
        if (string.Equals(providerId, HeaderSignIn.BridgeProviderId, StringComparison.Ordinal))
        {
            return bypassPluginTwoFa ? "proxy_header" : "proxy_header_primary";
        }

        return (bypassPluginTwoFa ? "oidc:" : "oidc_primary:") + providerId;
    }

    internal static void EnsureResolvedUserAvailable(bool providerRequiresResolvedUser, bool userExists)
    {
        if (providerRequiresResolvedUser && !userExists)
        {
            throw new AuthenticationException("Invalid username or password.");
        }
    }

    internal static bool ShouldBlockEmptyPassword(bool gateEnabled, string? password)
        => gateEnabled && string.IsNullOrWhiteSpace(password);

    private string? GetRemoteIp()
    {
        var ctx = _httpContextAccessor.HttpContext;
        if (ctx is null)
        {
            return null;
        }

        return BypassEvaluator.ResolveClientIp(ctx);
    }

    private string? GetHeader(string name)
    {
        var ctx = _httpContextAccessor.HttpContext;
        if (ctx is null)
        {
            return null;
        }

        return ctx.Request.Headers.TryGetValue(name, out var value)
            ? value.ToString()
            : null;
    }

    private static string? ParseClientFromEmbyAuth(string? header)
        => ParseEmbyAuth(header, "Client");

    /// <summary>Pull a key (Client / Device / DeviceId / Version / Token) out
    /// of an X-Emby-Authorization header. Jellyfin Web and Tizen clients pack
    /// the device id in here instead of the dedicated X-Emby-Device-Id header,
    /// and not parsing it made paired-device matching silently fail for them.</summary>
    internal static string? ParseEmbyAuth(string? header, string key)
    {
        if (string.IsNullOrEmpty(header) || string.IsNullOrEmpty(key)) return null;
        var needle = key + "=";
        var idx = header.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return null;
        if (idx > 0)
        {
            var prev = header[idx - 1];
            if (prev != ',' && prev != ' ') return null;
        }
        var rest = header.Substring(idx + needle.Length);
        if (rest.StartsWith("\"", StringComparison.Ordinal))
        {
            var end = rest.IndexOf('"', 1);
            return end > 0 ? rest.Substring(1, end - 1) : null;
        }
        var comma = rest.IndexOf(',');
        return (comma > 0 ? rest.Substring(0, comma) : rest).Trim();
    }

    /// <summary>Header-first, then auth-header fallback. Prefer this to GetHeader()
    /// for device identity lookups so TV/Web clients aren't silently treated as
    /// deviceless (which breaks paired-device bypass).</summary>
    private string? GetDeviceHeader(string dedicatedHeader, string authKey)
    {
        return ResolveDeviceHeaderValue(
            GetHeader(dedicatedHeader),
            GetHeader("X-Emby-Authorization"),
            GetHeader("Authorization"),
            authKey);
    }

    /// <summary>
    /// Resolve device metadata from all header shapes used by Jellyfin clients.
    /// Modern web/native clients may use either X-Emby-Authorization or the
    /// standard Authorization header with the same MediaBrowser key/value
    /// payload. Missing the latter made a successfully verified passkey bridge
    /// look deviceless, so its device-scoped pre-verification could not be
    /// consumed by SessionStarted and the user was challenged a second time.
    /// </summary>
    internal static string? ResolveDeviceHeaderValue(
        string? dedicatedValue,
        string? xEmbyAuthorization,
        string? authorization,
        string authKey)
    {
        // Match Jellyfin 10.11's AuthorizationContext precedence exactly:
        // standard Authorization first, then legacy X-Emby-Authorization.
        // X-Emby-Device-Id is plugin-specific and Jellyfin does not use it
        // when creating SessionInfo, so it is only a final fallback.
        return ParseEmbyAuth(authorization, authKey)
            ?? ParseEmbyAuth(xEmbyAuthorization, authKey)
            ?? (!string.IsNullOrEmpty(dedicatedValue) ? dedicatedValue : null);
    }

    private static async Task SafeNotifyAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Notification failures must never affect authentication flow.
        }
    }
}
