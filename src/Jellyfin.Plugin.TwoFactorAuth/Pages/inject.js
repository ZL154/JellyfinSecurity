(function () {
    if (window.__twofactor_injected) return;
    window.__twofactor_injected = true;

    console.log('[2FA] inject.js v1.4.0 loaded');

    // Build server URLs without assuming Jellyfin is mounted at the origin
    // root. ApiClient.getUrl is canonical once jellyfin-web has initialised;
    // the pathname fallback also works during this script's early <head>
    // execution and in native-app WebViews.
    function jellyfinBasePath() {
        try {
            var path = window.location.pathname || '';
            // [#360] The mount can itself contain web or TwoFactorAuth directories.
            var cut = path.search(/\/web(?:\/index\.html)?\/*$/i);
            if (cut < 0) cut = path.search(/\/twofactorauth\/[^/]+\/*$/i);
            if (cut < 0) cut = path.search(/\/(?:web|twofactorauth)(?=\/|$)/i);
            return cut >= 0 ? path.substring(0, cut).replace(/\/+$/, '') : '';
        } catch (e) { return ''; }
    }
    function serverUrl(path) {
        var clean = String(path || '').replace(/^\/+/, '');
        try {
            if (window.ApiClient && typeof window.ApiClient.getUrl === 'function') {
                return window.ApiClient.getUrl(clean);
            }
        } catch (e) { /* use the early-load fallback */ }
        return jellyfinBasePath() + '/' + clean;
    }
    function stripJellyfinBasePath(path) {
        var base = jellyfinBasePath();
        if (base && String(path).toLowerCase().indexOf(base.toLowerCase()) === 0) {
            return String(path).substring(base.length) || '/';
        }
        return String(path);
    }

    // [v2.5.11] (ZEROX7) Capture an OIDC sign-in error from the redirect hash
    // IMMEDIATELY at script load — BEFORE Jellyfin's SPA router can bounce to
    // the user-select screen and strip the query string. A failed SSO sign-in
    // (no matching account, ambiguous email, not-in-group, MFA required, …)
    // used to vanish silently. handleOidcCallback() surfaces this as a toast
    // on whatever screen the SPA settles on.
    var _tfaOidcError = (function () {
        try {
            var h = window.location.hash || '';
            var q = h.indexOf('?');
            if (q < 0) return null;
            var pairs = h.substring(q + 1).split('&');
            for (var i = 0; i < pairs.length; i++) {
                var kv = pairs[i].split('=');
                if (decodeURIComponent(kv[0]) === 'oidcError') {
                    return decodeURIComponent((kv[1] || '').replace(/\+/g, ' '));
                }
            }
        } catch (e) {}
        return null;
    })();
    var _tfaOidcErrorShown = false;
    // [v2.5.21] (#142) Bounded re-assert counter so the message latches on the
    // user-select grid (no login form to anchor to) after it has survived a
    // few render ticks, rather than looping the toast for the whole poll window.
    var _tfaOidcErrorAttempts = 0;

    // [#297] Auto-redirect state lives in sessionStorage: per tab, and it
    // survives the round trip through the provider. OFF holds the redirect
    // back for the rest of the tab ('signout' or 'optout'); AT is when the
    // last automatic redirect left, for the loop guard.
    var OIDC_AUTO_OFF_KEY = '__tfa_oidc_auto_off';
    var OIDC_AUTO_AT_KEY = '__tfa_oidc_auto_at';
    // Read at load, like the error above, before the router can strip the
    // hash query. oidcUser/oidcToken are the provider's answer being signed
    // in; oidcAuto=0 is the opt-out a person types to reach the password form.
    var _tfaOidcReturning = !!(getQueryParam('oidcUser') && getQueryParam('oidcToken'));
    if (getQueryParam('oidcAuto') === '0') {
        try { sessionStorage.setItem(OIDC_AUTO_OFF_KEY, 'optout'); } catch (e) {}
    }

    // ============================================================
    // [v2.5.12] (#79, ZEROX7) i18n for the login page.
    //   The injected login UI (SSO buttons, 2FA/passkey buttons, the
    //   forgot-password panel, the OIDC modal) was hardcoded English. The rest
    //   of the plugin already localizes via the shared tfa-i18n.js helper, which
    //   now follows Jellyfin's own UI language pre-auth. Load that helper here
    //   and translate the injected strings through it.
    //
    //   T(key, fallback) returns the localized string, falling back to the
    //   English literal until the bundle has loaded (tfa-i18n is async). Static
    //   injected elements also carry data-i18n-key so the 'tfa-i18n-ready' hook
    //   can re-translate them once the bundle arrives.
    function ensureI18n() {
        try {
            if (window.tfaI18n) return;
            if (document.getElementById('__tfa_i18n_js')) return;
            var s = document.createElement('script');
            s.id = '__tfa_i18n_js';
            s.src = serverUrl('TwoFactorAuth/tfa-i18n');
            s.async = true;
            (document.head || document.documentElement).appendChild(s);
        } catch (e) { /* ignore — strings fall back to English */ }
    }
    function T(key, fallback) {
        try {
            if (window.tfaI18n && typeof window.tfaI18n.tr === 'function') {
                return window.tfaI18n.tr(key, fallback);
            }
        } catch (e) { /* ignore */ }
        return fallback;
    }
    // [#320] Names a reverse proxy's error page standing in for the plugin's
    // answer, '' otherwise (see tfa-i18n.js, which may still be loading).
    function proxyError(r) {
        try { return window.tfaI18n.proxyErrorMessage(r) || ''; } catch (e) { return ''; }
    }
    // Interpolate "{name}"-style placeholders into a translated template.
    function Tf(key, fallback, vars) {
        var s = T(key, fallback);
        if (vars) {
            for (var k in vars) {
                if (Object.prototype.hasOwnProperty.call(vars, k)) {
                    s = s.split('{' + k + '}').join(String(vars[k]));
                }
            }
        }
        return s;
    }
    // Re-translate the [data-i18n-key] nodes we injected, once the bundle loads.
    document.addEventListener('tfa-i18n-ready', function () {
        try { if (window.tfaI18n) window.tfaI18n.applyTranslations(document); } catch (e) { /* ignore */ }
    });

    // [v2.5.12] (#79) Carry Jellyfin's UI language to our STANDALONE pages.
    //   jellyfin-web sets <html lang> to the active UI culture on its OWN pages
    //   (where inject.js runs) but does NOT persist it to a localStorage key we
    //   can read, and our standalone pages (Setup/Login/Challenge) aren't
    //   rendered by jellyfin-web so they never see that <html lang>. So read the
    //   culture HERE and pass it through as ?lang=, which tfa-i18n honours first.
    function jfUiLang() {
        try { var h = (document.documentElement.getAttribute('lang') || '').split('-')[0].toLowerCase(); if (h) return h; } catch (e) {}
        try { return (navigator.language || '').split('-')[0].toLowerCase(); } catch (e) {}
        return '';
    }
    function withLang(url) {
        var l = jfUiLang();
        if (!l) return url;
        return url + (url.indexOf('?') >= 0 ? '&' : '?') + 'lang=' + encodeURIComponent(l);
    }

    // ============================================================
    // 1a. v2.4.12 — TFA-pending sessionStorage flag + client-side
    //     short-circuit. Issue #36 (Wibbles42 / SWAG fail2ban):
    //     once the server has signalled "two-factor authentication
    //     required" for this tab, suppress subsequent non-allowlisted
    //     API calls so the browser stops hammering the server with
    //     blocked-token requests while the user completes the
    //     challenge. Without this, Jellyfin Web fires ~15 parallel
    //     API calls post-login (Sessions/Capabilities/Full,
    //     DisplayPreferences, socket, System/Endpoint, …) and each
    //     trips fail2ban's nginx-unauthorized jail. The server-side
    //     401->403 change (RequestBlockerMiddleware) covers the few
    //     calls that race ahead of this short-circuit so fail2ban's
    //     status-401-only failregex never matches.
    // ============================================================
    var TFA_PENDING_KEY = '__tfa_pending';
    var TFA_PENDING_TTL_MS = 5 * 60 * 1000;
    // Mirror RequestBlockerMiddleware.AlwaysAllowedPaths[] verbatim —
    // any divergence soft-locks users mid-2FA. Lowercase + trailing-
    // slash-normalised match.
    var TFA_ALWAYS_ALLOWED = [
        '/twofactorauth/login',
        '/twofactorauth/setup',
        '/twofactorauth/authenticate',
        '/twofactorauth/verify',
        '/twofactorauth/email/send',
        '/twofactorauth/challenge',
        '/twofactorauth/inject.js',
        '/twofactorauth/pairconfirm'
    ];
    function isExplicitLoginRoute() {
        try {
            return (window.location.hash || '').toLowerCase().indexOf('login') >= 0;
        } catch (e) { return false; }
    }
    function isTfaPending() {
        try {
            // The stock #/login route is the user's escape hatch to choose a
            // different account. An interrupted mobile challenge can leave
            // this session flag behind; treating the user picker as a blocked
            // authenticated page redirects straight back to the 2FA portal
            // before Jellyfin can render its users.
            if (isExplicitLoginRoute()) {
                sessionStorage.removeItem(TFA_PENDING_KEY);
                return false;
            }
            var v = sessionStorage.getItem(TFA_PENDING_KEY);
            if (!v) return false;
            var ts = parseInt(v, 10);
            if (!ts || isNaN(ts)) return false;
            if (Date.now() - ts > TFA_PENDING_TTL_MS) {
                sessionStorage.removeItem(TFA_PENDING_KEY);
                return false;
            }
            return true;
        } catch (e) { return false; }
    }
    function setTfaPending() {
        try { sessionStorage.setItem(TFA_PENDING_KEY, String(Date.now())); } catch (e) {}
    }
    function clearTfaPending() {
        try { sessionStorage.removeItem(TFA_PENDING_KEY); } catch (e) {}
    }
    // Jellyfin Web's "Remember Me" box, left unticked once, stores
    // localStorage['enableAutoLogin'] = 'false', and from then on every page
    // load drops the stored access token before connecting. The plugin's
    // sign-in pages (password and code, the challenge, the OIDC bridges) hand
    // the session over by storing it and loading /web, so with that setting a
    // valid sign-in always ended on Jellyfin's login page again. Those pages
    // leave a one-shot marker in this tab naming the session they stored: the
    // time, the server entry Id, the UserId and the last characters of the
    // token. This script runs before Jellyfin Web's bundles, so for the load
    // that follows it answers their enableAutoLogin reads with 'true', until
    // Jellyfin's login form shows the setting again, and leaves the stored
    // setting alone: the next full load signs out again, as the user asked.
    var TFA_HANDOFF_KEY = '__tfa_session_handoff';
    // Long enough for the OIDC set-password step, which sits between the
    // hand-off and /web.
    var TFA_HANDOFF_TTL_MS = 10 * 60 * 1000;
    // Enough of the token to tell a session stored later from the handed-over
    // one, without keeping a second usable copy of it in sessionStorage.
    var TFA_HANDOFF_TOKEN_TAIL = 8;
    function isWholeNumber(value) {
        return typeof value === 'number' && isFinite(value) && Math.floor(value) === value;
    }
    function isFilledString(value) {
        return typeof value === 'string' && value !== '';
    }
    function honorSessionHandoff(storageProto, local, session, onLoginRoute, now) {
        try {
            var raw = session.getItem(TFA_HANDOFF_KEY);
            session.removeItem(TFA_HANDOFF_KEY);
            if (raw === null) return false;
            var mark = JSON.parse(raw);
            if (!mark || typeof mark !== 'object' || !isWholeNumber(mark.at)) return false;
            if (!isFilledString(mark.server) || !isFilledString(mark.user) || !isFilledString(mark.tokenTail)) return false;
            if (!(now - mark.at >= 0 && now - mark.at <= TFA_HANDOFF_TTL_MS)) return false;
            if (local.getItem('enableAutoLogin') !== 'false') return false;
            // Jellyfin Web connects to the server entry it accessed last. Keep
            // it only if it still holds the session the hand-off stored: another
            // tab of this origin may have stored a different one since.
            var servers = (JSON.parse(local.getItem('jellyfin_credentials') || '{}') || {}).Servers || [];
            var last = null;
            var lastAccessed = -1;
            for (var i = 0; i < servers.length; i++) {
                if (!servers[i]) continue;
                var accessed = servers[i].DateLastAccessed == null ? 0 : servers[i].DateLastAccessed;
                // With a time that is not a number, which entry Jellyfin Web
                // picks is not known, so nothing is kept.
                if (!isWholeNumber(accessed)) return false;
                if (accessed > lastAccessed) { last = servers[i]; lastAccessed = accessed; }
            }
            // A field missing on both sides must not match, so the entry's are
            // checked the same way as the marker's.
            if (!last || !isFilledString(last.Id) || !isFilledString(last.UserId) || !isFilledString(last.AccessToken)) return false;
            if (last.Id !== mark.server || last.UserId !== mark.user
                || last.AccessToken.slice(-TFA_HANDOFF_TOKEN_TAIL) !== mark.tokenTail) return false;
            var getItem = storageProto.getItem;
            var active = true;
            storageProto.getItem = function (key) {
                if (active && this === local && key === 'enableAutoLogin') {
                    // The login form reads this to show the Remember Me box and
                    // saves it again, so from there on it is the user's own.
                    if (!onLoginRoute()) return 'true';
                    active = false;
                }
                return getItem.apply(this, arguments);
            };
            return true;
        } catch (e) { return false; }
    }
    try {
        honorSessionHandoff(window.Storage.prototype, window.localStorage, window.sessionStorage,
            isExplicitLoginRoute, Date.now());
    } catch (e) { /* storage unavailable: nothing was handed over */ }
    // [#360] A child mount can be named after a controller. Matching the whole
    // endpoint keeps Movies/Users/Me from being treated as the parent's Users/Me.
    var TFA_RECOVERY_ENDPOINTS = [
        'userviews', 'system/endpoint', 'quickconnect/enabled',
        'users/me', 'displaypreferences/usersettings', 'playback/bitratetest'
    ];
    function markChallengedSession(portal, responseUrl) {
        try {
            var key = '__tfa_portal_recovery';
            sessionStorage.removeItem(key);
            if (!responseUrl) return false;
            // [#360] A redirected response or a sibling mount can belong to another server.
            var api = window.ApiClient;
            if (!api || typeof api.serverAddress !== 'function') return false;
            var base = new URL(api.serverAddress());
            var prefix = base.pathname.replace(/\/+$/, '') + '/';
            var source = new URL(responseUrl);
            var target = new URL(portal, window.location.origin);
            if (base.origin !== window.location.origin || source.origin !== base.origin || target.origin !== base.origin
                || target.pathname !== prefix + 'TwoFactorAuth/Login' || source.pathname.indexOf(prefix) !== 0) return false;
            var route = source.pathname.substring(prefix.length).toLowerCase();
            if (TFA_RECOVERY_ENDPOINTS.indexOf(route) < 0) return false;

            // [#360] The 403 names no account. Only forward a single saved session
            // that the active client still identifies when the response arrives.
            var servers = (JSON.parse(localStorage.getItem('jellyfin_credentials')) || {}).Servers;
            if (!Array.isArray(servers) || servers.length !== 1) return false;
            var entry = servers[0];
            if (!entry || !isFilledString(entry.Id) || !isFilledString(entry.UserId)
                || !isFilledString(entry.AccessToken) || entry.AccessToken.length <= TFA_HANDOFF_TOKEN_TAIL
                || typeof api.serverId !== 'function' || api.serverId() !== entry.Id
                || typeof api.getCurrentUserId !== 'function' || api.getCurrentUserId() !== entry.UserId
                || typeof api.accessToken !== 'function' || api.accessToken() !== entry.AccessToken) return false;

            var value = JSON.stringify({at: Date.now(), server: entry.Id, user: entry.UserId,
                tokenTail: entry.AccessToken.slice(-TFA_HANDOFF_TOKEN_TAIL)});
            sessionStorage.setItem(key, value);
            return sessionStorage.getItem(key) === value;
        } catch (e) { return false; }
    }
    // [v2.5.14] (#99/#98) Escape hatch for the soft-lock. When the pending flag
    // is armed, every non-auth fetch/XHR is short-circuited with a synthetic 403.
    // If the user is NOT actively on a 2FA page completing the challenge, that
    // means the whole app's bootstrap API calls fail and Jellyfin Web reports
    // "server cannot be reached" (issue #99) — a dead-end the user could only
    // escape by restarting the server (which cleared the in-memory blocked token)
    // or waiting out the 5-min TTL. Instead, navigate ONCE to the 2FA portal so
    // there is always a forward path to complete (or recover from) 2FA. One-shot
    // + skip when already on a /TwoFactorAuth/* page so it can never loop, and
    // inject.js is not loaded on those pages so no further interception fires.
    var __tfaRedirecting = false;
    function redirectToTfaPortal() {
        if (__tfaRedirecting) return;
        try {
            var p = (window.location.pathname || '').toLowerCase();
            if (stripJellyfinBasePath(p).indexOf('/twofactorauth/') === 0) return;
        } catch (e) { return; }
        __tfaRedirecting = true;
        try {
            // A native Jellyfin client can reopen with a stored user/token and
            // trigger SessionStarted before the stock user picker is shown.
            // Sending that client to the standalone portal pins it to the
            // stored account. Use Jellyfin's own credential owner to sign out
            // locally, retain the saved server, and return to account choice.
            // Selecting a protected user still follows the normal auth-path
            // response into TwoFactorAuth/Challenge.
            if (inEmbeddedWebView()
                && window.ApiClient
                && typeof window.ApiClient.logout === 'function') {
                clearTfaPending();
                // [#134] This sign-out exists to reopen the account picker, so
                // it is not the user asking to end their IdP session.
                tfaSuppressRpLogout();
                var openUserPicker = function () {
                    window.location.href = serverUrl('web/index.html#/login');
                };
                Promise.resolve(window.ApiClient.logout()).then(openUserPicker, openUserPicker);
                return;
            }
        } catch (e) { /* fall back to the standalone portal */ }
        try {
            var portal = serverUrl('TwoFactorAuth/Login');
            if (!inEmbeddedWebView() && markChallengedSession(portal, arguments[0])) portal += '#tfa-recovery';
            window.location.href = portal;
        } catch (e) {}
    }
    // [v2.5.16] (#100, Re4mstr) Enforce the OIDC force-password-onboarding step so
    // a flagged user can't escape it by pressing Back. The OIDC bridge sets
    // localStorage['__tfa_set_pw_required'] before landing a flagged user on
    // /TwoFactorAuth/SetPassword; if they instead reach /web (Back button, typed
    // URL, an existing session), bounce them straight back to the set-password
    // page. One-shot + skipped on /TwoFactorAuth/* so it can't loop, and the
    // set-password page clears the flag on a successful set (or if the server says
    // no setup is pending), so a stale flag self-heals.
    function enforceForcedPasswordSetup() {
        if (__tfaRedirecting) return;
        try {
            if (stripJellyfinBasePath((window.location.pathname || '').toLowerCase()).indexOf('/twofactorauth/') === 0) return;
            if (localStorage.getItem('__tfa_set_pw_required') !== '1') return;
        } catch (e) { return; }
        __tfaRedirecting = true;
        try { window.location.href = serverUrl('TwoFactorAuth/SetPassword'); } catch (e) {}
    }
    function isAlwaysAllowedPath(url) {
        if (!url) return true;
        try {
            var pathname = stripJellyfinBasePath(
                new URL(String(url), window.location.origin).pathname.toLowerCase());
            if (pathname.length > 1 && pathname.charAt(pathname.length - 1) === '/') {
                pathname = pathname.substring(0, pathname.length - 1);
            }
            for (var i = 0; i < TFA_ALWAYS_ALLOWED.length; i++) {
                if (pathname === TFA_ALWAYS_ALLOWED[i]) return true;
            }
            return false;
        } catch (e) { return false; }
    }
    // Build a Response that mirrors what RequestBlockerMiddleware would
    // have returned — same status (403), same body shape, plus a
    // _tfaShortCircuit:true marker for devtools visibility. Calling
    // code that inspects body.twoFactorRequired sees the same value.
    function syntheticTfaBlockedResponse() {
        var body = '{"message":"Two-factor authentication required. Visit /TwoFactorAuth/Login to complete sign in.","twoFactorRequired":true,"_tfaShortCircuit":true}';
        return new Response(body, {
            status: 403,
            statusText: 'Forbidden',
            headers: { 'Content-Type': 'application/json' }
        });
    }
    function isTfaCompletionPath(url) {
        if (!url) return false;
        var u = String(url).toLowerCase();
        return u.indexOf('/twofactorauth/verify') >= 0
            || u.indexOf('/twofactorauth/authenticate') >= 0;
    }

    var BUTTON_ID = '__twofactor_login_btn';
    var STYLE_ID = '__twofactor_styles';
    var SIDEBAR_ID = '__twofactor_sidebar';
    var SETTINGS_TILE_ID = '__twofactor_settings_tile';
    var USER_MENU_ID = '__twofactor_user_menu';
    var PREFS_ROW_ID = '__twofactor_prefs_row';

    // ============================================================
    // 1. Intercept fetch + XHR. If Jellyfin's auth endpoint returns
    //    401 with twoFactorRequired:true, redirect to the challenge
    //    page. Catches all login paths (manual, avatar quick-login,
    //    Quick Connect).
    // ============================================================

    function isAuthPath(url) {
        if (!url) return false;
        // Issue #49: also accept URLs without a leading slash. Jellyfin's
        // ApiClient sometimes constructs auth calls as relative paths
        // ("Users/AuthenticateByName") rather than absolute ("/Users/...").
        // The prior strict leading-slash substring check missed the relative
        // form, the response slipped through unhandled, and Jellyfin Web
        // showed the generic "incorrect username or password" error instead
        // of redirecting to the challenge page.
        var u = String(url).toLowerCase();
        return /(?:^|\/)users\/authenticatebyname(?:\?|\/|$)/.test(u)
            || /(?:^|\/)users\/authenticatewithquickconnect(?:\?|\/|$)/.test(u)
            || /(?:^|\/)users\/[0-9a-f-]+\/authenticate(?:\?|\/|$)/.test(u);
    }
    function handleTwoFactorBody(body) {
        if (!body || typeof body !== 'object') return false;
        if (!body.TwoFactorRequired && !body.twoFactorRequired) return false;
        // Hardcode the redirect path — never trust the server-supplied URL
        // (a malicious/compromised plugin or MITM could return an off-origin
        // ChallengePageUrl and steal the 2FA flow). The challenge token is
        // the only variable part.
        var token = body.ChallengeToken || body.challengeToken || '';
        var url = serverUrl('TwoFactorAuth/Challenge?token=' + encodeURIComponent(token));
        console.log('[2FA] Server requested 2FA challenge — redirecting');
        window.location.href = url;
        return true;
    }
    // Ensure every auth request carries a STABLE DeviceId even when the user
    // signs in via stock Jellyfin UI on LAN (which doesn't set one, so Jellyfin
    // falls back to a UserAgent-hash that differs from what the Cloudflare /
    // plugin login page sent — same browser ends up with multiple deviceIds,
    // one trusted, another pending, forever.)
    function getStableDeviceId() {
        var id = null;
        try { id = localStorage.getItem('_deviceId2'); } catch (e) {}
        if (!id) {
            try {
                id = crypto.getRandomValues
                    ? Array.from(crypto.getRandomValues(new Uint8Array(16)))
                        .map(function(b){return b.toString(16).padStart(2,'0');}).join('')
                    : String(Date.now()) + Math.random().toString(36).slice(2);
                localStorage.setItem('_deviceId2', id);
            } catch (e) {}
        }
        return id;
    }
    function rewriteAuthorizationDeviceId(value, id) {
        if (!value || !id || !/DeviceId=/i.test(value)) return value;
        return String(value).replace(
            /DeviceId\s*=\s*"[^"]*"/i,
            'DeviceId="' + id + '"');
    }
    function injectDeviceId(headers) {
        if (!headers) return headers;
        var id = getStableDeviceId();
        if (!id) return headers;
        try {
            if (headers instanceof Headers) {
                // Jellyfin 10.11 gives the standard Authorization header
                // precedence over legacy X-Emby-Authorization. Rewrite both
                // so the plugin and the SessionStarted event see one identity.
                function rewriteHeader(name) {
                    var existing = headers.get(name);
                    if (existing) {
                        headers.set(name, rewriteAuthorizationDeviceId(existing, id));
                    }
                }
                rewriteHeader('Authorization');
                rewriteHeader('X-Emby-Authorization');
                headers.set('X-Emby-Device-Id', id);
            } else if (typeof headers === 'object') {
                headers['X-Emby-Device-Id'] = id;
                Object.keys(headers).forEach(function (name) {
                    var lower = name.toLowerCase();
                    if (lower === 'authorization' || lower === 'x-emby-authorization') {
                        headers[name] = rewriteAuthorizationDeviceId(headers[name], id);
                    }
                });
            }
        } catch (e) {}
        return headers;
    }
    function authRequestHeaders(input, init) {
        try {
            if (init && init.headers) return new Headers(init.headers);
            if (typeof Request !== 'undefined' && input instanceof Request) {
                return new Headers(input.headers);
            }
        } catch (e) {
            if (init && init.headers) return init.headers;
        }
        return new Headers();
    }
    function isSameOriginUrl(url) {
        try { return new URL(String(url || ''), window.location.href).origin === window.location.origin; }
        catch (e) { return false; }
    }
    function getTrustedDeviceToken() {
        try { return localStorage.getItem('twofactor_device_token') || ''; }
        catch (e) { return ''; }
    }
    function injectTrustedDeviceToken(headers, url) {
        // This token can bypass the second factor, so never attach it to an
        // off-origin request even if a URL happens to end in an auth path.
        if (!headers || !isSameOriginUrl(url)) return headers;
        var token = getTrustedDeviceToken();
        if (!token) return headers;
        try {
            if (headers instanceof Headers) headers.set('X-TwoFactor-Token', token);
            else if (typeof headers === 'object') headers['X-TwoFactor-Token'] = token;
        } catch (e) {}
        return headers;
    }

    // [v2.5.10] (#55) Show a clear "account temporarily locked" toast on the
    // login page. The server (LockoutMessageMiddleware) returns a 401 with
    // {accountLocked:true,message} when a locked account tries to sign in;
    // Jellyfin's own UI would otherwise show only its generic
    // "Invalid username or password".
    function showLockoutToast(msg) {
        try {
            var text = msg || 'Your account is temporarily locked due to too many failed sign-in attempts. Please try again later.';
            var existing = document.getElementById('tfa-lockout-toast');
            if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
            var d = document.createElement('div');
            d.id = 'tfa-lockout-toast';
            d.setAttribute('role', 'alert');
            d.textContent = text;
            d.style.cssText = 'position:fixed;top:20px;left:50%;transform:translateX(-50%);' +
                'z-index:99999;background:#b00020;color:#fff;padding:14px 22px;border-radius:8px;' +
                'font-size:15px;line-height:1.4;font-family:inherit;box-shadow:0 4px 16px rgba(0,0,0,.45);' +
                'max-width:90%;text-align:center;';
            document.body.appendChild(d);
            setTimeout(function () { if (d.parentNode) d.parentNode.removeChild(d); }, 8000);
        } catch (e) {}
    }

    var origFetch = window.fetch ? window.fetch.bind(window) : null;
    if (origFetch) {
        window.fetch = function (input, init) {
            var url = (typeof input === 'string') ? input : (input && input.url) || '';

            // v2.4.12: short-circuit when 2FA is pending. Always allow the
            // auth paths through (so the user can re-authenticate) and the
            // /TwoFactorAuth/* paths that complete the challenge.
            if (isTfaPending() && !isAlwaysAllowedPath(url) && !isAuthPath(url)) {
                // [v2.5.14] (#99) Don't just dead-end every call with a synthetic
                // 403 (which Jellyfin Web surfaces as "server cannot be reached");
                // move the user to the 2FA portal so they can actually complete it.
                redirectToTfaPortal(false);
                return Promise.resolve(syntheticTfaBlockedResponse());
            }

            if (isAuthPath(url)) {
                init = init || {};
                init.headers = injectDeviceId(authRequestHeaders(input, init));
                init.headers = injectTrustedDeviceToken(init.headers, url);
            }
            var p = origFetch(input, init);
            return p.then(function (resp) {
                // v2.4.12: clear the pending flag once the user has successfully
                // completed 2FA — the Verify/Authenticate endpoints respond 200
                // on success, and that's our signal that the rest of the app's
                // API calls can flow again.
                if (resp.ok && isTfaCompletionPath(url)) {
                    clearTfaPending();
                    return resp;
                }
                // v2.4.12: also handle 403 (RequestBlockerMiddleware now returns
                // 403 instead of 401 for blocked-token-2FA-pending). Auth paths
                // still get 401 with the TwoFactorRequired marker.
                if (resp.status !== 401 && resp.status !== 403) return resp;
                // [#320] A proxy's page in place of a sign-in answer hides the
                // 2FA challenge: say so, and leave the answer to Jellyfin.
                var replaced = isAuthPath(url) ? proxyError(resp) : '';
                if (replaced) {
                    showLockoutToast(replaced);
                    return resp;
                }
                var clone = resp.clone();
                return clone.json().then(function (body) {
                    // Any 2FA-required marker (from any endpoint) sets the flag
                    // so subsequent calls short-circuit. Without this, the
                    // first batch of post-login API calls all leak through
                    // before the redirect happens.
                    if (body && (body.twoFactorRequired || body.TwoFactorRequired)) {
                        setTfaPending();
                        // [v2.5.14] (#99) A non-auth endpoint reporting 2FA-required
                        // (RequestBlockerMiddleware 403, no challenge token) means the
                        // user has a blocked session with no in-band way forward.
                        // handleTwoFactorBody() below only redirects auth-path
                        // responses (those carry a ChallengeToken); for everything
                        // else, send them to the portal instead of silently arming
                        // the flag and freezing the app.
                        if (!isAuthPath(url)) {
                            redirectToTfaPortal(resp.status === 403 && (body.twoFactorRequired === true || body.TwoFactorRequired === true)
                                && resp.url);
                        }
                    }
                    // [v2.5.10] (#55) account-lockout message on the login page.
                    if (body && (body.accountLocked || body.AccountLocked)) {
                        showLockoutToast(body.message || body.Message);
                    }
                    // [v2.5.10] (#68) empty-password blocked message.
                    if (body && (body.emptyPasswordBlocked || body.EmptyPasswordBlocked)) {
                        showLockoutToast(body.message || body.Message);
                    }
                    if (isAuthPath(url) && handleTwoFactorBody(body)) {
                        return new Promise(function () {});
                    }
                    return resp;
                }).catch(function () { return resp; });
            });
        };
    }
    // [v2.5.21] (#149) Read an XHR's response as JSON without ever throwing.
    // Touching xhr.responseText raises InvalidStateError when responseType is
    // anything other than '' or 'text' (jellyfin-web uses 'json' and 'blob' in
    // places), so the old inline JSON.parse(xhr.responseText) threw on those
    // and relied on a bare catch. Returns null when there's nothing usable.
    function readJsonBody(xhr) {
        try {
            var rt = xhr.responseType;
            if (rt && rt !== 'text' && rt !== 'json') return null;
            if (rt === 'json') {
                return (xhr.response && typeof xhr.response === 'object') ? xhr.response : null;
            }
            var text = xhr.responseText;
            if (!text) return null;
            var parsed = JSON.parse(text);
            return (parsed && typeof parsed === 'object') ? parsed : null;
        } catch (e) { return null; }
    }

    var origOpen = XMLHttpRequest.prototype.open;
    var origSend = XMLHttpRequest.prototype.send;
    var origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    // [v2.5.21] (#149, MilesTEG1) Track whether the caller asked for a
    // SYNCHRONOUS request. XMLHttpRequest.open(method, url, async, …) defaults
    // async to true; only an explicit `false` is synchronous.
    //
    // The plugin never issues a synchronous XHR itself — every call it makes,
    // on every page, goes through fetch() — so a strict
    // `Permissions-Policy: sync-xhr=()` does not break this plugin. But we do
    // patch XMLHttpRequest.prototype.send globally, which puts inject.js in the
    // stack of any OTHER plugin's synchronous jQuery $.ajax({async:false}) call
    // and made this plugin look like the culprit in the console. Worse, when
    // the policy blocks such a send, everything we attach around it runs
    // re-entrantly inside the blocking call, so any hiccup in our listener
    // surfaces as an error inside the third-party plugin's code.
    //
    // A synchronous XHR can't be part of our own flows, so from here on we
    // leave those completely alone: no deferred headers, no listener, straight
    // through to the native send. The browser's own violation (and whatever the
    // calling library does with it) is then reported unmodified.
    XMLHttpRequest.prototype.open = function (method, url, async) {
        this.__tfa_url = url;
        this.__tfa_authHeaders = {};
        this.__tfa_sync = (arguments.length > 2 && async === false);
        return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
        // Defer auth identity headers until send(). Calling setRequestHeader
        // twice appends instead of replacing, producing two conflicting
        // DeviceId values in native WebViews.
        if (typeof name === 'string' && !this.__tfa_sync && isAuthPath(this.__tfa_url)) {
            var lower = name.toLowerCase();
            if (lower === 'authorization' || lower === 'x-emby-authorization') {
                this.__tfa_authHeaders[lower] = { name: name, value: value };
                return;
            }
        }
        return origSetHeader.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
        var xhr = this;
        // [v2.5.21] (#149) Synchronous XHR is never ours — pass it through
        // untouched so a `sync-xhr=()` Permissions-Policy violation in another
        // plugin's jQuery stays entirely that plugin's business.
        if (xhr.__tfa_sync) {
            return origSend.apply(this, arguments);
        }
        if (isAuthPath(xhr.__tfa_url)) {
            try {
                var id = getStableDeviceId();
                if (id) {
                    Object.keys(xhr.__tfa_authHeaders || {}).forEach(function (key) {
                        var entry = xhr.__tfa_authHeaders[key];
                        origSetHeader.call(
                            xhr,
                            entry.name,
                            rewriteAuthorizationDeviceId(entry.value, id));
                    });
                    origSetHeader.call(xhr, 'X-Emby-Device-Id', id);
                }
                if (isSameOriginUrl(xhr.__tfa_url)) {
                    var trustedToken = getTrustedDeviceToken();
                    if (trustedToken) {
                        origSetHeader.call(xhr, 'X-TwoFactor-Token', trustedToken);
                    }
                }
            } catch (e) {}
            xhr.addEventListener('readystatechange', function () {
                if (xhr.readyState !== 4) return;
                if (xhr.status >= 200 && xhr.status < 300 && isTfaCompletionPath(xhr.__tfa_url)) {
                    clearTfaPending();
                    return;
                }
                // v2.4.12: also recognise 403 (RequestBlockerMiddleware) in
                // addition to 401 (auth-path challenge response).
                if (xhr.status !== 401 && xhr.status !== 403) return;
                // [#320] Same as the fetch path: name a proxy's page.
                var replaced = proxyError({
                    status: xhr.status,
                    headers: { get: function (name) { return xhr.getResponseHeader(name); } }
                });
                if (replaced) {
                    showLockoutToast(replaced);
                    return;
                }
                var body = readJsonBody(xhr);
                if (!body) return;
                if (body.twoFactorRequired || body.TwoFactorRequired) {
                    setTfaPending();
                }
                handleTwoFactorBody(body);
            });
        } else {
            // v2.4.12: non-auth XHR — we don't short-circuit (faking XHR
            // completion events is too brittle and risks confusing
            // jellyfin-apiclient consumers), but if the response carries
            // the 2FA-pending marker, set the flag so subsequent fetch()
            // calls short-circuit cleanly. The server-side 401->403 change
            // means even these uninterceptable XHRs don't get counted by
            // fail2ban's status-401-only failregex.
            xhr.addEventListener('readystatechange', function () {
                if (xhr.readyState !== 4) return;
                // [v2.5.21] (#137) This success-clear used to sit BELOW the
                // 401/403 early-return, so a 2xx could never reach it — the XHR
                // path could arm the pending flag but never disarm it, and only
                // the fetch path ever cleared it. Any client whose 2FA
                // completion round-trip went over XHR left the flag armed, and
                // the next page load short-circuited the whole app back to the
                // sign-in page. Checked first now.
                if (xhr.status >= 200 && xhr.status < 300 && isTfaCompletionPath(xhr.__tfa_url)) {
                    clearTfaPending();
                    return;
                }
                if (xhr.status !== 401 && xhr.status !== 403) return;
                var body = readJsonBody(xhr);
                if (!body) return;
                if (body.twoFactorRequired || body.TwoFactorRequired) {
                    setTfaPending();
                    // [v2.5.14] (#99) Same soft-lock escape as the fetch path —
                    // a non-auth XHR reporting 2FA-required has no challenge
                    // token to redirect to, so route the user to the portal.
                    redirectToTfaPortal(xhr.status === 403 && (body.twoFactorRequired === true || body.TwoFactorRequired === true)
                        && xhr.responseURL);
                }
            });
        }
        return origSend.apply(this, arguments);
    };

    // ============================================================
    // 2. Sidebar entry — copies AchievementBadges' proven pattern.
    //    Find any .navMenuOption, copy its className so we inherit
    //    Jellyfin's emby-button styling, insert as a sibling.
    // ============================================================

    var DASHBOARD_NAV_ID = '__twofactor_dashnav';
    var dashboardNavBundles = {};
    var dashboardNavLanguageRequest = 0;
    function currentDashboardLanguage() {
        var supported = ['en', 'de', 'es', 'fr', 'it', 'ja', 'pt', 'zh'];
        try {
            var lang = String(document.documentElement.getAttribute('lang') || '')
                .split('-')[0]
                .toLowerCase();
            return supported.indexOf(lang) >= 0 ? lang : 'en';
        } catch (e) {
            return 'en';
        }
    }
    function setDashboardNavLabel(entry, value) {
        if (!entry || !value) return;
        var label = entry.querySelector('.MuiListItemText-primary, .navMenuOptionText');
        if (label) label.textContent = value;
    }
    function syncDashboardNavLanguage(entry) {
        entry = entry || document.getElementById(DASHBOARD_NAV_ID);
        if (!entry) return;
        var lang = currentDashboardLanguage();
        var cached = dashboardNavBundles[lang];
        if (cached) {
            setDashboardNavLabel(entry, cached);
            return;
        }

        var requestId = ++dashboardNavLanguageRequest;
        fetch(serverUrl('TwoFactorAuth/translations/' + encodeURIComponent(lang)), {
            credentials: 'include'
        }).then(function (r) {
            return r.ok ? r.json() : null;
        }).then(function (bundle) {
            if (requestId !== dashboardNavLanguageRequest
                || lang !== currentDashboardLanguage()) return;
            var translated = bundle && bundle['tfa.login.nav_entry'];
            if (!translated) return;
            dashboardNavBundles[lang] = translated;
            setDashboardNavLabel(
                document.getElementById(DASHBOARD_NAV_ID) || entry,
                translated);
        }).catch(function () { /* keep authored fallback */ });
    }
    /// Inject a "Two-Factor Auth" item into the admin Dashboard left sidebar
    /// (where Achievements, File Transformation, etc live). Only fires when
    /// the user is on a /web/#!/dashboard route — out on the main app drawer
    /// the existing injectSidebar adds a user-facing entry instead.
    function injectDashboardNav() {
        try {
            var hash = (window.location.hash || '').toLowerCase();
            // Jellyfin admin dashboard hash routes look like #!/dashboard,
            // #!/plugins, #!/scheduledtasks etc. Match anything under
            // /web/#!/dashboard or the plugin pages it generates.
            if (hash.indexOf('dashboard') < 0 && hash.indexOf('plugin') < 0
                && hash.indexOf('scheduledtask') < 0 && hash.indexOf('users') < 0
                && hash.indexOf('library') < 0 && hash.indexOf('configuration') < 0
                && hash.indexOf('serveractivity') < 0 && hash.indexOf('apikeys') < 0) {
                return;
            }
            // SEC-L5: gate on admin status — non-admins shouldn't see the
            // entry at all (clicking it just lands on a "no permission" page,
            // but cosmetic-only links to admin pages are still confusing for
            // regular users). ApiClient.getCurrentUser is async; bail early
            // if it's not yet available.
            try {
                if (window.ApiClient && ApiClient.getCurrentUser) {
                    ApiClient.getCurrentUser().then(function(u) {
                        var isAdmin = u && u.Policy && u.Policy.IsAdministrator;
                        if (!isAdmin) return;
                        injectDashboardNavInner();
                    });
                    return;
                }
            } catch (e) { /* fall through */ }
            injectDashboardNavInner();
        } catch (outerE) {
            console.error('[2FA] injectDashboardNav outer error:', outerE);
        }
    }
    function injectDashboardNavInner() {
        try {
            // Dashboard sidebar uses .adminDrawerLogo + nav links with
            // class .navMenuOption inside .mainDrawerScrollSlider OR
            // newer Jellyfin 10.11: a React/MUI drawer whose rows are anchors
            // below a <ul>. Mobile and desktop can leave older, hidden drawer
            // trees mounted at the same time, so prefer the currently visible
            // Plugins/Extensions route instead of the first DOM match.
            var anchor = null;
            var fallbackAnchor = null;
            var navLinks = document.querySelectorAll('a.navMenuOption, a.navDrawer-button, a[href*="/dashboard"]');
            for (var i = 0; i < navLinks.length; i++) {
                var href = (navLinks[i].getAttribute('href') || '').toLowerCase();
                var t = (navLinks[i].textContent || '').trim().toLowerCase();
                // The route is locale-stable; the label is not ("Extensions"
                // in French, for example). Prefer href and retain the English
                // text fallback for older dashboard markup.
                if (href.indexOf('dashboard/plugins') >= 0
                    || href.indexOf('/plugins') >= 0
                    || t === 'plugins'
                    || t.indexOf('plugins') === 0) {
                    if (!fallbackAnchor) fallbackAnchor = navLinks[i];
                    if (navLinks[i].getClientRects().length > 0) {
                        anchor = navLinks[i];
                        break;
                    }
                }
            }
            anchor = anchor || fallbackAnchor;
            if (!anchor) return;

            var parent = anchor.parentElement;
            if (!parent) return;

            // A hidden legacy drawer and the active React drawer can coexist.
            // Keep exactly one entry, but move/recreate it beside the active
            // route when Jellyfin swaps drawer implementations.
            var existing = document.getElementById(DASHBOARD_NAV_ID);
            if (existing && existing.parentElement === parent
                && existing.previousElementSibling === anchor) {
                syncDashboardNavLanguage(existing);
                return;
            }
            if (existing) existing.remove();

            // Clone Jellyfin's native row so React/MUI spacing, touch target,
            // typography and responsive behavior remain identical to Plugins.
            var a = anchor.cloneNode(true);
            a.id = DASHBOARD_NAV_ID;
            a.href = serverUrl('web/index.html#/configurationpage?name=TwoFactorAuth');
            a.className = (anchor.className || 'navMenuOption emby-button')
                .replace(/\bMui-selected\b/g, '')
                .replace(/\s{2,}/g, ' ')
                .trim();
            a.removeAttribute('aria-current');
            a.setAttribute('role', 'menuitem');
            a.style.cursor = 'pointer';
            a.addEventListener('click', function (e) {
                e.preventDefault();
                // Plugin admin config page lives at the standard plugin
                // configuration URL — this drops into Jellyfin's normal
                // plugin-config view of our admin tabs.
                window.location.assign(serverUrl('web/index.html#/configurationpage?name=TwoFactorAuth'));
            });

            var label = a.querySelector('.MuiListItemText-primary, .navMenuOptionText');
            if (label) {
                label.textContent = T('tfa.login.nav_entry', 'Two-Factor Auth');
                label.setAttribute('data-i18n-key', 'tfa.login.nav_entry');
            } else {
                a.innerHTML =
                    '<span class="material-icons navMenuOptionIcon" style="font-family:Material Icons;" aria-hidden="true">security</span>' +
                    '<span class="navMenuOptionText" data-i18n-key="tfa.login.nav_entry">' + T('tfa.login.nav_entry', 'Two-Factor Auth') + '</span>';
            }

            var muiIcon = a.querySelector('.MuiListItemIcon-root');
            if (muiIcon) {
                muiIcon.innerHTML =
                    '<span class="material-icons" style="font-family:Material Icons;" aria-hidden="true">security</span>';
            } else {
                var legacyIcon = a.querySelector('.navMenuOptionIcon');
                if (legacyIcon) legacyIcon.textContent = 'security';
            }

            if (anchor.nextSibling) parent.insertBefore(a, anchor.nextSibling);
            else parent.appendChild(a);
            // [v2.5.12] (#79) translate the just-injected entry once the bundle
            // is available (it may have loaded after the i18n-ready event fired).
            try { if (window.tfaI18n) window.tfaI18n.applyTranslations(a); } catch (e) { /* ignore */ }
            syncDashboardNavLanguage(a);
        } catch (e) {
            console.error('[2FA] injectDashboardNav error:', e);
        }
    }

    function injectSidebar() {
        try {
            if (document.getElementById(SIDEBAR_ID)) return;
            var allItems = document.querySelectorAll('.navMenuOption');
            if (!allItems.length) return;

            // Anchor: prefer "Settings" / "User" related items, fall back to first nav item
            var anchorItem = null;
            var placement = 'after';
            for (var i = 0; i < allItems.length; i++) {
                var txt = (allItems[i].textContent || '').trim().toLowerCase();
                if (txt === 'settings' || txt === 'preferences' || txt === 'profile') {
                    anchorItem = allItems[i]; placement = 'after'; break;
                }
            }
            if (!anchorItem) {
                for (var j = 0; j < allItems.length; j++) {
                    var href = (allItems[j].getAttribute('href') || '').toLowerCase();
                    if (href.indexOf('mypreferencesmenu') >= 0 || href.indexOf('myprofile') >= 0) {
                        anchorItem = allItems[j]; placement = 'after'; break;
                    }
                }
            }
            if (!anchorItem) { anchorItem = allItems[0]; placement = 'before'; }

            var parent = anchorItem.parentElement;
            if (!parent) return;

            var a = document.createElement('a');
            a.id = SIDEBAR_ID;
            a.href = withLang(serverUrl('TwoFactorAuth/Setup'));
            a.className = anchorItem.className || 'navMenuOption emby-button';
            a.setAttribute('role', 'menuitem');
            a.style.cursor = 'pointer';
            // [v2.5.12] (#79) Recompute ?lang at CLICK time — the entry may be
            // injected before jellyfin-web finishes localizing (cold load), which
            // would otherwise bake in a stale ?lang=en.
            a.addEventListener('click', function () { try { a.href = withLang(serverUrl('TwoFactorAuth/Setup')); } catch (e) {} });
            a.innerHTML =
                '<span class="material-icons navMenuOptionIcon" style="font-family:Material Icons;" aria-hidden="true">security</span>' +
                '<span class="navMenuOptionText" data-i18n-key="tfa.login.nav_entry">' + T('tfa.login.nav_entry', 'Two-Factor Auth') + '</span>';

            if (placement === 'after') {
                if (anchorItem.nextSibling) parent.insertBefore(a, anchorItem.nextSibling);
                else parent.appendChild(a);
            } else {
                parent.insertBefore(a, anchorItem);
            }
            // [v2.5.12] (#79) translate the just-injected entry once the bundle
            // is available (it may have loaded after the i18n-ready event fired).
            try { if (window.tfaI18n) window.tfaI18n.applyTranslations(a); } catch (e) { /* ignore */ }

            console.log('[2FA] Sidebar entry inserted (anchor:', (anchorItem.textContent || '').trim(), placement + ')');
        } catch (e) {
            console.error('[2FA] injectSidebar error:', e);
        }
    }

    // ============================================================
    // 2b. [Jellyfin 12] Avatar menu entry + React preferences row.
    //
    // The "modern" layout, the default since 12.0, keeps .mainDrawer in the
    // DOM only so legacy scripts do not throw; it is hidden, so the sidebar
    // entry above exists and nobody sees it. The avatar menu (MUI Menu,
    // id "app-user-menu", mounted while closed) is where a user looks now:
    // clone its Profile item, place the entry right below, and point it at
    // the setup page with a real navigation (the clone carries no React
    // handler, and leaving the SPA is what the link does anyway). The
    // preferences page is still the legacy view inside the new shell, so
    // the tile below keeps working there once it stops anchoring on the
    // menu. Legacy layouts still get the drawer entry too.
    // ============================================================

    function isInsideUserMenu(el) {
        try { return !!(el && el.closest && el.closest('#app-user-menu')); } catch (e) { return false; }
    }


    function setupHref() {
        return withLang(serverUrl('TwoFactorAuth/Setup'));
    }

    function decorateClonedRow(row, id, labelKey, labelFallback) {
        row.id = id;
        row.removeAttribute('aria-current');
        row.className = (row.className || '').replace(/\bMui-selected\b/g, '').replace(/\s{2,}/g, ' ').trim();
        var link = row.tagName === 'A' ? row : row.querySelector('a');
        if (link) {
            link.setAttribute('href', setupHref());
            link.removeAttribute('aria-current');
            link.className = (link.className || '').replace(/\bMui-selected\b/g, '').replace(/\s{2,}/g, ' ').trim();
            // Recompute ?lang at click time, like the drawer entry (#79).
            link.addEventListener('click', function () { try { link.setAttribute('href', setupHref()); } catch (e) {} });
        }
        var icon = row.querySelector('.MuiListItemIcon-root');
        if (icon) {
            icon.innerHTML = '<span class="material-icons" aria-hidden="true" style="font-family:Material Icons;font-size:24px;line-height:1;">security</span>';
        }
        var label = row.querySelector('.MuiListItemText-primary') || row.querySelector('.MuiListItemText-root .MuiTypography-root') || row.querySelector('.MuiListItemText-root');
        if (label) {
            label.textContent = T(labelKey, labelFallback);
            label.setAttribute('data-i18n-key', labelKey);
        }
        try { if (window.tfaI18n) window.tfaI18n.applyTranslations(row); } catch (e) { /* ignore */ }
        return row;
    }

    function injectUserMenu() {
        try {
            var menu = document.getElementById('app-user-menu');
            if (!menu) return;
            var list = menu.querySelector('ul[role="menu"]') || menu.querySelector('ul.MuiList-root');
            if (!list) return;
            var existing = document.getElementById(USER_MENU_ID);
            if (existing && existing.parentNode === list) return;
            if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
            var profile = list.querySelector('a[href*="/userprofile"]');
            var template = profile || list.querySelector('a.MuiMenuItem-root') || list.querySelector('li.MuiMenuItem-root');
            if (!template) return;
            var item = decorateClonedRow(template.cloneNode(true), USER_MENU_ID, 'tfa.login.nav_entry', 'Two-Factor Auth');
            if (profile && profile.nextSibling) list.insertBefore(item, profile.nextSibling);
            else list.appendChild(item);
            console.log('[2FA] Avatar menu entry inserted below Profile');
        } catch (e) {
            console.error('[2FA] injectUserMenu error:', e);
        }
    }


    // ============================================================
    // 3. Settings page tile — for users who land on the user
    //    preferences page rather than open the side drawer.
    // ============================================================

    function injectSettingsTile() {
        try {
            var hash = (window.location.hash || '').toLowerCase();
            var onPrefsPage = hash.indexOf('mypreferencesmenu') >= 0
                || hash.indexOf('userprofile') >= 0
                || hash.indexOf('myprofile') >= 0
                || hash.indexOf('preferences') >= 0;
            if (!onPrefsPage) return;
            var existingTile = document.getElementById(SETTINGS_TILE_ID);
            if (existingTile) {
                // [Jellyfin 12] A tile that ended up inside the avatar menu
                // (see below) is worthless there and blocks the real one.
                if (!isInsideUserMenu(existingTile)) return;
                if (existingTile.parentNode) existingTile.parentNode.removeChild(existingTile);
            }

            // Find Profile to anchor placement. We intentionally do NOT clone
            // any sibling tile's markup — themes (JellyFlare / StarTrack /
            // KefinTweaks) inject extra glyphs via CSS selectors matched on
            // href, class, or inner material-icons text. Every clone we tried
            // leaked at least one decorative icon. Building from scratch with
            // only Jellyfin's base classes avoids all theme targeting.
            var profile = null;
            // [v2.5.14] (#101) Anchor primarily by HREF, not by the literal English
            // word "profile". The text-only match silently failed on every
            // non-English Jellyfin UI (e.g. "Profil"/"Perfil"/"プロフィール"), which
            // is why the "Two-Factor Authentication" entry went missing from the
            // user-preferences list for affected users. Hrefs are locale-stable.
            // [Jellyfin 12] The avatar menu is an MUI Menu that stays mounted
            // while closed, and its Profile item matches these selectors (and
            // the English text fallback) before the page has rendered its own
            // rows. Anchoring there put the tile inside the closed menu, where
            // React dropped it on the next open, and the early return above
            // then kept the real list without a tile. Never anchor inside it.
            var hrefCandidates = document.querySelectorAll(
                'a[href*="myprofile"], a[href*="mypreferencesmenu"], a[href*="userprofile"]');
            for (var hi = 0; hi < hrefCandidates.length; hi++) {
                if (!isInsideUserMenu(hrefCandidates[hi])) { profile = hrefCandidates[hi]; break; }
            }
            if (!profile) {
                var all = document.querySelectorAll('a, button');
                for (var i = 0; i < all.length; i++) {
                    if (isInsideUserMenu(all[i])) continue;
                    var txt = (all[i].textContent || '').trim().toLowerCase();
                    if (txt === 'profile' || txt.indexOf('profile') === 0) {
                        profile = all[i];
                        break;
                    }
                }
            }
            if (!profile) {
                // Last resort: anchor to any other preferences sub-page link so the
                // tile still lands in the list even when neither href nor English
                // text matched.
                var lastResort = document.querySelectorAll(
                    'a[href*="mypreferences"], a[href*="#/myprofile"], a[href*="quickconnect"]');
                for (var li = 0; li < lastResort.length; li++) {
                    if (!isInsideUserMenu(lastResort[li])) { profile = lastResort[li]; break; }
                }
            }
            if (!profile) {
                console.warn('[2FA] injectSettingsTile: no profile/preferences anchor found — '
                    + 'Two-Factor entry not injected (issue #101). hash=' + (window.location.hash || ''));
                return;
            }

            // Walk up from Profile to the real row (direct child of the list).
            var template = profile;
            var container = profile.parentElement;
            while (container && container !== document.body) {
                var siblingTiles = 0;
                var children = container.children || [];
                for (var j = 0; j < children.length; j++) {
                    var c = children[j];
                    if (c === template) continue;
                    var tn = c.tagName ? c.tagName.toLowerCase() : '';
                    if (tn === 'a' || tn === 'button' || (c.className && /listItem|cardBox|button-link/i.test(c.className))) {
                        siblingTiles++;
                        if (siblingTiles >= 1) break;
                    }
                }
                if (siblingTiles >= 1) break;
                template = container;
                container = container.parentElement;
            }
            if (!container || container === document.body) return;

            // Build from scratch. Use Jellyfin's base listItem classes (the
            // same set the stock UI uses when themes aren't active) so layout
            // inherits the drawer's row spacing without matching theme rules.
            var tile = document.createElement('a');
            tile.id = SETTINGS_TILE_ID;
            // Don't set href — Jellyfin's emby-linkbutton + router would
            // rewrite /TwoFactorAuth/Setup to /web/index.html#/TwoFactorAuth/Setup,
            // which is a SPA route and 404s. Use a click handler for a hard
            // navigation that leaves the SPA entirely.
            tile.style.cursor = 'pointer';
            tile.addEventListener('click', function (e) {
                e.preventDefault();
                window.location.assign(withLang(serverUrl('TwoFactorAuth/Setup')));
            });
            tile.className = 'listItem listItem-border listItem-button';
            tile.innerHTML =
                '<span class="material-icons listItemIcon listItemIcon-transparent" aria-hidden="true" style="font-family:\'Material Icons\';">security</span>' +
                '<div class="listItemBody">' +
                    '<div class="listItemBodyText" data-i18n-key="tfa.login.settings_tile">' + T('tfa.login.settings_tile', 'Two-Factor Authentication') + '</div>' +
                '</div>' +
                '<span class="material-icons" aria-hidden="true" style="font-family:\'Material Icons\';margin-left:auto;opacity:0.5;">chevron_right</span>';

            if (template.nextSibling) container.insertBefore(tile, template.nextSibling);
            else container.appendChild(tile);
            try { if (window.tfaI18n) window.tfaI18n.applyTranslations(tile); } catch (e) { /* ignore */ }
            console.log('[2FA] Settings tile inserted next to Profile');
        } catch (e) {
            console.error('[2FA] injectSettingsTile error:', e);
        }
    }

    // ============================================================
    // 4. (Existing) Login-form button — backup affordance
    // ============================================================

    function addStyles() {
        if (document.getElementById(STYLE_ID)) return;
        var style = document.createElement('style');
        style.id = STYLE_ID;
        style.textContent =
            '#' + BUTTON_ID + ' {' +
                'display:block;box-sizing:border-box;width:100%;' +
                'padding:0.9em 1em;margin-top:0.5em;' +
                'background:transparent;color:inherit;' +
                'border:1px solid rgba(255,255,255,0.2);border-radius:0.2em;' +
                'font-family:inherit;font-size:inherit;font-weight:inherit;line-height:inherit;letter-spacing:inherit;' +
                'text-transform:inherit;text-decoration:none;text-align:center;' +
                'cursor:pointer;-webkit-appearance:none;appearance:none;' +
                'transition:background-color 0.15s ease;' +
            '}' +
            '#' + BUTTON_ID + ':hover { background:rgba(255,255,255,0.08); }' +
            '#' + BUTTON_ID + ' .tfa-icon { margin-right:0.4em;vertical-align:middle; }';
        document.head.appendChild(style);
    }
    function isLoginPage() {
        var hash = window.location.hash || '';
        return hash.indexOf('login') >= 0 || hash === '' || hash === '#';
    }
    function findUsernameInput() {
        return document.querySelector('input#txtManualName, input[name="username"], input#username, .manualLoginForm input[type="text"]:not([type="password"])');
    }
    function findUsername() {
        var input = findUsernameInput();
        return input && input.value ? input.value.trim() : '';
    }
    // A stock Web client can select another server without reloading the shell.
    // Include the mount path so two servers at the same origin stay distinct.
    var _tfaPublicCfg = null;
    var clientConfig = null;
    var namedServerConfig = null;
    var stockWeb = /\/web(?:\/|$)/i.test(window.location.pathname);
    var scriptSrc = document.currentScript && document.currentScript.src;
    var shellConfigUrl = stockWeb && (scriptSrc
        ? scriptSrc.split(/[?#]/)[0].replace(/[^/]+$/, 'public-config')
        : absoluteHref(jellyfinBasePath() + '/TwoFactorAuth/public-config'));

    // Anchor resolution also works before a WebView has loaded its URL polyfill.
    function absoluteHref(path) {
        var anchor = document.createElement('a');
        anchor.href = path;
        return anchor.href;
    }

    function publicConfigUrl() {
        if (shellConfigUrl && !window.ApiClient) return shellConfigUrl;
        return absoluteHref(serverUrl('TwoFactorAuth/public-config'));
    }

    // A named stock login route uses getOrCreateApiClient(serverid), which
    // can differ from window.ApiClient until sign-in succeeds. Resolve only
    // an address in Jellyfin's own saved servers, using its connection mode.
    function loginConfigUrl(activeUrl) {
        var id = getQueryParam('serverid', true);
        if (!id) return activeUrl;
        try {
            id = id.toLowerCase();
            var api = window.ApiClient;
            if (api && typeof api.serverId === 'function' && String(api.serverId()).toLowerCase() === id) return activeUrl;
            var servers = JSON.parse(localStorage.getItem('jellyfin_credentials')).Servers;
            var server;
            for (var i = 0; i < servers.length; i++) {
                if (servers[i] && String(servers[i].Id).toLowerCase() === id) {
                    server = servers[i];
                    break;
                }
            }
            if (!server) return null;
            var address;
            switch (server.LastConnectionMode) {
                case 0: address = server.LocalAddress; break;
                case 1: address = server.RemoteAddress; break;
                case 2: address = server.ManualAddress; break;
                default: address = server.ManualAddress || server.LocalAddress || server.RemoteAddress;
            }
            if (typeof address !== 'string' || !/^https?:\/\/[^/?#@\\]+(?:\/[^?#\\]*)?$/i.test(address)) return null;
            return absoluteHref(address).replace(/\/+$/, '') + '/TwoFactorAuth/public-config';
        } catch (e) { return null; }
    }

    function requestPublicConfig(url) {
        var request = {url: url, value: null};
        request.promise = fetch(url)
            .then(function (r) {
                if (!r.ok) throw new Error('HTTP ' + r.status);
                return r.json().catch(function () {
                    throw new Error('not JSON' + (r.redirected ? ', redirected to ' + r.url : ''));
                });
            })
            .catch(function (e) {
                console.warn('[2FA] Could not read TwoFactorAuth/public-config (' + ((e && e.message) || e) + ').');
                return {};
            })
            .then(function (config) {
                request.value = config || {};
                if (request === clientConfig) _tfaPublicCfg = request.value;
                if (request === clientConfig || request === namedServerConfig) applyPasswordLoginGate();
                return request.value;
            });
        return request;
    }

    function fetchTfaPublicConfig() {
        var url = publicConfigUrl();
        if (!clientConfig || clientConfig.url !== url) {
            clientConfig = namedServerConfig && namedServerConfig.url === url ? namedServerConfig : requestPublicConfig(url);
            _tfaPublicCfg = clientConfig.value;
        }
        return clientConfig.promise;
    }

    var gateRulesInstalled;
    var credentialObserver;
    var revealedServers = Object.create(null);
    var gateUrl;
    var gateWasLogin;
    var pendingUrl;
    var pendingTimer;

    function installGateRules() {
        try {
            // Only :has() can pick a credential wrapper by what it holds. The stock
            // form starts with a heading div, so a positional rule would miss the
            // password wrapper. Without :has(), the element fallback hides it.
            if (!(window.CSS && window.CSS.supports('selector(:has(*))'))) return false;
            var form = 'html.tfa-pw-gated .manualLoginForm > ';
            var sheet = new CSSStyleSheet();
            sheet.insertRule(form + '.inputContainer:has(#txtManualName, input[name="username"], #username, input[type="password"]),'
                + form + 'button[type="submit"]{display:none !important}');
            document.adoptedStyleSheets = document.adoptedStyleSheets.concat(sheet);
            return sheet.cssRules.length === 1 && document.adoptedStyleSheets.indexOf(sheet) >= 0;
        } catch (e) { return false; }
    }

    // Engines without constructable sheets or :has() still get the gate on insertion.
    // Mutation observers run before the next paint, including on a SPA remount.
    function hideCredentialElements() {
        var elements = document.querySelectorAll('.manualLoginForm input#txtManualName, .manualLoginForm input#username, '
            + '.manualLoginForm input[name="username"], .manualLoginForm input[type="password"], .manualLoginForm button[type="submit"]');
        for (var i = 0; i < elements.length; i++) {
            var el = elements[i];
            if (el.tagName === 'INPUT') el = el.closest('.inputContainer') || el;
            if (!el.hasAttribute('data-tfa-pw-display')) el.setAttribute('data-tfa-pw-display', el.style.display);
            el.style.display = 'none';
        }
    }

    function setPasswordGate(gated) {
        document.documentElement.classList.toggle('tfa-pw-gated', gated);
        if (gateRulesInstalled === undefined && gated) gateRulesInstalled = installGateRules();
        if (gateRulesInstalled !== false) return;
        if (gated) {
            hideCredentialElements();
            if (!credentialObserver && typeof MutationObserver !== 'undefined') {
                credentialObserver = new MutationObserver(hideCredentialElements);
                credentialObserver.observe(document.documentElement, {childList: true, subtree: true});
            }
        } else {
            if (credentialObserver) credentialObserver.disconnect();
            credentialObserver = null;
            var hidden = document.querySelectorAll('.manualLoginForm [data-tfa-pw-display]');
            for (var i = 0; i < hidden.length; i++) {
                hidden[i].style.display = hidden[i].getAttribute('data-tfa-pw-display');
                hidden[i].removeAttribute('data-tfa-pw-display');
            }
        }
    }

    function waitingForPolicy(url) {
        if (url !== pendingUrl) {
            clearTimeout(pendingTimer);
            pendingUrl = url;
            pendingTimer = url && setTimeout(function () {
                pendingTimer = null;
                applyPasswordLoginGate();
            }, 2500);
        }
        return !!pendingTimer;
    }

    if (stockWeb) {
        applyPasswordLoginGate(true);
        // Native submit saves this too. OIDC navigates away or starts its
        // device flow without submitting, so capture the actual user change.
        document.addEventListener('change', function (event) {
            var box = event.target;
            if (!box || !box.matches || !box.matches('.manualLoginForm .chkRememberLogin')) return;
            try { localStorage.setItem('enableAutoLogin', String(box.checked)); } catch (e) { /* storage blocked */ }
        });
    }

    // jellyfin-web keeps earlier views in the DOM, hidden. Entering login again
    // (e.g. the header logo -> #/login?serverid=...) builds a NEW #loginPage
    // while the old one, holding our injected nodes, stays hidden - so a
    // document-wide id guard found the stale node and the visible form got
    // nothing. Resolve the login view that is actually on screen.
    function visibleLoginRoot() {
        try {
            var pages = document.querySelectorAll('[id="loginPage"]');
            // Jellyfin Web's viewContainer marks every view but the selected or restored
            // one with .hide. Prefer that view: under a strict style-src policy the inline
            // .hide rule is blocked and hidden views keep their layout box.
            var boxed = null;
            for (var i = 0; i < pages.length; i++) {
                if (!pages[i].getClientRects().length) continue;
                if (!pages[i].classList.contains('hide')) return pages[i];
                if (!boxed) boxed = pages[i];
            }
            if (boxed) return boxed;
        } catch (e) { /* ignore */ }
        return document;
    }
    // Returns the injected node if it lives in the visible login view; a copy
    // stranded in a hidden view is removed so it can be injected again.
    function liveInjected(id, root) {
        var el = document.getElementById(id);
        if (!el) return null;
        if (root === document || root.contains(el)) return el;
        el.remove();
        return liveInjected(id, root);
    }

    function applyPasswordLoginGate(bootstrap) {
        if (!stockWeb) return;
        var activeUrl = publicConfigUrl();
        var url = loginConfigUrl(activeUrl);
        var login = isLoginPage();
        gateUrl = url;
        gateWasLogin = login;
        if (login && !bootstrap) fetchTfaPublicConfig();
        var policy = clientConfig;
        if (url !== activeUrl) {
            if (url && login && !bootstrap && (!namedServerConfig || namedServerConfig.url !== url)) namedServerConfig = requestPublicConfig(url);
            policy = namedServerConfig;
        }
        var config = policy && policy.url === url && policy.value;
        var disabled = config && typeof config.passwordLoginDisabled === 'boolean'
            ? config.passwordLoginDisabled : url === shellConfigUrl && window.__tfaPasswordLoginDisabled === true;
        var pending = waitingForPolicy(login && url && url !== shellConfigUrl && !config ? url : null);
        var gated = disabled && !revealedServers[url];
        setPasswordGate(!!(pending || gated));
        if (bootstrap || !login) return;

        var loginRoot = visibleLoginRoot();
        var link = liveInjected('__tfa_pw_reveal', loginRoot);
        if (link && link.tfaConfigUrl !== url) { link.remove(); link = null; }
        if (!gated) {
            if (link) link.remove();
            return;
        }
        var form = loginRoot.querySelector('.manualLoginForm');
        if (!form || link) return;
        link = document.createElement('a');
        link.id = '__tfa_pw_reveal';
        link.tfaConfigUrl = url;
        link.href = '#';
        link.textContent = (config && config.passwordLoginRevealText) || T('tfa.login.pw_reveal', 'Sign in with a password instead');
        // tfa-i18n may still be loading here; let 'tfa-i18n-ready' re-translate the fallback.
        if (!(config && config.passwordLoginRevealText)) link.setAttribute('data-i18n-key', 'tfa.login.pw_reveal');
        link.style.cssText = 'display:block;margin-top:12px;text-align:center;color:#7d828b;font-size:13px;cursor:pointer;';
        link.addEventListener('click', function (e) {
            e.preventDefault();
            if (loginConfigUrl(publicConfigUrl()) !== url) { applyPasswordLoginGate(); return; }
            revealedServers[url] = true;
            setPasswordGate(false);
            link.remove();
            var username = form.querySelector('input#txtManualName, input[name="username"], input#username');
            if (username) username.focus();
        });
        form.appendChild(link);
    }

    // [v2.5.11] (#71, ZEROX7) "Forgot password?" link → reveals a small inline
    // form that emails a one-time reset link. Shown only when the server reports
    // recovery is enabled (EnablePasswordRecovery + SMTP configured). The
    // response is always generic, so this can't be used to probe for accounts.
    function addForgotPasswordLink() {
        if (!isLoginPage() || _tfaPublicCfg === null) return;
        if (!_tfaPublicCfg.passwordRecoveryEnabled) return;
        var form = document.querySelector('.manualLoginForm') || document.querySelector('form');
        if (!form || document.getElementById('__tfa_forgot')) return;
        var wrap = document.createElement('div');
        wrap.id = '__tfa_forgot';
        wrap.style.cssText = 'margin-top:12px;text-align:center;';
        var link = document.createElement('a');
        link.href = '#';
        link.setAttribute('data-i18n-key', 'tfa.login.forgot');
        link.textContent = T('tfa.login.forgot', 'Forgot password?');
        link.style.cssText = 'color:#7d828b;font-size:13px;cursor:pointer;';
        var panel = document.createElement('div');
        panel.style.cssText = 'display:none;margin-top:10px;text-align:left;';
        panel.innerHTML =
            '<input id="__tfa_forgot_id" type="text" placeholder="' + T('tfa.login.forgot_id_ph', 'Username or email') + '" data-i18n-placeholder="tfa.login.forgot_id_ph" autocomplete="username" style="width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #2a2d33;background:#0e1014;color:#e6e6e6;" />'
            + '<button id="__tfa_forgot_send" type="button" class="raised block emby-button" data-i18n-key="tfa.login.forgot_send" style="margin-top:8px;width:100%;">' + T('tfa.login.forgot_send', 'Email me a reset link') + '</button>'
            + '<div id="__tfa_forgot_msg" style="margin-top:8px;font-size:13px;color:#aeb4bd;"></div>';
        link.addEventListener('click', function (e) {
            e.preventDefault();
            panel.style.display = (panel.style.display === 'none') ? 'block' : 'none';
        });
        wrap.appendChild(link);
        wrap.appendChild(panel);
        form.appendChild(wrap);
        panel.querySelector('#__tfa_forgot_send').addEventListener('click', function () {
            var idv = (panel.querySelector('#__tfa_forgot_id').value || '').trim();
            var m = panel.querySelector('#__tfa_forgot_msg');
            if (!idv) { m.textContent = T('tfa.login.forgot_enter_id', 'Enter your username or email first.'); return; }
            m.textContent = T('tfa.login.sending', 'Sending…');
            // [#251] With the page's cookies too, or an access layer in front
            // keeps the request from reaching Jellyfin.
            fetch(serverUrl('TwoFactorAuth/PasswordReset/Request'), {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ Identifier: idv })
            }).then(function (r) { return r.json().catch(function () { return {}; }); })
              .then(function (j) { m.textContent = (j && j.message) || T('tfa.login.reset_sent', 'If an account exists, a reset link has been sent.'); })
              .catch(function () { m.textContent = T('tfa.login.reset_sent', 'If an account exists, a reset link has been sent.'); });
        });
    }

    // [v2.5.12] (#80, ZEROX7) When the plugin offers its OWN password recovery
    // (#71 reset-link flow, surfaced by addForgotPasswordLink), Jellyfin's native
    // "Forgot password?" link is redundant and confusing — it kicks off Jellyfin's
    // built-in reset which the admin may not have wired up. Hide the native link
    // whenever our recovery is enabled, leaving only the plugin's flow. Our own
    // link lives inside #__tfa_forgot, so it is never matched here.
    function hideNativeForgotPassword() {
        if (!isLoginPage() || _tfaPublicCfg === null) return;
        // [v2.5.12] (#80) only when our recovery is on AND the admin left the
        // "hide built-in link" sub-option enabled (default on).
        if (!_tfaPublicCfg.passwordRecoveryEnabled) return;
        if (_tfaPublicCfg.hideBuiltInForgotPassword === false) return;
        try {
            var native = document.querySelectorAll('.btnForgotPassword');
            for (var i = 0; i < native.length; i++) {
                if (!native[i].closest('#__tfa_forgot')) native[i].style.display = 'none';
            }
            // Fallback: themes/older builds may not use .btnForgotPassword — match
            // an anchor whose visible text is the native "Forgot password" label,
            // skipping our own injected link.
            var anchors = document.querySelectorAll('.manualLoginForm a, form a, a[is="emby-linkbutton"]');
            for (var j = 0; j < anchors.length; j++) {
                var a = anchors[j];
                if (a.closest('#__tfa_forgot')) continue;
                var t = (a.textContent || '').trim().toLowerCase();
                if (t === 'forgot password' || t === 'forgot password?') a.style.display = 'none';
            }
        } catch (e) { /* ignore */ }
    }

    // [v2.5.16] (#79, ZEROX7) Hide the native "Forgot password" control when there
    // is no visible password field to recover — e.g. password login is hidden
    // (OIDC-only mode) or collapsed behind "Sign in with a password instead". A
    // reset link is meaningless when the user has no password box to type into.
    // Only acts when NO visible password input exists, so normal password logins
    // are untouched.
    function hideForgotPasswordWhenNoPassword() {
        if (!isLoginPage()) return;
        try {
            var pw = document.querySelector('input[type="password"]');
            if (pw && pw.offsetParent !== null) return; // a password field is visible — leave it
            var native = document.querySelectorAll('.btnForgotPassword');
            for (var i = 0; i < native.length; i++) {
                if (!native[i].closest('#__tfa_forgot')) native[i].style.display = 'none';
            }
        } catch (e) { /* ignore */ }
    }

    // [v2.5.16] (#79, ZEROX7) Opt-in: move the injected login links (OIDC / 2FA /
    // passkey) to just below Jellyfin's "Use Quick Connect" button, in that order.
    // Default off (flag from public config). Idempotent + theme-safe: if Quick
    // Connect isn't found it leaves the links where they are. Runs each inject tick.
    function repositionLinksBelowQuickConnect() {
        try {
            if (!_tfaPublicCfg || !_tfaPublicCfg.loginLinksBelowQuickConnect) return;
            var qc = document.querySelector('.btnQuick');
            if (!qc || qc.offsetParent === null || !qc.parentNode) return;
            var after = qc;
            [PROXY_BUTTON_ID, OIDC_BUTTONS_ID, BUTTON_ID, '__twofactor_passkey_btn'].forEach(function (id) {
                var el = document.getElementById(id);
                if (!el) return;
                if (after.nextSibling !== el) { after.parentNode.insertBefore(el, after.nextSibling); }
                after = el;
            });
        } catch (e) { /* ignore */ }
    }

    function addLoginButton() {
        if (!isLoginPage()) return;
        // [v2.5.7] (issue #48 feature, Gaarindor): while the public-config
        // fetch is in flight (_tfaPublicCfg === null) skip injecting — the
        // next polling tick will re-enter once the response arrives.
        if (_tfaPublicCfg === null) { fetchTfaPublicConfig(); return; }
        // [v2.5.11] (#71) add the "Forgot password?" affordance when enabled.
        addForgotPasswordLink();
        // [v2.5.12] (#80) hide Jellyfin's native forgot-password link when ours is active.
        hideNativeForgotPassword();
        // [v2.5.16] (#79) also hide it when there's no visible password field at all.
        hideForgotPasswordWhenNoPassword();
        var hideTwoFa = !!_tfaPublicCfg.hideBuiltInTwoFactorButton;
        var hidePasskey = !!_tfaPublicCfg.hideBuiltInPasskeyButton;
        var signInBtn = document.querySelector('.manualLoginForm button[type="submit"], .manualLoginForm .raised, form button[type="submit"]');
        if (!signInBtn) return;
        // [v2.5.7] (issue #48): if the admin re-enabled a button on a page
        // that already rendered with it hidden (or vice versa) the existing
        // node needs to be torn down before we re-evaluate. Cheap idempotent
        // cleanup — removes only if present.
        var existingTwoFa = document.getElementById(BUTTON_ID);
        var existingPasskey = document.getElementById('__twofactor_passkey_btn');
        if (hideTwoFa && existingTwoFa) existingTwoFa.remove();
        if (hidePasskey && existingPasskey) existingPasskey.remove();

        if (!hideTwoFa && !existingTwoFa) {
            addStyles();
            var btn = document.createElement('a');
            btn.id = BUTTON_ID;
            // A plain anchor, like the SSO buttons. With is="emby-linkbutton",
            // jellyfin-web also sends the click to its hash router, which
            // records /web/#/TwoFactorAuth/Login (a route it does not have) in
            // the history. Add the classes that upgrade used to add instead.
            btn.className = (signInBtn.className || 'raised block').replace(/button-submit|button-cancel|emby-button/g, '').trim();
            btn.classList.add('emby-button');
            if (document.documentElement.classList.contains('layout-tv')) btn.classList.add('show-focus');
            btn.innerHTML = '<span class="tfa-icon">🔐</span><span data-i18n-key="tfa.login.btn_2fa">' + T('tfa.login.btn_2fa', 'Sign in with Two-Factor Authentication') + '</span>';
            btn.href = withLang(serverUrl('TwoFactorAuth/Login'));
            (function () {
                function updateHref() {
                    var u = findUsername();
                    btn.href = withLang(serverUrl(u
                        ? 'TwoFactorAuth/Login?username=' + encodeURIComponent(u)
                        : 'TwoFactorAuth/Login'));
                }
                btn.addEventListener('click', function (e) { e.preventDefault(); updateHref(); window.location.assign(btn.href); });
                var userInput = document.querySelector('input#txtManualName, input[name="username"], input#username');
                if (userInput) ['input', 'change', 'blur'].forEach(function (ev) { userInput.addEventListener(ev, updateHref); });
            })();
            var parent = signInBtn.parentNode;
            if (signInBtn.nextSibling) parent.insertBefore(btn, signInBtn.nextSibling);
            else parent.appendChild(btn);
        }

        // Passkey button: anchor below the 2FA button when present, else
        // below the Jellyfin sign-in button directly. addPasskeyButton
        // returns early if the existing node is already present.
        if (!hidePasskey) {
            var anchorAbove = document.getElementById(BUTTON_ID) || signInBtn;
            addStyles();
            addPasskeyButton(signInBtn, anchorAbove);
        }

        // [v2.5.16] (#79) optionally relocate the injected links below Quick Connect.
        repositionLinksBelowQuickConnect();
    }

    // v2.1: passkey primary login button — sits below the 2FA button. Click
    // takes the username from the form, asks the server for assertion options,
    // runs navigator.credentials.get, posts the signed assertion back, gets a
    // bridge token and signs in with it (signInWithBridgeToken).
    // [#319] With the username field empty, the browser offers the passkeys it
    // holds for this site and the server names the account of the one picked,
    // which is then signed in.
    function addPasskeyButton(signInBtn, twoFaBtn) {
        if (document.getElementById('__twofactor_passkey_btn')) return;
        // Only show when WebAuthn is available in a secure context.
        if (!(window.isSecureContext && window.PublicKeyCredential)) return;

        var btn = document.createElement('a');
        btn.id = '__twofactor_passkey_btn';
        btn.setAttribute('is', 'emby-linkbutton');
        btn.className = twoFaBtn.className;
        btn.innerHTML = '<span class="tfa-icon">🔑</span><span data-i18n-key="tfa.login.btn_passkey">' + T('tfa.login.btn_passkey', 'Sign in with passkey') + '</span>';
        btn.style.cursor = 'pointer';
        btn.href = '#';
        btn.addEventListener('click', async function(e) {
            e.preventDefault();
            var u = findUsername();
            var orig = btn.innerHTML;
            var verified = false;
            btn.innerHTML = '<span class="tfa-icon">🔑</span>Waiting for authenticator…';
            try {
                var begin = await fetch(serverUrl('TwoFactorAuth/Passkey/LoginBegin'), {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ Username: u }),
                });
                if (!begin.ok) {
                    var err = await begin.json().catch(function(){return{};});
                    throw new Error(err.message || proxyError(begin) || ('HTTP ' + begin.status));
                }
                var beginBody = await begin.json();
                var opts = JSON.parse(beginBody.options);
                opts.challenge = b64uToBytes(opts.challenge);
                if (opts.allowCredentials) opts.allowCredentials.forEach(function(c){ c.id = b64uToBytes(c.id); });
                var assertion = await navigator.credentials.get({ publicKey: opts });
                var resp = {
                    id: assertion.id, rawId: bytesToB64u(assertion.rawId), type: assertion.type,
                    response: {
                        authenticatorData: bytesToB64u(assertion.response.authenticatorData),
                        clientDataJSON: bytesToB64u(assertion.response.clientDataJSON),
                        signature: bytesToB64u(assertion.response.signature),
                        userHandle: assertion.response.userHandle ? bytesToB64u(assertion.response.userHandle) : null,
                    },
                };
                var complete = await fetch(serverUrl('TwoFactorAuth/Passkey/LoginComplete'), {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ Username: u, Nonce: beginBody.nonce, Response: JSON.stringify(resp) }),
                });
                if (!complete.ok) {
                    var err2 = await complete.json().catch(function(){return{};});
                    throw new Error(err2.message || proxyError(complete) || 'Passkey verification failed');
                }
                var data = await complete.json();
                verified = true;
                var signedIn = signInWithBridgeToken(signInBtn, data.username, data.token);
                if (signedIn) {
                    await signedIn;
                    return;
                }
                console.warn('[2FA] Cannot sign in through the Jellyfin Web ApiClient on this page; submitting the login form with the passkey token instead.');
                // Fallback: stuff the bridge token into the password field and
                // submit the standard Jellyfin form. TwoFactorAuthProvider sees
                // the token prefix and accepts the login with no further challenge.
                var passInput = document.querySelector('input#txtManualPassword, input[name="password"], input#password');
                if (!passInput) throw new Error('Password field not found');
                if (!u) {
                    var nameInput = findUsernameInput();
                    if (!nameInput) throw new Error('Username field not found');
                    nameInput.value = data.username;
                    nameInput.dispatchEvent(new Event('input', { bubbles: true }));
                }
                passInput.value = data.token;
                passInput.dispatchEvent(new Event('input', { bubbles: true }));
                signInBtn.click();
            } catch (err) {
                btn.innerHTML = orig;
                var detail = err && err.message ? err.message : err;
                // Jellyfin answers 403 after accepting the token when the
                // account may not sign in from here, which retrying cannot fix.
                if (err && err.signInRefused) {
                    alert(T('tfa.login.oidc_refused', 'Jellyfin refused this account here. An administrator can check it under Dashboard > Users: remote connections, a disabled account, allowed hours, allowed devices or the session limit. A reverse proxy in front of Jellyfin can also refuse the request.'));
                    return;
                }
                // A passkey registered without discoverable storage is never
                // offered here, so point to the username path that still works.
                alert(u || verified ? 'Passkey sign-in failed: ' + detail
                    : T('tfa.login.passkey_usernameless_failed', 'Passkey sign-in failed. If your passkey was not offered, type your username first and try again.') + '\n\n' + detail);
            }
        });
        var parent = twoFaBtn.parentNode;
        if (twoFaBtn.nextSibling) parent.insertBefore(btn, twoFaBtn.nextSibling);
        else parent.appendChild(btn);
    }

    // [#NEW_ISSUE] Sign in with a bridge token the way Jellyfin Web's login
    // page does once its form has been read, and the way its Quick Connect
    // button does: ApiClient.authenticateUserByName stores the session, then
    // Dashboard switches to that client and opens the page the login route was
    // asked to return to. The token never touches the password field: a
    // password manager watching that field offered to save each single-use
    // token as the account's new password. Returns null when this Jellyfin Web
    // lacks what that needs, so the caller can submit the form instead.
    function signInWithBridgeToken(signInBtn, username, token) {
        var apiClient = window.ApiClient;
        var dashboard = window.Dashboard;
        if (!apiClient || typeof apiClient.authenticateUserByName !== 'function'
            || !dashboard || typeof dashboard.onServerChanged !== 'function'
            || typeof dashboard.navigate !== 'function') return null;
        // Parsed like Jellyfin Web parses the login route's own parameters:
        // when a key repeats, the last value wins.
        var hash = window.location.hash || '';
        var params = {};
        new URLSearchParams(hash.indexOf('?') < 0 ? '' : hash.substring(hash.indexOf('?') + 1))
            .forEach(function (value, key) { params[key] = value; });
        // A route naming another server signs in through that server's client,
        // which only Jellyfin Web can reach.
        var serverId = params.serverid;
        if (serverId && (typeof apiClient.serverId !== 'function' || apiClient.serverId() !== serverId)) return null;
        var form = signInBtn.closest ? signInBtn.closest('form') : null;
        var remember = form ? form.querySelector('.chkRememberLogin') : null;
        // The form's submit handler saves "Remember me" here, and Jellyfin Web
        // drops the stored session on its next start when it is off.
        if (remember) {
            try { localStorage.setItem('enableAutoLogin', String(!!remember.checked)); } catch (e) { /* storage blocked */ }
        }
        var target = '/home';
        if (params.url) {
            try { target = decodeURIComponent(params.url); } catch (e) { /* keep /home, as Jellyfin Web does */ }
        }
        if (typeof dashboard.showLoadingMsg === 'function') dashboard.showLoadingMsg();
        function hideLoading() {
            if (typeof dashboard.hideLoadingMsg === 'function') dashboard.hideLoadingMsg();
        }
        return apiClient.authenticateUserByName(username, token).then(function (result) {
            hideLoading();
            dashboard.onServerChanged(result.User.Id, result.AccessToken, apiClient);
            dashboard.navigate(target);
        }, function (response) {
            hideLoading();
            var status = response && response.status;
            var err = new Error(status ? 'HTTP ' + status : 'Sign-in request failed');
            err.signInRefused = status === 403;
            throw err;
        });
    }

    // Base64url ⇔ ArrayBuffer — same helpers as challenge.html.
    function b64uToBytes(s) { s = s.replace(/-/g,'+').replace(/_/g,'/'); while (s.length % 4) s += '='; var b = atob(s); var a = new Uint8Array(b.length); for (var i=0;i<b.length;i++) a[i]=b.charCodeAt(i); return a.buffer; }
    function bytesToB64u(buf) { var b = new Uint8Array(buf); var s=''; for (var i=0;i<b.length;i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }

    // ============================================================
    // Bootstrap — combine MutationObserver + 1s polling for 60s,
    //             matching AchievementBadges' battle-tested approach.
    // ============================================================

    // ============================================================
    // 5. (v2.0) OIDC sign-in — render provider buttons on login,
    //    auto-submit when redirected back from a provider.
    // ============================================================

    var OIDC_BUTTONS_ID = '__twofactor_oidc_buttons';
    var OIDC_AUTOSUBMIT_FLAG = '__twofactor_oidc_autosubmitted';

    function getQueryParam(name, last) {
        // Login page params live in the hash, e.g. /web/index.html#!/login.html?oidcUser=...
        var hash = window.location.hash || '';
        var qIdx = hash.indexOf('?');
        if (qIdx < 0) return null;
        var pairs = hash.substring(qIdx + 1).split('&');
        for (var i = 0; i < pairs.length; i++) {
            var p = pairs[last ? pairs.length - 1 - i : i].split('=');
            try {
                if (decodeURIComponent(p[0]) === name) return decodeURIComponent((p[1] || '').replace(/\+/g, ' '));
            } catch (e) { /* skip malformed route parameters */ }
        }
        return null;
    }

    // [#297] Which provider, if any, the login page sends this browser to
    // without a click. Pure, so tests/oidc-bridge.test.mjs runs the rules as
    // written. The first enabled provider set to auto-redirect wins, and
    // nothing redirects:
    //   - inside the Jellyfin apps, where the button opens the in-app flow;
    //   - while the page shows a failed sign-in, or signs the provider's
    //     answer in;
    //   - after oidcAuto=0 or a sign-out in this tab;
    //   - within two minutes of the last automatic redirect, so a round trip
    //     that ends back here shows the button instead of looping;
    //   - when a trusted proxy names the user (#298): the page signs that
    //     user in instead.
    function oidcAutoRedirectTarget(s) {
        var LOOP_GUARD_MS = 120000;
        if (s.embeddedApp || s.oidcError || s.returningFromProvider) return null;
        if (s.proxySignIn) return null;
        if (s.optedOut || s.signedOut) return null;
        if (s.lastAutoRedirectAt && s.now - s.lastAutoRedirectAt < LOOP_GUARD_MS) return null;
        var list = s.providers || [];
        for (var i = 0; i < list.length; i++) {
            var p = list[i];
            if (p && p.enabled && p.autoRedirect && p.id) return String(p.id);
        }
        return null;
    }

    // [#297] Decided once per page load: tryInject re-renders the login page
    // many times, and the browser leaves at most once. It goes to the button's
    // own URL, and replace() keeps Back from landing on a login page that
    // would leave again.
    var _tfaOidcAutoDecided = false;
    function maybeAutoRedirectToOidc(rows) {
        if (_tfaOidcAutoDecided) return;
        _tfaOidcAutoDecided = true;
        // [#298] With public-config in hand: it says whether a trusted proxy
        // named the user, who is then signed in here instead.
        fetchTfaPublicConfig().then(function (cfg) {
            var off, lastAt;
            try {
                off = sessionStorage.getItem(OIDC_AUTO_OFF_KEY);
                lastAt = parseInt(sessionStorage.getItem(OIDC_AUTO_AT_KEY) || '0', 10) || 0;
            } catch (e) { return; } // no sessionStorage means no loop guard: keep the button
            var id = oidcAutoRedirectTarget({
                providers: rows,
                embeddedApp: inEmbeddedWebView(),
                oidcError: !!_tfaOidcError,
                returningFromProvider: _tfaOidcReturning || !!window[OIDC_AUTOSUBMIT_FLAG],
                optedOut: off === 'optout',
                signedOut: off === 'signout',
                proxySignIn: !!(cfg && cfg.proxySignInAvailable),
                lastAutoRedirectAt: lastAt,
                now: Date.now()
            });
            if (!id) return;
            try { sessionStorage.setItem(OIDC_AUTO_AT_KEY, String(Date.now())); } catch (e) { return; }
            window.location.replace(serverUrl('TwoFactorAuth/Oidc/Login/' + encodeURIComponent(id)));
        });
    }

    // ---------------------------------------------------------------------
    // [#298] Sign-in through a trusted reverse proxy.
    //
    // A proxy that signs people in itself (NetBird, Authelia, ...) names the
    // user in a header. public-config says, for this very request, whether
    // it came through that proxy with a name; the server picks the account
    // and answers with a bridge token, which this page spends exactly like
    // the in-app OIDC flow does. The page never sees or sends the name.
    // ---------------------------------------------------------------------
    var PROXY_SIGNIN_AT_KEY = '__tfa_proxy_signin_at';
    var PROXY_SIGNIN_FAILED_KEY = '__tfa_proxy_signin_failed';
    var PROXY_BUTTON_ID = '__twofactor_proxy_btn';

    // [#298] What the login page does with the sign-in a proxy offers. Pure,
    // so tests/oidc-bridge.test.mjs runs the rules as written:
    //   - 'auto' signs in at once;
    //   - 'button' leaves it one click away: after a sign-out or oidcAuto=0
    //     in this tab, after a refusal here (it is not retried on every
    //     render), and within two minutes of the last automatic sign-in, so
    //     a sign-in that ends back on this page cannot loop;
    //   - null offers nothing: the proxy named nobody, or the page shows a
    //     failed OIDC sign-in or signs a provider's answer in.
    function proxySignInAction(s) {
        var LOOP_GUARD_MS = 120000;
        if (!s.available || s.oidcError || s.returningFromProvider) return null;
        if (s.signedOut || s.optedOut || s.failedInTab) return 'button';
        if (s.lastAutoAt && s.now - s.lastAutoAt < LOOP_GUARD_MS) return 'button';
        return 'auto';
    }

    // Decided once per page load, once public-config is in. Undefined until then.
    var _tfaProxyAction;
    var _tfaProxySignInBusy = false;
    function maybeSignInThroughProxy() {
        // Only on a rendered login view: the bare /web/ address also passes
        // isLoginPage() while a signed-in session is still routing home.
        if (!isLoginPage() || !document.querySelector('.manualLoginForm')) return;
        if (_tfaPublicCfg === null) { fetchTfaPublicConfig(); return; }
        if (_tfaProxyAction === undefined) {
            var off = null, failed = null, lastAt = 0;
            try {
                off = sessionStorage.getItem(OIDC_AUTO_OFF_KEY);
                failed = sessionStorage.getItem(PROXY_SIGNIN_FAILED_KEY);
                lastAt = parseInt(sessionStorage.getItem(PROXY_SIGNIN_AT_KEY) || '0', 10) || 0;
            } catch (e) { off = 'signout'; } // no memory of a sign-out or a loop: wait for a click
            _tfaProxyAction = proxySignInAction({
                available: !!_tfaPublicCfg.proxySignInAvailable,
                signedOut: off === 'signout',
                optedOut: off === 'optout',
                failedInTab: !!failed,
                oidcError: !!_tfaOidcError,
                returningFromProvider: _tfaOidcReturning || !!window[OIDC_AUTOSUBMIT_FLAG],
                lastAutoAt: lastAt,
                now: Date.now()
            });
            if (_tfaProxyAction === 'auto') {
                try {
                    sessionStorage.setItem(PROXY_SIGNIN_AT_KEY, String(Date.now()));
                } catch (e) { _tfaProxyAction = 'button'; }
                if (_tfaProxyAction === 'auto') signInThroughProxy();
            }
        }
        if (_tfaProxyAction === 'button') injectProxySignInButton();
    }

    function signInThroughProxy() {
        if (_tfaProxySignInBusy) return;
        _tfaProxySignInBusy = true;
        fetch(serverUrl('TwoFactorAuth/HeaderSignIn'), { method: 'POST', headers: { 'Accept': 'application/json' } })
            .then(function (r) {
                return r.json().catch(function () { return null; }).then(function (body) {
                    if (r.ok && body && body.username && body.token) return body;
                    var err = new Error('HTTP ' + r.status);
                    var reason = body && (body.message || body.Message);
                    if (typeof reason === 'string' && reason.trim()) err.serverMessage = reason.trim();
                    throw err;
                });
            })
            .then(function (body) {
                console.log('[2FA] Signing in the user named by the trusted proxy');
                completeWithBridgeToken(body.username, body.token, proxySignInFailed);
            })
            .catch(proxySignInFailed);
    }

    // A refusal stays on this page, says why, and leaves the button: the
    // tab does not try again by itself.
    function proxySignInFailed(e) {
        _tfaProxySignInBusy = false;
        _tfaProxyAction = 'button';
        try { sessionStorage.setItem(PROXY_SIGNIN_FAILED_KEY, '1'); } catch (x) {}
        var reason = e && e.serverMessage;
        if (!reason) {
            reason = /HTTP 403/.test(e && e.message)
                ? T('tfa.login.oidc_refused', 'Jellyfin refused this account here. An administrator can check it under Dashboard > Users: remote connections, a disabled account, allowed hours, allowed devices or the session limit. A reverse proxy in front of Jellyfin can also refuse the request.')
                : (e && e.message) || 'error';
        }
        console.warn('[2FA] Proxy sign-in failed: ' + reason);
        showLockoutToast(T('tfa.login.signin_failed_prefix', 'Sign-in failed: ') + reason);
        injectProxySignInButton();
    }

    function injectProxySignInButton() {
        if (document.getElementById(PROXY_BUTTON_ID)) return;
        var anchor = document.querySelector('.manualLoginForm button[type="submit"], .manualLoginForm .raised, form button[type="submit"]');
        if (!anchor || !anchor.parentNode) return;
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.id = PROXY_BUTTON_ID;
        btn.className = 'raised block emby-button';
        btn.style.cssText = 'display:flex;align-items:center;justify-content:center;gap:8px;padding:0.9em 1em;margin-top:14px;';
        btn.innerHTML = '<span class="material-icons" style="font-family:Material Icons;font-size:18px;">login</span>'
            + '<span data-i18n-key="tfa.login.proxy_signin">' + T('tfa.login.proxy_signin', 'Continue with your existing sign-in') + '</span>';
        btn.addEventListener('click', function () {
            // A deliberate retry: a refusal from before no longer applies.
            try { sessionStorage.removeItem(PROXY_SIGNIN_FAILED_KEY); } catch (e) {}
            signInThroughProxy();
        });
        anchor.parentNode.insertBefore(btn, anchor.nextSibling);
    }

    // ---------------------------------------------------------------------
    // [v2.5.9] (issue #64): in-page OIDC for embedded app webviews.
    //
    // The Jellyfin Android app's webview bounces to its server-select screen
    // whenever the page navigates off /web/ — so the old full-page redirect to
    // /Oidc/Login dead-ended, and even after NativeShell opened the browser,
    // the polling page had been destroyed. Instead, when the app's native
    // shell is present we keep the web client loaded and run the whole flow in
    // an in-page modal: open the consent in the system browser via
    // NativeShell.openUrl, poll the server for completion, then sign in using
    // the existing form-fill + bridge-token path. /web/ never unloads, so the
    // poller survives the trip to the browser and back.
    var OIDC_MODAL_ID = '__twofactor_oidc_modal';
    // jellyfin-web ConnectionMode.Manual (Local=0, Remote=1, Manual=2). The
    // stored credential is resolved to a server address by this mode alone.
    var TFA_CONNECTION_MODE_MANUAL = 2;

    function hasNativeShell() {
        try {
            return (window.NativeShell && typeof window.NativeShell.openUrl === 'function')
                || (window.NativeInterface && typeof window.NativeInterface.openUrl === 'function');
        } catch (e) { return false; }
    }

    // Intercept in ANY embedded app webview — not only when the native shell
    // is detected at the click instant (it can attach late). Inside the modal
    // we still prefer NativeShell.openUrl, then window.open, then copy-link, so
    // the popup works even without a native bridge. Plain desktop/mobile
    // browsers fall through to the normal full-page redirect (which works).
    function inEmbeddedWebView() {
        try {
            // window.NativeShell / NativeInterface are injected by Jellyfin
            // NATIVE clients (Android app, Media Player) and are ABSENT in a
            // plain desktop/mobile browser — the most reliable "I'm inside an
            // app webview" signal. Check EXISTENCE (not a specific method
            // signature) so a differing shape still triggers the in-page popup
            // rather than falling through to the bouncing full-page redirect.
            if (typeof window.NativeShell !== 'undefined' && window.NativeShell) return true;
            if (typeof window.NativeInterface !== 'undefined' && window.NativeInterface) return true;
            var ua = navigator.userAgent || '';
            if (ua.indexOf('; wv') !== -1 || ua.indexOf('(wv)') !== -1) return true;
        } catch (e) {}
        return false;
    }

    // [v2.5.12] (#64) Returns true only if a NATIVE bridge handled the open (which
    // hands off to the real external browser). Returns false if we could only fall
    // back to window.open — on an Android app WebView that loads the URL IN the
    // WebView, which Google rejects with "disallowed_useragent". Callers use the
    // result to steer the user to the copy-link fallback. Try multiple bridge
    // shapes/arities since app builds differ (some expose openUrl(url) 1-arg).
    function openExternalUrl(url) {
        try { if (window.NativeShell && typeof window.NativeShell.openUrl === 'function') { window.NativeShell.openUrl(url, '_blank'); return true; } } catch (e) {}
        try { if (window.NativeShell && typeof window.NativeShell.openUrl === 'function') { window.NativeShell.openUrl(url); return true; } } catch (e) {}
        try { if (window.NativeInterface && typeof window.NativeInterface.openUrl === 'function') { window.NativeInterface.openUrl(url); return true; } } catch (e) {}
        try { if (window.NativeShell && typeof window.NativeShell.openExternalUrl === 'function') { window.NativeShell.openExternalUrl(url); return true; } } catch (e) {}
        // Last resort — may open inside the WebView (Google "disallowed_useragent").
        try { window.open(url, '_blank', 'noopener'); } catch (e) {}
        return false;
    }

    function closeOidcModal() {
        window.__tfaOidcPolling = false;
        var m = document.getElementById(OIDC_MODAL_ID);
        if (m && m.parentNode) m.parentNode.removeChild(m);
    }

    function oidcModalStatus(msg) {
        var s = document.getElementById(OIDC_MODAL_ID + '_st');
        if (s) s.textContent = msg;
    }

    // [#216] qrBase64 is optional: a PNG of the same authorize URL, shown so a
    // client that cannot open a browser (an LG webOS TV refuses the link and
    // has no keyboard for the copy path) can hand the consent to a phone. The
    // flow is already device-based, so the sign-in finishes on whichever
    // screen is polling, not on the one that granted consent.
    function showOidcModal(name, authUrl, qrBase64) {
        closeOidcModal();
        var safeName = String(name || 'your provider').replace(/[<>&"]/g, '');
        var ov = document.createElement('div');
        ov.id = OIDC_MODAL_ID;
        ov.style.cssText = 'position:fixed;inset:0;z-index:100000;background:rgba(0,0,0,0.72);display:flex;align-items:center;justify-content:center;padding:24px;';
        ov.innerHTML = '<div style="background:#16181c;border:1px solid #2a2d33;border-radius:14px;max-width:420px;width:100%;padding:24px;box-sizing:border-box;color:#e6e6e6;font-family:system-ui,-apple-system,sans-serif;">'
            + '<h2 style="font-size:19px;margin:0 0 10px;">' + Tf('tfa.login.oidc_title', 'Sign in with {name}', { name: safeName }) + '</h2>'
            + '<p style="color:#aeb4bd;font-size:14px;line-height:1.5;margin:0 0 14px;">' + T('tfa.login.oidc_help', 'Your browser will open to finish sign-in. Approve there, then come back to this screen — it completes automatically.') + '</p>'
            + (qrBase64
                ? '<div style="background:#fff;padding:14px;border-radius:10px;margin:0 0 14px;display:flex;justify-content:center;">'
                    + '<img src="data:image/png;base64,' + qrBase64 + '" alt="" style="width:260px;height:260px;display:block;image-rendering:pixelated;" />'
                    + '</div>'
                    + '<p style="color:#aeb4bd;font-size:14px;line-height:1.5;margin:0 0 14px;">' + T('tfa.login.oidc_qr_help', 'Or scan this code with your phone, sign in there, and this screen finishes on its own.') + '</p>'
                : '')
            + '<button id="' + OIDC_MODAL_ID + '_open" style="width:100%;padding:13px;border-radius:10px;border:0;background:#00a4dc;color:#fff;font-weight:600;font-size:15px;cursor:pointer;">' + T('tfa.login.oidc_open', 'Open sign-in in browser') + '</button>'
            + '<button id="' + OIDC_MODAL_ID + '_copy" style="width:100%;padding:12px;border-radius:10px;border:1px solid #2a2d33;background:#23262c;color:#e6e6e6;font-weight:600;font-size:14px;cursor:pointer;margin-top:10px;">' + T('tfa.login.oidc_copy', 'Copy sign-in link') + '</button>'
            + '<div id="' + OIDC_MODAL_ID + '_st" style="font-size:13px;color:#9aa0a8;margin-top:14px;min-height:18px;"></div>'
            + '<button id="' + OIDC_MODAL_ID + '_cancel" style="width:100%;padding:10px;border-radius:10px;border:0;background:transparent;color:#7d828b;font-size:13px;cursor:pointer;margin-top:6px;">' + T('tfa.login.cancel', 'Cancel') + '</button>'
            + '</div>';
        document.body.appendChild(ov);
        document.getElementById(OIDC_MODAL_ID + '_open').addEventListener('click', function () {
            oidcModalStatus(T('tfa.login.oidc_opening', 'Opening your browser…'));
            // [v2.5.12] (#64) if no native bridge handled it, window.open may have
            // loaded inside the WebView (Google blocks that) — point the user at
            // the copy-link path, which always opens a real browser.
            if (!openExternalUrl(authUrl)) {
                oidcModalStatus(T('tfa.login.oidc_use_copy', 'If your browser shows a security error, tap "Copy sign-in link" and open it in Chrome.'));
            }
        });
        document.getElementById(OIDC_MODAL_ID + '_copy').addEventListener('click', function () {
            function ok() { oidcModalStatus(T('tfa.login.oidc_copied', 'Link copied — paste it into Chrome, sign in, then return here.')); }
            try { navigator.clipboard.writeText(authUrl).then(ok, ok); } catch (e) { ok(); }
        });
        document.getElementById(OIDC_MODAL_ID + '_cancel').addEventListener('click', closeOidcModal);
    }

    // [#298] onFailure, when given, takes over the error report: the proxy
    // sign-in has no modal to write into.
    function completeWithBridgeToken(user, token, onFailure) {
        // [v2.5.9] (issue #64): authenticate exactly like the proven DESKTOP
        // OIDC bridge page — direct AuthenticateByName with a self-managed
        // device id, then store credentials and reload /web/. This matters for
        // 2FA BYPASS: the provider pre-verifies the *device id used at
        // AuthenticateByName* (TwoFactorAuthProvider → MarkDevicePreVerified),
        // and the resulting session carries that same device id, so the
        // SessionStarted handler skips the 2FA challenge. Filling + submitting
        // the login form instead went through a different device-id path and
        // lost the bypass (landed on the 2FA code screen).
        var did = (function () {
            try {
                var x = localStorage.getItem('_deviceId2');
                if (!x) {
                    x = Array.from(crypto.getRandomValues(new Uint8Array(16))).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
                    localStorage.setItem('_deviceId2', x);
                }
                return x;
            } catch (e) { return 'bridge-' + Date.now(); }
        })();
        var auth = 'MediaBrowser Client="Jellyfin Web", Device="Browser", DeviceId="' + did + '", Version="10.11.0"';
        fetch(serverUrl('Users/AuthenticateByName'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Emby-Authorization': auth, 'Authorization': auth },
            body: JSON.stringify({ Username: user, Pw: token })
        })
            .then(function (r) {
                if (r.ok) return r.json();
                // [#64] Keep the server's reason when it gives one. The plugin
                // refuses with a JSON message (a blocked address, a network
                // outside the allowlist); Jellyfin's own refusal has none.
                return r.text().then(function (text) {
                    var err = new Error('HTTP ' + r.status);
                    try {
                        var body = JSON.parse(text);
                        var reason = body && (body.message || body.Message);
                        if (typeof reason === 'string' && reason.trim()) err.serverMessage = reason.trim();
                    } catch (e) { /* not JSON */ }
                    throw err;
                }, function () { throw new Error('HTTP ' + r.status); });
            })
            .then(function (res) {
                var address = window.location.origin + jellyfinBasePath();
                try {
                    if (window.ApiClient && typeof window.ApiClient.serverAddress === 'function') {
                        address = window.ApiClient.serverAddress();
                    }
                } catch (e) { /* use origin + base path */ }
                // [#172] Merge into the store Jellyfin Web already built, the
                // way the browser bridge page has since v2.5.21 (#98, #137).
                // This used to replace the whole store with one synthetic entry
                // in connection mode 1 (Remote) and no RemoteAddress, so the
                // web client resolved the server address to undefined. Jellyfin
                // 10.11 reconnected first and quietly rewrote the mode; the 12
                // router asks for an Api before that reconnect, the ApiClient
                // constructor throws "Must supply a serverAddress", and an app
                // never leaves the splash screen. Mode 2 is Manual: the address
                // that just authenticated is the only one proven reachable.
                var creds;
                try { creds = JSON.parse(localStorage.getItem('jellyfin_credentials') || '{}'); } catch (e) { creds = {}; }
                if (!creds || typeof creds !== 'object') creds = {};
                if (!creds.Servers) creds.Servers = [];
                var existing = null;
                for (var i = 0; i < creds.Servers.length; i++) {
                    if (creds.Servers[i] && creds.Servers[i].Id === res.ServerId) { existing = creds.Servers[i]; break; }
                }
                var now = Date.now();
                if (existing) {
                    existing.AccessToken = res.AccessToken;
                    existing.UserId = res.User.Id;
                    existing.DateLastAccessed = now;
                    existing.ManualAddress = address;
                    existing.LastConnectionMode = TFA_CONNECTION_MODE_MANUAL;
                    if (!existing.Name) existing.Name = 'Jellyfin';
                } else {
                    creds.Servers.unshift({ Id: res.ServerId, Name: 'Jellyfin', AccessToken: res.AccessToken, UserId: res.User.Id, Type: 'Server', DateLastAccessed: now, LastConnectionMode: TFA_CONNECTION_MODE_MANUAL, ManualAddress: address });
                }
                localStorage.setItem('jellyfin_credentials', JSON.stringify(creds));
                try {
                    var stored = existing || creds.Servers[0];
                    sessionStorage.setItem(TFA_HANDOFF_KEY, JSON.stringify({ at: Date.now(), server: stored.Id, user: stored.UserId, tokenTail: String(stored.AccessToken).slice(-TFA_HANDOFF_TOKEN_TAIL) }));
                } catch (e) {}
                // A stale pending flag would short-circuit the fresh session's
                // bootstrap calls (#98); this sign-in just succeeded, so none applies.
                try { clearTfaPending(); } catch (e) {}
                oidcModalStatus(Tf('tfa.login.oidc_signed_as', 'Signed in as {name} — opening Jellyfin…', { name: (res.User && res.User.Name ? res.User.Name : user) }));
                setTimeout(function () { closeOidcModal(); window.location.href = serverUrl('web/index.html'); }, 300);
            })
            .catch(function (e) {
                if (onFailure) { onFailure(e); return; }
                var msg = (e && e.message ? e.message : 'error');
                // [v2.5.16] (#64) The bridge token is single-use and short-lived,
                // so a 401 here means it was already consumed or has expired.
                // Retrying the SAME token can never succeed, so don't tell the
                // user to "retry": steer them to restart, which mints a fresh
                // token via startInAppOidc.
                //
                // [#64] A 403 is a refusal, and restarting cannot fix it. The
                // plugin's own refusals carry their reason (serverMessage).
                // Jellyfin's do not: it answers 403 after accepting the token
                // when the account may not sign in from here (remote connections
                // off, a disabled account, outside its allowed hours, a device it
                // may not use, its session limit). Calling that an expired code
                // kept #64 looking at Cloudflare while remote access was off.
                if (/HTTP 403/.test(msg)) {
                    oidcModalStatus(e && e.serverMessage
                        ? e.serverMessage
                        : T('tfa.login.oidc_refused', 'Jellyfin refused this account here. An administrator can check it under Dashboard > Users: remote connections, a disabled account, allowed hours, allowed devices or the session limit. A reverse proxy in front of Jellyfin can also refuse the request.'));
                } else if (/HTTP 401/.test(msg)) {
                    oidcModalStatus(T('tfa.login.oidc_expired', 'That sign-in code expired or was blocked. Close this and tap “Sign in with your provider” again to restart. If it keeps failing, a reverse proxy (e.g. Cloudflare) may be blocking the request.'));
                } else {
                    oidcModalStatus(Tf('tfa.login.oidc_failed', 'Sign-in failed: {msg}. Tap the button to retry.', { msg: msg }));
                }
            });
    }

    function pollDeviceFlow(pollToken) {
        window.__tfaOidcPolling = true;
        var tries = 0, MAX = 150;
        (function tick() {
            if (!window.__tfaOidcPolling) return;
            if (tries++ > MAX) { oidcModalStatus(T('tfa.login.oidc_timeout', 'Timed out — tap “Open sign-in in browser” to try again.')); return; }
            fetch(serverUrl('TwoFactorAuth/Oidc/DevicePoll?pt=' + encodeURIComponent(pollToken)), { headers: { 'Accept': 'application/json' } })
                .then(function (r) { return r.json(); })
                .then(function (j) {
                    if (j && j.ready) { window.__tfaOidcPolling = false; oidcModalStatus(T('tfa.login.oidc_signing', 'Signing you in…')); completeWithBridgeToken(j.username, j.token); }
                    else { setTimeout(tick, 2500); }
                })
                .catch(function () { setTimeout(tick, 2500); });
        })();
    }

    function startInAppOidc(id, name) {
        showOidcModal(name, '#', null);
        oidcModalStatus(T('tfa.login.oidc_starting', 'Starting…'));
        fetch(serverUrl('TwoFactorAuth/Oidc/LoginInfo/' + encodeURIComponent(id)), { headers: { 'Accept': 'application/json' } })
            .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
            .then(function (info) {
                if (!info || !info.authUrl || !info.pollToken) throw new Error('bad response');
                showOidcModal(name, info.authUrl, info.qrCodeBase64 || info.QrCodeBase64 || null);
                oidcModalStatus(T('tfa.login.oidc_opening', 'Opening your browser…'));
                // [v2.5.12] (#64) if no native bridge opened a real browser, the
                // auto window.open likely loaded inside the WebView (Google
                // "disallowed_useragent") — guide the user to the copy-link path.
                if (!openExternalUrl(info.authUrl)) {
                    oidcModalStatus(T('tfa.login.oidc_use_copy', 'If your browser shows a security error, tap "Copy sign-in link" and open it in Chrome.'));
                }
                pollDeviceFlow(info.pollToken);
            })
            .catch(function () { oidcModalStatus(T('tfa.login.oidc_could_not_start', 'Could not start sign-in. Please try again.')); });
    }

    function injectOidcButtons() {
        if (!isLoginPage()) return;
        var loginRoot = visibleLoginRoot();
        if (liveInjected(OIDC_BUTTONS_ID, loginRoot)) return;
        var anchor = loginRoot.querySelector('.manualLoginForm button[type="submit"], .manualLoginForm .raised, form button[type="submit"]');
        if (!anchor) return;

        // Fetch providers (anonymous via the public list — but we don't have
        // an anon endpoint; fall back to graceful empty if request fails).
        // Use the admin Providers endpoint with no auth — it returns 401 if
        // not logged in, which we silently swallow. A better approach would
        // be a dedicated public listing endpoint; for v2.0 we make providers
        // visible only to authenticated browsers (so admins testing config
        // see them; first-time users still log in via password initially).
        // For unauthenticated render: show buttons we know of based on a
        // small fixed list, OR fetch from anonymous /Login endpoint when we
        // add one. For now: skip rendering if no enabled providers known.

        var container = document.createElement('div');
        container.id = OIDC_BUTTONS_ID;
        container.style.cssText = 'display:flex;flex-direction:column;gap:8px;margin-top:14px;';
        anchor.parentNode.insertBefore(container, anchor.nextSibling);

        // PublicProviders is the AllowAnonymous slice — id + display name only,
        // never secrets or discovery URLs. Safe to fetch with no auth from the
        // login page.
        fetch(serverUrl('TwoFactorAuth/Oidc/PublicProviders')).then(function(r) {
            if (!r.ok) return [];
            return r.json();
        }).then(function(rows) {
            (rows || []).filter(function(p) { return p.enabled; }).forEach(function(p) {
                var btn = document.createElement('a');
                btn.className = 'raised block emby-button';
                btn.style.cssText = 'display:flex;align-items:center;justify-content:center;gap:8px;padding:0.9em 1em;text-decoration:none;';
                btn.href = serverUrl('TwoFactorAuth/Oidc/Login/' + encodeURIComponent(p.id));
                // [v2.5.11] (#69, ZEROX7): honor the provider's custom button
                // text + icon. Label defaults to "Sign in with {name}". Icon is
                // an <img> when an https/data: URL is configured (server already
                // restricts the scheme), else the default login glyph.
                var _esc = function (s) { return String(s || '').replace(/[<>&"]/g, ''); };
                var _label = p.buttonText ? _esc(p.buttonText) : Tf('tfa.login.oidc_title', 'Sign in with {name}', { name: _esc(p.displayName || p.id) });
                var _iconUrl = p.buttonIconUrl || '';
                var _icon = (/^https:\/\//i.test(_iconUrl) || /^data:image\//i.test(_iconUrl))
                    ? '<img src="' + _iconUrl.replace(/"/g, '%22') + '" alt="" style="width:18px;height:18px;object-fit:contain;border-radius:3px;" />'
                    : '<span class="material-icons" style="font-family:Material Icons;font-size:18px;">login</span>';
                btn.innerHTML = _icon + '<span>' + _label + '</span>';
                // [v2.5.9] (issue #64): in an embedded app webview, a full-page
                // nav off /web/ bounces the app to server-select. Detect the
                // native shell and run the flow in-page (modal + device-poll)
                // instead. Regular browsers fall through to the normal redirect.
                (function (pid, pname) {
                    btn.addEventListener('click', function (e) {
                        if (inEmbeddedWebView()) { e.preventDefault(); startInAppOidc(pid, pname); }
                    });
                })(p.id, p.displayName || p.id);
                container.appendChild(btn);
            });
            // [#297] Only now: the redirect reuses one of these buttons.
            maybeAutoRedirectToOidc(rows || []);
        }).catch(function() { /* silent */ });
    }

    function handleOidcCallback() {
        // [v2.5.11] Surface a failed OIDC sign-in on ANY screen the SPA lands on
        // (the login form OR the user-select grid), using the early-captured
        // _tfaOidcError so it survives the router stripping the hash query. The
        // toast (showLockoutToast) is fixed-position and works regardless of
        // which view rendered; when the login form is present we also drop an
        // inline banner above it for good measure.
        if (_tfaOidcError && !_tfaOidcErrorShown) {
            // [v2.5.21] (#142) Re-assert the message on every tryInject tick
            // until it actually sticks in front of the user, instead of
            // showing it once and latching immediately.
            //
            // inject.js is a blocking <head> script, so start() → this runs at
            // readyState "interactive" — BEFORE the SPA mounts the login view.
            // On Jellyfin 10.11 that mount replaces the body subtree, wiping a
            // toast we appended a moment earlier. The old show-once code set the
            // shown-flag on that first (too-early) attempt, so the wiped message
            // was never re-added and the actionable OIDC errors this release
            // introduced never reached the user. Verified live: server emitted
            // the correct oidcError, the toast flashed pre-mount and vanished.
            //
            // Now: keep re-adding the toast while it's missing, and once the
            // login form has rendered, drop a durable inline banner above it.
            // Latch only after the banner is anchored in the rendered view (or,
            // for the user-select grid where there's no form, after a few ticks
            // so the toast has demonstrably survived a render) — so we stop
            // re-adding but never latch on the pre-mount frame that gets wiped.
            var msg = T('tfa.login.signin_failed_prefix', 'Sign-in failed: ') + _tfaOidcError;
            if (!document.getElementById('tfa-lockout-toast')) {
                showLockoutToast(msg);
            }
            try {
                var efForm = document.querySelector('.manualLoginForm') || document.querySelector('form');
                if (efForm && efForm.parentNode && !document.getElementById('__twofactor_oidc_error')) {
                    var box = document.createElement('div');
                    box.id = '__twofactor_oidc_error';
                    box.setAttribute('role', 'alert');
                    box.style.cssText = 'background:rgba(244,67,54,0.15);border:1px solid rgba(244,67,54,0.4);color:#f44336;padding:10px 14px;border-radius:4px;margin:0 0 14px;font-size:14px;';
                    box.textContent = msg;
                    efForm.parentNode.insertBefore(box, efForm);
                }
                _tfaOidcErrorAttempts++;
                if (document.getElementById('__twofactor_oidc_error') || _tfaOidcErrorAttempts >= 4) {
                    _tfaOidcErrorShown = true;
                }
            } catch (e) {
                _tfaOidcErrorShown = true; // never spin on an unexpected DOM error
            }
            return;
        }
        if (!isLoginPage()) return;
        var user = getQueryParam('oidcUser');
        var token = getQueryParam('oidcToken');
        if (!user || !token) return;
        if (window[OIDC_AUTOSUBMIT_FLAG]) return;
        window[OIDC_AUTOSUBMIT_FLAG] = true;

        // Auto-fill the Jellyfin login form and submit. The TwoFactorAuthProvider
        // recognises the bridge-token prefix, validates it via OidcLoginTokenStore,
        // and authorises the session without ever calling the password backend.
        var nameInput = document.querySelector('input#txtManualName, input[name="username"], input#username');
        var passInput = document.querySelector('input#txtManualPassword, input[name="password"], input#password');
        var submit = document.querySelector('.manualLoginForm button[type="submit"], .manualLoginForm .raised, form button[type="submit"]');
        if (!nameInput || !passInput || !submit) {
            // Form not ready yet — try again on next tick.
            window[OIDC_AUTOSUBMIT_FLAG] = false;
            setTimeout(handleOidcCallback, 250);
            return;
        }
        nameInput.value = user;
        nameInput.dispatchEvent(new Event('input', { bubbles: true }));
        passInput.value = token;
        passInput.dispatchEvent(new Event('input', { bubbles: true }));
        // Stripping the query params keeps the bridge token out of the
        // history/back button. Done before submit so a failed login leaves
        // the form clean rather than auto-resubmitting on reload.
        try { history.replaceState(null, '', '#/login'); } catch (e) {}
        submit.click();
    }

    function tryInject() {
        applyPasswordLoginGate();
        addLoginButton();
        injectSidebar();
        injectUserMenu();
        injectDashboardNav();
        injectSettingsTile();
        injectOidcButtons();
        handleOidcCallback();
        // [#298] After handleOidcCallback, so an OIDC answer being signed in
        // takes precedence.
        maybeSignInThroughProxy();
        // [#134] ApiClient is created lazily and per-server, so the wrap is
        // attempted on every pass and no-ops once it has taken.
        tfaWrapLogoutForRpLogout();
    }

    function start() {
        // [v2.5.16] (#100) Enforce force-password-onboarding before anything else,
        // so a flagged user who lands on /web (e.g. via Back) is bounced to the
        // set-password page instead of slipping past the forced step.
        enforceForcedPasswordSetup();
        ensureI18n();
        tryInject();

        var attempts = 0;
        var maxAttempts = 60;
        var poll = setInterval(function () {
            attempts++;
            tryInject();
            if (attempts >= maxAttempts || (document.getElementById(SIDEBAR_ID))) clearInterval(poll);
        }, 1000);

        var moPending = false;
        var mo = new MutationObserver(function () {
            // pushState can enter login on the same server without a hashchange.
            // Apply its gate before the new form paints, ahead of the deferred UI pass.
            if (stockWeb) {
                var login = isLoginPage();
                if (login !== gateWasLogin || (login && loginConfigUrl(publicConfigUrl()) !== gateUrl)) applyPasswordLoginGate();
            }
            if (moPending) return;
            moPending = true;
            setTimeout(function () { moPending = false; tryInject(); }, 250);
        });
        mo.observe(document.body, { childList: true, subtree: true });

        // Jellyfin changes <html lang> in place when the user switches their
        // interface language. The shared plugin bundle was resolved at initial
        // load, so watch this authoritative UI signal and refresh only the
        // injected dashboard label without requiring a hard reload.
        var langObserver = new MutationObserver(function () {
            syncDashboardNavLanguage();
        });
        langObserver.observe(document.documentElement, {
            attributes: true,
            attributeFilter: ['lang']
        });

        window.addEventListener('hashchange', tryInject);
        window.addEventListener('popstate', tryInject);
    }

    // ---------------------------------------------------------------------
    // [#134] OIDC RP-Initiated Logout.
    //
    // The OIDC bridge stamps localStorage['__tfa_rp_logout'] with the provider
    // id when that provider has RP logout switched on. Signing out afterwards
    // should also end the session at the IdP.
    //
    // The hook is ApiClient.logout and deliberately nothing else. Matching
    // POST /Sessions/Logout inside the fetch / XMLHttpRequest interceptors
    // above would have caught flows that are not a sign-out, and would have
    // raced the access-token revocation those interceptors sit on.
    // ApiClient.logout is where the user's actual intent lives.
    //
    // Everything degrades to stock behaviour: no ApiClient, no marker, or any
    // throw, and the browser follows the normal post-logout path. The marker
    // is consumed before the redirect, so a provider that has since been
    // disabled (the server answers with a plain redirect to /web) cannot loop.
    // ---------------------------------------------------------------------
    var __tfaRpLogoutKey = '__tfa_rp_logout';
    var __tfaRpLogoutWrapped = false;
    var __tfaRpLogoutSuppressed = false;

    function tfaSuppressRpLogout() { __tfaRpLogoutSuppressed = true; }

    // [#297] A sign-out the user asked for holds the OIDC auto-redirect back
    // for this tab; otherwise the login page would send them straight back
    // into the provider's still-open session.
    function tfaRememberSignOut() {
        if (__tfaRpLogoutSuppressed) return;
        try { sessionStorage.setItem(OIDC_AUTO_OFF_KEY, 'signout'); } catch (e) {}
    }

    function tfaTakeRpLogoutProvider() {
        try {
            var id = window.localStorage.getItem(__tfaRpLogoutKey);
            // Always consume, even when suppressed or unusable, so a stale
            // marker can never outlive the session that set it.
            window.localStorage.removeItem(__tfaRpLogoutKey);
            if (__tfaRpLogoutSuppressed) return null;
            return id && /^[A-Za-z0-9._-]{1,64}$/.test(id) ? id : null;
        } catch (e) { return null; }
    }

    function tfaWrapLogoutForRpLogout() {
        try {
            if (__tfaRpLogoutWrapped) return;
            var api = window.ApiClient;
            if (!api || typeof api.logout !== 'function') return;
            __tfaRpLogoutWrapped = true;

            var origLogout = api.logout;
            api.logout = function () {
                tfaRememberSignOut();
                var providerId = tfaTakeRpLogoutProvider();
                var result = origLogout.apply(this, arguments);
                if (!providerId) return result;
                // Let Jellyfin finish its own sign-out first, then hand the
                // browser to the IdP. Both settle paths lead to the same
                // navigation: a local logout that failed is still a logout the
                // user asked for.
                var go = function () {
                    try {
                        window.location.href = serverUrl(
                            'TwoFactorAuth/Oidc/EndSession/' + encodeURIComponent(providerId));
                    } catch (e) { /* stay put; stock behaviour */ }
                };
                try {
                    Promise.resolve(result).then(go, go);
                } catch (e) { go(); }
                return result;
            };
        } catch (e) { /* stock behaviour */ }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
