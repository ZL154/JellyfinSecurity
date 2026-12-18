using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

public class NotificationService
{
    // SECURITY [v2.5.6] (ext review #7): the prior unpinned _httpClient was
    // removed. All outbound notification HTTP now flows through
    // _webhookHttpClient with per-call address pinning so ntfy / Gotify /
    // webhook share the same SSRF guarantees.
    private readonly ILogger<NotificationService> _logger;

    // SEC-M2: list of pre-validated allowed IPs for the webhook send currently
    // in flight. ConnectCallback consults this on the actual TCP connect —
    // which happens AFTER .NET's socket layer does its own DNS lookup — so a
    // DNS-rebinding attacker who flips the record between IsSafeWebhookUrl's
    // resolution and the connect is rejected at the boundary.
    // SEC-M2: must flow across awaits — the HttpClient ConnectCallback runs on
    // a thread-pool thread that's NOT guaranteed to be the same thread that
    // called SendAsync, so [ThreadStatic] silently dropped the pinned set after
    // the first continuation. AsyncLocal flows the value through the async
    // execution context so the SSRF guard sees the right set on every connect.
    private static readonly System.Threading.AsyncLocal<System.Net.IPAddress[]?> _pinnedAllowedAddresses = new();

    private static readonly HttpClient _webhookHttpClient = BuildPinnedHttpClient();

    private static HttpClient BuildPinnedHttpClient()
    {
        var handler = new System.Net.Http.SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (ctx, ct) =>
            {
                var allowed = _pinnedAllowedAddresses.Value;
                if (allowed is null || allowed.Length == 0)
                {
                    throw new System.Net.Sockets.SocketException(
                        (int)System.Net.Sockets.SocketError.ConnectionRefused);
                }
                System.Net.IPAddress[] resolved;
                try
                {
                    resolved = await System.Net.Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct).ConfigureAwait(false);
                }
                catch
                {
                    throw new System.Net.Sockets.SocketException(
                        (int)System.Net.Sockets.SocketError.HostNotFound);
                }
                // [v2.5.17] (#116): connect-time re-resolution is the DNS-rebinding
                // defence. Link-local / cloud-metadata is rejected unconditionally;
                // other private/loopback is rejected only when the admin has NOT
                // opted into private notification targets. Either way the address
                // must still be in the pinned `allowed` set vetted at dispatch time,
                // so opting in cannot be abused to reach an unpinned host.
                var allowPrivateConnect = Plugin.Instance?.Configuration?.AllowPrivateNotificationTargets ?? false;
                System.Net.IPAddress? pick = null;
                foreach (var ip in resolved)
                {
                    if (IsAlwaysBlockedAddress(ip)) continue;
                    if (!allowPrivateConnect && IsPrivateOrLoopback(ip)) continue;
                    foreach (var safe in allowed)
                    {
                        if (ip.Equals(safe)) { pick = ip; break; }
                    }
                    if (pick is not null) break;
                }
                if (pick is null)
                {
                    throw new System.Net.Sockets.SocketException(
                        (int)System.Net.Sockets.SocketError.ConnectionRefused);
                }
                var sock = new System.Net.Sockets.Socket(
                    pick.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp)
                {
                    NoDelay = true,
                };
                try
                {
                    await sock.ConnectAsync(new System.Net.IPEndPoint(pick, ctx.DnsEndPoint.Port), ct).ConfigureAwait(false);
                    return new System.Net.Sockets.NetworkStream(sock, ownsSocket: true);
                }
                catch
                {
                    sock.Dispose();
                    throw;
                }
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
    }

    // [#259] Email alerts reuse the SMTP settings of the email sign-in code.
    // Alerts sent in the background go one session at a time, so a burst of
    // events does not open many connections at once (providers such as Gmail
    // refuse that). The admin test button does not wait behind them.
    private static readonly SemaphoreSlim _emailGate = new(1, 1);

    private readonly Func<IReadOnlyList<string>, string, string, Task<IReadOnlyList<(string Address, Exception Error)>>>? _sendAlertEmails;
    private readonly Func<PluginConfiguration?> _configAccessor;

    // Without an EmailOtpService (tests that do not exercise email) the email
    // channel reports that it cannot send. DI uses the constructor below.
    public NotificationService(ILogger<NotificationService> logger)
        : this(logger, null, () => Plugin.Instance?.Configuration)
    {
    }

    public NotificationService(ILogger<NotificationService> logger, EmailOtpService email)
        : this(logger, email.SendAlertEmailsAsync, () => Plugin.Instance?.Configuration)
    {
    }

    // [#259] Test seam, as in SecurityScoreService: tests hand in the
    // configuration and record the alert emails instead of sending them.
    internal NotificationService(
        ILogger<NotificationService> logger,
        Func<IReadOnlyList<string>, string, string, Task<IReadOnlyList<(string Address, Exception Error)>>>? sendAlertEmails,
        Func<PluginConfiguration?> configAccessor)
    {
        _logger = logger;
        _sendAlertEmails = sendAlertEmails;
        _configAccessor = configAccessor;
    }

    public async Task NotifyLoginAttemptAsync(string username, string remoteIp, string deviceName, bool requiresTwoFactor)
    {
        var title = "2FA Login Attempt";
        var message = $"2FA login attempt from {username} at {remoteIp} ({deviceName})";
        await SendToAllBackendsAsync(title, message, "login_attempt", new
        {
            username, remoteIp, deviceName, requiresTwoFactor
        }).ConfigureAwait(false);
    }

    public async Task NotifyFailedAttemptsAsync(string username, string remoteIp, int attemptCount)
    {
        var title = "2FA Failed Attempts Warning";
        var message = $"Warning: {attemptCount} failed 2FA attempts for {username} from {remoteIp}";
        await SendToAllBackendsAsync(title, message, "failed_attempts", new
        {
            username, remoteIp, attemptCount
        }).ConfigureAwait(false);
    }

    public async Task NotifyPairingRequestAsync(string username, string deviceName, string pairingCode)
    {
        var title = "TV Pairing Request";
        var message = $"TV pairing request from {username} ({deviceName}). Code: {pairingCode}";
        await SendToAllBackendsAsync(title, message, "pairing_request", new
        {
            username, deviceName, pairingCode
        }).ConfigureAwait(false);
    }

    public async Task NotifyPairingCompletedAsync(string username, string deviceName, bool approved)
    {
        var title = approved ? "TV Pairing Approved" : "TV Pairing Denied";
        var message = approved
            ? $"TV pairing approved for {username} ({deviceName})"
            : $"TV pairing denied for {username} ({deviceName})";
        await SendToAllBackendsAsync(title, message,
            approved ? "pairing_approved" : "pairing_denied",
            new { username, deviceName, approved }).ConfigureAwait(false);
    }

    /// <summary>v1.4: novel ASN+country combo for this user. Fired by
    /// SuspiciousLoginDetector before the challenge response is returned —
    /// fire-and-forget at the call site, this method is bounded by the 5s
    /// HttpClient timeout.</summary>
    public async Task NotifySuspiciousLoginAsync(string username, string ip, string country, string asnOrg, uint asn)
    {
        var locationDesc = string.IsNullOrEmpty(country) ? asnOrg : $"{country} via {asnOrg}";
        if (string.IsNullOrEmpty(locationDesc)) locationDesc = "an unknown network";
        var title = "Sign-in from a new location";
        var message = $"{username} signed in from {locationDesc} (IP {ip}). If this wasn't you, change your password and disable trusted devices.";
        await SendToAllBackendsAsync(title, message, "suspicious_login", new
        {
            username, ip, country, asnOrg, asn
        }).ConfigureAwait(false);
    }

    /// <summary>v1.4: emergency self-service lockout fired.</summary>
    public async Task NotifyEmergencyLockoutAsync(string username, string ip)
    {
        var title = "Account locked by user";
        var message = $"{username} triggered emergency lockout from {ip}. All sessions terminated; recovery code required to sign in.";
        await SendToAllBackendsAsync(title, message, "emergency_lockout", new { username, ip }).ConfigureAwait(false);
    }

    /// <summary>v1.4: admin force-logged-out a user.</summary>
    public async Task NotifyAdminForceLogoutAsync(string username, string adminName, int sessionsKilled)
    {
        var title = "Admin force-logout";
        var message = $"{adminName} force-logged-out {username} ({sessionsKilled} sessions terminated).";
        await SendToAllBackendsAsync(title, message, "admin_force_logout", new
        {
            username, adminName, sessionsKilled
        }).ConfigureAwait(false);
    }

    /// <summary>v1.4: fired when a user creates a new passkey.</summary>
    public async Task NotifyPasskeyRegisteredAsync(string username, string label, string ip)
    {
        var title = "New passkey registered";
        var message = $"{username} registered a new passkey '{label}' from {ip}.";
        await SendToAllBackendsAsync(title, message, "passkey_registered", new { username, label, ip }).ConfigureAwait(false);
    }

    /// <summary>v1.4: fired when a user rotates their TOTP secret. Symmetric
    /// with NotifyPasskeyRegisteredAsync — both are "your 2nd factor changed,
    /// did you do this?" alerts.</summary>
    public async Task NotifyTotpRotatedAsync(string username, string ip)
    {
        var title = "TOTP secret rotated";
        var message = $"{username} rotated their TOTP authenticator secret from {ip}. If this wasn't you, your account may be compromised — emergency-lockout from Setup.";
        await SendToAllBackendsAsync(title, message, "totp_rotated", new { username, ip }).ConfigureAwait(false);
    }

    /// <summary>v1.4: fired on a recovery code consume (not on every code, just the first time of a session).</summary>
    public async Task NotifyRecoveryCodeUsedAsync(string username, string ip, int remaining)
    {
        var title = "Recovery code used";
        var message = $"{username} signed in with a recovery code from {ip}. {remaining} remain.";
        await SendToAllBackendsAsync(title, message, "recovery_code_used", new { username, ip, remaining }).ConfigureAwait(false);
    }

    /// <summary>[v2.5.21] (#143): outcome of one channel in a dispatch, so the
    /// admin "Send test event" button can report per-channel results instead of
    /// a single opaque "Sent".</summary>
    public sealed class ChannelResult
    {
        public string Channel { get; set; } = string.Empty;

        /// <summary>False when the channel is not configured at all — reported
        /// as "skipped" rather than as a failure.</summary>
        public bool Configured { get; set; }

        public bool Success { get; set; }

        /// <summary>Short, admin-facing reason. Deliberately carries the HTTP
        /// status or exception TYPE only — never a response body, which for
        /// ntfy/Gotify can echo back the token that was just sent.</summary>
        public string? Error { get; set; }
    }

    /// <summary>[v2.5.21] (#143, keinezeit8): dispatch a test notification to
    /// EVERY configured channel and report each one's outcome.
    ///
    /// The old admin button refused to do anything unless a webhook URL was
    /// filled in, and reported one flat "Sent" regardless — so an admin with
    /// only ntfy configured had no way to test it, and an admin whose ntfy was
    /// rejecting on an ACL saw a green tick anyway.</summary>
    public Task<IReadOnlyList<ChannelResult>> SendTestAsync()
        => SendToAllBackendsAsync(
            "Jellyfin Security test notification",
            "This is a test notification from the Jellyfin Security plugin. If you can read this, the channel is configured correctly.",
            "test",
            new { test = true },
            waitForEmail: true);

    /// <summary>[#285] Send one message straight to a specific Telegram chat —
    /// a user's OWN linked chat — reusing the alert path's token-shape check,
    /// SSRF address pinning and token scrubbing. Unlike the alert channel this
    /// targets a caller-supplied chat, never the global admin chat, so a login
    /// code reaches only the account owner. Used for per-user OTP delivery and
    /// for the confirmation code that verifies a newly linked chat. Returns
    /// (sent, error?); never throws.</summary>
    public async Task<(bool Sent, string? Error)> SendTelegramDirectAsync(string chatId, string text)
    {
        var config = _configAccessor();
        if (config is null)
        {
            return (false, "Plugin not initialized.");
        }

        var token = config.TelegramBotToken?.Trim() ?? string.Empty;
        var chat = chatId?.Trim() ?? string.Empty;
        if (!IsTelegramToken(token))
        {
            return (false, "Telegram is not configured: set a bot token in the plugin settings.");
        }

        if (!IsTelegramChatId(chat))
        {
            return (false, "The chat ID must be a number (negative for groups) or a public @username.");
        }

        var addrs = GetSafeWebhookAddresses(TelegramApiBase);
        if (addrs is null || addrs.Length == 0)
        {
            return (false, "api.telegram.org was refused by the SSRF guard (see server log).");
        }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, TelegramSendMessageUrl(token))
            {
                Content = JsonContent.Create(new
                {
                    chat_id = chat,
                    text,
                    disable_web_page_preview = true,
                }),
            };
            _pinnedAllowedAddresses.Value = addrs;
            try
            {
                using var response = await _webhookHttpClient.SendAsync(req).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return (true, null);
                }

                var raw = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                var error = DescribeTelegramFailure((int)response.StatusCode, raw, token);
                _logger.LogWarning("[2FA] Telegram direct send failed with HTTP {Status}", (int)response.StatusCode);
                return (false, error);
            }
            finally
            {
                _pinnedAllowedAddresses.Value = null;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning("[2FA] Telegram direct send error: {Type}", ex.GetType().Name);
            return (false, ex.GetType().Name);
        }
    }

    /// <summary>Centralised dispatch: sends to ntfy, Gotify, the admin email
    /// addresses and the configured webhook (with optional HMAC signature).
    /// `event` is the machine-readable type for webhook consumers; `payload`
    /// is an event-specific bag serialised into the webhook body.
    /// [#259] Several callers await this inside a request, so email, whose SMTP
    /// session can take up to 45 seconds, goes out in the background unless
    /// <paramref name="waitForEmail"/> asks for its result (the test button).</summary>
    private async Task<IReadOnlyList<ChannelResult>> SendToAllBackendsAsync(string title, string message, string @event, object payload, bool waitForEmail = false)
    {
        var results = new List<ChannelResult>();
        var config = _configAccessor();
        if (config is null)
        {
            return results;
        }

        var ntfyResult = new ChannelResult { Channel = "ntfy" };
        results.Add(ntfyResult);
        if (!string.IsNullOrWhiteSpace(config.NtfyUrl) && !string.IsNullOrWhiteSpace(config.NtfyTopic))
        {
            ntfyResult.Configured = true;
            // SECURITY [v2.5.6] (ext review #7): apply the same SSRF guard
            // ntfy got NONE of before. Previously used the unpinned
            // `_httpClient`, which would happily POST title+message to
            // anything an admin (or attacker who compromised the admin
            // config) pasted — including AWS IMDS, Docker host gateways,
            // internal admin panels. Route through `_webhookHttpClient`
            // with pinned, validated addresses so DNS rebinding cannot
            // flip the destination between resolve and connect.
            var ntfyAddrs = GetSafeWebhookAddresses(config.NtfyUrl);
            if (ntfyAddrs is null || ntfyAddrs.Length == 0)
            {
                ntfyResult.Error = "Target address refused by the SSRF guard (see server log). "
                    + "For a self-hosted LAN ntfy, enable 'Allow notifications to private/LAN addresses'.";
            }
            else
            {
                try
                {
                    // [v2.5.17] (#116, Arson31) ntfy publishes by POSTing to
                    // {server}/{topic} — the topic is a URL path segment, NOT a
                    // header. The previous code POSTed to the bare base URL with a
                    // non-existent "X-Topic" header, so self-hosted (and ntfy.sh)
                    // instances received a message with no topic and dropped it —
                    // the test notification never arrived. Build the publish URL
                    // from the base + topic; tolerate an admin who already put the
                    // topic in the URL so we don't double it. Host is unchanged, so
                    // the SSRF address-pinning above still applies.
                    var ntfyBase = config.NtfyUrl.TrimEnd('/');
                    var ntfyTopic = config.NtfyTopic.Trim();
                    var ntfyPublishUrl = ntfyBase.EndsWith("/" + ntfyTopic, StringComparison.OrdinalIgnoreCase)
                        ? ntfyBase
                        : ntfyBase + "/" + Uri.EscapeDataString(ntfyTopic);
                    using var request = new HttpRequestMessage(HttpMethod.Post, ntfyPublishUrl);
                    request.Headers.TryAddWithoutValidation("X-Title", title);
                    // [v2.5.21] (#143, keinezeit8) Authenticate to ntfy. A topic
                    // with any write ACL previously 401/403'd every notification
                    // and the only workaround was to make the topic
                    // world-writable. Token wins over Basic when both are set,
                    // matching the ntfy CLI. Both go in headers, never in the
                    // URL, so neither can leak into an exception message or a
                    // proxy access log.
                    if (!string.IsNullOrWhiteSpace(config.NtfyToken))
                    {
                        request.Headers.TryAddWithoutValidation(
                            "Authorization", "Bearer " + config.NtfyToken.Trim());
                    }
                    else if (!string.IsNullOrWhiteSpace(config.NtfyUsername))
                    {
                        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes(
                            config.NtfyUsername.Trim() + ":" + config.NtfyPassword));
                        request.Headers.TryAddWithoutValidation("Authorization", "Basic " + basic);
                    }
                    request.Content = new StringContent(message, Encoding.UTF8, "text/plain");
                    _pinnedAllowedAddresses.Value = ntfyAddrs;
                    try
                    {
                        using var response = await _webhookHttpClient.SendAsync(request).ConfigureAwait(false);
                        ntfyResult.Success = response.IsSuccessStatusCode;
                        if (!response.IsSuccessStatusCode)
                        {
                            ntfyResult.Error = DescribeHttpFailure((int)response.StatusCode, "ntfy");
                            _logger.LogError("Failed to send Ntfy notification: HTTP {Status}", (int)response.StatusCode);
                        }
                    }
                    finally
                    {
                        _pinnedAllowedAddresses.Value = null;
                    }
                }
                catch (Exception ex)
                {
                    ntfyResult.Error = ex.GetType().Name;
                    _logger.LogError("Failed to send Ntfy notification: {Type}: {Msg}",
                        ex.GetType().Name, ex.Message);
                }
            }
        }

        var gotifyResult = new ChannelResult { Channel = "gotify" };
        results.Add(gotifyResult);
        if (!string.IsNullOrWhiteSpace(config.GotifyUrl) && !string.IsNullOrWhiteSpace(config.GotifyAppToken))
        {
            gotifyResult.Configured = true;
            // SECURITY [v2.5.6] (F5-A7): pass the token via X-Gotify-Key
            // header instead of embedding in the URL. URL form leaked the
            // token into HttpRequestException.Message on transport failure
            // and into any log sink the admin had attached.
            // SECURITY [v2.5.6] (ext review #7): also apply SSRF guard +
            // pinned HttpClient — Gotify had none. An admin who configured
            // GotifyUrl pointing to a private/loopback address would
            // exfiltrate the X-Gotify-Key header to that destination on
            // every notification. Pinning to a public-only validated set
            // closes the SSRF/DNS-rebind class.
            var gotifyBase = $"{config.GotifyUrl.TrimEnd('/')}/message";
            var gotifyAddrs = GetSafeWebhookAddresses(gotifyBase);
            if (gotifyAddrs is null || gotifyAddrs.Length == 0)
            {
                gotifyResult.Error = "Target address refused by the SSRF guard (see server log). "
                    + "For a self-hosted LAN Gotify, enable 'Allow notifications to private/LAN addresses'.";
            }
            else
            {
                try
                {
                    var gotifyPayload = new { title, message, priority = 5 };
                    using var req = new HttpRequestMessage(HttpMethod.Post, gotifyBase)
                    {
                        Content = JsonContent.Create(gotifyPayload),
                    };
                    req.Headers.Add("X-Gotify-Key", config.GotifyAppToken);
                    _pinnedAllowedAddresses.Value = gotifyAddrs;
                    try
                    {
                        using var response = await _webhookHttpClient.SendAsync(req).ConfigureAwait(false);
                        gotifyResult.Success = response.IsSuccessStatusCode;
                        if (!response.IsSuccessStatusCode)
                        {
                            gotifyResult.Error = DescribeHttpFailure((int)response.StatusCode, "Gotify");
                            _logger.LogError("Failed to send Gotify notification: HTTP {Status}", (int)response.StatusCode);
                        }
                    }
                    finally
                    {
                        _pinnedAllowedAddresses.Value = null;
                    }
                }
                catch (Exception ex)
                {
                    // Log type + message only; don't pass the exception object
                    // (which serialises the Request and could re-leak the URL).
                    gotifyResult.Error = ex.GetType().Name;
                    _logger.LogError("Failed to send Gotify notification: {Type}: {Msg}",
                        ex.GetType().Name, ex.Message);
                }
            }
        }

        // [#259] Telegram Bot API. The token travels in the URL path (the API
        // has no header form), so it is checked for shape before it goes into
        // the URL, the SSRF guard sees the host alone, and the token is
        // scrubbed from anything logged or shown, as for Gotify above.
        var telegramResult = new ChannelResult { Channel = "telegram" };
        results.Add(telegramResult);
        if (TelegramConfigured(config))
        {
            telegramResult.Configured = true;
            var telegramToken = config.TelegramBotToken.Trim();
            var telegramChat = config.TelegramChatId.Trim();
            var telegramAddrs = IsTelegramToken(telegramToken) && IsTelegramChatId(telegramChat)
                ? GetSafeWebhookAddresses(TelegramApiBase)
                : null;
            if (!IsTelegramToken(telegramToken))
            {
                telegramResult.Error = "The bot token does not look like a Telegram token (digits, a colon, then letters, digits, - and _).";
            }
            else if (!IsTelegramChatId(telegramChat))
            {
                telegramResult.Error = "The chat ID must be a number (negative for groups and channels) or a public channel's @username.";
            }
            else if (telegramAddrs is null || telegramAddrs.Length == 0)
            {
                telegramResult.Error = "api.telegram.org was refused by the SSRF guard (see server log).";
            }
            else
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Post, TelegramSendMessageUrl(telegramToken))
                    {
                        Content = JsonContent.Create(new
                        {
                            chat_id = telegramChat,
                            text = BuildTelegramText(title, message, @event),
                            disable_web_page_preview = true,
                        }),
                    };
                    _pinnedAllowedAddresses.Value = telegramAddrs;
                    try
                    {
                        using var response = await _webhookHttpClient.SendAsync(req).ConfigureAwait(false);
                        telegramResult.Success = response.IsSuccessStatusCode;
                        if (!response.IsSuccessStatusCode)
                        {
                            var raw = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                            telegramResult.Error = DescribeTelegramFailure((int)response.StatusCode, raw, telegramToken);
                            _logger.LogError("Failed to send Telegram notification: {Error}", telegramResult.Error);
                        }
                    }
                    finally
                    {
                        _pinnedAllowedAddresses.Value = null;
                    }
                }
                catch (Exception ex)
                {
                    telegramResult.Error = ex.GetType().Name;
                    _logger.LogError("Failed to send Telegram notification: {Type}: {Msg}",
                        ex.GetType().Name, ScrubToken(ex.Message, telegramToken));
                }
            }
        }

        // [#259] This used to log a line and send nothing. The alert now goes to
        // each admin address over the SMTP settings of the email sign-in code.
        var emailResult = new ChannelResult { Channel = "email" };
        results.Add(emailResult);
        var emailTargets = AlertEmailTargets(config);
        if (emailTargets.Length > 0)
        {
            emailResult.Configured = true;
            if (!EmailOtpService.IsSmtpConfigured(config))
            {
                emailResult.Error = "SMTP is not configured: set the SMTP host and from address.";
            }
            else if (_sendAlertEmails is null)
            {
                emailResult.Error = "Email sending is not available.";
            }
            else
            {
                var body = BuildAlertEmailBody(message, @event, DateTime.UtcNow);
                if (waitForEmail)
                {
                    await DeliverAlertEmailsAsync(emailTargets, title, body, emailResult, queue: false).ConfigureAwait(false);
                }
                else
                {
                    _ = Task.Run(() => DeliverAlertEmailsAsync(emailTargets, title, body, emailResult, queue: true));
                }
            }
        }

        // v1.4 webhook — single endpoint, JSON body, optional HMAC signature.
        // Fire-and-forget at the call site; bounded by the HttpClient timeout.
        // SEC-M2: validate URL + resolve allowed IPs; the pinned HttpClient
        // re-resolves at connect-time and refuses if DNS drifted.
        var webhookResult = new ChannelResult { Channel = "webhook" };
        results.Add(webhookResult);
        var pinnedAddresses = !string.IsNullOrWhiteSpace(config.WebhookUrl)
            ? GetSafeWebhookAddresses(config.WebhookUrl)
            : null;
        if (!string.IsNullOrWhiteSpace(config.WebhookUrl))
        {
            webhookResult.Configured = true;
        }

        if (webhookResult.Configured && (pinnedAddresses is null || pinnedAddresses.Length == 0))
        {
            webhookResult.Error = "Target address refused by the SSRF guard (see server log). "
                + "For a LAN webhook receiver, enable 'Allow notifications to private/LAN addresses'.";
        }
        else if (pinnedAddresses is { Length: > 0 })
        {
            try
            {
                var nowUtc = DateTime.UtcNow;
                // Discord webhooks reject our generic JSON shape (they want
                // {content, embeds}). Auto-detect by URL pattern and reshape
                // so users can paste a Discord webhook URL and have it work.
                // Slack uses a different shape too — detect it and emit a
                // simple text payload that Slack accepts.
                var isDiscord = config.WebhookUrl.Contains("discord.com/api/webhooks", StringComparison.OrdinalIgnoreCase)
                    || config.WebhookUrl.Contains("discordapp.com/api/webhooks", StringComparison.OrdinalIgnoreCase);
                var isSlack = config.WebhookUrl.Contains("hooks.slack.com", StringComparison.OrdinalIgnoreCase);
                string body;
                if (isDiscord)
                {
                    // Discord — username + embed with the title/message + a
                    // small fields block for the structured payload values
                    // (kept short — Discord caps field count at 25).
                    var fields = new List<object>();
                    try
                    {
                        var props = payload?.GetType().GetProperties();
                        if (props is not null)
                        {
                            foreach (var p in props.Take(8))
                            {
                                var v = p.GetValue(payload);
                                fields.Add(new { name = p.Name, value = (v?.ToString() ?? "(none)"), inline = true });
                            }
                        }
                    }
                    catch { /* best-effort field extraction */ }
                    body = JsonSerializer.Serialize(new
                    {
                        username = "Jellyfin 2FA",
                        embeds = new[]
                        {
                            new
                            {
                                title,
                                description = message,
                                color = @event switch
                                {
                                    "lockout" or "emergency_lockout" or "suspicious_login" => 16711680, // red
                                    "passkey_registered" or "totp_rotated" => 16744192,                  // amber
                                    _ => 49151,                                                         // light blue
                                },
                                timestamp = nowUtc.ToString("o"),
                                fields = fields,
                                footer = new { text = "event: " + @event },
                            }
                        }
                    });
                }
                else if (isSlack)
                {
                    body = JsonSerializer.Serialize(new
                    {
                        text = "*" + title + "*\n" + message,
                    });
                }
                else
                {
                    body = JsonSerializer.Serialize(new
                    {
                        @event,
                        title,
                        message,
                        timestamp = nowUtc,
                        payload,
                    });
                }
                using var request = new HttpRequestMessage(HttpMethod.Post, config.WebhookUrl)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json"),
                };
                // SEC-M4 (legacy comment, retained): surface timestamp as a
                // header so receivers can do skew checks without parsing JSON,
                // and HMAC over `timestamp.body` so a downstream proxy that
                // minifies the body still produces a verifiable signature
                // (the receiver recomputes from the header timestamp + raw
                // body).
                var tsUnix = new DateTimeOffset(nowUtc).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
                request.Headers.TryAddWithoutValidation("X-2FA-Timestamp", tsUnix);
                if (!string.IsNullOrEmpty(config.WebhookSecret))
                {
                    using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(config.WebhookSecret));
                    var signed = tsUnix + "." + body;
                    var sig = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(signed))).ToLowerInvariant();
                    request.Headers.TryAddWithoutValidation("X-2FA-Signature", "sha256=" + sig);
                }
                // [v2.5.21] (#143, keinezeit8) Admin-supplied headers, applied
                // last so the dispatcher-owned ones above can't be clobbered.
                foreach (var (name, value) in ParseCustomHeaders(config.WebhookHeaders))
                {
                    request.Headers.TryAddWithoutValidation(name, value);
                }
                // SEC-M2: pin the validated allowed-IP set into a thread-local
                // for the dispatch HttpClient's ConnectCallback to read. Cleared
                // in `finally` so a leaked pin doesn't authorize a later send.
                _pinnedAllowedAddresses.Value = pinnedAddresses;
                try
                {
                    using var response = await _webhookHttpClient.SendAsync(request).ConfigureAwait(false);
                    webhookResult.Success = response.IsSuccessStatusCode;
                    if (!response.IsSuccessStatusCode)
                    {
                        webhookResult.Error = DescribeHttpFailure((int)response.StatusCode, "webhook");
                        _logger.LogWarning("[2FA] Webhook delivery returned HTTP {Status}", (int)response.StatusCode);
                    }
                }
                finally
                {
                    _pinnedAllowedAddresses.Value = null;
                }
            }
            catch (Exception ex)
            {
                webhookResult.Error = ex.GetType().Name;
                _logger.LogWarning(ex, "[2FA] Webhook delivery failed");
            }
        }

        return results;
    }

    /// <summary>[#259] The Telegram Bot API host. The SSRF guard checks this
    /// URL, which carries no token.</summary>
    internal const string TelegramApiBase = "https://api.telegram.org/";

    // Token: the bot id, a colon, then the secret. Chat: a numeric id (groups
    // and channels are negative) or a public channel's @username.
    private static readonly System.Text.RegularExpressions.Regex _telegramToken =
        new(@"^\d+:[A-Za-z0-9_-]+$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex _telegramChat =
        new(@"^(-?\d+|@[A-Za-z][A-Za-z0-9_]{3,})$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>[#259] Both Telegram settings are filled in.</summary>
    internal static bool TelegramConfigured(PluginConfiguration config)
        => !string.IsNullOrWhiteSpace(config.TelegramBotToken) && !string.IsNullOrWhiteSpace(config.TelegramChatId);

    /// <summary>[#259] Both settings filled in and in a shape the channel will
    /// send with; the security score credits only this.</summary>
    internal static bool TelegramReady(PluginConfiguration config)
        => TelegramConfigured(config)
            && IsTelegramToken(config.TelegramBotToken.Trim())
            && IsTelegramChatId(config.TelegramChatId.Trim());

    internal static bool IsTelegramToken(string token) => _telegramToken.IsMatch(token);

    internal static bool IsTelegramChatId(string chatId) => _telegramChat.IsMatch(chatId);

    /// <summary>[#259] Only called with a token that passed
    /// <see cref="IsTelegramToken"/>, so nothing in it can change the path.</summary>
    internal static string TelegramSendMessageUrl(string token)
        => TelegramApiBase + "bot" + token + "/sendMessage";

    /// <summary>[#259] Plain text, so nothing needs escaping, cut to the
    /// 4096 characters Telegram accepts.</summary>
    internal static string BuildTelegramText(string title, string message, string @event)
    {
        var text = title + "\n\n" + message + "\n\nEvent: " + @event;
        return text.Length <= 4096 ? text : string.Concat(text.AsSpan(0, 4093), "...");
    }

    /// <summary>[#259] Unlike ntfy and Gotify, Telegram's error body is worth
    /// showing: its description ("Bad Request: chat not found") says what to
    /// fix. It is shortened, and the token is scrubbed in case it shows up.</summary>
    internal static string DescribeTelegramFailure(int status, string? body, string token)
    {
        string? description = null;
        try
        {
            using var doc = JsonDocument.Parse(body ?? string.Empty);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("description", out var d)
                && d.ValueKind == JsonValueKind.String)
            {
                description = d.GetString();
            }
        }
        catch (JsonException)
        {
            // Not Telegram's JSON (a proxy page, say): the status alone.
        }

        if (string.IsNullOrWhiteSpace(description))
        {
            return $"Telegram refused the message (HTTP {status}).";
        }

        var clean = ScrubToken(description, token);
        if (clean.Length > 200)
        {
            clean = clean[..200];
        }

        return $"Telegram refused the message (HTTP {status}): {clean}";
    }

    internal static string ScrubToken(string text, string token)
        => string.IsNullOrEmpty(token) ? text : text.Replace(token, "***", StringComparison.Ordinal);

    /// <summary>[#259] The admin addresses that get alert emails: blank lines
    /// (and nulls, which a posted or imported configuration can carry)
    /// dropped, each address once.</summary>
    internal static string[] AlertEmailTargets(PluginConfiguration config)
        => (config.NotifyEmailAddresses ?? Array.Empty<string>())
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => a.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    /// <summary>[#259] Plain text, like the other emails this plugin sends. The
    /// title goes in the subject.</summary>
    internal static string BuildAlertEmailBody(string message, string @event, DateTime utcNow)
        => message
            + "\n\nEvent: " + @event
            + "\nTime: " + utcNow.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + " UTC"
            + "\n\nSent by the Jellyfin Security plugin to the alert addresses in its notification settings.";

    /// <summary>[#259] Sends the alert to every address in one SMTP session and
    /// records the outcome. <paramref name="queue"/> makes background alerts
    /// wait their turn; the test button passes false.</summary>
    private async Task DeliverAlertEmailsAsync(string[] targets, string subject, string body, ChannelResult result, bool queue)
    {
        if (queue)
        {
            await _emailGate.WaitAsync().ConfigureAwait(false);
        }

        try
        {
            IReadOnlyList<(string Address, Exception Error)> failed;
            try
            {
                failed = await _sendAlertEmails!(targets, subject, body).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // No connection or no sign-in: nothing went out.
                _logger.LogError(ex, "Failed to send the email notification '{Title}' to {Count} address(es)", subject, targets.Length);
                result.Error = $"SMTP send failed ({ex.GetType().Name}).";
                return;
            }

            foreach (var (address, error) in failed)
            {
                // No address in the log, not even masked: the failed one is
                // named by its place in the alert list. The server's reply
                // often repeats it ("550 5.1.1 <bob@example.com>: ..."), so it
                // is replaced there too, and the exception object is not logged.
                _logger.LogError(
                    "Failed to send the email notification to alert address {Position} of {Count}: {Type}: {Message}",
                    Array.IndexOf(targets, address) + 1,
                    targets.Length,
                    error.GetType().Name,
                    error.Message.Replace(address, "<alert address>", StringComparison.OrdinalIgnoreCase));
            }

            result.Success = failed.Count == 0;
            if (failed.Count == 0)
            {
                _logger.LogInformation("Email notification '{Title}' sent to {Count} address(es)", subject, targets.Length);
            }
            else
            {
                var reason = failed[0].Error.GetType().Name;
                result.Error = failed.Count == targets.Length
                    ? $"SMTP send failed ({reason})."
                    : $"SMTP send failed for {failed.Count} of {targets.Length} addresses ({reason}).";
            }
        }
        finally
        {
            if (queue)
            {
                _emailGate.Release();
            }
        }
    }

    /// <summary>[v2.5.21] (#143): describe an HTTP failure to the admin without
    /// echoing the response body. ntfy and Gotify both reflect request detail in
    /// their error bodies, so surfacing one would risk showing the token that
    /// was just sent. Status code plus a plain-English hint is enough to act
    /// on.</summary>
    private static string DescribeHttpFailure(int status, string channel) => status switch
    {
        401 or 403 => $"HTTP {status} — {channel} rejected the credentials. "
            + "Check the access token (or username/password) and that it may publish to this topic.",
        404 => $"HTTP 404 — {channel} endpoint not found. Check the server URL and topic.",
        413 => $"HTTP 413 — {channel} rejected the message as too large.",
        429 => $"HTTP 429 — {channel} is rate-limiting. Try again shortly.",
        >= 500 => $"HTTP {status} — {channel} server error.",
        _ => $"HTTP {status}.",
    };

    /// <summary>[v2.5.21] (#143, keinezeit8): parse admin-supplied webhook
    /// headers from <c>Name: Value</c> lines.
    ///
    /// Refuses anything that could subvert the dispatcher rather than silently
    /// letting it through:
    ///   * malformed lines (no colon, empty name or value) are dropped;
    ///   * header names are restricted to RFC 7230 token characters, and values
    ///     to printable ASCII, so a stray CR/LF can't split the request into two
    ///     (header-injection);
    ///   * the headers the dispatcher owns — Content-Type and the X-2FA-*
    ///     signature/timestamp pair — cannot be overridden, so a custom header
    ///     can't forge or suppress the HMAC a receiver validates.
    /// Internal for direct unit testing via InternalsVisibleTo.</summary>
    internal static List<(string Name, string Value)> ParseCustomHeaders(string[]? lines)
    {
        var parsed = new List<(string, string)>();
        if (lines is null) return parsed;

        foreach (var raw in lines)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var idx = raw.IndexOf(':', StringComparison.Ordinal);
            if (idx <= 0) continue;

            var name = raw[..idx].Trim();
            var value = raw[(idx + 1)..].Trim();
            if (name.Length == 0 || value.Length == 0) continue;
            if (name.Length > 128 || value.Length > 4096) continue;

            if (!IsValidHeaderName(name)) continue;
            if (!IsValidHeaderValue(value)) continue;
            if (IsReservedHeader(name)) continue;

            parsed.Add((name, value));
        }

        return parsed;
    }

    private static bool IsValidHeaderName(string name)
    {
        foreach (var c in name)
        {
            // RFC 7230 token characters.
            var ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.'
                    or '^' or '_' or '`' or '|' or '~';
            if (!ok) return false;
        }
        return true;
    }

    private static bool IsValidHeaderValue(string value)
    {
        foreach (var c in value)
        {
            // Printable ASCII only — excludes CR, LF and every other control
            // character, which is what makes header injection impossible.
            if (c < 0x20 || c > 0x7E) return false;
        }
        return true;
    }

    private static bool IsReservedHeader(string name)
        => name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Host", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("X-2FA-", StringComparison.OrdinalIgnoreCase);

    /// <summary>SEC-M2: SSRF guard. Resolves once, validates every IP, and
    /// returns the validated set so the dispatch HttpClient's ConnectCallback
    /// can re-resolve at connect-time and reject if the result drifted (DNS-
    /// rebinding defence). Returns null if URL is unsafe.
    ///
    /// Rejects:
    /// - non-http(s) schemes (no file://, gopher://, etc.)
    /// - hostnames that resolve to RFC1918 / loopback / link-local /
    ///   ULA-IPv6 / link-local-IPv6 / CGNAT-100.64.0.0/10 (SEC-L7) — an
    ///   attacker who tricks an admin into pasting an internal URL can't
    ///   make the server hit AWS/GCP metadata, Docker hosts, or carrier-
    ///   internal addresses.</summary>
    private System.Net.IPAddress[]? GetSafeWebhookAddresses(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return null;
        if (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps) return null;

        // SECURITY [v2.5.9] (audit medium): warn (non-breaking) on plaintext
        // http:// notification targets. Bodies can carry pairing codes,
        // usernames and IPs, and webhook auth tokens (X-Gotify-Key / HMAC)
        // travel in headers — all in clear over http. Kept allowed for
        // LAN-only ntfy/Gotify, but surfaced so admins can switch to https.
        if (string.Equals(u.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning("[2FA] Notification target host '{Host}' uses plaintext http:// — message content and any auth token are sent unencrypted. Prefer https://.", u.Host);
        }

        try
        {
            var addrs = System.Net.Dns.GetHostAddresses(u.Host);
            if (addrs is null || addrs.Length == 0) return null;
            // [v2.5.17] (#116): self-hosted ntfy/Gotify/webhook behind a reverse
            // proxy usually resolves to a private LAN IP (192.168.x.x). The
            // default SSRF guard refuses those, silently dropping every
            // notification. Admins can opt in to trust private targets; even
            // then, link-local / cloud-metadata addresses stay blocked.
            var allowPrivate = Plugin.Instance?.Configuration?.AllowPrivateNotificationTargets ?? false;
            foreach (var a in addrs)
            {
                if (IsAlwaysBlockedAddress(a))
                {
                    _logger.LogWarning("[2FA] Webhook URL {Url} resolves to link-local/metadata address {Ip} — refusing to dispatch (SSRF guard, always blocked)", url, a);
                    return null;
                }
                if (!allowPrivate && IsPrivateOrLoopback(a))
                {
                    _logger.LogWarning("[2FA] Webhook URL {Url} resolves to private address {Ip} — refusing to dispatch (SSRF guard). Enable 'Allow private notification targets' in the plugin settings for a self-hosted LAN ntfy/webhook.", url, a);
                    return null;
                }
            }
            return addrs;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[2FA] Webhook DNS lookup failed for {Host}", u.Host);
            return null;
        }
    }

    internal static bool IsPrivateOrLoopback(System.Net.IPAddress a)
    {
        if (System.Net.IPAddress.IsLoopback(a)) return true;
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            // 10.0.0.0/8
            if (b[0] == 10) return true;
            // 172.16.0.0/12
            if (b[0] == 172 && (b[1] & 0xF0) == 16) return true;
            // 192.168.0.0/16
            if (b[0] == 192 && b[1] == 168) return true;
            // 169.254.0.0/16  (link-local — covers AWS/GCP metadata 169.254.169.254)
            if (b[0] == 169 && b[1] == 254) return true;
            // 127.0.0.0/8 already covered by IsLoopback but be explicit
            if (b[0] == 127) return true;
            // 0.0.0.0/8
            if (b[0] == 0) return true;
            // SEC-L7: 100.64.0.0/10 — CGNAT (RFC 6598). Used by some carriers
            // for internal NAT; an attacker hitting an ISP customer's exposed
            // CGNAT IP from inside the carrier net would otherwise bypass the
            // private-network guard.
            if (b[0] == 100 && (b[1] & 0xC0) == 64) return true;
        }
        else if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            // ::1 covered by IsLoopback. Block ULA fc00::/7 and link-local fe80::/10.
            var b = a.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return true;
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        }
        return false;
    }

    /// <summary>[v2.5.17] (#116): the subset of blocked ranges that stay blocked
    /// even when AllowPrivateNotificationTargets is on — link-local IPv4/IPv6
    /// (which includes the 169.254.169.254 cloud-metadata endpoint) and the
    /// 0.0.0.0/8 "this host" range. These have no legitimate self-hosted-ntfy
    /// use and are the highest-value SSRF targets, so opting into private LAN
    /// delivery never unlocks them.</summary>
    internal static bool IsAlwaysBlockedAddress(System.Net.IPAddress a)
    {
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            if (b[0] == 169 && b[1] == 254) return true; // 169.254.0.0/16 link-local + cloud metadata
            if (b[0] == 0) return true;                  // 0.0.0.0/8
        }
        else if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b = a.GetAddressBytes();
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true; // fe80::/10 link-local
        }
        return false;
    }
}
