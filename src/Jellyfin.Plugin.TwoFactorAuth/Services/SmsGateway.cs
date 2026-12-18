using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

internal readonly record struct Delivery(int? StatusCode, string? Error = null, int RetryAfterSeconds = 0)
{
    internal bool Sent => StatusCode is >= 200 and < 300;
    internal int ExpiresInMinutes { get; init; }
    internal int ExpiresInSeconds { get; init; }
    internal int ResendAfterSeconds { get; init; }
    internal static Delivery Limited(int seconds) => new(null, "Send limit reached.", Math.Max(1, seconds));
}

/// <summary>One isolated client and one rolling cost budget for confirmation,
/// recovery and administrator tests. Never log a request, URI or remote error.</summary>
public sealed class SmsGateway : IDisposable
{
    private static readonly HttpRequestOptionsKey<IPAddress[]> PinnedAddresses = new("SmsGateway.Addresses");
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve;
    private readonly HttpClient _client;
    private readonly ILogger<SmsGateway> _logger;
    private readonly TimeProvider _clock;
    private readonly Queue<(DateTimeOffset Expires, string Destination)> _charges = new();

    public SmsGateway(ILogger<SmsGateway> logger)
        : this(logger, new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            // Every dispatch gets a new pin set, even after a policy change.
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = ConnectAsync,
        }, TimeProvider.System)
    {
    }

    internal SmsGateway(ILogger<SmsGateway> logger, HttpMessageHandler handler, TimeProvider clock,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
    {
        _resolve = resolve ?? Dns.GetHostAddressesAsync;
        _logger = logger;
        _clock = clock;
        _client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    public void Dispose() => _client.Dispose();

    internal static bool ValidNumber(string? value)
        => value is { Length: >= 3 and <= 16 } && value[0] == '+' && value[1] is >= '1' and <= '9'
            && value.AsSpan(2).IndexOfAnyExceptInRange('0', '9') < 0;

    internal static bool Allowed(IPAddress address, bool https, bool allowPrivate)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (NotificationService.IsAlwaysBlockedAddress(address) || address.Equals(IPAddress.IPv6Any)) return false;
        return NotificationService.IsPrivateOrLoopback(address) ? allowPrivate : https;
    }

    internal static IPAddress? SelectAddress(IPAddress[] resolved, IPAddress[] pinned, bool https, bool allowPrivate)
        => resolved.FirstOrDefault(ip => pinned.Contains(ip) && Allowed(ip, https, allowPrivate));

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var request = context.InitialRequestMessage;
        if (!request.Options.TryGetValue(PinnedAddresses, out var pinned))
            throw new SocketException((int)SocketError.ConnectionRefused);

        var endpoint = context.DnsEndPoint;
        var resolved = await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken).ConfigureAwait(false);
        var address = SelectAddress(resolved, pinned, request.RequestUri?.Scheme == Uri.UriSchemeHttps,
            Plugin.Instance?.Configuration.AllowPrivateNotificationTargets == true);
        if (address is null) throw new SocketException((int)SocketError.ConnectionRefused);
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, endpoint.Port), cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // Reserve both budgets together before sending. A timeout may still
    // incur a charge. RateLimiter sweeps after one hour, too soon for SMS.
    private int Reserve(PluginConfiguration config, string phone)
    {
        var destination = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(phone)));
        lock (_charges)
        {
            var now = _clock.GetUtcNow();
            while (_charges.TryPeek(out var head) && head.Expires <= now) _charges.Dequeue();
            if (config.SmsGlobalPerDay <= 0 || config.SmsPerPhonePerDay <= 0) return 86400;
            if (_charges.Count >= config.SmsGlobalPerDay)
                return (int)Math.Ceiling((_charges.Peek().Expires - now).TotalSeconds);

            var count = 0;
            DateTimeOffset? firstExpiry = null;
            foreach (var charge in _charges)
            {
                if (charge.Destination != destination) continue;
                firstExpiry ??= charge.Expires;
                if (++count >= config.SmsPerPhonePerDay)
                    return (int)Math.Ceiling((firstExpiry.Value - now).TotalSeconds);
            }

            _charges.Enqueue((now.AddDays(1), destination));
            return 0;
        }
    }

    internal async Task<Delivery> SendAsync(PluginConfiguration config, string phone, string code)
    {
        var invalid = new Delivery(null, "Check the SMS gateway settings.");
        if (!config.SmsGatewayEnabled || !ValidNumber(phone)
            || !Uri.TryCreate(config.SmsGatewayUrl, UriKind.Absolute, out var uri) || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || config.SmsGatewayMethod is not ("POST" or "GET")
            || config.SmsGatewayBodyTemplate is not { } template
            || !template.Contains("{phone}", StringComparison.Ordinal)
            || !template.Contains("{message}", StringComparison.Ordinal)
            || config.SmsMessageTemplate?.Contains("{code}", StringComparison.Ordinal) != true)
            return invalid;

        try
        {
            var message = config.SmsMessageTemplate
                .Replace("{code}", code, StringComparison.Ordinal)
                .Replace("{minutes}", RecoveryChannels.Minutes(config).ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
                .Replace("{server}", config.TotpIssuerName, StringComparison.Ordinal);
            using var request = new HttpRequestMessage();
            var get = config.SmsGatewayMethod == "GET";
            var type = config.SmsGatewayContentType;
            var json = !get && (string.Equals(type, "application/json", StringComparison.OrdinalIgnoreCase)
                || type?.EndsWith("+json", StringComparison.OrdinalIgnoreCase) == true);
            if (!get && !json && !string.Equals(type, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
                return invalid;

            string Encode(string value) => json ? JsonEncodedText.Encode(value).ToString() : Uri.EscapeDataString(value);
            var body = template.Replace("{phone}", Encode(phone), StringComparison.Ordinal)
                .Replace("{message}", Encode(message), StringComparison.Ordinal);
            if (get)
            {
                if (body.Contains('#', StringComparison.Ordinal)) return invalid;
                request.RequestUri = new UriBuilder(uri)
                {
                    Query = uri.Query.Length == 0 ? body : uri.Query[1..] + "&" + body,
                }.Uri;
            }
            else
            {
                if (json)
                {
                    using var parsed = JsonDocument.Parse(body);
                }
                request.Method = HttpMethod.Post;
                request.RequestUri = uri;
                request.Content = new StringContent(body, Encoding.UTF8, type!);
            }

            foreach (var header in config.SmsGatewayHeaders ?? Array.Empty<string>())
            {
                var parts = header?.Split(':', 2, StringSplitOptions.TrimEntries);
                if (parts is not [var name, var value] || name.Length == 0 || value.Length == 0
                    || name.Equals("Host", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                    || value == ConfigSecrets.SavedMarker)
                    return invalid;
                request.Headers.Add(name, value);
            }

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var addresses = IPAddress.TryParse(uri.IdnHost, out var literal)
                ? new[] { literal }
                : await _resolve(uri.IdnHost, timeout.Token).ConfigureAwait(false);
            if (addresses.Length == 0 || addresses.Any(ip => !Allowed(ip, uri.Scheme == Uri.UriSchemeHttps,
                config.AllowPrivateNotificationTargets))) return invalid;
            request.Options.Set(PinnedAddresses, addresses);
            var retry = Reserve(config, phone);
            if (retry > 0) return Delivery.Limited(retry);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (response.IsSuccessStatusCode) return new Delivery((int)response.StatusCode);
            _logger.LogWarning("SMS gateway returned HTTP {Status}", (int)response.StatusCode);
            return new Delivery((int)response.StatusCode, "Gateway rejected the request.");
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException or JsonException)
        {
            return invalid;
        }
        catch (Exception)
        {
            _logger.LogWarning("SMS delivery failed before a response was received.");
            return new Delivery(null, "Gateway unavailable or timed out.");
        }
    }
}
