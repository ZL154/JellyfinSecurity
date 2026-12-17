using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

internal readonly record struct Delivery(int? StatusCode, string? Error = null, int RetryAfterSeconds = 0)
{
    internal bool Sent => StatusCode is >= 200 and < 300;
    internal static Delivery Limited(int seconds) => new(null, "Send limit reached.", Math.Max(1, seconds));
}

/// <summary>One isolated client and one rolling cost budget for confirmation,
/// recovery and administrator tests. Never log a request, URI or remote error.</summary>
public sealed class SmsGateway : IDisposable
{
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
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        }, TimeProvider.System)
    {
    }

    internal SmsGateway(ILogger<SmsGateway> logger, HttpMessageHandler handler, TimeProvider clock)
    {
        _logger = logger;
        _clock = clock;
        _client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    public void Dispose() => _client.Dispose();

    internal static bool ValidNumber(string? value)
        => value is { Length: >= 3 and <= 16 } && value[0] == '+' && value[1] is >= '1' and <= '9'
            && value.AsSpan(2).IndexOfAnyExceptInRange('0', '9') < 0;

    // Never resolve a hostname to grant the cleartext exception. The address
    // actually contacted could change between the check and the connection.
    private static bool Allowed(Uri uri)
    {
        if (uri.UserInfo.Length != 0 || uri.Fragment.Length != 0) return false;
        if (uri.Scheme == Uri.UriSchemeHttps) return true;
        if (uri.Scheme != Uri.UriSchemeHttp) return false;
        if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (!IPAddress.TryParse(uri.IdnHost, out var address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.IsIPv6UniqueLocal) return true;
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4 && (bytes[0] == 10
            || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
            || (bytes[0] == 192 && bytes[1] == 168));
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
            || !Uri.TryCreate(config.SmsGatewayUrl, UriKind.Absolute, out var uri) || !Allowed(uri)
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

            var retry = Reserve(config, phone);
            if (retry > 0) return Delivery.Limited(retry);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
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
