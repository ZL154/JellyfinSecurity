using System.Globalization;
using System.Text;
using System.Text.Json;
using Jellyfin.Extensions.Json;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

/// <summary>The empty-password and Disable password sign-in gates, and the
/// lockout pre-check and failure count, judge the name and password that
/// LockoutMessageMiddleware reads from the AuthenticateByName body. It read
/// them differently from Jellyfin: aliases Jellyfin ignores ("Password",
/// "Name"), the first of two copies where Jellyfin takes the last, and only
/// four spellings of names Jellyfin matches in any case. These tests hold the
/// reader to what Jellyfin's own binder makes of the same body, and
/// TwoFactorEnforcementMiddleware to the same reader.</summary>
public class SignInBodyTests
{
    /// <summary>Jellyfin's DTO (Jellyfin.Api/Models/UserDtos/AuthenticateUserByName.cs).</summary>
    private sealed class AuthenticateUserByName
    {
        public string? Username { get; set; }

        public string? Pw { get; set; }
    }

    /// <summary>The options MVC binds the body with: the Web defaults, with
    /// these taken from Jellyfin's PascalCase options, as
    /// Jellyfin.Server/Extensions/ApiServiceCollectionExtensions.cs does.</summary>
    private static readonly JsonSerializerOptions JellyfinMvc = BuildJellyfinMvcOptions();

    private static JsonSerializerOptions BuildJellyfinMvcOptions()
    {
        var jellyfin = JsonDefaults.PascalCaseOptions;
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            ReadCommentHandling = jellyfin.ReadCommentHandling,
            WriteIndented = jellyfin.WriteIndented,
            DefaultIgnoreCondition = jellyfin.DefaultIgnoreCondition,
            NumberHandling = jellyfin.NumberHandling,
            PropertyNamingPolicy = jellyfin.PropertyNamingPolicy,
        };
        options.Converters.Clear();
        foreach (var converter in jellyfin.Converters)
        {
            options.Converters.Add(converter);
        }

        return options;
    }

    private static string Escaped(string name)
        => string.Concat(name.Select(c => "\\" + "u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture)));

    public static TheoryData<string> BodiesJellyfinBinds => new()
    {
        "{\"Username\":\"alice\",\"Pw\":\"secret\"}",
        "{\"username\":\"alice\",\"pw\":\"secret\"}",
        "{\"USERNAME\":\"alice\",\"PW\":\"secret\"}",
        "{\"uSeRnAmE\":\"alice\",\"pW\":\"secret\"}",
        "{\"Username\":\"alice\",\"Pw\":\"secret\",\"pw\":\"\"}",
        "{\"Username\":\"alice\",\"pw\":\"\",\"Pw\":\"secret\"}",
        "{\"Username\":\"alice\",\"Pw\":\"secret\",\"PW\":null}",
        "{\"Username\":\"alice\",\"Pw\":\"\",\"Pw\":\"x\",\"pW\":\"secret\"}",
        "{\"username\":\"alice\",\"Username\":\"bob\",\"Pw\":\"secret\"}",
        "{\"Username\":\"alice\",\"Password\":\"secret\"}",
        "{\"Name\":\"alice\",\"Pw\":\"secret\"}",
        "{\"Username\":\"alice\",\"Pw\":null}",
        "{\"Username\":\"alice\",\"Pw\":123456}",
        "{\"Username\":\"alice\",\"Pw\":-1.5e3}",
        "{\"Username\":\"alice\",\"Pw\":true}",
        "{\"Username\":\"alice\",\"Pw\":false}",
        "{\"Username\":12,\"Pw\":\"secret\"}",
        "{\"Username\":\"alice\",\"Pw\":\"" + Escaped("secret") + "\"}",
        "{\"" + Escaped("Username") + "\":\"alice\",\"" + Escaped("Pw") + "\":\"secret\"}",
        "{\"" + Escaped("PW") + "\":\"\",\"Username\":\"alice\"}",
        "{}",
        "{\"Username\":\"alice\"}",
        "{\"Pw\":\"secret\"}",
        "{\"Username\":\"alice\",\"Pw\":\"secret\",\"Extra\":{\"Pw\":\"\",\"Username\":\"bob\"}}",
        "{\"Username\":\"alice\",\"Pw\":\"secret\",\"Extra\":[{\"Pw\":\"\"}]}",
        "{\"Uſername\":\"alice\",\"Pw\":\"secret\"}",
        "{\"Username \":\"alice\",\" Pw\":\"secret\"}",
    };

    [Theory]
    [MemberData(nameof(BodiesJellyfinBinds))]
    public void The_gates_read_the_name_and_password_Jellyfin_binds(string body)
    {
        var bound = JsonSerializer.Deserialize<AuthenticateUserByName>(body, JellyfinMvc)!;
        using var document = JsonDocument.Parse(body);

        var (username, password) = LockoutMessageMiddleware.ReadCredentials(document.RootElement);

        Assert.Equal(bound.Username, username);
        Assert.Equal(bound.Pw, password);
    }

    public static TheoryData<string> BodiesJellyfinRefuses => new()
    {
        "{\"Username\":\"alice\",\"Pw\":{}}",
        "{\"Username\":\"alice\",\"Pw\":[]}",
        "{\"Username\":\"alice\",\"Pw\":\"secret\",\"pw\":{\"x\":1}}",
        "{\"Username\":[\"alice\"],\"Pw\":\"secret\"}",
    };

    [Theory]
    [MemberData(nameof(BodiesJellyfinRefuses))]
    public void A_value_Jellyfin_cannot_bind_reads_as_absent(string body)
    {
        // Jellyfin answers 400 and signs no one in, so these only have to
        // fail closed here: absent, which the empty-password gate refuses.
        Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<AuthenticateUserByName>(body, JellyfinMvc));
        using var document = JsonDocument.Parse(body);

        var (username, password) = LockoutMessageMiddleware.ReadCredentials(document.RootElement);

        Assert.True(username is null || password is null);
    }

    // ---- The request body ---------------------------------------------------

    private const string Json = "{\"Username\":\"alice\",\"Pw\":\"secret\"}";

    private static HttpRequest Request(byte[] body, string contentType = "application/json", bool sendLength = true)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.Path = "/Users/AuthenticateByName";
        context.Request.ContentType = contentType;
        context.Request.Body = new MemoryStream(body);
        if (sendLength)
        {
            context.Request.ContentLength = body.Length;
        }

        return context.Request;
    }

    [Fact]
    public async Task A_body_that_starts_with_a_byte_order_mark_is_read_like_Jellyfin_reads_it()
    {
        // Jellyfin deserializes from the request stream, which skips the mark.
        var body = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(Json)).ToArray();
        var bound = await JsonSerializer.DeserializeAsync<AuthenticateUserByName>(new MemoryStream(body), JellyfinMvc);

        var (username, password) = await LockoutMessageMiddleware.PeekCredentialsAsync(Request(body));

        Assert.Equal(("alice", "secret"), (bound!.Username, bound.Pw));
        Assert.Equal(("alice", "secret"), (username, password));
    }

    [Theory]
    [InlineData("application/json; charset=utf-16", false)]
    [InlineData("application/json; charset=utf-16", true)]
    [InlineData("application/json; charset=UTF-16LE", false)]
    public async Task A_UTF16_body_is_read_when_the_request_says_it_is_UTF16(string contentType, bool byteOrderMark)
    {
        // MVC reads UTF-8 and UTF-16 (little endian), transcoding the second.
        var text = Encoding.Unicode.GetBytes(Json);
        var body = byteOrderMark ? Encoding.Unicode.GetPreamble().Concat(text).ToArray() : text;
        await using var transcoded = Encoding.CreateTranscodingStream(new MemoryStream(body), Encoding.Unicode, Encoding.UTF8);
        var bound = await JsonSerializer.DeserializeAsync<AuthenticateUserByName>(transcoded, JellyfinMvc);

        var (username, password) = await LockoutMessageMiddleware.PeekCredentialsAsync(Request(body, contentType));

        Assert.Equal(("alice", "secret"), (bound!.Username, bound.Pw));
        Assert.Equal(("alice", "secret"), (username, password));
    }

    [Theory]
    [InlineData("application/json; charset=utf-16be")]
    [InlineData("application/json; charset=iso-8859-1")]
    public async Task A_charset_Jellyfin_refuses_reads_as_nothing(string contentType)
    {
        // MVC answers 415 for an encoding it doesn't read, so no one signs in.
        // The bytes are plain ASCII JSON, readable as UTF-8 if the charset
        // were ignored.
        var (username, password) = await LockoutMessageMiddleware.PeekCredentialsAsync(
            Request(Encoding.UTF8.GetBytes(Json), contentType));

        Assert.Null(username);
        Assert.Null(password);
    }

    [Fact]
    public async Task The_body_is_left_where_Jellyfin_reads_it()
    {
        var request = Request(Encoding.UTF8.GetBytes(Json));

        await LockoutMessageMiddleware.PeekCredentialsAsync(request);

        Assert.Equal(0, request.Body.Position);
        using var reader = new StreamReader(request.Body, Encoding.UTF8, leaveOpen: true);
        Assert.Equal(Json, await reader.ReadToEndAsync());
    }

    [Theory]
    [InlineData(8192, true, false)]
    [InlineData(8193, true, true)]
    [InlineData(8192, false, false)]
    [InlineData(8193, false, true)]
    public async Task A_body_longer_than_any_sign_in_is_too_large_with_or_without_a_length(int size, bool sendLength, bool tooLarge)
    {
        // Such a body used to go on unread, and the lockout with it: padding
        // the request, or sending it in chunks, took it past the gates.
        var padding = new string(' ', size - Json.Length);
        var request = Request(Encoding.UTF8.GetBytes(Json + padding), sendLength: sendLength);

        Assert.Equal(tooLarge, await LockoutMessageMiddleware.IsBodyTooLargeAsync(request));
        Assert.Equal(0, request.Body.Position);
    }

    [Fact]
    public void A_body_too_large_to_read_is_refused_before_anything_reads_it()
    {
        // The middleware itself needs Plugin.Instance, so its wiring is pinned
        // in the source: the size check comes first and ends the request.
        var source = SourceFile("src/Jellyfin.Plugin.TwoFactorAuth/Services/LockoutMessageMiddleware.cs");
        var invoke = source[source.IndexOf("public async Task InvokeAsync(HttpContext context)", StringComparison.Ordinal)..];

        var sizeCheck = invoke.IndexOf("if (await IsBodyTooLargeAsync(context.Request).ConfigureAwait(false))", StringComparison.Ordinal);
        var peek = invoke.IndexOf("(username, password) = await PeekCredentialsAsync(context.Request).ConfigureAwait(false);", StringComparison.Ordinal);
        Assert.True(sizeCheck >= 0 && sizeCheck < peek);
        var refusal = invoke[sizeCheck..peek];
        Assert.Contains("StatusCodes.Status413PayloadTooLarge", refusal, StringComparison.Ordinal);
        Assert.Contains("return;", refusal, StringComparison.Ordinal);
    }

    // ---- The clients and the other reader ------------------------------------

    [Fact]
    public async Task The_body_go_jellyfin_sends_is_read_as_Jellyfin_reads_it()
    {
        // [#316] go-jellyfin, which Supersonic signs in with, spells the field
        // "PW" and writes it through Go's JSON encoder: keys sorted, a newline
        // at the end.
        var request = Request(Encoding.UTF8.GetBytes("{\"PW\":\"secret\",\"Username\":\"alice\"}\n"));

        Assert.Equal(("alice", "secret"), await LockoutMessageMiddleware.PeekCredentialsAsync(request));
    }

    [Fact]
    public void The_two_factor_check_reads_the_password_the_gates_read()
    {
        // [#316] TwoFactorEnforcementMiddleware checks the password with HIBP
        // and against the account's app passwords. It read the body with its
        // own list of spellings, so it missed "PW" as the gates did.
        var source = SourceFile("src/Jellyfin.Plugin.TwoFactorAuth/Services/TwoFactorEnforcementMiddleware.cs");

        Assert.Contains("await LockoutMessageMiddleware.PeekCredentialsAsync(context.Request)", source, StringComparison.Ordinal);
        Assert.DoesNotContain("TryGetProperty(\"Pw\"", source, StringComparison.Ordinal);
        Assert.DoesNotContain("TryGetProperty(\"Password\"", source, StringComparison.Ordinal);
    }

    private static string SourceFile(string repoRelativePath)
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            var candidate = Path.Combine(dir, repoRelativePath);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new FileNotFoundException(
            $"Could not find {repoRelativePath} walking up from {AppContext.BaseDirectory}");
    }
}
