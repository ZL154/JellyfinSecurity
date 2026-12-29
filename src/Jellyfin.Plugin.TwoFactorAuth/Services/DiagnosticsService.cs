using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Authentication;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// "Run a diagnostic on the plugin's state" — green/red checklist for admins.
/// Results are point-in-time; nothing is cached. Cheap checks only — SMTP
/// send is opt-in via a query param at the controller layer.
/// </summary>
public class DiagnosticsService
{
    public enum CheckStatus { Ok, Warn, Fail }

    public record DiagnosticCheck(string Id, string Label, CheckStatus Status, string Detail);

    private readonly UserTwoFactorStore _store;
    private readonly IApplicationPaths _paths;
    private readonly IServerApplicationHost _appHost;
    private readonly GeoIpService _geo;
    private readonly ImpossibleTravelDetector _travel;
    private readonly SignInObserver _signIns;
    private readonly GeoIpDownloadService _geoDownloads;
    private readonly ILogger<DiagnosticsService> _logger;

    public DiagnosticsService(
        UserTwoFactorStore store,
        IApplicationPaths paths,
        IServerApplicationHost appHost,
        GeoIpService geo,
        ImpossibleTravelDetector travel,
        SignInObserver signIns,
        GeoIpDownloadService geoDownloads,
        ILogger<DiagnosticsService> logger)
    {
        _store = store;
        _paths = paths;
        _appHost = appHost;
        _geo = geo;
        _travel = travel;
        _signIns = signIns;
        _geoDownloads = geoDownloads;
        _logger = logger;
    }

    public async Task<List<DiagnosticCheck>> RunAsync()
    {
        var results = new List<DiagnosticCheck>();
        var dataDir = Path.Combine(_paths.PluginConfigurationsPath, "TwoFactorAuth");

        // --- Signing key files ---
        var secretKey = Path.Combine(dataDir, "secret.key");
        var cookieKey = Path.Combine(dataDir, "cookie.key");
        results.Add(FileCheck("secret_key", "TOTP encryption key readable", secretKey, mustExist: true));
        results.Add(FileCheck("cookie_key", "Trust cookie signing key readable", cookieKey, mustExist: true));

        // --- Audit log writability (try a no-op append+revert via the store API) ---
        try
        {
            var audit = await _store.GetAuditLogAsync(limit: 1).ConfigureAwait(false);
            results.Add(new DiagnosticCheck("audit_readable", "Audit log readable",
                CheckStatus.Ok, $"{audit.Count} entry/entries last read"));
        }
        catch (Exception ex)
        {
            results.Add(new DiagnosticCheck("audit_readable", "Audit log readable",
                CheckStatus.Fail, ex.Message));
        }

        // --- Plugin assembly version vs manifest ---
        var asmVer = typeof(Plugin).Assembly.GetName().Version?.ToString() ?? "unknown";
        var metaVer = Plugin.Instance?.Version?.ToString() ?? "unknown";
        results.Add(new DiagnosticCheck("plugin_version", "Plugin assembly version",
            string.Equals(asmVer.TrimEnd('.', '0'), metaVer.TrimEnd('.', '0'), StringComparison.Ordinal)
                ? CheckStatus.Ok : CheckStatus.Warn,
            $"Assembly={asmVer} Meta={metaVer}"));

        // --- IAuthenticationProvider registration ---
        try
        {
            var providers = _appHost.Resolve<IEnumerable<IAuthenticationProvider>>();
            var found = providers.Any(p => p is TwoFactorAuthProvider);
            results.Add(new DiagnosticCheck("auth_provider", "IAuthenticationProvider registered",
                found ? CheckStatus.Ok : CheckStatus.Warn,
                found ? "TwoFactorAuthProvider present in DI chain"
                      : "Provider not found — app passwords may not work"));
        }
        catch (Exception ex)
        {
            results.Add(new DiagnosticCheck("auth_provider", "IAuthenticationProvider registered",
                CheckStatus.Warn, ex.Message));
        }

        // --- inject middleware activity ---
        var seen = IndexHtmlInjectionMiddleware.RequestsSeen;
        results.Add(new DiagnosticCheck("inject_middleware", "Index.html injection middleware active",
            seen > 0 ? CheckStatus.Ok : CheckStatus.Warn,
            $"{seen} requests intercepted since startup"));

        // --- Recovery hash format upgrade (count v1 entries left) ---
        try
        {
            var users = await _store.GetAllUsersAsync().ConfigureAwait(false);
            int legacyV1 = users.Sum(u => u.RecoveryCodes.Count(c =>
                !string.IsNullOrEmpty(c.Hash) && !c.Hash.StartsWith("v2$", StringComparison.Ordinal) && !c.Used));
            results.Add(new DiagnosticCheck("recovery_hash_format", "Recovery codes hashed with PBKDF2",
                legacyV1 == 0 ? CheckStatus.Ok : CheckStatus.Warn,
                legacyV1 == 0 ? "All unused codes use v2 (PBKDF2)"
                              : $"{legacyV1} unused legacy SHA-256 codes remain — they'll auto-upgrade on rotate"));
        }
        catch (Exception ex)
        {
            results.Add(new DiagnosticCheck("recovery_hash_format", "Recovery codes hashed with PBKDF2",
                CheckStatus.Warn, ex.Message));
        }

        // --- GeoIP databases (one row per configured file) ---
        // [#51] A re-run retries any failed load at once, and each row says
        // what the loader saw: the path, whether the file is visible to the
        // Jellyfin process (and as which user), the rejection reason or the
        // open error. Rows for unconfigured databases are left out.
        _geo.Refresh();
        _travel.Refresh();
        var geoStatuses = new List<GeoIpDatabaseStatus>(_geo.Statuses) { _travel.CityStatus };
        results.AddRange(GeoIpChecks(geoStatuses, _paths.ProgramDataPath));

        // [#351] With automatic updates on, one more row for the downloads:
        // the release of each database on disk and how the last run went.
        // Before the first download the rows above are left out (there is no
        // path yet), and this row says why.
        var config = Plugin.Instance?.Configuration;
        if (config is { GeoIpAutoUpdate: true })
        {
            results.Add(GeoIpUpdateCheck(
                config,
                _geoDownloads.LastRun,
                edition => GeoIpDownloadService.InstalledRelease(config, _geoDownloads.DownloadDirectory, edition)));
        }

        // [#215] Whether sign-ins actually reach those databases. The detectors
        // spent every release until now wired to nothing, and the symptom was
        // indistinguishable from "nothing suspicious happened": rows above said
        // Ok while no sign-in was ever resolved. This row separates the two.
        results.Add(SignInObservationCheck(
            _signIns.LastObservedAt,
            geoStatuses.Exists(s => s.Loaded),
            DateTime.UtcNow));

        // --- Audit hash chain integrity ---
        try
        {
            var entries = await _store.GetAuditLogAsync(limit: null).ConfigureAwait(false);
            var bad = VerifyAuditChain(entries);
            results.Add(new DiagnosticCheck("audit_chain", "Audit log hash chain intact",
                bad == 0 ? CheckStatus.Ok : CheckStatus.Fail,
                bad == 0 ? $"{entries.Count} entries verified"
                         : $"{bad} broken link(s) detected — file may have been tampered with"));
        }
        catch (Exception ex)
        {
            results.Add(new DiagnosticCheck("audit_chain", "Audit log hash chain intact",
                CheckStatus.Warn, ex.Message));
        }

        return results;
    }

    /// <summary>Public wrapper around <see cref="VerifyAuditChain"/> so the security-score
    /// engine can read the broken-chain count without re-implementing the hash cascade.</summary>
    public static int VerifyAuditChainPublic(IReadOnlyList<Models.AuditEntry> entries)
        => VerifyAuditChain(entries);

    /// <summary>[#215] One row saying whether a sign-in has reached the GeoIP
    /// detectors since this server started, and when. Always Ok, because every
    /// state it reports is legitimate: a server that just restarted has no
    /// sign-in yet, and one with no database loaded is not expected to resolve
    /// anything. The value is the timestamp, not an alarm; an admin who sees
    /// the databases Ok and this row stuck on "no sign-in observed" after
    /// people have signed in is looking at the bug this row was added for.</summary>
    internal static DiagnosticCheck SignInObservationCheck(
        DateTime? lastObservedAt, bool anyDatabaseLoaded, DateTime utcNow)
    {
        const string Id = "signin_observation";
        const string Label = "Sign-ins reach the GeoIP detectors";

        if (!anyDatabaseLoaded)
        {
            return new DiagnosticCheck(Id, Label, CheckStatus.Ok,
                "no GeoIP database is loaded, so sign-ins are not resolved");
        }

        if (lastObservedAt is null)
        {
            return new DiagnosticCheck(Id, Label, CheckStatus.Ok,
                "no sign-in observed since the server started");
        }

        var age = utcNow - lastObservedAt.Value;
        var ago = age < TimeSpan.FromMinutes(1)
            ? "less than a minute ago"
            : age < TimeSpan.FromHours(1)
                ? $"{(int)age.TotalMinutes} minute(s) ago"
                : $"{(int)age.TotalHours} hour(s) ago";
        return new DiagnosticCheck(Id, Label, CheckStatus.Ok,
            $"last sign-in observed {ago} ({lastObservedAt.Value:yyyy-MM-dd HH:mm:ss}Z)");
    }

    /// <summary>Walks the audit log re-computing each entry's expected hash.
    /// Returns count of entries whose stored EntryHash mismatches the
    /// re-computation (0 == clean chain). Pre-v1.4 entries (empty hashes) are
    /// skipped. The first retained hashed row may carry a non-zero anchor
    /// after AuditLogMaxEntries pruning removed its predecessor; that anchor
    /// is validated as a hash and included in the row's hash computation.</summary>
    /// <summary>One Diagnostics row per configured GeoIP database. A file
    /// the process cannot see also gets Jellyfin's data directory (the root of
    /// the mounted volume, /config in the official image),
    /// since a host path pasted instead of the container path is the usual cause.</summary>
    internal static IEnumerable<DiagnosticCheck> GeoIpChecks(IEnumerable<GeoIpDatabaseStatus> statuses, string dataDirectory)
    {
        foreach (var status in statuses)
        {
            if (string.IsNullOrEmpty(status.ConfiguredPath)) continue;
            var id = "geoip_" + status.Name.Replace("GeoLite2-", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
            var detail = GeoIpDatabase.DescribeDetail(status);
            if (!status.Loaded && detail.StartsWith("not found", StringComparison.Ordinal))
            {
                detail += $"; Jellyfin's data directory is {dataDirectory}";
            }
            yield return new DiagnosticCheck(id, $"GeoIP {status.Name} database", status.Loaded ? CheckStatus.Ok : CheckStatus.Fail, detail);
        }
    }

    /// <summary>
    /// [#351] The automatic update row: the release on disk of each database
    /// the enabled detectors read, the last run since the server started and
    /// any database it failed to update. Fail when a database a detector
    /// needs is missing after a failed run (that detector is not working),
    /// Warn when one is still missing before any run, or when the last run
    /// failed while an older release is still in use, and Ok otherwise.
    /// </summary>
    internal static DiagnosticCheck GeoIpUpdateCheck(Configuration.PluginConfiguration config, GeoIpDownloadRun? lastRun, Func<GeoIpEdition, string?> installedRelease)
    {
        var needed = GeoIpDownloadService.EditionsFor(config);
        var onDisk = needed.Select(edition => (Edition: edition, Release: installedRelease(edition))).ToList();
        var parts = new List<string>
        {
            onDisk.Count == 0
                ? "no detector that reads a GeoIP database is on"
                : (GeoIpDownloadService.UsesIp2Location(config) ? "IP2Location LITE on disk: " : "DB-IP Lite on disk: ") + string.Join(", ", onDisk.Select(d => $"{GeoIpDownloadService.Label(d.Edition)} {d.Release ?? "none"}")),
        };

        if (lastRun is null)
        {
            parts.Add("no update run since the server started (it runs at startup and every 24 hours; to run it now: Dashboard, Scheduled Tasks, Update GeoIP databases)");
        }
        else
        {
            parts.Add("last run " + lastRun.FinishedAt.ToString("u", System.Globalization.CultureInfo.InvariantCulture));
            parts.AddRange(lastRun.Editions
                .Where(e => e.Outcome == GeoIpDownloadOutcome.Failed)
                .Select(e => $"{GeoIpDownloadService.Label(e.Edition)} failed: {e.Failure}"));
        }

        var missing = onDisk.Exists(d => d.Release is null);
        var failed = lastRun is { Failed: true };
        var status = missing
            ? (failed ? CheckStatus.Fail : CheckStatus.Warn)
            : (failed ? CheckStatus.Warn : CheckStatus.Ok);
        return new DiagnosticCheck("geoip_update", "GeoIP automatic update", status, string.Join("; ", parts));
    }

    private static int VerifyAuditChain(IReadOnlyList<Models.AuditEntry> entries)
    {
        int broken = 0;
        string prev = string.Empty;
        bool hasRetainedHash = false;
        foreach (var e in entries)
        {
            if (string.IsNullOrEmpty(e.EntryHash))
            {
                prev = string.Empty;
                hasRetainedHash = false;
                continue;
            }

            // A bounded audit log retains the prior hash on its first row
            // even after that predecessor is pruned. Treat a well-formed
            // value as the external anchor for this retained window. The
            // row hash still authenticates the anchor, and every later row
            // must link to the preceding retained EntryHash.
            var expectedPrev = hasRetainedHash
                ? prev
                : (IsSha256Hex(e.PreviousHash) ? e.PreviousHash : new string('0', 64));
            if (!string.Equals(e.PreviousHash, expectedPrev, StringComparison.OrdinalIgnoreCase))
            {
                broken++;
            }
            else
            {
                var recomputed = UserTwoFactorStore.ComputeAuditEntryHash(new Models.AuditEntry
                {
                    PreviousHash = e.PreviousHash,
                    Timestamp = e.Timestamp,
                    UserId = e.UserId,
                    Username = e.Username,
                    RemoteIp = e.RemoteIp,
                    DeviceId = e.DeviceId,
                    DeviceName = e.DeviceName,
                    Result = e.Result,
                    Method = e.Method,
                    Details = e.Details,
                });
                if (!string.Equals(recomputed, e.EntryHash, StringComparison.OrdinalIgnoreCase))
                {
                    broken++;
                }
            }
            prev = e.EntryHash;
            hasRetainedHash = true;
        }
        return broken;
    }

    private static bool IsSha256Hex(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static DiagnosticCheck FileCheck(string id, string label, string path, bool mustExist)
    {
        try
        {
            if (!File.Exists(path))
            {
                return new DiagnosticCheck(id, label,
                    mustExist ? CheckStatus.Fail : CheckStatus.Warn,
                    $"Missing: {path}");
            }
            using var fs = File.OpenRead(path);
            return new DiagnosticCheck(id, label, CheckStatus.Ok, $"{fs.Length} bytes");
        }
        catch (Exception ex)
        {
            return new DiagnosticCheck(id, label, CheckStatus.Fail, ex.Message);
        }
    }
}
