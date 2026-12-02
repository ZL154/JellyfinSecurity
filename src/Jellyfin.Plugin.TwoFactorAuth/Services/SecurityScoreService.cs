using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Models;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>
/// Computes a 0-100 security posture score by aggregating 12 weighted factors
/// over plugin config, the per-user 2FA store, and the audit log. The factors
/// sum to 130 raw points and are normalized to a 100-ceiling for grading.
/// Pure compute (Task 3 of v2.5.0 Phase 2) — snapshot/history persistence is
/// layered on in Task 4.
/// </summary>
public class SecurityScoreService : IDisposable
{
    private const int MaxHistoryEntries = 365;

    private readonly UserTwoFactorStore _store;
    private readonly StatsService _stats;
    private readonly IUserManager? _userManager;
    private readonly ILogger<SecurityScoreService> _logger;
    private readonly Func<PluginConfiguration> _configAccessor;
    private readonly string _historyPath;
    private readonly SemaphoreSlim _historyLock = new(1, 1);
    private readonly Timer _snapshotTimer;
    private bool _disposed;

    public SecurityScoreService(
        UserTwoFactorStore store,
        StatsService stats,
        IUserManager userManager,
        IApplicationPaths paths,
        ILogger<SecurityScoreService> logger)
        : this(store, stats, userManager, paths, logger, () => Plugin.Instance?.Configuration ?? new PluginConfiguration())
    {
    }

    // Test seam — accepts a config accessor delegate so tests can mutate config
    // without spinning up the full Plugin singleton. userManager is nullable in the
    // test ctor so existing tests that don't touch admin-enumeration paths still work.
    internal SecurityScoreService(
        UserTwoFactorStore store,
        StatsService stats,
        IApplicationPaths paths,
        ILogger<SecurityScoreService> logger,
        Func<PluginConfiguration> configAccessor)
        : this(store, stats, null!, paths, logger, configAccessor)
    {
    }

    internal SecurityScoreService(
        UserTwoFactorStore store,
        StatsService stats,
        IUserManager? userManager,
        IApplicationPaths paths,
        ILogger<SecurityScoreService> logger,
        Func<PluginConfiguration> configAccessor)
    {
        _store = store;
        _stats = stats;
        _userManager = userManager;
        _logger = logger;
        _configAccessor = configAccessor;

        var dir = Path.Combine(paths.PluginConfigurationsPath, "TwoFactorAuth");
        Directory.CreateDirectory(dir);
        _historyPath = Path.Combine(dir, "score-history.json");

        // Fire once an hour; the method itself dedupes by UTC date so the cost
        // is one read+early-return per hour after the first daily snapshot.
        // The _disposed guard is defense-in-depth — Dispose() drains in-flight
        // callbacks via Timer.Dispose(WaitHandle), but the early-exit makes the
        // intent explicit for any callback already past the gate.
        _snapshotTimer = new Timer(
            _ =>
            {
                if (_disposed) return;
                _ = TakeSnapshotAsync();
            },
            null,
            TimeSpan.FromMinutes(1),
            TimeSpan.FromHours(1));
    }

    public async Task<SecurityScore> ComputeAsync()
    {
        var cfg = _configAccessor();
        var factors = new List<ScoreFactor>(12);

        // 1. 2FA coverage (30 pts, scaled by %)
        // v2.5.0: each factor carries a LabelKey / NextActionKey so the admin UI
        // can localize the breakdown card. NextActionData ships the interpolation
        // payload (e.g., { count = N }) for actions that include dynamic numbers.
        var users = await _store.GetAllUsersAsync().ConfigureAwait(false);
        // [v2.5.18] Count LIVE Jellyfin users as the denominator, not every stored
        // UserData record. A deleted account leaves its UserData behind (same class
        // of stale-record bug as OIDC phantom-dup #37), so counting all stored
        // records inflated the total and told admins to "enroll N users" who no
        // longer exist — capping the 2FA-coverage score at a fraction of 30 no
        // matter how many real users actually enrolled. Fall back to the stored
        // list only on the test seam (no IUserManager) to preserve test semantics.
        var enrolledIds = new HashSet<Guid>(users
            .Where(u => u.TotpEnabled || PasskeyPolicy.HasUsable(u, cfg))
            .Select(u => u.UserId));
        var liveUserIds = _userManager is null
            ? users.Select(u => u.UserId).ToList()
            : EnumerateUsers().Select(u => u.Id).ToList();
        int totalUsers = liveUserIds.Count;
        int enrolled = liveUserIds.Count(id => enrolledIds.Contains(id));
        double pctEnrolled = totalUsers > 0 ? (double)enrolled / totalUsers : 0;
        int coverage = (int)Math.Round(30 * pctEnrolled);
        int remainingToEnroll = totalUsers - enrolled;
        factors.Add(new ScoreFactor
        {
            Id = "coverage",
            Label = "2FA coverage",
            LabelKey = "tfa.factor.coverage.label",
            Earned = coverage,
            Possible = 30,
            Status = pctEnrolled >= 1 ? "ok" : pctEnrolled >= 0.5 ? "partial" : "fail",
            NextAction = pctEnrolled < 1 ? $"Enroll the remaining {remainingToEnroll} user(s) in 2FA." : null,
            NextActionKey = pctEnrolled < 1 ? "tfa.factor.coverage.action" : null,
            NextActionData = pctEnrolled < 1 ? new Dictionary<string, object> { ["count"] = remainingToEnroll } : null
        });

        // 2. All admins protected (20 pts, binary)
        bool allAdminsProtected = AreAllAdminsProtected(users);
        factors.Add(new ScoreFactor
        {
            Id = "admins",
            Label = "All admins protected",
            LabelKey = "tfa.factor.admins.label",
            Earned = allAdminsProtected ? 20 : 0,
            Possible = 20,
            Status = allAdminsProtected ? "ok" : "fail",
            NextAction = allAdminsProtected ? null : "At least one admin account is missing 2FA. Enroll all admins.",
            NextActionKey = allAdminsProtected ? null : "tfa.factor.admins.action"
        });

        // 3. Enforcement mode (15 / 8 / 0)
        int enforcement = cfg.EnforcementScope switch
        {
            EnforcementScope.All => 15,
            EnforcementScope.Admins => 8,
            _ => 0
        };
        factors.Add(new ScoreFactor
        {
            Id = "enforcement",
            Label = "Enforcement mode",
            LabelKey = "tfa.factor.enforcement.label",
            Earned = enforcement,
            Possible = 15,
            Status = enforcement == 15 ? "ok" : enforcement == 8 ? "partial" : "fail",
            NextAction = enforcement < 15 ? "Switch enforcement to 'All users' for full credit." : null,
            NextActionKey = enforcement < 15 ? "tfa.factor.enforcement.action" : null
        });

        // 4. Audit chain verified (10 / 0)
        var audit = await _store.GetAuditLogAsync(limit: null).ConfigureAwait(false);
        int broken = DiagnosticsService.VerifyAuditChainPublic(audit);
        factors.Add(new ScoreFactor
        {
            Id = "audit-chain",
            Label = "Audit chain integrity",
            LabelKey = "tfa.factor.audit_chain.label",
            Earned = broken == 0 ? 10 : 0,
            Possible = 10,
            Status = broken == 0 ? "ok" : "fail",
            NextAction = broken == 0 ? null : $"{broken} audit entr{(broken == 1 ? "y has" : "ies have")} a broken hash. Investigate.",
            // Pluralization is handled by picking the singular vs. plural key
            // server-side. Both keys exist in en.json + every translation file.
            NextActionKey = broken == 0
                ? null
                : (broken == 1 ? "tfa.factor.audit_chain.action_one" : "tfa.factor.audit_chain.action_many"),
            NextActionData = broken == 0 ? null : new Dictionary<string, object> { ["count"] = broken }
        });

        // 5. IP banning (8 / 0)
        factors.Add(new ScoreFactor
        {
            Id = "ipban",
            Label = "IP brute-force ban",
            LabelKey = "tfa.factor.ipban.label",
            Earned = cfg.IpBanEnabled ? 8 : 0,
            Possible = 8,
            Status = cfg.IpBanEnabled ? "ok" : "fail",
            NextAction = cfg.IpBanEnabled ? null : "Enable IP banning to stop repeated brute-force attempts.",
            NextActionKey = cfg.IpBanEnabled ? null : "tfa.factor.ipban.action"
        });

        // 6. Impossible-travel (7 / 0)
        // v2.5.0: previously this only checked the toggle, so an admin could
        // score full credit without ever configuring the GeoLite2-City.mmdb
        // database that the detector actually needs. Require BOTH the toggle
        // AND a non-empty city-DB path so the factor reflects real coverage.
        // [#351] Automatic GeoIP updates count as the city database: they
        // download it while the detector is on, and the path field is then
        // not read.
        var travelEnabled = cfg.ImpossibleTravelEnabled
            && (cfg.GeoIpAutoUpdate || !string.IsNullOrWhiteSpace(cfg.GeoIpCityDbPath));
        // [#258] A server whose geographic checks run outside the plugin (a
        // WAF, CrowdSec, a firewall) can leave this factor out of the total
        // instead of failing it. The plugin cannot see that protection, so the
        // factor is not counted rather than credited, and a detector that is
        // enabled with a city database keeps its 7 points. Like travelEnabled,
        // this reads the settings; it does not check that the database loads.
        var travelNotCounted = !travelEnabled && cfg.GeoProtectionHandledExternally;
        factors.Add(new ScoreFactor
        {
            Id = "travel",
            Label = "Impossible-travel detection",
            LabelKey = "tfa.factor.travel.label",
            Earned = travelEnabled ? 7 : 0,
            Possible = travelNotCounted ? 0 : 7,
            Status = travelEnabled ? "ok" : (travelNotCounted ? "na" : "fail"),
            NextAction = travelEnabled || travelNotCounted ? null : "Enable impossible-travel detection, and turn on automatic GeoIP updates or set the GeoIP city DB path.",
            NextActionKey = travelEnabled || travelNotCounted ? null : "tfa.factor.travel.action",
            Note = travelNotCounted ? "Not counted: geographic checks are done outside this plugin." : null,
            NoteKey = travelNotCounted ? "tfa.factor.travel.not_counted" : null,
        });

        // 7. HIBP (5 / 0)
        factors.Add(new ScoreFactor
        {
            Id = "hibp",
            Label = "HIBP password breach check",
            LabelKey = "tfa.factor.hibp.label",
            Earned = cfg.HibpEnabled ? 5 : 0,
            Possible = 5,
            Status = cfg.HibpEnabled ? "ok" : "fail",
            NextAction = cfg.HibpEnabled ? null : "Enable HIBP breach checking on new/changed passwords.",
            NextActionKey = cfg.HibpEnabled ? null : "tfa.factor.hibp.action"
        });

        // 8. No breach/lockout in last 7 days (5 / 0)
        var since7 = DateTime.UtcNow.AddDays(-7);
        bool clean7 = !audit.Any(e => e.Timestamp >= since7 &&
            (e.Result == AuditResult.Locked || e.Result == AuditResult.Failed));
        factors.Add(new ScoreFactor
        {
            Id = "clean-7d",
            Label = "No failed-auth events in 7 days",
            LabelKey = "tfa.factor.clean_7d.label",
            Earned = clean7 ? 5 : 0,
            Possible = 5,
            Status = clean7 ? "ok" : "fail",
            NextAction = clean7 ? null : "Recent failed-auth or lockout events. Review the audit log.",
            NextActionKey = clean7 ? null : "tfa.factor.clean_7d.action"
        });

        // 9. v2.5.0: Require 2FA before a user can disable their own 2FA (8 / 0)
        factors.Add(new ScoreFactor
        {
            Id = "require-to-disable",
            Label = "Require 2FA to disable own 2FA",
            LabelKey = "tfa.factor.require_to_disable.label",
            Earned = cfg.RequireTwoFactorToDisable ? 8 : 0,
            Possible = 8,
            Status = cfg.RequireTwoFactorToDisable ? "ok" : "partial",
            NextAction = cfg.RequireTwoFactorToDisable ? null : "Turn on \"Require authenticator/recovery code before a user can turn off their own 2FA\" in Hardening.",
            NextActionKey = cfg.RequireTwoFactorToDisable ? null : "tfa.factor.require_to_disable.action"
        });

        // 10. v2.5.0: Step-up authentication level (7 / 0, graded)
        int stepUpEarned = cfg.StepUpLevel switch
        {
            StepUpLevel.Off => 0,
            StepUpLevel.Destructive => 4,
            StepUpLevel.AllConfigChanges => 6,
            StepUpLevel.Everything => 7,
            _ => 0
        };
        factors.Add(new ScoreFactor
        {
            Id = "stepup",
            Label = "Step-up authentication enabled",
            LabelKey = "tfa.factor.stepup.label",
            Earned = stepUpEarned,
            Possible = 7,
            Status = stepUpEarned >= 6 ? "ok" : stepUpEarned > 0 ? "partial" : "fail",
            NextAction = stepUpEarned >= 7 ? null : "Raise step-up level to AllConfigChanges or Everything for full credit.",
            NextActionKey = stepUpEarned >= 7 ? null : "tfa.factor.stepup.action"
        });

        // 11. v2.5.0: security-event notifications configured (5 / 0)
        // [v2.5.21] (#143, keinezeit8) Credit ANY delivery channel, not just the
        // webhook. The factor exists to reward "security events reach a human",
        // and ntfy or Gotify satisfies that exactly as well — but an admin with
        // a fully working ntfy setup was permanently docked 5 points and told to
        // add a webhook they didn't need.
        // [#259] Email counts once alerts really go out: an address to send to
        // and the SMTP settings to send with. Telegram counts with a bot token
        // and a chat in the shape the channel sends with.
        bool notificationsConfigured =
            !string.IsNullOrWhiteSpace(cfg.WebhookUrl)
            || (!string.IsNullOrWhiteSpace(cfg.NtfyUrl) && !string.IsNullOrWhiteSpace(cfg.NtfyTopic))
            || (!string.IsNullOrWhiteSpace(cfg.GotifyUrl) && !string.IsNullOrWhiteSpace(cfg.GotifyAppToken))
            || NotificationService.TelegramReady(cfg)
            || (NotificationService.AlertEmailTargets(cfg).Length > 0 && EmailOtpService.IsSmtpConfigured(cfg));
        factors.Add(new ScoreFactor
        {
            Id = "webhook",
            Label = "Security-event notifications",
            LabelKey = "tfa.factor.webhook.label",
            Earned = notificationsConfigured ? 5 : 0,
            Possible = 5,
            Status = notificationsConfigured ? "ok" : "partial",
            NextAction = notificationsConfigured ? null : "Configure a notification channel (ntfy, Gotify, Telegram, a webhook or email) so security events (bans, lockouts, 2FA changes) reach you.",
            NextActionKey = notificationsConfigured ? null : "tfa.factor.webhook.action"
        });

        // 12. v2.5.0: Recovery codes generated for enrolled users (5 / 0, scaled)
        // Counts only TOTP-enrolled users — a passkey-only user has no use
        // for backup OTP recovery codes. If nobody is TOTP-enrolled the factor
        // is "fail" with no nextAction, since the gap is fixed by enrollment
        // (already covered by the coverage factor) rather than by anything
        // recovery-code specific.
        var totpUsers = users.Where(u => u.TotpEnabled).ToList();
        int withCodes = totpUsers.Count(u => u.RecoveryCodes.Count > 0);
        int recoveryEarned = totpUsers.Count == 0
            ? 0
            : (int)Math.Round(5.0 * withCodes / totpUsers.Count);
        factors.Add(new ScoreFactor
        {
            Id = "recovery-codes",
            Label = "Recovery codes generated",
            LabelKey = "tfa.factor.recovery_codes.label",
            Earned = recoveryEarned,
            Possible = 5,
            Status = totpUsers.Count == 0 ? "fail" : (recoveryEarned == 5 ? "ok" : "partial"),
            NextAction = (totpUsers.Count == 0 || recoveryEarned == 5)
                ? null
                : "Ask enrolled users to generate recovery codes — they're a critical backup factor.",
            NextActionKey = (totpUsers.Count == 0 || recoveryEarned == 5)
                ? null
                : "tfa.factor.recovery_codes.action"
        });

        // 13. [v2.5.22] (#160, hax4dazy) Credit a server that has turned password
        //     sign-in off entirely, so only OIDC/SSO + Quick Connect remain.
        //
        //     Deliberately ADDITIVE: the factor is only appended when the switch is
        //     on, so it raises the score for servers that earn it and never docks
        //     the ones that don't. Password + 2FA is a perfectly sound posture, and
        //     a factor that penalised every such server would make the grade less
        //     accurate, not more.
        //
        //     Graded, because the escape hatches genuinely weaken the control. A
        //     server still accepting admin or LAN passwords has not removed password
        //     compromise from its threat model, only narrowed it.
        //
        //     NOTE: this credit is only honest as of v2.5.22. Before that, the
        //     switch did not hold — password sign-in still succeeded via Jellyfin's
        //     obsolete POST /Users/{userId}/Authenticate, and any password beginning
        //     "oidcbr_" skipped the gate outright. Both are closed now; see
        //     LockoutMessageMiddleware.TryMatchPasswordAuthEndpoint.
        if (cfg.DisablePasswordLogin)
        {
            int pwEarned = 8;
            var openHatches = new List<string>();
            if (cfg.AllowAdminPasswordLogin)
            {
                pwEarned -= 2;
                openHatches.Add("administrators");
            }

            if (cfg.AllowPasswordLoginOnLan)
            {
                pwEarned -= 2;
                openHatches.Add("LAN clients");
            }

            if (cfg.PasswordLoginExemptCidrs is { Length: > 0 })
            {
                pwEarned -= 1;
                openHatches.Add("exempt networks");
            }

            // [#248] An app password keeps a sign-in that does not go through
            // the identity provider (disabling the person there does not stop
            // it), so the server is no longer SSO-only. Narrower than the admin
            // or LAN hatches: only random, revocable app passwords get through.
            if (cfg.AllowAppPasswordsWhenPasswordLoginDisabled)
            {
                pwEarned -= 1;
                openHatches.Add("app passwords");
            }

            if (pwEarned < 3)
            {
                pwEarned = 3;
            }

            var hatchList = string.Join(", ", openHatches);
            factors.Add(new ScoreFactor
            {
                Id = "password-login-disabled",
                Label = "Password sign-in disabled (SSO only)",
                LabelKey = "tfa.factor.password_login_disabled.label",
                Earned = pwEarned,
                Possible = 8,
                Status = pwEarned == 8 ? "ok" : "partial",
                NextAction = pwEarned == 8
                    ? null
                    : "Password sign-in is off, but still allowed for " + hatchList + ". Close those exemptions for full credit.",
                NextActionKey = pwEarned == 8 ? null : "tfa.factor.password_login_disabled.action",
                NextActionData = pwEarned == 8
                    ? null
                    : new Dictionary<string, object> { ["hatches"] = hatchList }
            });
        }

        // [#313] Only counted while it is on, like the factor above: an app's
        // second attempt can sign in with the emailed code alone, without the
        // password, which is an open escape hatch.
        if (cfg.SendSignInCodeToApps && cfg.AcceptSignInCodeAlone)
        {
            factors.Add(new ScoreFactor
            {
                Id = "sign-in-code-alone",
                Label = "Sign-in code accepted without the password",
                LabelKey = "tfa.factor.sign_in_code_alone.label",
                Earned = 0,
                Possible = 5,
                Status = "fail",
                NextAction = "An app's second sign-in attempt can use the emailed code alone, without the password. Turn off 'Accept the sign-in code alone' to close this escape hatch.",
                NextActionKey = "tfa.factor.sign_in_code_alone.action",
            });
        }

        int total = factors.Sum(f => f.Earned);
        int possible = factors.Sum(f => f.Possible);
        // v2.5.0: scale to a 100 ceiling so adding factors doesn't break the
        // "0-100 grade" expectation downstream. Sum-of-possibles is now 130;
        // we normalize earned into the same 0-100 frame.
        int scaledTotal = possible > 0 ? (int)Math.Round(100.0 * total / possible) : 0;
        return new SecurityScore
        {
            Total = scaledTotal,
            Possible = 100,
            Grade = GradeFromTotal(scaledTotal),
            Factors = factors,
            ComputedAt = DateTime.UtcNow
        };
    }

    public static string GradeFromTotal(int total) => total switch
    {
        >= 90 => "A",
        >= 80 => "B+",
        >= 70 => "B",
        >= 60 => "C",
        >= 50 => "D",
        _ => "F"
    };

    private bool AreAllAdminsProtected(IReadOnlyList<UserTwoFactorData> data)
    {
        // v2.5.0 fix #2: HasPermission is an EXTENSION METHOD on User, so
        // GetType().GetMethod("HasPermission") returns null and every user gets
        // classified as non-admin. Use IUserManager.Users directly with the typed
        // extension call. _userManager is null only on the test seam ctor — in
        // that case treat factor as vacuously true to preserve existing test
        // semantics.
        if (_userManager is null) return true;
        var config = _configAccessor();
        var enrolledIds = new HashSet<Guid>(data
            .Where(d => d.TotpEnabled || PasskeyPolicy.HasUsable(d, config))
            .Select(d => d.UserId));
        // v2.5.2 fix (issue #37): direct `_userManager.Users` access threw
        // System.MissingMethodException on Jellyfin 10.11.9+ because get_Users()'s
        // return type changed between the ABI we compile against (10.11.8) and the
        // ABI users on newer Jellyfin run (10.11.10). EnumerateUsers() wraps the
        // property in a reflection shim that re-binds at runtime, matching the
        // pattern already used by TwoFactorAuthController.EnumerateAllUsers and
        // StatsService.EnumerateUsers.
        foreach (var u in EnumerateUsers())
        {
            if (!u.HasPermission(PermissionKind.IsAdministrator)) continue;
            if (!enrolledIds.Contains(u.Id)) return false;
        }
        // "No admins exist" still scores full credit (vacuous truth).
        return true;
    }

    /// <summary>
    /// v2.5.2: ABI-compatible enumeration of <see cref="IUserManager.Users"/> across
    /// Jellyfin 10.11.8 → 10.11.10+ where the property's return type differs.
    /// Compiling against 10.11.8 emits a callvirt against the old signature, so a
    /// direct call throws <see cref="MissingMethodException"/> at runtime on
    /// newer hosts. Reflection re-binds against whatever is actually loaded.
    /// Empty enumeration on any failure so downstream factors degrade gracefully
    /// rather than 500-ing the whole score endpoint.
    /// </summary>
    private IEnumerable<User> EnumerateUsers()
    {
        if (_userManager is null) yield break;
        // Jellyfin 10.11.10 renamed `IUserManager.Users` → `GetUsers()`.
        // See TwoFactorAuthController.EnumerateAllUsers for context.
        IEnumerable? raw = null;
        try
        {
            var getUsersMethod = typeof(IUserManager).GetMethod("GetUsers", Type.EmptyTypes);
            if (getUsersMethod is not null)
            {
                raw = getUsersMethod.Invoke(_userManager, null) as IEnumerable;
            }
            else
            {
                var prop = typeof(IUserManager).GetProperty("Users");
                raw = prop?.GetValue(_userManager) as IEnumerable;
            }
        }
        catch (Exception)
        {
            yield break;
        }
        if (raw is null) yield break;
        foreach (var item in raw)
        {
            if (item is User u) yield return u;
        }
    }

    /// <summary>
    /// Records today's score to <c>score-history.json</c>. Idempotent per UTC day —
    /// repeated calls within the same day are no-ops. Fired hourly by the snapshot
    /// timer; only the first call per day pays the compute+write cost.
    /// </summary>
    public async Task TakeSnapshotAsync()
    {
        try
        {
            var today = DateTime.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var hist = await LoadHistoryAsync().ConfigureAwait(false);
            if (hist.Any(h => h.Date == today)) return; // already recorded today
            var score = await ComputeAsync().ConfigureAwait(false);
            await _historyLock.WaitAsync().ConfigureAwait(false);
            try
            {
                hist = await LoadHistoryAsync().ConfigureAwait(false); // re-read under lock
                if (hist.Any(h => h.Date == today)) return;
                hist.Add(new ScoreSnapshot { Date = today, Score = score.Total });
                if (hist.Count > MaxHistoryEntries)
                {
                    hist = hist.Skip(hist.Count - MaxHistoryEntries).ToList();
                }

                await SaveHistoryAsync(hist).ConfigureAwait(false);
            }
            finally { _historyLock.Release(); }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Score snapshot failed");
        }
    }

    /// <summary>
    /// Returns the recorded history entries with a date >= (today - <paramref name="days"/>).
    /// Pass a non-positive value to return the full history (capped at 365 entries).
    /// </summary>
    public async Task<IReadOnlyList<ScoreSnapshot>> GetHistoryAsync(int days)
    {
        var hist = await LoadHistoryAsync().ConfigureAwait(false);
        if (days <= 0) return hist;
        var cutoff = DateTime.UtcNow.AddDays(-days).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return hist.Where(h => string.CompareOrdinal(h.Date, cutoff) >= 0).ToList();
    }

    /// <summary>
    /// Test-only direct append (bypasses score compute). Used by snapshot-capping
    /// tests to pre-populate history without spinning real wall-clock days.
    /// </summary>
    internal async Task AppendForTestAsync(string date, int score)
    {
        var hist = await LoadHistoryAsync().ConfigureAwait(false);
        hist.Add(new ScoreSnapshot { Date = date, Score = score });
        if (hist.Count > MaxHistoryEntries)
        {
            hist = hist.Skip(hist.Count - MaxHistoryEntries).ToList();
        }

        await SaveHistoryAsync(hist).ConfigureAwait(false);
    }

    private async Task<List<ScoreSnapshot>> LoadHistoryAsync()
    {
        if (!File.Exists(_historyPath)) return new List<ScoreSnapshot>();
        try
        {
            var json = await File.ReadAllTextAsync(_historyPath).ConfigureAwait(false);
            return System.Text.Json.JsonSerializer.Deserialize<List<ScoreSnapshot>>(json) ?? new List<ScoreSnapshot>();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to load score history; starting fresh.");
            return new List<ScoreSnapshot>();
        }
    }

    private async Task SaveHistoryAsync(List<ScoreSnapshot> hist)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(hist);
        await File.WriteAllTextAsync(_historyPath, json).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        // Drain in-flight callbacks before disposing dependent resources, so a
        // mid-flight TakeSnapshotAsync cannot try to acquire a disposed
        // _historyLock and throw ObjectDisposedException on plugin reload.
        using var waitHandle = new ManualResetEvent(false);
        _snapshotTimer.Dispose(waitHandle);
        waitHandle.WaitOne(TimeSpan.FromSeconds(5));
        _historyLock.Dispose();
        GC.SuppressFinalize(this);
    }
}
