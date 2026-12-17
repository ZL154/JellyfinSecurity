using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Loader;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using MediaBrowser.Common;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Plugins;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Model.Plugins;
using MediaBrowser.Model.Serialization;
using MediaBrowser.Model.Tasks;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth;

public class Plugin : BasePlugin<PluginConfiguration>, IHasWebPages
{
    private readonly IApplicationHost _appHost;
    private readonly ILogger<Plugin> _logger;

    // [#213] IApplicationHost rather than IUserManager: the user manager is
    // resolved only when the plugin is uninstalled, the same lazy lookup
    // TwoFactorAuthProvider uses, so building the plugin never pulls the user
    // manager (and with it every authentication provider) into existence.
    public Plugin(
        IApplicationPaths applicationPaths,
        IXmlSerializer xmlSerializer,
        IApplicationHost appHost,
        ILogger<Plugin> logger)
        : base(applicationPaths, xmlSerializer)
    {
        _appHost = appHost;
        _logger = logger;
        Instance = this;

        // [#203] The zip ships the last RID's native libraries at the plugin
        // root (linux-musl-x64), which is the wrong build on almost every host,
        // and both the .NET runtime and QuestPDF look for them there. Put the
        // host RID's copies in place now, before the server takes a single
        // request, so nothing can map the wrong file and nothing is ever
        // rewritten underneath a live mapping. Never throws.
        NativeDependencyLayout.EnsureRidCorrectRootCopies(
            Path.GetDirectoryName(typeof(Plugin).Assembly.Location));
    }

    public static Plugin? Instance { get; private set; }

    // Serialize mailbox writes with configuration replacement. Never wait
    // for user-store operations or password verification under this lock.
    internal static object MailboxLock { get; } = new();

    /// <summary>[#351] Where automatic GeoIP updates keep the downloaded
    /// databases: the "geoip" folder inside the plugin's data folder.</summary>
    public string GeoIpDownloadDirectory => GeoIpDownloadService.DirectoryFor(ApplicationPaths);

    internal IAuthenticationProvider? FindPasswordProvider(User user)
        => CodeAfterPasswordMiddleware.FindPasswordProvider(_appHost, user);

    /// <summary>Checks whether the blank-password gate and the current provider
    /// assignment rule out ordinary password sign-in for this resolved account.</summary>
    internal bool AccountPasswordSignInUnavailable(User? user)
    {
        try
        {
            var config = Configuration;
            if (!config.Enabled || !config.BlockEmptyPasswordLogin || user is null || !string.IsNullOrEmpty(user.Password))
            {
                return false;
            }

            var providerId = user.AuthenticationProviderId;
            if (!string.Equals(providerId, SignInProviderRestore.PluginProviderId, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // The host omits failed activations from GetExports. Inspect every
            // declared type so a later password attempt cannot pick another delegate.
            var providers = _appHost.GetExportTypes<IAuthenticationProvider>().ToList();
            if (!providers.Remove(typeof(TwoFactorAuthProvider)))
            {
                return false;
            }

            var serverAssembly = AssemblyLoadContext.Default.Assemblies.SingleOrDefault(
                assembly => assembly.GetName().Name == "Jellyfin.Server.Implementations");
            if (serverAssembly is null
                || serverAssembly.GetType(SignInProviderRestore.JellyfinDefaultProviderId) is not Type passwordProvider
                || passwordProvider.Assembly != serverAssembly
                || !providers.Remove(passwordProvider))
            {
                return false;
            }

            // On both supported host lines the password provider is always enabled
            // and InvalidAuthProvider is always disabled. Any other entry, including
            // a duplicate, leaves the delegate uncertain.
            return providers.Count == 0
                || (providers is [Type other]
                    && other.Assembly == serverAssembly
                    && other.FullName == "Jellyfin.Server.Implementations.Users.InvalidAuthProvider");
        }
        catch (Exception)
        {
            // Incomplete account or provider evidence must keep the existing challenge.
            return false;
        }
    }

    /// <summary>
    /// [#213] Jellyfin calls this before it removes the plugin, while the server
    /// is still running. Accounts moved onto this plugin's sign-in provider are
    /// handed back first; left there, they could not sign in once the plugin
    /// was gone. They are also listed, so a reinstall takes them back
    /// (<see cref="SignInProviderReclaimService"/>).
    /// </summary>
    public override void OnUninstalling()
    {
        SignInProviderRestore.RestoreOnUninstall(_appHost, ApplicationPaths, _logger);
        base.OnUninstalling();
    }

    /// <summary>
    /// [#268] Jellyfin's POST /Plugins/{id}/Configuration lands here with what
    /// the admin page sent, and the page only ever held
    /// <see cref="ConfigSecrets.SavedMarker"/> for a saved secret
    /// (<see cref="PluginConfigSecretsFilter"/>). Put the stored values back
    /// before the save replaces them.
    /// </summary>
    public override void UpdateConfiguration(BasePluginConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var incoming = (PluginConfiguration)configuration;
        // [#345] Inspect the exact object Jellyfin materialized before applying it.
        if (Configuration.PasskeysEnabled && !incoming.PasskeysEnabled)
        {
            _appHost.Resolve<PasskeyDisableGuard>()
                .EnsureCanApplyAsync(Configuration, incoming).GetAwaiter().GetResult();
        }
        ConfigSecrets.KeepSaved(incoming, Configuration);
        RetireLinksOfChangedProviders(incoming);

        PluginConfiguration before;
        lock (MailboxLock)
        {
            before = Configuration;
            ReconcileMailboxVersions(before, incoming);

            // BasePlugin.UpdateConfiguration publishes before writing. Save the
            // candidate first so a serialization failure leaves the live object
            // intact. A subscriber failure after the write must keep the new one.
            SaveConfiguration(incoming);
            Configuration = incoming;
            ConfigurationChanged?.Invoke(this, incoming);
        }

        // [#351] Turning automatic GeoIP updates on, or a detector on while
        // they are on, downloads what is missing now instead of at the next
        // scheduled run.
        if (GeoIpDownloadService.ShouldRunAfterSave(before, incoming))
        {
            QueueGeoIpUpdate();
        }
    }

    public override void SaveConfiguration()
    {
        // Other settings writers must pick the live instance after publication.
        lock (MailboxLock)
        {
            base.SaveConfiguration();
        }
    }

    // Called under MailboxLock for both admin saves and imports.
    internal static void ReconcileMailboxVersions(PluginConfiguration before, PluginConfiguration replacement)
    {
        // Only the same account and mailbox retain outstanding reset links.
        var previous = before.UserEmails.ToLookup(entry => entry.UserId, StringComparer.OrdinalIgnoreCase);
        var empty = before.EmptyMailboxVersions;
        var retained = replacement.UserEmails.Select(entry => entry.UserId)
            .Where(id => !string.IsNullOrEmpty(id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var removed in previous.Where(group => !string.IsNullOrEmpty(group.Key) && !retained.Contains(group.Key)))
        {
            empty = empty.SetItem(removed.Key, Guid.NewGuid());
        }
        replacement.EmptyMailboxVersions = empty.RemoveRange(retained);
        foreach (var mailbox in replacement.UserEmails)
        {
            var existing = previous[mailbox.UserId].FirstOrDefault();
            mailbox.Version = existing != null && UserEmailEntry.SameMailbox(existing.Email, mailbox.Email)
                ? existing.Version : Guid.NewGuid();
        }
    }

    // Resolved when needed, like the user manager in OnUninstalling, so
    // building the plugin does not pull in the task manager. A failure to
    // queue never fails the save: the task still runs on its schedule.
    private void QueueGeoIpUpdate()
    {
        try
        {
            _appHost.Resolve<ITaskManager>().QueueScheduledTask<GeoIpUpdateTask>();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[2FA] Could not start the GeoIP update now; it runs at its next scheduled time");
        }
    }

    /// <summary>
    /// This generic save can add, remove or re-point OIDC providers too.
    /// Account links under a slug whose provider changes are retired before
    /// the new settings take effect, as the provider editor does
    /// (<see cref="OidcLinkRetirement"/>). If that fails, the save fails, so
    /// it can be retried.
    /// </summary>
    private void RetireLinksOfChangedProviders(PluginConfiguration incoming)
    {
        var changed = OidcLinkRetirement.ChangedProviderIds(Configuration.OidcProviders, incoming.OidcProviders);
        if (changed.Count == 0) return;
        var store = _appHost.Resolve<UserTwoFactorStore>();
        if (store is null) return;
        var retired = OidcLinkRetirement.RetireAsync(store, changed, "configuration saved").GetAwaiter().GetResult();
        if (retired.Count > 0)
        {
            _logger.LogWarning(
                "[2FA] Settings save changed OIDC provider(s) {Providers}; retired their account links for {Count} user(s)",
                string.Join(", ", changed), retired.Count);
        }
    }

    public override string Name => "Jellyfin Security";

    public override string Description => "Comprehensive Jellyfin security: TOTP & email 2FA, passkeys, OIDC/SSO sign-in (Google, GitHub, Authelia, Authentik, Keycloak, PocketID, Cloudflare Access, ...), brute-force IP banning, impossible-travel detection, per-user IP allowlist, device pairing, trusted browsers, and audit log.";

    public override Guid Id => new("94879a0c-da24-4eb1-aa06-f28b4b9333b1");

    public IEnumerable<PluginPageInfo> GetPages()
    {
        return new[]
        {
            new PluginPageInfo
            {
                Name = "TwoFactorAuth",
                EmbeddedResourcePath = GetType().Namespace + ".Pages.admin.html",
            },
        };
    }
}
