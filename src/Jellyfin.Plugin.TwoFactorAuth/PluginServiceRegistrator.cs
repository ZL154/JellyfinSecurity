using Jellyfin.Data.Events.Users;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Events;
using MediaBrowser.Controller.Plugins;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Jellyfin.Plugin.TwoFactorAuth;

public class PluginServiceRegistrator : IPluginServiceRegistrator
{
    public void RegisterServices(IServiceCollection serviceCollection, IServerApplicationHost applicationHost)
    {
        serviceCollection.AddSingleton<UserTwoFactorStore>();
        serviceCollection.AddSingleton<IEventConsumer<UserPasswordChangedEventArgs>, CredentialChangeLockoutConsumer>();
        // [v2.5.7] (issue #52): persistent verified-token hash store must
        // register BEFORE ChallengeStore so DI can inject it via the ctor.
        serviceCollection.AddSingleton<VerifiedTokenPersistence>();
        serviceCollection.AddSingleton<ChallengeStore>();
        serviceCollection.AddSingleton<StepUpService>();
        serviceCollection.AddSingleton<SelfServiceStepUpGate>();
        serviceCollection.AddSingleton<SecurityScoreService>();
        serviceCollection.AddSingleton<PasskeyDisableGuard>();
        serviceCollection.AddSingleton<ConfigExportService>();
        serviceCollection.AddSingleton<TotpService>();
        serviceCollection.AddSingleton<EmailOtpService>();
        // [v2.5.11] (#71) self-service password recovery by email.
        serviceCollection.AddSingleton<SmsGateway>();
        serviceCollection.AddSingleton<RecoveryChannels>();
        serviceCollection.AddSingleton<PasswordResetService>();
        serviceCollection.AddSingleton<DeviceTokenService>();
        serviceCollection.AddSingleton<DevicePairingService>();
        serviceCollection.AddSingleton<BypassEvaluator>();
        serviceCollection.AddSingleton<NotificationService>();
        serviceCollection.AddSingleton<CookieSigner>();
        serviceCollection.AddSingleton<RateLimiter>();
        serviceCollection.AddSingleton<RecoveryCodeService>();
        serviceCollection.AddSingleton<AppPasswordService>();
        serviceCollection.AddSingleton<PendingPairingService>();
        serviceCollection.AddSingleton<SessionTerminationService>();
        serviceCollection.AddSingleton<PasskeyChallengeStore>();
        serviceCollection.AddSingleton<PasskeyService>();
        serviceCollection.AddSingleton<GeoIpService>();
        // [#351] Downloads DB-IP's Lite databases for a server that turns on
        // automatic GeoIP updates. The "Update GeoIP databases" scheduled task
        // (GeoIpUpdateTask, which Jellyfin finds in this assembly) runs it.
        serviceCollection.AddSingleton<GeoIpDownloadService>();
        serviceCollection.AddSingleton<SuspiciousLoginDetector>();
        serviceCollection.AddSingleton<DiagnosticsService>();
        serviceCollection.AddSingleton<StatsService>();
        serviceCollection.AddSingleton<UserExportService>();
        serviceCollection.AddSingleton<RecoveryCodePdfService>();
        serviceCollection.AddHostedService<SelfIpDetector>();
        // v2.5.5: scans all users at startup, warns about any with empty
        // password hash. Read-only audit; the auth-time block in
        // TwoFactorAuthProvider does the actual exploit mitigation.
        serviceCollection.AddHostedService<EmptyPasswordAuditService>();
        // [#213] After a reinstall, takes back the accounts the uninstall
        // handed to Jellyfin's own provider, so their app passwords work again.
        serviceCollection.AddHostedService<SignInProviderReclaimService>();
        // v2.0
        serviceCollection.AddSingleton<OidcService>();
        serviceCollection.AddSingleton<OnboardingSessionProofStore>();
        serviceCollection.AddSingleton<IpBanService>();
        serviceCollection.AddSingleton<ImpossibleTravelDetector>();
        // [#216] One place that knows this server's public address, for every
        // link the plugin hands to an IdP, a phone or an email.
        serviceCollection.AddSingleton<ExternalUrlResolver>();
        // [#215] Both detectors were registered but nothing ever called them.
        // SignInObserver is the single place that hands a completed sign-in to
        // the pair, so the wiring cannot go quiet again one path at a time.
        serviceCollection.AddSingleton<SignInObserver>();
        // [#313] Sign-in codes for apps that can't show the challenge.
        serviceCollection.AddSingleton<AppSignInCodeService>();
        serviceCollection.AddSingleton<IpAllowlistService>();
        serviceCollection.AddSingleton<OidcLoginTokenStore>();
        // v2.4: HIBP password-breach check. Typed HttpClient gets its own
        // configured client so the 3-second timeout in HibpService doesn't
        // bleed into other Jellyfin HTTP calls.
        serviceCollection.AddHttpClient<HibpService>();
        serviceCollection.TryAddSingleton<IHttpContextAccessor, HttpContextAccessor>();
        serviceCollection.AddSingleton<IStartupFilter, TwoFactorStartupFilter>();

        // SECURITY [v2.5.6] (ext review admin step-up incomplete): register a
        // global MVC action filter that gates POSTs to Jellyfin's generic
        // /Plugins/<our-guid>/Configuration endpoint via the existing
        // StepUpService. The filter and the IConfigureOptions<MvcOptions>
        // adapter are both DI-resolved.
        serviceCollection.AddSingleton<PluginConfigStepUpFilter>();
        serviceCollection.AddSingleton<
            Microsoft.Extensions.Options.IConfigureOptions<Microsoft.AspNetCore.Mvc.MvcOptions>,
            PluginMvcOptionsSetup>();
        serviceCollection.AddHostedService<AuthenticationEventHandler>();

        // CRITICAL: Jellyfin discovers auth providers through DI, not MEF.
        // Without this line the provider class is never invoked — which is
        // why app passwords and the 2FA gate were completely inert in every
        // release prior to this one. The LDAP plugin does it the same way:
        // https://github.com/jellyfin/jellyfin-plugin-ldapauth/blob/master/LDAP-Auth/ServiceRegistrator.cs
        serviceCollection.AddSingleton<IAuthenticationProvider, TwoFactorAuthProvider>();
    }
}
