using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Jellyfin.Plugin.TwoFactorAuth.Models;

public class UserTwoFactorData
{
    public Guid UserId { get; set; }

    public bool TotpEnabled { get; set; }

    public bool TotpVerified { get; set; }

    public string? EncryptedTotpSecret { get; set; }

    /// <summary>A rotated TOTP secret waiting for its first code, encrypted
    /// like <see cref="EncryptedTotpSecret"/>. The active secret keeps working
    /// until this one is confirmed. See <c>TotpRotation</c>.</summary>
    public string? PendingEncryptedTotpSecret { get; set; }

    /// <summary>When <see cref="PendingEncryptedTotpSecret"/> was issued. It
    /// stops being accepted after <c>TotpRotation.PendingLifetime</c>.</summary>
    public DateTime? PendingTotpSecretIssuedAt { get; set; }

    public bool EmailOtpPreferred { get; set; }

    /// <summary>[#285] The user's own Telegram chat ID, confirmed by a code sent
    /// to it (see <c>TelegramLinkStore</c>). When set, login and step-up OTPs
    /// are also delivered here, so a user is not locked out when email is down.
    /// Numeric (negative for groups); empty = not linked. Per-user, never the
    /// global admin alert chat, so a code reaches only its owner.</summary>
    public string TelegramChatId { get; set; } = string.Empty;

    /// <summary>Populated together only after confirming an SMS challenge.</summary>
    public string RecoveryPhone { get; set; } = string.Empty;

    public DateTime? RecoveryPhoneVerifiedAt { get; set; }

    // New identifiers on each enrollment and restore prevent old challenges
    // from becoming valid again when a destination is reused.
    public Guid RecoveryPhoneVersion { get; set; }

    public Guid TelegramVersion { get; set; }

    public List<TrustedDevice> TrustedDevices { get; set; } = new();

    public List<string> RegisteredDeviceIds { get; set; } = new();

    /// <summary>v2.5.5 (F12): timestamped registered devices. Populated in
    /// parallel with <see cref="RegisteredDeviceIds"/> from v2.5.5 onward.
    /// When PluginConfiguration.RegisteredDeviceMaxAgeDays &gt; 0, only entries
    /// whose RegisteredAt is within that window grant 2FA bypass. Entries
    /// that exist only in legacy RegisteredDeviceIds (no parallel timestamp)
    /// are treated as "indefinite trust" for backward compatibility — admins
    /// clearing the list during the v2.5.5 upgrade will get fresh timestamped
    /// entries on the next sign-in.</summary>
    public List<RegisteredDeviceEntry> RegisteredDeviceEntries { get; set; } = new();

    public int FailedAttemptCount { get; set; }

    public DateTime? LockoutEnd { get; set; }

    public List<RecoveryCode> RecoveryCodes { get; set; } = new();

    public DateTime? RecoveryCodesGeneratedAt { get; set; }

    /// <summary>App-specific passwords for native clients (Swiftfin, Findroid, etc.)
    /// that can submit a password but cannot prompt for TOTP.</summary>
    public List<AppPassword> AppPasswords { get; set; } = new();

    /// <summary>Devices this user has paired (either via QR pairing or by approving
    /// a pending native-client login). Bypasses 2FA when matching DeviceId connects.</summary>
    public List<PairedDevice> PairedDevices { get; set; } = new();

    // ---- v1.4 additions (all additive, default-safe for old user JSON) ----

    /// <summary>WebAuthn / FIDO2 credentials registered by this user. Each entry is
    /// a public-key credential whose CredentialId is presented during sign-in.</summary>
    public List<PasskeyCredential> Passkeys { get; set; } = new();

    /// <summary>Whether passkey enrollment also requires a second factor after
    /// local sign-in. Scope enforcement and verified TOTP take precedence.
    /// Defaults to true so existing records retain their protection.</summary>
    public bool PasskeyRequiresSecondFactor { get; set; } = true;

    /// <summary>Set by emergency self-service lockout. While true, the user's next
    /// sign-in must consume a recovery code or email OTP — TOTP and passkey are
    /// stripped from the available methods list. Cleared on successful recovery.</summary>
    public bool ForceRecoveryOnNextLogin { get; set; }

    /// <summary>[v2.5.14] (#100, Re4mstr) When true, the user must set a local
    /// Jellyfin password before normal use. Set on OIDC auto-create when the
    /// provider has ForcePasswordSetup enabled (the auto-created account otherwise
    /// only has a random hardened password the user can't use for 3rd-party
    /// integrations that need the Jellyfin password). Cleared once the user sets a
    /// password via the onboarding page.</summary>
    public bool MustSetPassword { get; set; }

    /// <summary>
    /// True only while a brand-new OIDC-provisioned Jellyfin account is waiting
    /// for its first local password. This is deliberately separate from
    /// <see cref="MustSetPassword"/>: administrators can re-arm that flag for an
    /// existing account, and cancelling that later onboarding visit must never
    /// delete the established account. Cleared as soon as the password is set.
    /// </summary>
    public bool PendingOidcUserCreation { get; set; }

    /// <summary>The provider and immutable subject that created the pending
    /// account. Used to silently revalidate the same IdP session before the
    /// onboarding password form is exposed.</summary>
    public string PendingOidcProviderId { get; set; } = string.Empty;

    public string PendingOidcSubject { get; set; } = string.Empty;

    /// <summary>Per-user override for max concurrent sessions. Null = use the
    /// plugin-wide default. Zero = unlimited (matches default semantics).</summary>
    public int? MaxConcurrentSessions { get; set; }

    /// <summary>When true, only WebAuthn passkeys count as a 2nd factor; TOTP /
    /// email / recovery / app-password are rejected. Admin-only opt-in.</summary>
    public bool RequirePasskeyOnly { get; set; }

    /// <summary>ASN + country combinations we have already seen sign-ins from.
    /// Used by SuspiciousLoginDetector to fire a notification on first-seen
    /// contexts. Bounded — old entries pruned by LastSeen on cleanup.</summary>
    public List<SeenContext> SeenContexts { get; set; } = new();

    // ---- v2.0 additions ----

    /// <summary>SSO/OIDC accounts linked to this Jellyfin user. Each entry is
    /// (providerId, sub) — the IdP-issued immutable subject identifier. We
    /// look up by sub on every sign-in so the user can change their email
    /// at the IdP and we still match correctly. Multiple links allowed so
    /// one Jellyfin user can have e.g. Google AND GitHub linked.</summary>
    public List<SsoLink> SsoLinks { get; set; } = new();

    /// <summary>Per-user IP allowlist as CIDRs. When non-empty, sign-ins are
    /// REFUSED unless the source IP falls within one of these. Empty = no
    /// restriction (default). Useful for admin accounts ("only my home IP
    /// can sign in as admin") where exposure is highest.</summary>
    public List<string> IpAllowlistCidrs { get; set; } = new();

    /// <summary>Last-known {asn, country, lat, lon} of a successful sign-in.
    /// Used by ImpossibleTravelDetector to flag implausible distance-vs-time
    /// hops. Only populated when a GeoLite2-City db is configured (else lat/lon
    /// are 0 and only ASN/country contribute to suspicious-login alerts).</summary>
    public LastKnownLocation? LastLocation { get; set; }

    /// <summary>SEC-M4: highest TOTP time-step ever accepted for this user.
    /// Persisted across restart so a code captured pre-restart can't be
    /// replayed once Jellyfin comes back up (the in-memory replay cache is
    /// empty after boot, but a captured 30-second-window code might still
    /// validate). Updated on every successful TOTP validation; only ever
    /// monotonically increases.</summary>
    public long LastUsedTotpStep { get; set; }

    /// <summary>v2.5.0: per-user UI language preference (e.g. "de", "ja").
    /// Null means "use the admin DefaultLanguage". Validated against the bundled
    /// set on read.</summary>
    public string? Language { get; set; }

    /// <summary>[v2.5.6] (round-5 fix D): per-user opt-in to the
    /// "require a current code before any 2FA mutation" gate. Only
    /// consulted when the admin's
    /// <see cref="Configuration.PluginConfiguration.SelfServiceStepUpMode"/> is
    /// <see cref="Configuration.SelfServiceStepUpMode.UserChoice"/>; ignored
    /// (and irrelevant) when the mode is Off or Forced.</summary>
    public bool RequireStepUpForChanges { get; set; }
}

/// <summary>SSO/OIDC link — ties a Jellyfin user to an external IdP identity.
/// `Subject` is the IdP's stable user id (Google's `sub`, GitHub's numeric id,
/// Cloudflare's user id). Email is included for display/audit only — never
/// trusted for matching, since users can change emails at their IdP.</summary>
public class SsoLink
{
    /// <summary>Opaque id the account page uses to name one row. Two rows can
    /// share provider and subject (a retired row and its replacement, or rows
    /// from different issuers), so those cannot identify a row. Empty on rows
    /// stored before the field existed; filled in when the list is read.</summary>
    public string Id { get; set; } = string.Empty;

    public string ProviderId { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    /// <summary>The verified id_token issuer the link was made with. A
    /// <c>sub</c> is only unique within one issuer, and <see cref="ProviderId"/>
    /// is an admin-editable slug that can be re-pointed at another IdP, so a
    /// link only matches tokens from this issuer. Empty on links created
    /// before the field existed; those are accepted once and then filled in.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Whether this link is retired. The subject prefix is the
    /// marker that every version keeps when it rewrites the file. It starts
    /// with a non-ASCII character, and OpenID Connect subjects are ASCII, so
    /// it never collides with a subject an issuer assigned (tokens whose
    /// <c>sub</c> carries it are refused as well).</summary>
    [JsonIgnore]
    public bool IsRetired => RetiredAt is not null
        || (Subject?.StartsWith(RetiredSubjectPrefix, StringComparison.Ordinal) ?? false);

    /// <summary>Set when the provider slug stopped pointing at the identity
    /// provider this link was made with (discovery URL changed, provider
    /// deleted or replaced, configuration imported). A retired link never
    /// matches a token, but it still counts as this account's link to the
    /// provider, so the email and username fallbacks cannot attach a
    /// different identity to the account. The user links again explicitly
    /// from Setup and can then remove the retired row. Retiring also prefixes
    /// <see cref="Subject"/> with <see cref="RetiredSubjectPrefix"/>: a version
    /// that predates this field drops it when it rewrites the file, and the
    /// prefix keeps the row from matching a token there too, while it still
    /// blocks the fallbacks as a different subject.</summary>
    public DateTime? RetiredAt { get; set; }

    public const string RetiredSubjectPrefix = "\u2298retired:";

    /// <summary>The ASCII prefix pre-release builds of this change used. It
    /// can be part of a real subject, so it is only read on rows that also
    /// carry <see cref="RetiredAt"/>.</summary>
    public const string LegacyRetiredSubjectPrefix = "retired:";

    public string RetiredReason { get; set; } = string.Empty;

    /// <summary>The slug this link was moved from by a callback-slug rename.
    /// A retried rename then tells the rows it moved from stale rows that were
    /// already under the destination slug.</summary>
    public string RenamedFrom { get; set; } = string.Empty;

    /// <summary>The discovery URL the rename that moved this link was saved
    /// with. A retried rename spares the row only if it still points there.</summary>
    public string RenamedWithDiscoveryUrl { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public DateTime LinkedAt { get; set; }

    public DateTime? LastUsedAt { get; set; }

    /// <summary>[v2.5.10] (issue #66): the IdP picture URL last synced to the
    /// Jellyfin avatar for this link. Lets the sign-in path skip re-downloading
    /// an unchanged avatar on every login. Null = never synced.</summary>
    public string? SyncedPictureUrl { get; set; }

    /// <summary>[#286]: the HTTP ETag of the image last synced from
    /// <see cref="SyncedPictureUrl"/>. A repeat sign-in revalidates with
    /// If-None-Match, so an IdP that serves an updated picture at the same URL
    /// (e.g. Pocket ID) answers 304 when nothing changed and 200 when it did.
    /// Null = no validator stored.</summary>
    public string? SyncedPictureETag { get; set; }

    /// <summary>[#286]: SHA-256 (hex) of the image bytes last written to the
    /// Jellyfin avatar. Backstop for IdPs that send no ETag: a same-URL image
    /// is only re-saved when its content hash actually differs.</summary>
    public string? SyncedPictureHash { get; set; }
}

/// <summary>Cached geo for impossible-travel detection. Lat/lon may be 0 if
/// only city-level data wasn't available — detector falls back to country
/// centroid distances in that case.</summary>
public class LastKnownLocation
{
    public uint Asn { get; set; }

    public string Country { get; set; } = string.Empty;

    public double Latitude { get; set; }

    public double Longitude { get; set; }

    public DateTime At { get; set; }

    public string Ip { get; set; } = string.Empty;
}

public class RecoveryCode
{
    public string Hash { get; set; } = string.Empty;

    public bool Used { get; set; }

    public DateTime? UsedAt { get; set; }
}

/// <summary>v2.5.5 (F12): timestamped device-id entry for the registered-
/// devices bypass list. Parallel to the legacy <c>RegisteredDeviceIds</c>
/// string list (which is still populated for backwards compat).</summary>
public class RegisteredDeviceEntry
{
    public string DeviceId { get; set; } = string.Empty;
    public DateTime RegisteredAt { get; set; }
}

public class TrustedDevice
{
    public string Id { get; set; } = string.Empty;

    public string DeviceId { get; set; } = string.Empty;

    public string DeviceName { get; set; } = string.Empty;

    public string TokenHash { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    public DateTime LastUsedAt { get; set; }

    /// <summary>v2.5.0: when true, the trust cookie for this record is issued
    /// with a far-future (100-year) expiry and the server-side validator skips
    /// the expiry check. Only settable when the admin has enabled
    /// PluginConfiguration.AllowIndefiniteTrust.</summary>
    public bool IndefiniteTrust { get; set; }
}

/// <summary>App-specific password that lets a native client bypass 2FA.
/// The plaintext password is shown ONCE at creation; we persist only a PBKDF2 hash.</summary>
public class AppPassword
{
    public string Id { get; set; } = string.Empty;

    public string Label { get; set; } = string.Empty;

    /// <summary>PBKDF2-SHA256 hash, base64. Format: "v1$iterations$saltB64$hashB64".</summary>
    public string PasswordHash { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    public DateTime? LastUsedAt { get; set; }

    /// <summary>Last device that authenticated with this password (set when matched).</summary>
    public string LastDeviceName { get; set; } = string.Empty;

    public string LastDeviceId { get; set; } = string.Empty;

    /// <summary>[#270/#216] A one-time credential for a limited device (Fire TV,
    /// a TV app that can't show the challenge, Quick Connect disabled): single
    /// use, deleted the first time it signs a session in. Default false = an
    /// ordinary, reusable app password.</summary>
    public bool OneTime { get; set; }

    /// <summary>[#270/#216] When set, the password stops being accepted after
    /// this instant even if never used. One-time codes get a short life; a
    /// normal app password leaves this null (never expires).</summary>
    public DateTime? ExpiresAt { get; set; }
}

/// <summary>A FIDO2 / WebAuthn credential. The PublicKeyCose blob is the
/// COSE-encoded public key returned by the authenticator at registration —
/// stored verbatim because Fido2NetLib re-parses it on each verification.
/// SignatureCounter must monotonically increase across uses; a regression
/// indicates credential cloning and is rejected.</summary>
public class PasskeyCredential
{
    public string Id { get; set; } = string.Empty;

    /// <summary>Base64url-encoded credential ID (the byte string the browser
    /// sends in `allowCredentials` during auth).</summary>
    public string CredentialId { get; set; } = string.Empty;

    /// <summary>Base64-encoded COSE public key.</summary>
    public string PublicKeyCose { get; set; } = string.Empty;

    /// <summary>Counter from the most recent successful assertion.</summary>
    public uint SignatureCounter { get; set; }

    /// <summary>Authenticator AAGUID — identifies the model (YubiKey, Windows
    /// Hello, iCloud Keychain, etc.). Surfaces in the admin UI for context.</summary>
    public string Aaguid { get; set; } = string.Empty;

    /// <summary>User-supplied label, e.g. "YubiKey 5 NFC" or "MacBook".</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>Comma-separated transport hints from registration ("usb,nfc,ble").</summary>
    public string Transports { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    public DateTime? LastUsedAt { get; set; }
}

/// <summary>An ASN+country pair previously seen for this user. Used to detect
/// novel sign-in contexts.</summary>
public class SeenContext
{
    /// <summary>Autonomous System Number (e.g. 13335 = Cloudflare).</summary>
    public uint Asn { get; set; }

    /// <summary>ISO 3166-1 alpha-2 country code (e.g. "GB", "US").</summary>
    public string Country { get; set; } = string.Empty;

    public DateTime FirstSeen { get; set; }

    public DateTime LastSeen { get; set; }

    /// <summary>Number of sign-ins observed from this context. Useful in the
    /// adoption dashboard to spot heavily-used vs one-off origins.</summary>
    public long RequestCount { get; set; }
}

/// <summary>A device the user has paired/approved. Matching DeviceId on auth → bypass 2FA.</summary>
public class PairedDevice
{
    public string Id { get; set; } = string.Empty;

    public string DeviceId { get; set; } = string.Empty;

    public string DeviceName { get; set; } = string.Empty;

    public string AppName { get; set; } = string.Empty;

    public string Source { get; set; } = "auto"; // "auto" | "qr" | "manual"

    public DateTime CreatedAt { get; set; }

    public DateTime LastUsedAt { get; set; }

    public string LastIp { get; set; } = string.Empty;

    /// <summary>v2.5.0: when true, this paired device stays bypass-eligible
    /// without the usual 30-day re-auth. Only settable when the admin has
    /// enabled PluginConfiguration.AllowIndefiniteTrust.</summary>
    public bool IndefiniteTrust { get; set; }
}
