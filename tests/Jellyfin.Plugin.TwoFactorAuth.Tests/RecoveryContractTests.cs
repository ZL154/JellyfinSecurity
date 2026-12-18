using System.Reflection;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Configuration;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Routing;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public class RecoveryContractTests
{
    [Theory]
    [InlineData("POST", "PasswordReset/SendSms", null)]
    [InlineData("POST", "PasswordReset/SendTelegram", null)]
    [InlineData("POST", "PasswordReset/Verify", null)]
    [InlineData("POST", "Sms/Test", "RequiresElevation")]
    [InlineData("DELETE", "Users/{userId:guid}/Phone", "RequiresElevation")]
    [InlineData("GET", "Phone", "")]
    [InlineData("POST", "Phone/Link", "")]
    [InlineData("POST", "Phone/Confirm", "")]
    [InlineData("POST", "Phone/Remove", "")]
    public void Routes_have_the_intended_access(string verb, string path, string? policy)
    {
        var action = Assert.Single(typeof(TwoFactorAuthController).GetMethods(), m =>
            m.GetCustomAttributes<HttpMethodAttribute>().Any(a => a.Template == path && a.HttpMethods.Contains(verb)));
        Assert.Equal(policy is null, action.IsDefined(typeof(AllowAnonymousAttribute)));
        if (policy != null)
        {
            var auth = Assert.Single(action.GetCustomAttributes<AuthorizeAttribute>());
            Assert.Equal(policy, auth.Policy ?? "");
        }
    }

    [Theory]
    [InlineData("PasswordRecoverySecondChannel", "Off")]
    [InlineData("SmsGatewayEnabled", "False")]
    [InlineData("RecoveryCodeTtlMinutes", "5")]
    [InlineData("RecoveryResendSeconds", "60")]
    [InlineData("SmsPerPhonePerDay", "5")]
    [InlineData("SmsGlobalPerDay", "100")]
    [InlineData("SmsPerResetToken", "3")]
    public void Defaults_preserve_email_only_recovery(string name, string expected)
        => Assert.Equal(expected, typeof(PluginConfiguration).GetProperty(name)?.GetValue(new PluginConfiguration())?.ToString());
}
