using LogPriority.Core.Model;

namespace LogPriority.Core.Auth;

/// <summary>How a tenant signs in, from tenant.json.</summary>
public static class TenantAuth
{
    /// <summary>
    /// The tenant id and the client profile for the PKCE sign-in, or a <see cref="LogPriorityException"/>
    /// saying why this tenant cannot sign in.
    /// </summary>
    public static (string TenantId, ClientProfile Profile) Require(TenantDocument tenant)
    {
        if (tenant.Auth.Mode == AuthModes.Offline)
            throw new LogPriorityException(
                $"'{tenant.Alias}' is demo data (offline): there is no tenant to sign in to.") { HttpStatus = 409 };
        if (string.IsNullOrWhiteSpace(tenant.TenantId))
            throw new LogPriorityException($"tenant.json for '{tenant.Alias}' has no tenant ID. Add the tenant again.") { HttpStatus = 409 };
        if (tenant.Auth.Mode == AuthModes.MicrosoftApps)
            return (tenant.TenantId, ClientProfile.MicrosoftApps);
        if (tenant.Auth.Mode == AuthModes.Pkce && !string.IsNullOrWhiteSpace(tenant.Auth.ClientId))
            return (tenant.TenantId, ClientProfile.OwnApp(tenant.Auth.ClientId));
        throw new LogPriorityException(
            $"'{tenant.Alias}' has a sign-in this version does not support ({tenant.Auth.Mode}). " +
            "Connect it again: with your own app registration (recommended) or with Microsoft's apps (quick start); " +
            "the collected data stays.") { HttpStatus = 409 };
    }
}
