using Jellyfin.Plugin.JellySecurity.Configuration;
using Microsoft.AspNetCore.Http;

namespace Jellyfin.Plugin.JellySecurity.Core.Networking;

/// <summary>
/// Resolves the client address only when the connection path is trustworthy.
/// </summary>
public sealed class ProxyTrustValidator
{
    public ClientIdentity Resolve(HttpContext context, PluginConfiguration config)
    {
        var remote = context.Connection.RemoteIpAddress;
        var remoteText = remote is null ? string.Empty : IpNormalizer.Normalize(remote);

        if (string.IsNullOrEmpty(remoteText))
        {
            return new ClientIdentity(null, string.Empty, SourceTrust.Unknown, "No remote socket address.", false);
        }

        var forwardedPresent = context.Request.Headers.TryGetValue("X-Forwarded-For", out var forwarded)
            && !string.IsNullOrWhiteSpace(forwarded.ToString());

        var remoteIsKnownProxy = CidrMatcher.Matches(remoteText, config.KnownProxies);

        if (config.TrustForwardedFor)
        {
            if (!remoteIsKnownProxy)
            {
                return new ClientIdentity(
                    remoteText,
                    remoteText,
                    SourceTrust.Unknown,
                    "X-Forwarded-For is enabled but the socket address is not a known proxy. Automatic IP bans stay off.",
                    false);
            }

            if (!forwardedPresent)
            {
                return new ClientIdentity(
                    remoteText,
                    remoteText,
                    SourceTrust.Warning,
                    "The request came from a known proxy without X-Forwarded-For.",
                    false);
            }

            var hops = forwarded.ToString().Split(',', StringSplitOptions.TrimEntries);
            // Walk the trusted suffix from right to left. Once we encounter
            // the first non-proxy hop, everything further left is outside the
            // trust boundary. Do not let attacker-controlled surplus hops
            // downgrade a verified client or defeat its existing ban.
            string? clientIp = null;
            var invalidTrustedSuffix = false;
            var surplusUntrustedHops = false;
            for (var i = hops.Length - 1; i >= 0; i--)
            {
                var hop = IpNormalizer.Normalize(hops[i]);
                if (hop is null)
                {
                    invalidTrustedSuffix = true;
                    break;
                }

                if (CidrMatcher.Matches(hop, config.KnownProxies))
                {
                    continue;
                }

                clientIp = hop;
                surplusUntrustedHops = i > 0;
                break;
            }

            if (clientIp is null || invalidTrustedSuffix)
            {
                return new ClientIdentity(
                    remoteText,
                    remoteText,
                    SourceTrust.Warning,
                    "X-Forwarded-For did not contain a usable client in the trusted suffix.",
                    true,
                    hops.Length,
                    invalidTrustedSuffix);
            }

            return new ClientIdentity(
                clientIp,
                remoteText,
                SourceTrust.Verified,
                surplusUntrustedHops
                    ? "Client resolved from the trusted suffix; untrusted preceding hops ignored."
                    : "Client address taken from X-Forwarded-For because the socket belongs to a known proxy.",
                true,
                hops.Length,
                surplusUntrustedHops);
        }

        // When forwarding is disabled, the socket is authoritative. An
        // unsolicited forwarding header cannot disable enforcement.
        return new ClientIdentity(
            remoteText,
            remoteText,
            SourceTrust.Verified,
            "Using the TCP remote address.",
            false);
    }

    public bool AllowsAutomaticIpBans(PluginConfiguration config, ClientIdentity identity)
    {
        if (!config.AutomaticIpBans)
        {
            return false;
        }

        if (config.Mode == ProtectionMode.MonitorOnly)
        {
            return false;
        }

        if (config.TrustForwardedFor && CidrMatcher.Split(config.KnownProxies).Count == 0)
        {
            return false;
        }

        return identity.Trust == SourceTrust.Verified && identity.Address is not null;
    }
}
