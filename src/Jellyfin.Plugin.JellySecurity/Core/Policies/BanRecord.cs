using Jellyfin.Plugin.JellySecurity.Core.Networking;

namespace Jellyfin.Plugin.JellySecurity.Core.Policies;

public sealed class BanRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string Target { get; set; } = string.Empty;

    public BanKind Kind { get; set; }

    public string Reason { get; set; } = string.Empty;

    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? ExpiresUtc { get; set; }

    public int Strike { get; set; }

    public string CreatedBy { get; set; } = "administrator";

    public bool MatchesPrefix(string address)
    {
        return Kind is BanKind.Cidr or BanKind.AutomaticPrefix or BanKind.Progressive
            && System.Net.IPNetwork.TryParse(Target, out var network)
            && System.Net.IPAddress.TryParse(IpNormalizer.Normalize(address), out var ip)
            && network.Contains(ip);
    }

    public bool IsActive(DateTimeOffset now)
    {
        return ExpiresUtc is null || ExpiresUtc > now;
    }
}
