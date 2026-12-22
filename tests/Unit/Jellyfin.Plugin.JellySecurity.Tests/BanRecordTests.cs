using Jellyfin.Plugin.JellySecurity.Core.Policies;

namespace Jellyfin.Plugin.JellySecurity.Tests;

public class BanRecordTests
{
    [Theory]
    [InlineData(BanKind.AutomaticPrefix, "2001:db8:1234:5678::2", true)]
    [InlineData(BanKind.Progressive, "2001:db8:1234:5678::2", true)]
    [InlineData(BanKind.Progressive, "2001:db8:1234:5679::2", false)]
    [InlineData(BanKind.Cidr, "2001:db8:1234:5678::2", true)]
    [InlineData(BanKind.Manual, "2001:db8:1234:5678::2", false)]
    public void ProgressiveAndFirstStrikePrefixesMatchWithinNetwork(BanKind kind, string address, bool expected)
    {
        var ban = new BanRecord { Kind = kind, Target = "2001:db8:1234:5678::/64" };
        Assert.Equal(expected, ban.MatchesPrefix(address));
    }

    [Fact]
    public void SingleAddressProgressiveBanIsNotTreatedAsPrefix()
    {
        var ban = new BanRecord { Kind = BanKind.Progressive, Target = "203.0.113.10" };
        Assert.False(ban.MatchesPrefix("203.0.113.11"));
    }
}
