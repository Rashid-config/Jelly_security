using System.Reflection;
using Jellyfin.Plugin.JellySecurity.Core.Policies;
using Jellyfin.Plugin.JellySecurity.Storage;
using MediaBrowser.Common.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace Jellyfin.Plugin.JellySecurity.Tests;

public class SecurityStoreTests
{
    [Fact]
    public void PersistedProgressivePrefixIsEnforcedUntilExpiry()
    {
        var directory = Path.Combine(Path.GetTempPath(), "jelly-security-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var paths = DispatchProxy.Create<IApplicationPaths, TestPaths>();
            ((TestPaths)(object)paths).Directory = directory;
            var store = new SecurityStore(paths, NullLogger<SecurityStore>.Instance);
            var now = DateTimeOffset.UtcNow;
            var record = new BanRecord
            {
                Target = "2001:db8:1234:5678::/64",
                Kind = BanKind.Progressive,
                Strike = 2,
                ExpiresUtc = now.AddMinutes(15)
            };
            store.UpsertBan(record);
            // Exercise the actual lookup, including after persisted records are reloaded.
            store = new SecurityStore(paths, NullLogger<SecurityStore>.Instance);
            Assert.Equal(record.Id, store.FindActiveBan("2001:db8:1234:5678::2", now)?.Id);
            Assert.Null(store.FindActiveBan("2001:db8:1234:5679::2", now));
            Assert.Null(store.FindActiveBan("2001:db8:1234:5678::2", now.AddMinutes(16)));
        }
        finally
        {
            if (System.IO.Directory.Exists(directory)) System.IO.Directory.Delete(directory, recursive: true);
        }
    }

    public class TestPaths : DispatchProxy
    {
        public string Directory { get; set; } = string.Empty;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod?.Name == "get_PluginConfigurationsPath" ? Directory : throw new NotSupportedException(targetMethod?.Name);
    }
}
