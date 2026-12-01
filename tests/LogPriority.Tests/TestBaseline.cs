using LogPriority.Core.Baseline;

namespace LogPriority.Tests;

/// <summary>The vendored snapshot, loaded once for all tests (loading verifies ~1 MB of checksums).</summary>
public static class TestBaseline
{
    private static readonly Lazy<BaselineSnapshot> Loaded = new(() => BaselineLoader.Load(TestPaths.Baseline));

    public static BaselineSnapshot Snapshot => Loaded.Value;
}
