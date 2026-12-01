using LogPriority.Core.Baseline;
using Xunit.Abstractions;

namespace LogPriority.Tests;

/// <summary>
/// Shared-source filter vetting with Kusto.Language (lsp-baseline "Shared tables", lsp-inventory
/// stage 4): every filter of the vendored snapshot must pass, so an upstream change that breaks
/// vetting fails CI; anything that is not a single boolean predicate over the table is rejected.
/// </summary>
public sealed class VettingTests(ITestOutputHelper output)
{
    private static readonly KustoPredicateVetter Vetter = new();

    [Fact]
    public void Every_shared_source_filter_of_the_vendored_snapshot_passes_vetting()
    {
        var snapshot = TestBaseline.Snapshot;
        var warnings = new List<string>();

        var vetted = SharedSourceVetting.Vet(snapshot.SharedSources, Vetter, warnings.Add);

        // The report for the whole snapshot, in the test output (dotnet test --logger "console;verbosity=detailed").
        output.WriteLine($"Log Baseline {snapshot.Info.DataVersion} ({snapshot.Info.ShortRevision}): " +
                         $"{vetted.Accepted.Count} of {snapshot.SharedSources.Count} shared-source filters pass vetting.");
        foreach (var source in snapshot.SharedSources)
        {
            var rejected = vetted.Rejected.FirstOrDefault(r => r.Source.SourceId == source.SourceId);
            output.WriteLine($"  {(rejected.Source is null ? "ok      " : "REJECTED")} {source.Table,-17} {source.SourceId,-28} {source.Filter}" +
                             (rejected.Source is null ? "" : $"  -> {rejected.Reason}"));
        }

        Assert.True(vetted.Rejected.Count == 0, string.Join(Environment.NewLine, vetted.Rejected.Select(r => $"{r.Source.SourceId}: {r.Reason}")));
        Assert.Equal(snapshot.SharedSources.Count, vetted.Accepted.Count);
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData("CommonSecurityLog", "DeviceVendor =~ \"Acronis\"")]
    [InlineData("CommonSecurityLog", "(DeviceVendor =~ \"Trend Micro\" or DeviceVendor =~ \"TrendMicro\") and DeviceProduct startswith \"Deep Security\"")]
    [InlineData("CommonSecurityLog", "DeviceVendor in~ (\"a\", \"b\") and DeviceProduct !has \"c\"")]
    [InlineData("CommonSecurityLog", "isnotempty(DeviceAction) and tolower(DeviceAction) != \"allow\"")]
    [InlineData("CommonSecurityLog", "not(DeviceVendor has_any (\"x\", \"y\")) and DestinationPort == 443")]
    [InlineData("Syslog", "Facility =~ \"local7\" and ProcessName =~ \"GitLab-Audit-Logs\"")]
    public void Plain_predicates_over_the_table_pass(string table, string filter)
    {
        var result = Vetter.Vet(table, filter);

        Assert.True(result.Ok, result.Reason);
    }

    [Theory]
    [InlineData("DeviceVendor =~ \"x\" | take 1", "more than one statement or pipe")]
    [InlineData("DeviceVendor =~ \"x\"\n| summarize count()", "more than one statement or pipe")]
    [InlineData("DeviceVendor =~ \"x\"; print 1", "more than one statement")]
    [InlineData("toscalar(CommonSecurityLog | count) > 0", "")]
    [InlineData("DeviceVendor in ((externaldata(x:string) [@\"https://example.com/a\"]))", "")]
    [InlineData("strlen(DeviceVendor) > 3", "function 'strlen' is not allowed")]
    [InlineData("DeviceVendor matches regex \"a.*\"", "is not allowed")]
    [InlineData("NoSuchColumn == \"a\"", "KQL error")]
    [InlineData("DeviceVendor", "KQL error")]                    // the parser: the expression must be a bool
    [InlineData("\"a\" == \"a\"", "does not test any column")]
    [InlineData("DeviceVendor =~ \"a\") or (1 == 1", "KQL error")]
    [InlineData("", "empty")]
    [InlineData("   ", "empty")]
    public void Anything_else_is_rejected_with_a_reason(string filter, string reasonContains)
    {
        var result = Vetter.Vet("CommonSecurityLog", filter);

        output.WriteLine($"{filter} -> {result.Reason}");
        Assert.False(result.Ok);
        Assert.Contains(reasonContains, result.Reason);
    }

    [Fact]
    public void A_table_without_a_known_schema_is_rejected()
    {
        Assert.Contains("no column schema", Vetter.Vet("SecurityEvent", "EventID == 4624").Reason);
    }

    [Fact]
    public void A_column_of_the_other_shared_table_does_not_bind()
    {
        Assert.False(Vetter.Vet("Syslog", "DeviceVendor =~ \"x\"").Ok);
    }
}
