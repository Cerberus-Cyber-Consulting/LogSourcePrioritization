using LogPriority.Core;
using LogPriority.Core.Baseline;

namespace LogPriority.Cli.Commands;

/// <summary>
/// `logpriority baseline info [--baseline &lt;dir&gt;]`: the vendored Log Baseline's revision, versions,
/// counts and attribution. Loading verifies every checksum, so this is also the quick check that the
/// snapshot is intact.
/// </summary>
public static class BaselineCommand
{
    public static int Run(CliArgs cli) => Run(cli, Console.Out);

    public static int Run(CliArgs cli, TextWriter output)
    {
        cli.AllowOnly("baseline");
        var sub = cli.Positionals.Count > 1 ? cli.Positionals[1] : null;
        if (sub != "info")
            throw new LogPriorityException("Use `logpriority baseline info [--baseline <dir>]`.");

        var snapshot = BaselineLoader.Load(BaselineLocator.Find(cli.Get("baseline") ?? cli.Settings.BaselineDir),
            cli.Verbose ? output.WriteLine : null);
        var info = snapshot.Info;
        var records = snapshot.Tables.Values.Select(t => t.Record).ToList();
        int Count(string? status) => records.Count(r => r.Status == status);

        output.WriteLine(snapshot.AttributionLine);
        output.WriteLine($"  repository      {info.Repository}");
        output.WriteLine($"  revision        {info.Revision}");
        output.WriteLine($"  commit date     {info.CommitDate ?? "-"}");
        output.WriteLine($"  data version    {info.DataVersion}");
        output.WriteLine($"  schema version  {info.SchemaVersion}");
        output.WriteLine($"  imported on     {info.ImportedOn ?? "-"}");
        output.WriteLine($"  folder          {info.Directory}");
        output.WriteLine($"  checksums       verified against data/manifest.json");
        output.WriteLine($"  tables          {records.Count} ({Count(null)} current, {Count("legacy")} legacy, {Count("deprecated")} deprecated)");
        output.WriteLine($"  connectors      {records.Select(r => r.Connector).Distinct(StringComparer.Ordinal).Count()}");
        output.WriteLine($"  shared sources  {snapshot.SharedSources.Count} (" +
                         string.Join(", ", snapshot.SharedSources.GroupBy(s => s.Table).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{g.Key} {g.Count()}")) + ")");
        output.WriteLine($"  layers          " + string.Join(", ", BaselineLoader.LayerNames.Select(l => $"{l} {snapshot.Layers[l].Count}")));
        output.WriteLine($"  taxonomy        {snapshot.Taxonomy.Domains.Count} domains, {snapshot.Taxonomy.LogTypes.Count} log types");
        output.WriteLine($"  plan support    {snapshot.BasicPlanTables.Count} Basic, {snapshot.AuxiliaryPlanTables.Count} Auxiliary / data lake");
        output.WriteLine($"  platform tables {snapshot.ImplicitConsumers.PlatformTables.Count}");
        output.WriteLine($"  sources         {snapshot.Sources.Count} provenance records");
        foreach (var warning in snapshot.Warnings)
            output.WriteLine($"  warning: {warning}");
        output.WriteLine();
        output.WriteLine($"License: data {BaselineAttribution.License} ({BaselineAttribution.LicenseUrl}); scripts and schemas MIT.");
        output.WriteLine($"Changes: {BaselineAttribution.Changes}");
        output.WriteLine($"Caveat: {BaselineAttribution.Caveat}");
        return 0;
    }
}
