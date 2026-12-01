using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogPriority.Core.Baseline;

/// <summary>
/// The body of GET /api/baseline: <c>{ info, attribution, layers, domains, logTypes, tables[], connectors[],
/// sharedSources[], sources[] }</c>. Tables are reduced to what the UI shows (no keywords; provenance
/// as source ids, resolved through the top-level <c>sources</c> list). Built once per process: the
/// snapshot never changes while the app runs.
/// </summary>
public static class BaselineCatalog
{
    private static readonly JsonSerializerOptions Options = new(Storage.Json.Options)
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Same snapshot and same app version = same body: the revision alone would keep a cached
    /// body of an older app version alive after an upgrade.</summary>
    public static string ETag(BaselineSnapshot snapshot) => $"\"{snapshot.Info.Revision}-{AppInfo.Version}\"";

    public static byte[] Serialize(BaselineSnapshot snapshot) => JsonSerializer.SerializeToUtf8Bytes(Build(snapshot), Options);

    /// <summary>Every connector (classifications and shared-table sources) with its distinct lowercase keywords, by name.</summary>
    private static List<CatalogConnector> Connectors(BaselineSnapshot snapshot) =>
        snapshot.Tables.Values.Select(t => (t.Record.Connector, t.Record.Keywords))
            .Concat(snapshot.SharedSources.Select(s => (s.Connector, s.Keywords)))
            .GroupBy(x => x.Connector, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => new CatalogConnector(g.Key, g.Count(),
                g.SelectMany(x => x.Keywords).Select(k => k.Trim().ToLowerInvariant()).Where(k => k.Length > 0)
                    .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList()))
            .ToList();

    public static BaselineCatalogBody Build(BaselineSnapshot snapshot)
    {
        var info = snapshot.Info;
        var records = snapshot.Tables.Values.Select(t => t.Record).ToList();
        var platform = snapshot.ImplicitConsumers.PlatformTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new BaselineCatalogBody(
            new CatalogInfo(info.Repository, info.Revision, info.ShortRevision, info.CommitDate, info.DataVersion, info.SchemaVersion, info.ImportedOn,
                new CatalogCounts(
                    Tables: records.Count,
                    Current: records.Count(r => r.Status is null),
                    Legacy: records.Count(r => r.Status == "legacy"),
                    Deprecated: records.Count(r => r.Status == "deprecated"),
                    Connectors: records.Select(r => r.Connector).Distinct(StringComparer.Ordinal).Count(),
                    SharedSources: snapshot.SharedSources.Count,
                    BasicPlanTables: snapshot.BasicPlanTables.Count,
                    AuxiliaryPlanTables: snapshot.AuxiliaryPlanTables.Count)),
            new CatalogAttribution(
                Line: snapshot.AttributionLine,
                Name: BaselineAttribution.Name,
                Author: BaselineAttribution.Author,
                License: BaselineAttribution.License,
                LicenseUrl: BaselineAttribution.LicenseUrl,
                RepositoryUrl: BaselineAttribution.RepositoryUrl,
                RevisionUrl: $"{BaselineAttribution.RepositoryUrl}/tree/{info.Revision}",
                SiteUrl: BaselineAttribution.SiteUrl,
                Changes: BaselineAttribution.Changes,
                Caveat: BaselineAttribution.Caveat),
            BaselineLoader.LayerNames.ToDictionary(l => l, l => (IReadOnlyList<string>)snapshot.Layers[l].Order(StringComparer.OrdinalIgnoreCase).ToList()),
            snapshot.Taxonomy.Domains.Select(d => new CatalogEntry(d.Id, d.Label, d.Description)).ToList(),
            snapshot.Taxonomy.LogTypes.Select(d => new CatalogEntry(d.Id, d.Label, d.Description)).ToList(),
            snapshot.Tables.Values.OrderBy(t => t.TableName, StringComparer.OrdinalIgnoreCase).Select(t =>
            {
                var r = t.Record;
                return new CatalogTable(
                    r.TableName, r.Connector, r.Classification, r.ValueRule, r.TierRule, r.Category, t.DomainId, t.LogTypeId,
                    r.RecommendedTier, r.RecommendedRetentionDays, r.VolumeClass, r.VolumeDriver, r.IsFree, r.Status, r.ReplacedBy,
                    t.InLayer, t.SupportsLake, snapshot.BasicPlanTables.Contains(r.TableName) ? true : null,
                    r.XdrStreamable, r.DefenderNative, r.LogAnalyticsTable, r.Platform, platform.Contains(r.TableName) ? true : null,
                    r.Description, r.MitreSources, r.SourceIds);
            }).ToList(),
            snapshot.SharedSources.Select(s => new CatalogSharedSource(
                s.SourceId, s.DisplayName, s.Table, s.Connector, s.Classification, s.ValueRule, s.TierRule, s.Category,
                s.RecommendedTier, s.RecommendedRetentionDays, s.VolumeClass, s.Description, s.Parser)).ToList(),
            snapshot.Sources.Values.OrderBy(s => s.Id, StringComparer.Ordinal).Select(s => new CatalogSource(s.Id, s.Title, s.Url)).ToList(),
            Connectors(snapshot));
    }
}

public sealed record BaselineCatalogBody(
    CatalogInfo Info, CatalogAttribution Attribution, IReadOnlyDictionary<string, IReadOnlyList<string>> Layers,
    IReadOnlyList<CatalogEntry> Domains, IReadOnlyList<CatalogEntry> LogTypes, IReadOnlyList<CatalogTable> Tables,
    IReadOnlyList<CatalogSharedSource> SharedSources, IReadOnlyList<CatalogSource> Sources, IReadOnlyList<CatalogConnector> Connectors);

public sealed record CatalogInfo(
    string Repository, string Revision, string ShortRevision, string? CommitDate, string DataVersion, string SchemaVersion, string? ImportedOn,
    CatalogCounts Counts);

public sealed record CatalogCounts(
    int Tables, int Current, int Legacy, int Deprecated, int Connectors, int SharedSources, int BasicPlanTables, int AuxiliaryPlanTables);

public sealed record CatalogAttribution(
    string Line, string Name, string Author, string License, string LicenseUrl, string RepositoryUrl, string RevisionUrl, string SiteUrl,
    string Changes, string Caveat);

public sealed record CatalogEntry(string Id, string Label, string? Description);

/// <param name="BasicPlan">true when basic-plan-tables.json lists the table.</param>
/// <param name="PlatformTable">true when implicit-consumers.json lists it as a platform table (never missing coverage).</param>
public sealed record CatalogTable(
    string TableName, string Connector, string Classification, string? ValueRule, string? TierRule, string Category,
    string DomainId, string LogTypeId, string RecommendedTier, int RecommendedRetentionDays, string? VolumeClass, string? VolumeDriver,
    bool IsFree, string? Status, IReadOnlyList<string>? ReplacedBy, string? InLayer, bool SupportsLake, bool? BasicPlan,
    bool? XdrStreamable, bool? DefenderNative, bool? LogAnalyticsTable, bool? Platform, bool? PlatformTable,
    string Description, IReadOnlyList<string> MitreSources, IReadOnlyList<string> SourceIds);

public sealed record CatalogSharedSource(
    string SourceId, string DisplayName, string Table, string Connector, string Classification, string? ValueRule, string? TierRule,
    string Category, string RecommendedTier, int RecommendedRetentionDays, string? VolumeClass, string Description, string? Parser);

public sealed record CatalogSource(string Id, string Title, string Url);

/// <summary>A connector with the keywords of its tables and shared-table sources: what the Sources view searches.</summary>
public sealed record CatalogConnector(string Name, int Tables, IReadOnlyList<string> Keywords);
