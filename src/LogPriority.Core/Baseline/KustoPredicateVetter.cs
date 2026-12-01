using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;

namespace LogPriority.Core.Baseline;

/// <summary>
/// Vets a shared-source filter with Microsoft's KQL parser before it may be put into a query
/// (lsp-inventory stage 4, lsp-baseline "Shared tables"). The filter is parsed as
/// <c>{table} | where {filter}</c> against the table's columns and accepted only when:
/// <list type="bullet">
/// <item>the text is exactly one statement with exactly one pipe: no <c>;</c>, no <c>let</c>, no
/// second <c>|</c> (so nothing can be appended after the predicate);</item>
/// <item>the parser reports no error (syntax or binding: every name must be a column of the table);</item>
/// <item>the predicate is a boolean and references at least one column;</item>
/// <item>every node is on the allow-list: and/or, comparisons and string operators, in/!in/in~/!in~,
/// has_any/has_all, parentheses, literals, column references, and the functions not, isempty,
/// isnotempty, tolower, toupper. Anything else (toscalar, invoke, externaldata, materialize,
/// matches regex, other functions, subqueries) is rejected.</item>
/// </list>
/// </summary>
public sealed class KustoPredicateVetter : IPredicateVetter
{
    /// <summary>Binary operators a filter may use, as written.</summary>
    private static readonly HashSet<string> BinaryOperators = new(StringComparer.Ordinal)
    {
        "and", "or",
        "==", "!=", "=~", "!~", "<", "<=", ">", ">=",
        "has", "!has", "has_cs", "!has_cs",
        "contains", "!contains", "contains_cs", "!contains_cs",
        "startswith", "!startswith", "startswith_cs", "!startswith_cs",
        "endswith", "!endswith", "endswith_cs", "!endswith_cs",
        "hasprefix", "!hasprefix", "hasprefix_cs", "!hasprefix_cs",
        "hassuffix", "!hassuffix", "hassuffix_cs", "!hassuffix_cs",
    };

    private static readonly HashSet<string> InOperators = new(StringComparer.Ordinal) { "in", "!in", "in~", "!in~" };

    private static readonly HashSet<string> Functions = new(StringComparer.Ordinal) { "not", "isempty", "isnotempty", "tolower", "toupper" };

    private readonly Dictionary<string, GlobalState> _globals = new(StringComparer.Ordinal);

    public VettingResult Vet(string table, string filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
            return VettingResult.Rejected("the filter is empty");
        if (!SharedTableSchemas.Columns.TryGetValue(table, out _))
            return VettingResult.Rejected($"no column schema for table '{table}'");
        if (filter.Length > 2000)
            return VettingResult.Rejected("the filter is longer than 2000 characters");

        var code = KustoCode.ParseAndAnalyze($"{table} | where {filter}", Globals(table));

        var error = code.GetDiagnostics().FirstOrDefault(d => d.Severity == DiagnosticSeverity.Error);
        if (error is not null)
            return VettingResult.Rejected($"KQL error: {error.Message}");

        var root = code.Syntax;
        var pipes = root.GetDescendants<PipeExpression>().ToList();
        if (root.GetDescendants<Statement>().Count() != 1 || pipes.Count != 1)
            return VettingResult.Rejected("not a single predicate (more than one statement or pipe)");
        var pipe = pipes[0];
        if (pipe.Expression is not NameReference source || source.SimpleName != table || pipe.Operator is not FilterOperator where)
            return VettingResult.Rejected("not a single predicate over the table");

        var condition = where.Condition;
        if (condition.ResultType != ScalarTypes.Bool)
            return VettingResult.Rejected($"the predicate is not a boolean ({condition.ResultType?.Name ?? "unknown type"})");

        var columns = 0;
        foreach (var node in condition.GetDescendantsOrSelf<SyntaxNode>())
        {
            switch (node)
            {
                case BinaryExpression binary when BinaryOperators.Contains(OperatorText(binary.Operator)):
                case InExpression inExpression when InOperators.Contains(OperatorText(inExpression.Operator)):
                case HasAnyExpression or HasAllExpression:
                case ParenthesizedExpression or LiteralExpression or CompoundStringLiteralExpression:
                case ExpressionList or SeparatedElement or SyntaxList or TokenName:
                    continue;
                case PrefixUnaryExpression unary when unary.Operator.Text == "-" && unary.Expression is LiteralExpression:
                    continue;
                case NameReference name when name.ReferencedSymbol is ColumnSymbol:
                    columns++;
                    continue;
                case NameReference name when name.Parent is FunctionCallExpression call && call.Name == name:
                    continue; // the function's own name; the call itself is checked below
                case FunctionCallExpression call when Functions.Contains(call.Name.SimpleName):
                    continue;
                case FunctionCallExpression call:
                    return VettingResult.Rejected($"function '{call.Name.SimpleName}' is not allowed");
                case BinaryExpression binary:
                    return VettingResult.Rejected($"operator '{OperatorText(binary.Operator)}' is not allowed");
                case InExpression inExpression:
                    return VettingResult.Rejected($"operator '{OperatorText(inExpression.Operator)}' is not allowed");
                case NameReference name:
                    return VettingResult.Rejected($"'{name.SimpleName}' is not a column of {table}");
                default:
                    return VettingResult.Rejected($"'{node.ToString(IncludeTrivia.Minimal).Trim()}' ({node.GetType().Name}) is not allowed");
            }
        }
        return columns == 0 ? VettingResult.Rejected("the predicate does not test any column") : VettingResult.Accepted;
    }

    // Multi-word operators ("matches regex", "!in~") come as one token or as a token list; compare as written, single-spaced.
    private static string OperatorText(SyntaxNode op) => string.Join(' ', op.ToString(IncludeTrivia.Minimal).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static string OperatorText(SyntaxToken op) => op.Text;

    private GlobalState Globals(string table)
    {
        lock (_globals)
        {
            if (!_globals.TryGetValue(table, out var globals))
            {
                var columns = SharedTableSchemas.Columns[table]
                    .Select(c => new ColumnSymbol(c.Key, (TypeSymbol?)ScalarTypes.GetSymbol(c.Value) ?? ScalarTypes.String));
                _globals[table] = globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("db", new TableSymbol(table, columns)));
            }
            return globals;
        }
    }
}

/// <summary>
/// The columns of the shared tables, from the Azure Monitor Logs table reference (CommonSecurityLog,
/// Syslog), so filters bind without a tenant. A column missing here makes a filter that uses it fail
/// vetting (reported per source, never fatal): add it here. VERIFY 22.
/// </summary>
public static class SharedTableSchemas
{
    private static Dictionary<string, string> Build(string strings, string others)
    {
        var columns = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in strings.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            columns[name] = "string";
        foreach (var pair in others.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split(':');
            columns[parts[0]] = parts[1];
        }
        return columns;
    }

    public static readonly IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> Columns =
        new Dictionary<string, IReadOnlyDictionary<string, string>>(StringComparer.Ordinal)
        {
            ["CommonSecurityLog"] = Build(
                "Activity, AdditionalExtensions, ApplicationProtocol, CollectorHostName, CommunicationDirection, Computer, " +
                "DestinationDnsDomain, DestinationHostName, DestinationIP, DestinationMACAddress, DestinationNTDomain, DestinationProcessName, " +
                "DestinationServiceName, DestinationTranslatedAddress, DestinationUserID, DestinationUserName, DestinationUserPrivileges, " +
                "DeviceAction, DeviceAddress, DeviceCustomDate1Label, DeviceCustomDate2Label, " +
                "DeviceCustomFloatingPoint1Label, DeviceCustomFloatingPoint2Label, DeviceCustomFloatingPoint3Label, DeviceCustomFloatingPoint4Label, " +
                "DeviceCustomIPv6Address1, DeviceCustomIPv6Address1Label, DeviceCustomIPv6Address2, DeviceCustomIPv6Address2Label, " +
                "DeviceCustomIPv6Address3, DeviceCustomIPv6Address3Label, DeviceCustomIPv6Address4, DeviceCustomIPv6Address4Label, " +
                "DeviceCustomNumber1Label, DeviceCustomNumber2Label, DeviceCustomNumber3Label, " +
                "DeviceCustomString1, DeviceCustomString1Label, DeviceCustomString2, DeviceCustomString2Label, DeviceCustomString3, DeviceCustomString3Label, " +
                "DeviceCustomString4, DeviceCustomString4Label, DeviceCustomString5, DeviceCustomString5Label, DeviceCustomString6, DeviceCustomString6Label, " +
                "DeviceDnsDomain, DeviceEventCategory, DeviceEventClassID, DeviceExternalID, DeviceFacility, DeviceInboundInterface, DeviceMacAddress, " +
                "DeviceName, DeviceNtDomain, DeviceOutboundInterface, DevicePayloadId, DeviceProduct, DeviceTimeZone, DeviceTranslatedAddress, " +
                "DeviceVendor, DeviceVersion, EventOutcome, ExtID, FileHash, FileID, FileName, FilePath, FilePermission, FileType, " +
                "FlexDate1Label, FlexNumber1Label, FlexNumber2Label, FlexString1, FlexString1Label, FlexString2, FlexString2Label, " +
                "IndicatorThreatType, LogSeverity, MaliciousIP, MaliciousIPCountry, Message, OldFileHash, OldFileID, OldFileName, OldFilePath, " +
                "OldFilePermission, OldFileType, OriginalLogSeverity, ProcessName, Protocol, Reason, ReceiptTime, RemoteIP, RemotePort, " +
                "ReportReferenceLink, RequestClientApplication, RequestContext, RequestCookies, RequestMethod, RequestURL, SimplifiedDeviceAction, " +
                "SourceDnsDomain, SourceHostName, SourceIP, SourceMACAddress, SourceNTDomain, SourceProcessName, SourceServiceName, SourceSystem, " +
                "SourceTranslatedAddress, SourceUserID, SourceUserName, SourceUserPrivileges, TenantId, ThreatConfidence, ThreatDescription, " +
                "Type, _ResourceId, _SubscriptionId, _IsBillable, _ItemId",
                "DeviceCustomDate1:datetime, DeviceCustomDate2:datetime, DeviceCustomFloatingPoint1:real, DeviceCustomFloatingPoint2:real, " +
                "DeviceCustomFloatingPoint3:real, DeviceCustomFloatingPoint4:real, DeviceCustomNumber1:int, DeviceCustomNumber2:int, " +
                "DeviceCustomNumber3:int, DestinationPort:int, DestinationProcessId:int, DestinationTranslatedPort:int, EndTime:datetime, " +
                "EventCount:int, EventType:int, ExternalID:int, FieldDeviceCustomNumber1:long, FieldDeviceCustomNumber2:long, " +
                "FieldDeviceCustomNumber3:long, FileCreateTime:datetime, FileModificationTime:datetime, FileSize:int, FlexDate1:datetime, " +
                "FlexNumber1:int, FlexNumber2:int, MaliciousIPLatitude:real, MaliciousIPLongitude:real, OldFileCreateTime:datetime, " +
                "OldFileModificationTime:datetime, OldFileSize:int, ProcessID:int, ReceivedBytes:long, SentBytes:long, SourcePort:int, " +
                "SourceProcessId:int, SourceTranslatedPort:int, StartTime:datetime, ThreatSeverity:int, TimeGenerated:datetime, " +
                "_BilledSize:real, _TimeReceived:datetime"),
            ["Syslog"] = Build(
                "CollectorHostName, Computer, Facility, HostIP, HostName, MG, ProcessName, SeverityLevel, SourceSystem, SyslogMessage, " +
                "TenantId, Type, _ResourceId, _SubscriptionId, _IsBillable, _ItemId",
                "EventTime:datetime, ProcessID:int, TimeGenerated:datetime, _BilledSize:real, _TimeReceived:datetime"),
        };
}
