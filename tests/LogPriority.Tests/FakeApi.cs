using System.Net;
using System.Text;
using System.Text.Json;
using LogPriority.Core.Clients;

namespace LogPriority.Tests;

/// <summary>
/// An ApiConnection whose three HttpClients answer from canned responses instead of the network.
/// Routes match on "contains" against the full request URL, optionally also against the request
/// body (POST queries); the first matching route that has answers left wins.
/// </summary>
public sealed class FakeApi : IDisposable
{
    public static readonly string Fixtures = Path.Combine(TestPaths.RepoRoot, "tests", "Fixtures");

    private readonly FakeHandler _handler = new();

    public FakeApi(RawResponseLog? raw = null)
    {
        Connection = new ApiConnection(new HttpClient(_handler, false), new HttpClient(_handler, false), new HttpClient(_handler, false), raw);
    }

    public ApiConnection Connection { get; }

    /// <summary>Every request URL, in order.</summary>
    public List<string> Requests => _handler.Requests.Select(r => r.Url).ToList();

    /// <summary>Every request as (URL, body); body null for GET.</summary>
    public IReadOnlyList<(string Url, string? Body)> Calls => _handler.Requests;

    /// <summary>The KQL of every POSTed query, in order (Log Analytics "query", advanced hunting "Query").</summary>
    public List<string> Queries => _handler.Requests.Where(r => r.Body is not null).Select(r => QueryOf(r.Body!)).Where(q => q is not null).Select(q => q!).ToList();

    public FakeApi Route(string urlContains, string fixtureFile) =>
        RouteBody(urlContains, HttpStatusCode.OK, File.ReadAllText(Path.Combine(Fixtures, fixtureFile)));

    public FakeApi RouteBody(string urlContains, HttpStatusCode status, string body, string? requestId = null) =>
        Add(new FakeRoute(urlContains, null, status, body, requestId));

    /// <summary>A POST whose body contains <paramref name="bodyContains"/> (a table name in the KQL, say).</summary>
    public FakeApi RouteQuery(string urlContains, string bodyContains, HttpStatusCode status, string body, int? times = null, TimeSpan? retryAfter = null) =>
        Add(new FakeRoute(urlContains, bodyContains, status, body, null) { Times = times, RetryAfter = retryAfter });

    public FakeApi RouteQueryFixture(string urlContains, string bodyContains, string fixtureFile) =>
        RouteQuery(urlContains, bodyContains, HttpStatusCode.OK, File.ReadAllText(Path.Combine(Fixtures, fixtureFile)));

    /// <summary>The request throws instead of answering (what a session that ended does inside the token handler).</summary>
    public FakeApi Throw(string urlContains, Exception exception) =>
        Add(new FakeRoute(urlContains, null, HttpStatusCode.OK, "", null) { Exception = exception });

    private FakeApi Add(FakeRoute route)
    {
        _handler.Routes.Add(route);
        return this;
    }

    public void Dispose()
    {
        Connection.Dispose();
        _handler.Dispose();
    }

    private static string? QueryOf(string body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            foreach (var name in new[] { "query", "Query" })
                if (json.RootElement.TryGetProperty(name, out var query) && query.ValueKind == JsonValueKind.String)
                    return query.GetString();
        }
        catch (JsonException)
        {
        }
        return null;
    }

    private sealed record FakeRoute(string UrlContains, string? BodyContains, HttpStatusCode Status, string Body, string? RequestId)
    {
        /// <summary>How many more times this route answers; null = always.</summary>
        public int? Times { get; set; }
        public TimeSpan? RetryAfter { get; init; }
        public Exception? Exception { get; init; }
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        public List<FakeRoute> Routes { get; } = new();
        public List<(string Url, string? Body)> Requests { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (Requests)
                Requests.Add((url, body));
            // The body is JSON: compare against the decoded query text, so quotes in KQL match as written.
            // Line endings are compared as \n: the KQL comes from raw string literals, which carry the
            // source file's line endings (CRLF in a Windows checkout with core.autocrlf).
            var query = body is null ? null : (QueryOf(body) ?? body).ReplaceLineEndings("\n");
            foreach (var route in Routes)
            {
                if (!url.Contains(route.UrlContains, StringComparison.Ordinal))
                    continue;
                if (route.BodyContains is not null && (query is null || !query.Contains(route.BodyContains.ReplaceLineEndings("\n"), StringComparison.Ordinal)))
                    continue;
                if (route.Times is 0)
                    continue;
                if (route.Times is { } left)
                    route.Times = left - 1;
                if (route.Exception is not null)
                    throw route.Exception;
                var response = new HttpResponseMessage(route.Status)
                {
                    Content = new StringContent(route.Body, Encoding.UTF8, "application/json"),
                };
                if (route.RequestId is not null)
                    response.Headers.Add("request-id", route.RequestId);
                if (route.RetryAfter is { } retryAfter)
                    response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(retryAfter);
                return response;
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound)
            {
                Content = new StringContent($$$"""{"error":{"code":"NoRoute","message":"no fake route for {{{url}}}"}}"""),
            };
        }
    }
}
