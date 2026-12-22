using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Api.Endpoints;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Application.Pipeline;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Investigators;
using ScopeGuard.Infrastructure.Parsing;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class CaptureAndScanTests
{
    private static readonly ScopeValidator Validator = new();

    // ---------- captura ----------

    [Fact]
    public void CaptureSanitizer_KeepsJwtClaimsButDropsSignatureCookiesAndPasswords()
    {
        const string jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlX3NlY3JldA";
        var ep = new DiscoveredEndpoint
        {
            RequestHeadersJson = JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["Authorization"] = $"Bearer {jwt}",
                ["Cookie"] = "sid=SEGREDO",
                ["Accept"] = "application/json"
            }),
            ResponseHeadersJson = JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["Set-Cookie"] = "sid=SEGREDO2; Path=/; HttpOnly\ntheme=dark"
            }),
            RequestBody = """{"login":"ana","password":"hunter2","card":{"cvv":"123"}}"""
        };

        CaptureSanitizer.Apply(ep);
        string all = ep.RequestHeadersJson + ep.ResponseHeadersJson + ep.RequestBody;

        Assert.DoesNotContain("c2lnbmF0dXJlX3NlY3JldA", all);
        Assert.DoesNotContain("SEGREDO", all);
        Assert.DoesNotContain("hunter2", all);
        Assert.DoesNotContain("\"123\"", all);
        Assert.Contains("eyJzdWIiOiIxMjM0NSJ9.", all);
        Assert.Contains("HttpOnly", all);
        Assert.Contains("application/json", all);
    }

    [Fact]
    public void CaptureSanitizer_RedactsFormEncodedPasswords()
    {
        string? body = CaptureSanitizer.SanitizeRequestBody("user=ana&password=hunter2&remember=1");
        Assert.Equal("user=ana&password=[REDACTED]&remember=1", body);
    }

    [Fact]
    public void HarParser_KeepsEverySetCookieAndSkipsPseudoHeaders()
    {
        string har = """
        {"log":{"entries":[{"request":{"method":"GET","url":"https://app.alvo.test/","headers":[{"name":":authority","value":"app.alvo.test"}]},
          "response":{"status":200,"headers":[
            {"name":"set-cookie","value":"sid=1; HttpOnly; Secure; SameSite=Lax"},
            {"name":"set-cookie","value":"tracking=2"}]}}]}}
        """;

        DiscoveredEndpoint ep = new HarParser().Parse(Guid.NewGuid(), har, SessionKind.AccountA).Single();
        Dictionary<string, string> res = HeaderMap.Parse(ep.ResponseHeadersJson);

        Assert.Equal(2, HeaderMap.SetCookies(res).Count());
        Assert.DoesNotContain(":authority", ep.RequestHeadersJson);
    }

    [Fact]
    public void EndpointUrl_DropsCacheBustersOnly()
    {
        Assert.Equal("https://a.test/x?page=2", EndpointUrl.Normalize("https://a.test/x?_=1712&page=2&cb=9"));
        Assert.Equal("https://a.test/x?page=2", EndpointUrl.Normalize("https://a.test/x?page=2"));
    }

    [Fact]
    public async Task Store_UpdatesRecapturedRouteAndKeepsSessionsPerOrigin()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();
        await using var db = new ScopeGuardDbContext(new DbContextOptionsBuilder<ScopeGuardDbContext>().UseSqlite(connection).Options);
        await db.Database.EnsureCreatedAsync();
        var store = new ScopeGuardStore(db);
        Project project = await store.CreateProjectAsync(new CreateProjectRequest("P", "https://app.alvo.test"), default);

        DiscoveredEndpoint Capture(string url, string body) => new()
        {
            ProjectId = project.Id, Method = "GET", Url = url, SourceSession = SessionKind.AccountA, StatusCode = 200, ResponseBody = body
        };

        await store.AddEndpointsAsync([Capture("https://app.alvo.test/me?_=1", "{\"v\":1}")], default);
        await store.AddEndpointsAsync([Capture("https://app.alvo.test/me?_=2", "{\"v\":2}")], default);

        DiscoveredEndpoint stored = Assert.Single(await store.GetProjectEndpointsAsync(project.Id, default));
        Assert.Equal("https://app.alvo.test/me", stored.Url);
        Assert.Equal("{\"v\":2}", stored.ResponseBody);

        foreach (string origin in new[] { "https://a.alvo.test", "https://b.alvo.test", "https://a.alvo.test" })
        {
            await store.UpsertSessionAsync(new SessionProfile
            {
                ProjectId = project.Id, Kind = SessionKind.AccountB, Origin = origin, HeadersJson = $"{{\"Cookie\":\"{origin}\"}}"
            }, default);
        }
        Assert.Equal(2, await db.Sessions.CountAsync());
    }

    [Fact]
    public void MaskBody_HidesPiiUnderNeutralKeys()
    {
        string masked = UiEndpoints.MaskBody(
            """{"user":{"doc":"123.456.789-09","contato":"+55 11 91234-5678","pagamento":"4111 1111 1111 1111","pedido":"20240101"}}""");

        Assert.DoesNotContain("123.456.789-09", masked);
        Assert.DoesNotContain("91234-5678", masked);
        Assert.DoesNotContain("4111 1111 1111 1111", masked);
        Assert.Contains("1111", masked);      // só os quatro últimos do cartão
        Assert.Contains("20240101", masked);  // número comum não é cartão (Luhn)
    }

    // ---------- cliente HTTP ----------

    [Fact]
    public async Task Client_StripsMethodOverrideHeaders()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);

        using var _ = await client.SendReadOnlyAsync(HttpMethod.Get, "https://app.alvo.test/x", [Allow("app.alvo.test")], 30,
            new Dictionary<string, string> { ["X-HTTP-Method-Override"] = "DELETE", ["Accept"] = "*/*" });

        HttpRequestMessage sent = Assert.Single(handler.Requests);
        Assert.False(sent.Headers.Contains("X-HTTP-Method-Override"));
        Assert.True(sent.Headers.Contains("Accept"));
    }

    [Fact]
    public async Task Client_DiscardsOversizedResponses()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[RateLimitedHttpClient.MaxResponseBytes + 1])
        });
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);

        HttpResponseMessage? response = await client.SendReadOnlyAsync(HttpMethod.Get, "https://app.alvo.test/big", [Allow("app.alvo.test")], 30);

        Assert.Null(response);
    }

    // ---------- investigadores ----------

    [Fact]
    public async Task AuthDiff_UsesSessionBOnlyOnItsOwnOrigin()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("*.alvo.test")] };
        SessionProfile fromB = Session("https://b.alvo.test");
        SessionProfile fromCdn = Session("https://cdn.alvo.test");

        DiscoveredEndpoint ep = AccountA("https://cdn.alvo.test/files/1");
        await new AuthDiffInvestigator(new JsonAuthDiffService(), client)
            .InvestigateAsync(Context(project, ep, [fromB]), default);
        Assert.DoesNotContain(handler.Requests, r => r.Headers.Contains("Cookie"));

        await new AuthDiffInvestigator(new JsonAuthDiffService(), client)
            .InvestigateAsync(Context(project, ep, [fromB, fromCdn]), default);
        Assert.Contains(handler.Requests, r => r.Headers.TryGetValues("Cookie", out var v) && v.Single() == "sid=https://cdn.alvo.test");
    }

    [Fact]
    public async Task Investigators_NeverReplayOneTimeLinks()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("app.alvo.test")] };
        DiscoveredEndpoint ep = AccountA("https://app.alvo.test/magic?token=abc");
        EndpointContext ctx = Context(project, ep, [Session("https://app.alvo.test")]);

        await new AuthDiffInvestigator(new JsonAuthDiffService(), client).InvestigateAsync(ctx, default);
        await new TransportAndHeadersInvestigator(client).InvestigateAsync(ctx, default);

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Transport_DoesNotTurnPostIntoGet()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("app.alvo.test")] };
        var ep = new DiscoveredEndpoint { Method = "POST", Url = "https://app.alvo.test/api/transfer" };

        await new TransportAndHeadersInvestigator(client).InvestigateAsync(Context(project, ep, []), default);

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Transport_ReadsLowercaseHttp2HeadersAndReportsOncePerOrigin()
    {
        var stub = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var investigator = new TransportAndHeadersInvestigator(new RateLimitedHttpClient(new Factory(stub), Validator));
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("app.alvo.test")] };

        Dictionary<string, string> complete = HeaderMap.Parse("""
            {"strict-transport-security":"max-age=1","x-content-type-options":"nosniff","content-type":"application/json"}
            """);
        var ok = new DiscoveredEndpoint { Method = "GET", Url = "https://app.alvo.test/a" };
        Assert.Empty(await investigator.InvestigateAsync(Context(project, ok, [], complete), default));

        Dictionary<string, string> missing = HeaderMap.Parse("""{"content-type":"application/json"}""");
        var first = new DiscoveredEndpoint { Method = "GET", Url = "https://app.alvo.test/b" };
        var second = new DiscoveredEndpoint { Method = "GET", Url = "https://app.alvo.test/c" };
        IReadOnlyList<Finding> f1 = await investigator.InvestigateAsync(Context(project, first, [], missing), default);
        IReadOnlyList<Finding> f2 = await investigator.InvestigateAsync(Context(project, second, [], missing), default);

        Assert.Single(f1);
        Assert.Empty(f2);
        Assert.DoesNotContain("Content-Security-Policy", f1[0].Title); // JSON não precisa de CSP
    }

    [Fact]
    public async Task JwtAndSession_ChecksEachCookieByAttributes()
    {
        Dictionary<string, string> res = HeaderMap.Parse(JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["Set-Cookie"] = "sid=[REDACTED]; HttpOnly; Secure; SameSite=Lax\nsecure_pref=1"
        }));
        var ep = new DiscoveredEndpoint { Url = "https://app.alvo.test/" };

        IReadOnlyList<Finding> findings = await new JwtAndSessionInvestigator()
            .InvestigateAsync(Context(new Project(), ep, [], res), default);

        Finding finding = Assert.Single(findings);
        Assert.Contains("secure_pref", finding.Title);
        Assert.Contains("Secure", finding.Title); // "secure" no nome não conta como atributo
    }

    [Fact]
    public async Task ExposedSurface_IgnoresSpaCatchAll()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<!doctype html><html><div id=app></div></html>", Encoding.UTF8, "text/html")
        });
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("app.alvo.test")] };
        var ep = new DiscoveredEndpoint { Url = "https://app.alvo.test/" };

        Assert.Empty(await new ExposedSurfaceInvestigator(client).InvestigateAsync(Context(project, ep, []), default));
    }

    [Fact]
    public async Task ExposedSurface_SkipsProbesBlockedByProjectRules()
    {
        var handler = new RecordingHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var client = new RateLimitedHttpClient(new Factory(handler), Validator);
        var project = new Project { MaxRequestsPerSecondPerHost = 30, ScopeRules = [Allow("app.alvo.test"), Deny("/graphql")] };
        var ep = new DiscoveredEndpoint { Url = "https://app.alvo.test/" };

        await new ExposedSurfaceInvestigator(client).InvestigateAsync(Context(project, ep, []), default);

        Assert.Equal(16, handler.Requests.Count);
        Assert.DoesNotContain(handler.Requests, r => r.RequestUri!.AbsolutePath.StartsWith("/graphql"));
    }

    [Fact]
    public void NpmPackage_MapsModernAngular()
    {
        Assert.Equal("angular", ClientAndWordPressInvestigator.NpmPackage("angular", "1.8.2"));
        Assert.Equal("@angular/core", ClientAndWordPressInvestigator.NpmPackage("angular", "17.0.0"));
    }

    // ---------- pipeline ----------

    [Fact]
    public async Task Pipeline_FailingInvestigatorDoesNotAbortScan()
    {
        var project = new Project { Name = "P", ScopeRules = [Allow("app.alvo.test")] };
        project.Endpoints.Add(new DiscoveredEndpoint { ProjectId = project.Id, Url = "https://app.alvo.test/a" });
        project.Endpoints.Add(new DiscoveredEndpoint { ProjectId = project.Id, Url = "https://app.alvo.test/b" });
        var store = new SnapshotStore(project);
        var pipeline = new InvestigationPipeline([new Throwing(), new InputSurfaceInvestigator()], Validator, store);
        var events = new List<ScanProgressEvent>();

        await pipeline.RunAsync(project.Id, e => { events.Add(e); return Task.CompletedTask; }, default);

        ScanProgressEvent done = events.Last();
        Assert.Equal("Completed", done.Phase);
        Assert.Equal(2, done.Errors);
        Assert.Equal("CompletedWithErrors", store.Snapshot!.Status);
    }

    // ---------- apoio ----------

    private static ScopeRule Allow(string p) => new() { Pattern = p, IsAllowlist = true };
    private static ScopeRule Deny(string p) => new() { Pattern = p, IsAllowlist = false };

    private static SessionProfile Session(string origin) => new()
    {
        Kind = SessionKind.AccountB, Origin = origin, HeadersJson = JsonSerializer.Serialize(new Dictionary<string, string> { ["Cookie"] = $"sid={origin}" })
    };

    private static DiscoveredEndpoint AccountA(string url) => new()
    {
        Method = "GET", Url = url, SourceSession = SessionKind.AccountA, ResponseBody = "{\"id\":1}"
    };

    private static EndpointContext Context(Project project, DiscoveredEndpoint ep, IReadOnlyList<SessionProfile> sessions,
        IReadOnlyDictionary<string, string>? responseHeaders = null) =>
        new(project, ep, sessions, [ep], HeaderMap.Create(), responseHeaders ?? HeaderMap.Create());

    private sealed class Throwing : IVulnerabilityInvestigator
    {
        public string Id => "boom";
        public string Category => "boom";
        public bool CanInvestigate(EndpointContext context) => true;
        public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct) =>
            throw new InvalidOperationException("falha simulada");
    }

    private sealed class RecordingHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class SnapshotStore(Project project) : IScopeGuardStore
    {
        public ScanSnapshot? Snapshot { get; private set; }
        public Task<Project?> GetProjectAsync(Guid id, CancellationToken ct) => Task.FromResult<Project?>(project);
        public Task ReplaceFindingsAndAddSnapshotAsync(Guid id, IReadOnlyList<Finding> f, ScanSnapshot s, CancellationToken ct)
        {
            Snapshot = s;
            return Task.CompletedTask;
        }
        public Task<IReadOnlyList<Project>> GetProjectsAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<Project> CreateProjectAsync(CreateProjectRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<Project?> UpdateProjectAsync(Guid id, UpdateProjectRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> DeleteProjectAsync(Guid id, CancellationToken ct) => throw new NotSupportedException();
        public Task<ScopeRule> AddScopeRuleAsync(AddScopeRuleRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> DeleteScopeRuleAsync(Guid a, Guid b, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> UpdateProjectRateAsync(Guid a, int b, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<ScopeRule>> GetScopeRulesAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<DiscoveredEndpoint>> GetProjectEndpointsAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task<DiscoveredEndpoint?> GetEndpointAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<SessionProfile>> GetSessionsAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task UpsertSessionAsync(SessionProfile s, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> DeleteSessionAsync(Guid a, Guid b, CancellationToken ct) => throw new NotSupportedException();
        public Task<int> AddEndpointsAsync(IEnumerable<DiscoveredEndpoint> e, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<Finding>> GetFindingsAsync(Guid? a, CancellationToken ct) => throw new NotSupportedException();
        public Task<Finding?> GetFindingAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task<Finding?> UpdateFindingTriageAsync(Guid a, UpdateFindingTriageRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<ScanSnapshot>> GetSnapshotsAsync(Guid a, CancellationToken ct) => throw new NotSupportedException();
        public Task MergeFindingsForInvestigatorAsync(Guid a, string inv, IReadOnlyList<Finding> f, CancellationToken ct) => Task.CompletedTask;
    }
}
