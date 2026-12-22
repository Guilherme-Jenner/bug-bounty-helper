using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Investigators;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Recon;
using ScopeGuard.Infrastructure.Security;
using Xunit;

namespace ScopeGuard.UnitTests;

public sealed class NewFeaturesTests
{
    [Fact]
    public void JsonDiff_IgnoresTrivialSensitiveValues()
    {
        var diff = new JsonAuthDiffService();
        JsonDiffResult result = diff.Compare(
            """{"role":"user","balance":"0","id":"1"}""",
            """{"role":"user","balance":"0","id":"1"}""");

        Assert.Empty(result.MatchingSensitiveValues);
    }

    [Fact]
    public async Task AuthDiff_DoesNotFalsePositiveOnDistinctResourceIds_ButFlagsLeakedValues()
    {
        var stub = new NoOpHttpClient();
        var inv = new AuthDiffInvestigator(new JsonAuthDiffService(), stub);
        var project = new Project();

        var userA = new DiscoveredEndpoint
        {
            Id = Guid.NewGuid(),
            Method = "GET",
            Url = "https://alvo.test/api/users/101",
            SourceSession = SessionKind.AccountA,
            StatusCode = 200,
            ResponseBody = """{"id":"101","email":"alice@alvo.test","role":"user"}"""
        };
        var userBOwnProfile = new DiscoveredEndpoint
        {
            Id = Guid.NewGuid(),
            Method = "GET",
            Url = "https://alvo.test/api/users/202",
            SourceSession = SessionKind.AccountB,
            StatusCode = 200,
            ResponseBody = """{"id":"202","email":"bob@alvo.test","role":"user"}"""
        };

        var ctxSafe = new EndpointContext(
            project, userA, [], [userA, userBOwnProfile], HeaderMap.Create(), HeaderMap.Create());
        Assert.Empty(await inv.InvestigateAsync(ctxSafe, CancellationToken.None));

        var userBReadingA = new DiscoveredEndpoint
        {
            Id = Guid.NewGuid(),
            Method = "GET",
            Url = "https://alvo.test/api/users/101",
            SourceSession = SessionKind.AccountB,
            StatusCode = 200,
            ResponseBody = """{"id":"101","email":"alice@alvo.test","role":"user"}"""
        };

        var ctxIdor = new EndpointContext(
            project, userA, [], [userA, userBReadingA], HeaderMap.Create(), HeaderMap.Create());
        Assert.Contains(await inv.InvestigateAsync(ctxIdor, CancellationToken.None), f => f.Title.Contains("BOLA/IDOR"));
    }

    [Fact]
    public async Task CaptureSanitizer_PreservesJwtClaimsInCookieForInvestigator()
    {
        // Header: {"alg":"none"}, Payload: {"sub":"u1"} (sem exp)
        const string jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.secret_sig_value";
        var ep = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/api/me",
            RequestHeadersJson = JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["Cookie"] = $"sid=TOP_SECRET_SID; auth_token={jwt}"
            })
        };

        CaptureSanitizer.Apply(ep);
        Assert.DoesNotContain("TOP_SECRET_SID", ep.RequestHeadersJson);
        Assert.DoesNotContain("secret_sig_value", ep.RequestHeadersJson);

        var ctx = new EndpointContext(
            new Project(), ep, [], [ep], HeaderMap.Parse(ep.RequestHeadersJson), HeaderMap.Create());
        IReadOnlyList<Finding> findings = await new JwtAndSessionInvestigator().InvestigateAsync(ctx, CancellationToken.None);

        Assert.Contains(findings, f => f.Title.Contains("alg: none"));
        Assert.Contains(findings, f => f.Title.Contains("Missing Expiration"));
    }

    [Fact]
    public async Task Store_SanitizesTriageNotes_PreservesFindingIdAcrossScans_AndMergesSessionHeaders()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();
        await using var db = new ScopeGuardDbContext(new DbContextOptionsBuilder<ScopeGuardDbContext>().UseSqlite(connection).Options);
        await db.Database.EnsureCreatedAsync();
        var store = new ScopeGuardStore(db);

        Project project = await store.CreateProjectAsync(new CreateProjectRequest("P", "https://alvo.test"), default);

        var original = new Finding
        {
            ProjectId = project.Id,
            InvestigatorId = "A05-CacheControl",
            Category = InvestigatorCategory.A05SecurityMisconfiguration,
            Title = "Authenticated Response Marked Cacheable (Web Cache Risk)",
            TargetUrl = "https://alvo.test/api/me",
            Severity = Severity.Medium,
            Confidence = ConfidenceLevel.Medium
        };

        await store.ReplaceFindingsAndAddSnapshotAsync(project.Id, [original], new ScanSnapshot { ProjectId = project.Id }, default);
        Guid originalId = original.Id;

        Finding? triaged = await store.UpdateFindingTriageAsync(
            originalId,
            new UpdateFindingTriageRequest(TriageStatus.Confirmed, "Testado com Authorization: Bearer super-secret-jwt e Cookie: sid=abc"),
            default);

        Assert.NotNull(triaged);
        Assert.DoesNotContain("super-secret-jwt", triaged!.Notes);
        Assert.DoesNotContain("sid=abc", triaged.Notes);
        Assert.Contains("[REDACTED]", triaged.Notes);

        var rescanned = new Finding
        {
            ProjectId = project.Id,
            InvestigatorId = "A05-CacheControl",
            Category = InvestigatorCategory.A05SecurityMisconfiguration,
            Title = "Authenticated Response Marked Cacheable (Web Cache Risk)",
            TargetUrl = "https://alvo.test/api/me",
            Severity = Severity.High,
            Confidence = ConfidenceLevel.High
        };

        await store.MergeFindingsForInvestigatorAsync(project.Id, "A05-CacheControl", [rescanned], default);
        Finding reloaded = Assert.Single(await store.GetFindingsAsync(project.Id, default));

        Assert.Equal(originalId, reloaded.Id);
        Assert.Equal(TriageStatus.Confirmed, reloaded.TriageStatus);
        Assert.Equal(Severity.High, reloaded.Severity);
        Assert.Equal(triaged.Notes, reloaded.Notes);

        // UpsertSession mescla headers na mesma origem
        await store.UpsertSessionAsync(new SessionProfile
        {
            ProjectId = project.Id,
            Kind = SessionKind.AccountB,
            Origin = "https://alvo.test",
            HeadersJson = """{"Cookie":"sid=1"}"""
        }, default);
        await store.UpsertSessionAsync(new SessionProfile
        {
            ProjectId = project.Id,
            Kind = SessionKind.AccountB,
            Origin = "https://alvo.test",
            HeadersJson = """{"Authorization":"Bearer tok"}"""
        }, default);

        SessionProfile session = Assert.Single(await store.GetSessionsAsync(project.Id, default));
        Dictionary<string, string> headers = HeaderMap.Parse(session.HeadersJson);
        Assert.Equal("sid=1", headers["Cookie"]);
        Assert.Equal("Bearer tok", headers["Authorization"]);
    }

    [Fact]
    public async Task CacheControlInvestigator_FlagsAuthenticatedPublicResponse()
    {
        var inv = new CacheControlInvestigator();
        var ep = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/api/profile",
            SourceSession = SessionKind.AccountA,
            StatusCode = 200
        };
        var ctx = new EndpointContext(
            new Project(), ep, [], [ep],
            new Dictionary<string, string>(),
            new Dictionary<string, string> { ["Cache-Control"] = "public, max-age=300", ["X-Cache"] = "HIT" });

        IReadOnlyList<Finding> findings = await inv.InvestigateAsync(ctx, CancellationToken.None);
        Assert.Single(findings);
        Assert.Equal(Severity.High, findings[0].Severity);

        // Asset estático de CDN sem Set-Cookie deve ser ignorado
        var staticJs = new DiscoveredEndpoint
        {
            Url = "https://cdn.alvo.test/assets/app.js",
            SourceSession = SessionKind.AccountA,
            StatusCode = 200
        };
        var staticCtx = new EndpointContext(
            new Project(), staticJs, [], [staticJs],
            new Dictionary<string, string>(),
            new Dictionary<string, string>
            {
                ["Content-Type"] = "application/javascript",
                ["Cache-Control"] = "public, max-age=31556952",
                ["CF-Cache-Status"] = "HIT"
            });
        Assert.False(inv.CanInvestigate(staticCtx));
    }

    [Fact]
    public async Task CspAndFramingInvestigator_AvoidsNonceFalsePositive_AndFlagsWildcardFrameAncestorsWithOriginUrl()
    {
        var inv = new CspAndFramingInvestigator();
        var ep = new DiscoveredEndpoint { Url = "https://alvo.test/pagina/interna", StatusCode = 200 };
        var ctx = new EndpointContext(
            new Project(), ep, [], [ep],
            new Dictionary<string, string>(),
            new Dictionary<string, string>
            {
                ["Content-Type"] = "text/html",
                ["Content-Security-Policy"] = "default-src 'none'; script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'; frame-ancestors *",
                ["Referrer-Policy"] = "no-referrer"
            });

        IReadOnlyList<Finding> findings = await inv.InvestigateAsync(ctx, CancellationToken.None);
        Assert.DoesNotContain(findings, f => f.Title.Contains("Weak Content-Security-Policy"));
        Finding clickjack = Assert.Single(findings);
        Assert.Contains("Clickjacking", clickjack.Title);
        Assert.Equal("https://alvo.test", clickjack.TargetUrl);
    }

    [Fact]
    public async Task FingerprintingInvestigator_DeduplicatesStackTracesPerOrigin()
    {
        var inv = new FingerprintingAndErrorInvestigator();
        var ep1 = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/api/fail1",
            StatusCode = 500,
            ResponseBody = "System.NullReferenceException: Object reference not set"
        };
        var ep2 = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/api/fail2",
            StatusCode = 500,
            ResponseBody = "System.NullReferenceException: Another route"
        };

        IReadOnlyList<Finding> f1 = await inv.InvestigateAsync(
            new EndpointContext(new Project(), ep1, [], [ep1, ep2], HeaderMap.Create(), new Dictionary<string, string> { ["Server"] = "nginx/1.24.0" }),
            CancellationToken.None);
        IReadOnlyList<Finding> f2 = await inv.InvestigateAsync(
            new EndpointContext(new Project(), ep2, [], [ep1, ep2], HeaderMap.Create(), new Dictionary<string, string> { ["Server"] = "nginx/1.24.0" }),
            CancellationToken.None);

        Assert.Equal(2, f1.Count);
        Assert.All(f1, f => Assert.Equal("https://alvo.test", f.TargetUrl));
        Assert.Empty(f2);
    }

    [Fact]
    public void Recon_ParseOpenApiPaths_AppliesServersAndBasePath()
    {
        IReadOnlyList<string> v3Paths = ReconDiscoveryService.ParseOpenApiPaths(
            "https://alvo.test",
            """{"openapi":"3.0.0","servers":[{"url":"/api/v2"}],"paths":{"/health":{"get":{}},"/users/{id}":{"get":{}}}}""");
        Assert.Equal(["https://alvo.test/api/v2/health"], v3Paths);

        IReadOnlyList<string> v2Paths = ReconDiscoveryService.ParseOpenApiPaths(
            "https://alvo.test",
            """{"swagger":"2.0","basePath":"/v1","paths":{"/status":{"get":{}}}}""");
        Assert.Equal(["https://alvo.test/v1/status"], v2Paths);
    }

    [Fact]
    public void ExportToMarkdown_SingleQuotesUrlAndAdaptsCurlByFindingType()
    {
        var corsFinding = new Finding
        {
            InvestigatorId = "A02-TransportAndHeaders",
            Category = InvestigatorCategory.A02CryptographicAndTransport,
            Title = "CORS Arbitrary Origin Reflection with Allow-Credentials: true",
            TargetUrl = "https://alvo.test/api/data?q=$(whoami)&a='1'",
            Severity = Severity.High,
            Confidence = ConfidenceLevel.Confirmed
        };

        string corsMd = EvidenceSanitizer.ExportToMarkdown(corsFinding);
        Assert.Contains("curl -i -s 'https://alvo.test/api/data?q=$(whoami)&a='\\''1'\\''' -H 'Origin: https://scopeguard-cors-probe.invalid'", corsMd);
        Assert.DoesNotContain("Authorization: Bearer", corsMd);

        var publicFinding = new Finding
        {
            InvestigatorId = "A05-ExposedSurface",
            Title = "Exposed Surface Endpoint: OpenAPI (/openapi.json)",
            TargetUrl = "https://alvo.test/openapi.json"
        };
        string pubMd = EvidenceSanitizer.ExportToMarkdown(publicFinding);
        Assert.DoesNotContain("Authorization: Bearer", pubMd);
    }

    [Fact]
    public async Task ClientSourceInvestigator_FlagsDomXssSourcesAndSinks_IgnoresGettersAndMalformedPercent()
    {
        var inv = new ClientSourceInvestigator();

        // 1. Listener 'message' real sem .origin + atribuição innerHTML= -> Medium
        var jsEp = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/app.js",
            ResponseBody = "window.addEventListener('message', (e) => { el.innerHTML = e.data; parent.postMessage(secretObj, '*'); });"
        };
        var jsCtx = new EndpointContext(new Project(), jsEp, [], [jsEp], HeaderMap.Create(), HeaderMap.Create());
        Assert.True(inv.CanInvestigate(jsCtx));

        IReadOnlyList<Finding> jsFindings = await inv.InvestigateAsync(jsCtx, CancellationToken.None);
        Finding domXss = Assert.Single(jsFindings, f => f.Title.Contains("DOM XSS Surface"));
        Assert.Equal(Severity.Medium, domXss.Severity);
        Assert.Contains("innerHTML=", domXss.SanitizedEvidence);
        Assert.Contains("postMessage(*)", domXss.SanitizedEvidence);
        Assert.DoesNotContain("secretObj", domXss.SanitizedEvidence);

        // 2. Leitura de el.innerHTML (getter) não é sink, e 'click' + '{"message":"ok"}' não promove para Medium
        var benignGetterJs = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/reader.js",
            ResponseBody = "const copy = el.innerHTML; btn.addEventListener('click', () => ({ message: location.search }));"
        };
        Assert.Empty(await inv.InvestigateAsync(
            new EndpointContext(new Project(), benignGetterJs, [], [benignGetterJs], HeaderMap.Create(), HeaderMap.Create()),
            CancellationToken.None));

        // 3. HTML sem <script>, com '%' solto na query e utm_source benigno: CanInvestigate = true, não lança UriFormatException e ignora utm_source
        var htmlEp = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/search?bad=100%&utm_source=google&q=scopeguard-marker",
            ResponseBody = "<html><body><p>location.href innerHTML= google Resultados para scopeguard-marker</p></body></html>"
        };
        var htmlCtx = new EndpointContext(
            new Project(), htmlEp, [], [htmlEp],
            HeaderMap.Create(),
            new Dictionary<string, string> { ["Content-Type"] = "text/html" });

        Assert.True(inv.CanInvestigate(htmlCtx));
        IReadOnlyList<Finding> htmlFindings = await inv.InvestigateAsync(htmlCtx, CancellationToken.None);

        // Texto fora de <script> não dispara DOM XSS, e reflexão pega 'q' mas ignora 'utm_source'
        Assert.DoesNotContain(htmlFindings, f => f.Title.Contains("DOM XSS"));
        Finding refl = Assert.Single(htmlFindings);
        Assert.Contains("Passive Query Parameter Reflection", refl.Title);
        Assert.Contains("q", refl.SanitizedEvidence);
        Assert.DoesNotContain("utm_source", refl.SanitizedEvidence);
    }

    private sealed class NoOpHttpClient : IRateLimitedHttpClient
    {
        public Task<HttpResponseMessage?> SendReadOnlyAsync(
            HttpMethod method,
            string url,
            IReadOnlyList<ScopeRule> scopeRules,
            int maxRequestsPerSecond,
            IReadOnlyDictionary<string, string>? headers = null,
            CancellationToken ct = default) =>
            Task.FromResult<HttpResponseMessage?>(new HttpResponseMessage(HttpStatusCode.NotFound));
    }
}
