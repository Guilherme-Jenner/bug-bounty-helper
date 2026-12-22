using System.Net;
using System.Text;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Investigators;

namespace ScopeGuard.UnitTests;

public sealed class ReplayCruzadoTests
{
    private const string Url = "https://api.alvo.test/v1/pedidos/7";
    private const string Origin = "https://api.alvo.test";
    private const string Owner = """{"id":"7","email":"dona@alvo.test"}""";
    private const string AnonTitle = "Without Credentials";
    private const string CrossTitle = "Cross-Account";

    [Theory]
    [InlineData(SessionKind.AccountA, SessionKind.AccountB, "(Account A vs Account B)")]
    [InlineData(SessionKind.AccountB, SessionKind.AccountA, "(Account B vs Account A)")]
    public async Task ReplaysWithTheOtherAccount_InBothDirections(SessionKind owner, SessionKind other, string direction)
    {
        var client = new Stub(cookie => cookie is null ? null : Owner);

        var findings = await Run(client, Endpoint(owner), [Session(owner), Session(other)]);

        Finding f = Assert.Single(findings, f => f.Title.Contains(CrossTitle));
        Assert.EndsWith(direction, f.Title);
        Assert.Equal(Severity.High, f.Severity);
        Assert.Contains($"sid={other}", client.Cookies);
        Assert.DoesNotContain($"sid={owner}", client.Cookies);
        Assert.DoesNotContain("dona@alvo.test", f.SanitizedEvidence);
        // é por essa linha que a tela de achados abre a captura da conta dona
        Assert.Matches($"(?m)^Session: {owner}$", f.SanitizedEvidence);
        Assert.DoesNotContain(findings, f => f.Title.Contains(AnonTitle));
    }

    [Fact]
    public async Task AnonymousReplayReturningSameData_IsCritical_EvenWithoutOtherSession()
    {
        var client = new Stub(_ => Owner);

        var findings = await Run(client, Endpoint(SessionKind.AccountA), []);

        Finding f = Assert.Single(findings, f => f.Title.Contains(AnonTitle));
        Assert.Equal(Severity.Critical, f.Severity);
        Assert.Equal(ConfidenceLevel.High, f.Confidence);
        Assert.Equal([null], client.Cookies);
        Assert.DoesNotContain("dona@alvo.test", f.SanitizedEvidence);
        string markdown = EvidenceSanitizer.ExportToMarkdown(f);
        Assert.DoesNotContain("Authorization", markdown);
        Assert.DoesNotContain("Account B", markdown);
        Assert.Contains("without any credential", markdown);
    }

    [Fact]
    public async Task ExportOfCrossAccountFinding_DoesNotAssumeWhoOwnsTheResource()
    {
        var client = new Stub(cookie => cookie is null ? null : Owner);

        var findings = await Run(client, Endpoint(SessionKind.AccountB), [Session(SessionKind.AccountA)]);

        string markdown = EvidenceSanitizer.ExportToMarkdown(Assert.Single(findings, f => f.Title.Contains(CrossTitle)));
        Assert.DoesNotContain("Authenticate as Account A", markdown);
        Assert.Contains("owns the resource", markdown);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnonymousResponse_IsComparedWithEveryCapture_WithOneRequest(bool parallel)
    {
        var client = new Stub(_ => """{"email":"b@alvo.test"}""");
        var investigator = new AuthDiffInvestigator(new JsonAuthDiffService(), client);
        DiscoveredEndpoint a = Endpoint(SessionKind.AccountA);
        DiscoveredEndpoint b = Endpoint(SessionKind.AccountB);
        b.ResponseBody = """{"email":"b@alvo.test"}""";
        Task<IReadOnlyList<Finding>> Investigate(DiscoveredEndpoint ep) =>
            investigator.InvestigateAsync(Context(ep, [], [a, b]), default);

        IReadOnlyList<Finding>[] results = parallel
            ? await Task.WhenAll(Investigate(a), Investigate(b))
            : [await Investigate(a), await Investigate(b)];

        Finding f = Assert.Single(results.SelectMany(r => r), f => f.Title.Contains(AnonTitle));
        Assert.Contains("Session: AccountB", f.SanitizedEvidence);
        Assert.Single(client.Cookies);
    }

    [Theory]
    // /me: cada conta recebe os próprios dados, com o mesmo formato
    [InlineData(Owner, """{"id":"9","email":"outra@alvo.test"}""")]
    // catálogo público: repetir id e nome não prova nada
    [InlineData("""{"id":"7","name":"Caneca"}""", """{"id":"7","name":"Caneca"}""")]
    public async Task NoFinding_WithoutASensitiveValueInCommon(string captured, string replayed)
    {
        var client = new Stub(_ => replayed);
        DiscoveredEndpoint ep = Endpoint(SessionKind.AccountA);
        ep.ResponseBody = captured;

        var findings = await Run(client, ep, [Session(SessionKind.AccountB)]);

        Assert.DoesNotContain(findings, f => f.Title.Contains(AnonTitle) || f.Title.Contains(CrossTitle));
        Assert.Equal(2, client.Cookies.Count);
    }

    [Fact]
    public async Task SameUrlCapturedByBothAccounts_ReplaysAnonymouslyOnce()
    {
        var client = new Stub(_ => null);
        var investigator = new AuthDiffInvestigator(new JsonAuthDiffService(), client);
        DiscoveredEndpoint a = Endpoint(SessionKind.AccountA);
        DiscoveredEndpoint b = Endpoint(SessionKind.AccountB);

        await investigator.InvestigateAsync(Context(a, [], [a, b]), default);
        await investigator.InvestigateAsync(Context(b, [], [a, b]), default);

        Assert.Single(client.Cookies);
    }

    [Theory]
    [InlineData("GET", Url, SessionKind.Unauthenticated)]
    [InlineData("POST", Url, SessionKind.AccountA)]
    [InlineData("GET", Url + "?token=abc", SessionKind.AccountA)]
    public async Task NeverReplays(string method, string url, SessionKind owner)
    {
        var client = new Stub(_ => Owner);
        DiscoveredEndpoint ep = Endpoint(owner);
        ep.Method = method;
        ep.Url = url;

        await Run(client, ep, [Session(SessionKind.AccountA), Session(SessionKind.AccountB)]);

        Assert.Empty(client.Cookies);
    }

    private static Task<IReadOnlyList<Finding>> Run(Stub client, DiscoveredEndpoint ep, SessionProfile[] sessions) =>
        new AuthDiffInvestigator(new JsonAuthDiffService(), client)
            .InvestigateAsync(Context(ep, sessions, [ep]), default);

    private static EndpointContext Context(DiscoveredEndpoint ep, SessionProfile[] sessions, DiscoveredEndpoint[] all) =>
        new(new Project(), ep, sessions, all, HeaderMap.Create(), HeaderMap.Create());

    private static DiscoveredEndpoint Endpoint(SessionKind owner) => new()
    {
        Method = "GET",
        Url = Url,
        SourceSession = owner,
        StatusCode = 200,
        ResponseBody = Owner
    };

    private static SessionProfile Session(SessionKind kind) => new()
    {
        Kind = kind,
        Origin = Origin,
        HeadersJson = $$"""{"Cookie":"sid={{kind}}"}"""
    };

    /// <summary>Responde aos GETs conforme o cookie recebido e guarda o que foi enviado.</summary>
    private sealed class Stub(Func<string?, string?> body) : IRateLimitedHttpClient
    {
        public List<string?> Cookies { get; } = [];

        public Task<HttpResponseMessage?> SendReadOnlyAsync(
            HttpMethod method,
            string url,
            IReadOnlyList<ScopeRule> scopeRules,
            int maxRequestsPerSecond,
            IReadOnlyDictionary<string, string>? headers = null,
            CancellationToken ct = default)
        {
            if (method != HttpMethod.Get)
            {
                return Task.FromResult<HttpResponseMessage?>(null);
            }

            string? cookie = headers?.GetValueOrDefault("Cookie");
            Cookies.Add(cookie);
            return Task.FromResult<HttpResponseMessage?>(body(cookie) is { } json
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                }
                : new HttpResponseMessage(HttpStatusCode.Unauthorized));
        }
    }
}
