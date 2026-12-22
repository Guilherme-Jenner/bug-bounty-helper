using System.Net;
using System.Text;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Investigators;

namespace ScopeGuard.UnitTests;

public sealed class InvestigatorProbesTests
{
    [Fact]
    public async Task AuthDiffInvestigator_OptionsAllowingTraceAndDelete_ReportsFinding()
    {
        var stubClient = new StubRateLimitedHttpClient((method, url) =>
        {
            if (method == HttpMethod.Options)
            {
                var resp = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(string.Empty)
                };
                resp.Content.Headers.Allow.Add("GET");
                resp.Content.Headers.Allow.Add("DELETE");
                resp.Content.Headers.Allow.Add("TRACE");
                return resp;
            }
            return null;
        });

        var investigator = new AuthDiffInvestigator(new JsonAuthDiffService(), stubClient);
        var project = new Project
        {
            Name = "Demo",
            ScopeRules = [new ScopeRule { Pattern = "api.example.com", IsAllowlist = true }]
        };
        var ep = new DiscoveredEndpoint
        {
            ProjectId = project.Id,
            Method = "GET",
            Url = "https://api.example.com/v1/items",
            SourceSession = SessionKind.Unauthenticated
        };

        var ctx = new EndpointContext(project, ep, [], [ep], new Dictionary<string, string>(), new Dictionary<string, string>());
        var findings = await investigator.InvestigateAsync(ctx, CancellationToken.None);

        Assert.Contains(findings, f => f.Title.Contains("OPTIONS", StringComparison.OrdinalIgnoreCase) &&
                                       f.Title.Contains("TRACE", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ExposedSurfaceInvestigator_GraphQlIntrospectionEnabled_ReportsMediumFinding()
    {
        var stubClient = new StubRateLimitedHttpClient((method, url) =>
        {
            if (url.Contains("__schema", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"data\":{\"__schema\":{\"types\":[{\"name\":\"Query\"}]}}}", Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var investigator = new ExposedSurfaceInvestigator(stubClient);
        var project = new Project
        {
            Name = "Demo",
            ScopeRules = [new ScopeRule { Pattern = "api.example.com", IsAllowlist = true }]
        };
        var ep = new DiscoveredEndpoint
        {
            ProjectId = project.Id,
            Method = "GET",
            Url = "https://api.example.com/",
            SourceSession = SessionKind.Unauthenticated
        };

        var ctx = new EndpointContext(project, ep, [], [ep], new Dictionary<string, string>(), new Dictionary<string, string>());
        var findings = await investigator.InvestigateAsync(ctx, CancellationToken.None);

        Assert.Contains(findings, f => f.Title.Contains("GraphQL Introspection", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class StubRateLimitedHttpClient(Func<HttpMethod, string, HttpResponseMessage?> handler) : IRateLimitedHttpClient
    {
        public Task<HttpResponseMessage?> SendReadOnlyAsync(
            HttpMethod method,
            string url,
            IReadOnlyList<ScopeRule> scopeRules,
            int maxRequestsPerSecondPerHost,
            IReadOnlyDictionary<string, string>? headers = null,
            CancellationToken ct = default) =>
            Task.FromResult(handler(method, url));
    }
}
