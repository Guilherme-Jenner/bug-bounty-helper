using System.Collections.Concurrent;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A05: checagem só-leitura de documentação e diagnóstico expostos, uma vez por host.
/// Um 200 só vira achado se o corpo tiver a assinatura do recurso: SPAs respondem 200 para qualquer caminho.
/// Caminhos bloqueados pelo escopo do projeto são pulados.
/// </summary>
public sealed class ExposedSurfaceInvestigator(IRateLimitedHttpClient httpClient) : IVulnerabilityInvestigator
{
    private sealed record Probe(string Path, Severity Severity, string Label, Func<string, bool> Looks);

    private static readonly Probe[] SurfacePaths =
    [
        new("/robots.txt", Severity.Info, "Robots.txt",
            b => !LooksHtml(b) && Has(b, "user-agent")),
        new("/sitemap.xml", Severity.Info, "Sitemap XML",
            b => Has(b, "<urlset") || Has(b, "<sitemapindex")),
        new("/.well-known/openid-configuration", Severity.Info, "OpenID Connect Discovery",
            b => b.TrimStart().StartsWith('{') && Has(b, "\"issuer\"") && Has(b, "\"authorization_endpoint\"")),
        new("/.well-known/security.txt", Severity.Info, "Security.txt",
            b => !LooksHtml(b) && Has(b, "contact:")),
        new("/swagger/index.html", Severity.Low, "Swagger UI",
            b => Has(b, "swagger-ui") || Has(b, "SwaggerUIBundle")),
        new("/openapi.json", Severity.Low, "OpenAPI Specification",
            b => b.TrimStart().StartsWith('{') && (Has(b, "\"openapi\"") || Has(b, "\"swagger\""))),
        new("/v3/api-docs", Severity.Low, "OpenAPI v3 Docs",
            b => b.TrimStart().StartsWith('{') && (Has(b, "\"openapi\"") || Has(b, "\"paths\""))),
        new("/api-docs", Severity.Low, "API Docs",
            b => b.TrimStart().StartsWith('{') && (Has(b, "\"openapi\"") || Has(b, "\"swagger\""))),
        new("/actuator/health", Severity.Medium, "Spring Actuator Health",
            b => b.TrimStart().StartsWith('{') && Has(b, "\"status\"")),
        new("/actuator/env", Severity.High, "Spring Actuator Environment",
            b => b.TrimStart().StartsWith('{') && Has(b, "\"propertySources\"")),
        new("/metrics", Severity.Medium, "Prometheus Metrics Endpoint",
            b => !LooksHtml(b) && (Has(b, "# HELP ") || Has(b, "# TYPE "))),
        new("/graphql", Severity.Low, "GraphQL Endpoint",
            b => (b.TrimStart().StartsWith('{') && (Has(b, "\"errors\"") || Has(b, "\"data\""))) || Has(b, "graphiql")),
        new("/api/graphql", Severity.Low, "GraphQL Endpoint (/api/graphql)",
            b => (b.TrimStart().StartsWith('{') && (Has(b, "\"errors\"") || Has(b, "\"data\""))) || Has(b, "graphiql")),
        new("/v1/graphql", Severity.Low, "GraphQL Endpoint (/v1/graphql)",
            b => (b.TrimStart().StartsWith('{') && (Has(b, "\"errors\"") || Has(b, "\"data\""))) || Has(b, "graphiql"))
    ];

    private static readonly string[] GraphQlPaths = ["/graphql", "/api/graphql", "/v1/graphql", "/gql"];

    private readonly ConcurrentDictionary<string, byte> _checkedHosts = new(StringComparer.OrdinalIgnoreCase);

    public string Id => "A05-ExposedSurface";
    public string Category => nameof(InvestigatorCategory.A05SecurityMisconfiguration);

    public bool CanInvestigate(EndpointContext context) =>
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? uri) &&
        _checkedHosts.TryAdd($"{context.Project.Id}:{uri.Authority}", 1);

    public async Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var baseUri = new Uri(context.Endpoint.Url);
        string origin = $"{baseUri.Scheme}://{baseUri.Authority}";

        foreach (Probe probe in SurfacePaths)
        {
            ct.ThrowIfCancellationRequested();
            string probeUrl = origin + probe.Path;
            (int status, string? body) = await GetAsync(context, probeUrl, ct);
            if (body is null || !probe.Looks(body))
            {
                continue;
            }

            string snippet = body.Length > 240 ? body[..240] + "..." : body;
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A05SecurityMisconfiguration,
                Title = $"Exposed Surface Endpoint: {probe.Label} ({probe.Path})",
                TargetUrl = probeUrl,
                Severity = probe.Severity,
                Confidence = ConfidenceLevel.High,
                Summary = $"{probe.Label} returned HTTP {status} on '{probeUrl}' with matching content.",
                SanitizedEvidence = $"GET {probeUrl} -> {status}\n{snippet}",
                Remediation = "Restrict internal documentation, diagnostic, or schema endpoints in production."
            });
        }

        // Read-only GraphQL Introspection probe across common paths
        foreach (string gqlPath in GraphQlPaths)
        {
            ct.ThrowIfCancellationRequested();
            string graphqlProbe = origin + gqlPath + "?query=%7B__schema%7Btypes%7Bname%7D%7D%7D";
            (int gqlStatus, string? gqlBody) = await GetAsync(context, graphqlProbe, ct);
            if (gqlBody is not null && gqlBody.Contains("\"__schema\"", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A05SecurityMisconfiguration,
                    Title = $"GraphQL Introspection Enabled in Production ({gqlPath})",
                    TargetUrl = origin + gqlPath,
                    Severity = Severity.Medium,
                    Confidence = ConfidenceLevel.Confirmed,
                    Summary = "GraphQL endpoint responded to a read-only __schema introspection query, exposing full API types and operations.",
                    SanitizedEvidence = $"GET {origin}{gqlPath}?query={{__schema{{types{{name}}}}}} -> {gqlStatus}",
                    Remediation = "Disable GraphQL introspection in production environments."
                });
                break;
            }
        }

        return findings;
    }

    /// <summary>
    /// Corpo de uma resposta 2xx (reaproveitando captura já existente do Recon/HAR quando disponível), ou null.
    /// Um caminho fora do escopo é pulado, não derruba a análise.
    /// </summary>
    private async Task<(int Status, string? Body)> GetAsync(EndpointContext context, string url, CancellationToken ct)
    {
        DiscoveredEndpoint? cached = context.AllProjectEndpoints.FirstOrDefault(e =>
            e.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
            e.StatusCode is >= 200 and < 300 &&
            !string.IsNullOrWhiteSpace(e.ResponseBody) &&
            string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
        if (cached is not null)
        {
            return (cached.StatusCode, cached.ResponseBody);
        }

        try
        {
            using HttpResponseMessage? resp = await httpClient.SendReadOnlyAsync(
                HttpMethod.Get, url, context.Project.ScopeRules, context.Project.MaxRequestsPerSecondPerHost, ct: ct);
            if (resp is null || !resp.IsSuccessStatusCode)
            {
                return ((int?)resp?.StatusCode ?? 0, null);
            }
            return ((int)resp.StatusCode, await resp.Content.ReadAsStringAsync(ct));
        }
        catch (ScopeBlockedException)
        {
            return (0, null);
        }
    }

    private static bool Has(string body, string marker) => body.Contains(marker, StringComparison.OrdinalIgnoreCase);

    private static bool LooksHtml(string body) => Has(body, "<html") || Has(body, "<!doctype");
}
