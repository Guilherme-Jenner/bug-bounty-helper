using System.Collections.Concurrent;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A02: análise passiva de cabeçalhos de segurança (um achado por origem e tipo de conteúdo) e sonda de CORS
/// com Origin forjado, feita só em rotas capturadas como GET.
/// </summary>
public sealed class TransportAndHeadersInvestigator(IRateLimitedHttpClient httpClient) : IVulnerabilityInvestigator
{
    private const string ProbeOrigin = "https://scopeguard-cors-probe.invalid";

    // o investigador vive o tempo de uma análise: estes conjuntos evitam repetir achado e requisição
    private readonly ConcurrentDictionary<string, byte> _reportedHeaders = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _probedRoutes = new(StringComparer.OrdinalIgnoreCase);

    public string Id => "A02-TransportAndHeaders";
    public string Category => nameof(InvestigatorCategory.A02CryptographicAndTransport);

    public bool CanInvestigate(EndpointContext context) =>
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out _);

    public async Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var uri = new Uri(context.Endpoint.Url);
        string origin = uri.GetLeftPart(UriPartial.Authority);
        IReadOnlyDictionary<string, string> resHeaders = context.ResponseHeaders;

        if (resHeaders.Count > 0)
        {
            bool isHtml = resHeaders.TryGetValue("Content-Type", out string? contentType) &&
                          contentType.Contains("html", StringComparison.OrdinalIgnoreCase);
            var missing = new List<string>();
            if (uri.Scheme == Uri.UriSchemeHttps && !resHeaders.ContainsKey("Strict-Transport-Security"))
            {
                missing.Add("Strict-Transport-Security");
            }
            // CSP só protege documento renderizado; em JSON a falta dele não é achado
            if (isHtml && !resHeaders.ContainsKey("Content-Security-Policy"))
            {
                missing.Add("Content-Security-Policy");
            }
            if (!resHeaders.ContainsKey("X-Content-Type-Options"))
            {
                missing.Add("X-Content-Type-Options");
            }

            if (missing.Count > 0 && _reportedHeaders.TryAdd($"{origin}|{(isHtml ? "html" : "other")}|{string.Join(",", missing)}", 0))
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A02CryptographicAndTransport,
                    Title = $"Missing Security Headers on {origin} ({string.Join(", ", missing)})",
                    TargetUrl = origin,
                    Severity = Severity.Low,
                    Confidence = ConfidenceLevel.High,
                    Summary = $"{(isHtml ? "HTML" : "Non-HTML")} responses from {origin} are missing defensive headers: {string.Join(", ", missing)}. Reported once per origin.",
                    SanitizedEvidence = $"Example: {context.Endpoint.Url}\nMissing: {string.Join(", ", missing)}",
                    Remediation = "Configure HSTS, Content-Security-Policy, and X-Content-Type-Options: nosniff at the edge/reverse proxy."
                });
            }
        }

        // a sonda refaz a requisição: só em rota que já era GET, sem link de uso único, uma vez por rota
        bool probeAllowed = context.Endpoint.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                            !UrlSafety.HasOneTimeToken(context.Endpoint.Url) &&
                            _probedRoutes.TryAdd($"{origin}{uri.AbsolutePath}", 0);
        if (!probeAllowed)
        {
            return findings;
        }

        string[] probeOrigins =
        [
            ProbeOrigin,
            "null",
            $"{uri.Scheme}://{uri.Host}.scopeguard-probe.invalid"
        ];

        foreach (string probeOrigin in probeOrigins)
        {
            using HttpResponseMessage? corsResp = await httpClient.SendReadOnlyAsync(
                HttpMethod.Get,
                context.Endpoint.Url,
                context.Project.ScopeRules,
                context.Project.MaxRequestsPerSecondPerHost,
                new Dictionary<string, string> { ["Origin"] = probeOrigin },
                ct);

            if (corsResp is null)
            {
                continue;
            }

            string? acao = corsResp.Headers.TryGetValues("Access-Control-Allow-Origin", out var origins)
                ? origins.FirstOrDefault()
                : null;
            string? acac = corsResp.Headers.TryGetValues("Access-Control-Allow-Credentials", out var creds)
                ? creds.FirstOrDefault()
                : null;
            string? vary = corsResp.Headers.TryGetValues("Vary", out var varyValues)
                ? string.Join(", ", varyValues)
                : null;

            bool reflectsProbe = string.Equals(acao, probeOrigin, StringComparison.OrdinalIgnoreCase);
            bool allowsCreds = string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase);

            if (reflectsProbe && allowsCreds)
            {
                string title = probeOrigin == "null"
                    ? "CORS Null Origin Trusted with Allow-Credentials: true"
                    : probeOrigin == ProbeOrigin
                        ? "CORS Arbitrary Origin Reflection with Allow-Credentials: true"
                        : "CORS Suffix Bypass Origin Reflection with Allow-Credentials: true";
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A02CryptographicAndTransport,
                    Title = title,
                    TargetUrl = context.Endpoint.Url,
                    Severity = probeOrigin == "null" ? Severity.Medium : Severity.High,
                    Confidence = ConfidenceLevel.Confirmed,
                    Summary = $"Server reflected Origin '{probeOrigin}' alongside Access-Control-Allow-Credentials: true." +
                              (vary is null || !vary.Contains("Origin", StringComparison.OrdinalIgnoreCase)
                                  ? " Response is also missing 'Vary: Origin'."
                                  : string.Empty),
                    SanitizedEvidence = $"Probe Origin: {probeOrigin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}\nVary: {vary ?? "(missing)"}",
                    Remediation = "Use a strict server-side origin allowlist (never trust 'null' or prefix/suffix regex matches) and include 'Vary: Origin'."
                });
                break;
            }
        }

        return findings;
    }
}
