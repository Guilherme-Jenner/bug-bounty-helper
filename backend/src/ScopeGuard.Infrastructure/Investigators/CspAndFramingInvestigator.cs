using System.Collections.Concurrent;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A02: Análise passiva profunda de Content-Security-Policy, proteção contra Clickjacking
/// (frame-ancestors / X-Frame-Options) e Referrer-Policy em documentos HTML.
/// TargetUrl usa a origem canônica para manter chaves estáveis entre análises paralelas.
/// </summary>
public sealed class CspAndFramingInvestigator : IVulnerabilityInvestigator
{
    private readonly ConcurrentDictionary<string, byte> _reportedOrigins = new(StringComparer.OrdinalIgnoreCase);

    public string Id => "A02-CspAndFraming";
    public string Category => nameof(InvestigatorCategory.A02CryptographicAndTransport);

    public bool CanInvestigate(EndpointContext context) =>
        context.ResponseHeaders.Count > 0 &&
        context.ResponseHeaders.TryGetValue("Content-Type", out string? ct) &&
        ct.Contains("html", StringComparison.OrdinalIgnoreCase) &&
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out _);

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var uri = new Uri(context.Endpoint.Url);
        string origin = uri.GetLeftPart(UriPartial.Authority);

        if (!_reportedOrigins.TryAdd(origin, 0))
        {
            return Task.FromResult<IReadOnlyList<Finding>>(findings);
        }

        IReadOnlyDictionary<string, string> res = context.ResponseHeaders;
        res.TryGetValue("Content-Security-Policy", out string? csp);
        res.TryGetValue("X-Frame-Options", out string? xfo);
        res.TryGetValue("Referrer-Policy", out string? referrerPolicy);

        Dictionary<string, string[]> directives = ParseCspDirectives(csp);

        if (!string.IsNullOrWhiteSpace(csp))
        {
            IReadOnlyList<string> issues = AnalyzeCsp(directives);
            if (issues.Count > 0)
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A02CryptographicAndTransport,
                    Title = $"Weak Content-Security-Policy Directives on {origin}",
                    TargetUrl = origin,
                    Severity = issues.Any(i => i.Contains("unsafe-eval") || i.Contains("wildcard")) ? Severity.Medium : Severity.Low,
                    Confidence = ConfidenceLevel.High,
                    Summary = $"CSP on {origin} contains permissive directives: {string.Join("; ", issues)}.",
                    SanitizedEvidence = $"Example: {context.Endpoint.Url}\nCSP: {(csp.Length > 360 ? csp[..360] + "..." : csp)}\nIssues: {string.Join("; ", issues)}",
                    Remediation = "Tighten CSP using nonces or hashes instead of 'unsafe-inline'/'unsafe-eval', avoid wildcards in script-src, and set frame-ancestors."
                });
            }
        }

        bool hasSafeFrameAncestors = directives.TryGetValue("frame-ancestors", out string[]? faTokens) &&
                                     faTokens.Length > 0 &&
                                     !faTokens.Contains("*", StringComparer.Ordinal);
        bool hasXfo = !string.IsNullOrWhiteSpace(xfo) &&
                      (xfo.Contains("DENY", StringComparison.OrdinalIgnoreCase) ||
                       xfo.Contains("SAMEORIGIN", StringComparison.OrdinalIgnoreCase));

        if (!hasSafeFrameAncestors && !hasXfo)
        {
            string faStatus = faTokens is null ? "missing" : string.Join(' ', faTokens);
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A02CryptographicAndTransport,
                Title = $"Missing Clickjacking Protection on {origin}",
                TargetUrl = origin,
                Severity = Severity.Low,
                Confidence = ConfidenceLevel.High,
                Summary = $"HTML responses from {origin} lack effective CSP 'frame-ancestors' and 'X-Frame-Options' (DENY/SAMEORIGIN).",
                SanitizedEvidence = $"Example: {context.Endpoint.Url}\nX-Frame-Options: {xfo ?? "(missing)"}\nCSP frame-ancestors: {faStatus}",
                Remediation = "Set 'Content-Security-Policy: frame-ancestors \\'self\\'' (or 'none') and 'X-Frame-Options: DENY' or 'SAMEORIGIN'."
            });
        }

        if (string.IsNullOrWhiteSpace(referrerPolicy) ||
            referrerPolicy.Contains("unsafe-url", StringComparison.OrdinalIgnoreCase) ||
            referrerPolicy.Equals("no-referrer-when-downgrade", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A02CryptographicAndTransport,
                Title = $"Permissive or Missing Referrer-Policy on {origin}",
                TargetUrl = origin,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"Referrer-Policy is '{(string.IsNullOrWhiteSpace(referrerPolicy) ? "(missing)" : referrerPolicy)}', which can leak full URLs/tokens to third-party origins.",
                SanitizedEvidence = $"Example: {context.Endpoint.Url}\nReferrer-Policy: {(string.IsNullOrWhiteSpace(referrerPolicy) ? "(missing)" : referrerPolicy)}",
                Remediation = "Configure 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
            });
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    public static IReadOnlyList<string> AnalyzeCsp(string csp) =>
        AnalyzeCsp(ParseCspDirectives(csp));

    private static IReadOnlyList<string> AnalyzeCsp(Dictionary<string, string[]> directives)
    {
        var issues = new List<string>();
        if (directives.Count == 0)
        {
            return issues;
        }

        string[]? scriptTokens = directives.GetValueOrDefault("script-src") ?? directives.GetValueOrDefault("default-src");
        if (scriptTokens is { Length: > 0 })
        {
            // Em CSP2/CSP3, nonces, hashes ou 'strict-dynamic' neutralizam 'unsafe-inline' em navegadores modernos
            bool hasNonceOrHashOrStrict = scriptTokens.Any(t =>
                t.StartsWith("'nonce-", StringComparison.OrdinalIgnoreCase) ||
                t.StartsWith("'sha256-", StringComparison.OrdinalIgnoreCase) ||
                t.StartsWith("'sha384-", StringComparison.OrdinalIgnoreCase) ||
                t.StartsWith("'sha512-", StringComparison.OrdinalIgnoreCase) ||
                t.Equals("'strict-dynamic'", StringComparison.OrdinalIgnoreCase));

            if (!hasNonceOrHashOrStrict && scriptTokens.Contains("'unsafe-inline'", StringComparer.OrdinalIgnoreCase))
            {
                issues.Add("script-src allows 'unsafe-inline'");
            }
            if (scriptTokens.Contains("'unsafe-eval'", StringComparer.OrdinalIgnoreCase))
            {
                issues.Add("script-src allows 'unsafe-eval'");
            }
            if (scriptTokens.Contains("*", StringComparer.Ordinal))
            {
                issues.Add("script-src uses wildcard '*'");
            }
            if (scriptTokens.Any(t => t.Equals("data:", StringComparison.OrdinalIgnoreCase)))
            {
                issues.Add("script-src allows 'data:' scheme");
            }
        }

        if (directives.TryGetValue("object-src", out string[]? objTokens))
        {
            if (objTokens.Contains("*", StringComparer.Ordinal))
            {
                issues.Add("object-src uses wildcard '*'");
            }
        }
        else if (!directives.TryGetValue("default-src", out string[]? defTokens) ||
                 (!defTokens.Contains("'none'", StringComparer.OrdinalIgnoreCase) &&
                  !defTokens.Contains("'self'", StringComparer.OrdinalIgnoreCase)))
        {
            issues.Add("missing restrictive object-src/default-src directive");
        }

        return issues;
    }

    private static Dictionary<string, string[]> ParseCspDirectives(string? csp)
    {
        var directives = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(csp))
        {
            return directives;
        }

        foreach (string raw in csp.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] tokens = raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length > 0 && !directives.ContainsKey(tokens[0]))
            {
                directives[tokens[0]] = tokens[1..];
            }
        }

        return directives;
    }
}
