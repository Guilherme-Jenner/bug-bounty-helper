using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A05: Detecção passiva de cabeçalhos de cache arriscados em respostas autenticadas
/// (Web Cache Deception / vazamento de dados pessoais via CDN/proxy compartilhado).
/// </summary>
public sealed class CacheControlInvestigator : IVulnerabilityInvestigator
{
    private static readonly HashSet<string> StaticAssetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm"
    };

    private static readonly string[] StaticAssetTypes = ["javascript", "text/css", "image/", "font", "video/"];

    public string Id => "A05-CacheControl";
    public string Category => nameof(InvestigatorCategory.A05SecurityMisconfiguration);

    public bool CanInvestigate(EndpointContext context)
    {
        if (context.ResponseHeaders.Count == 0 || context.Endpoint.StatusCode is < 200 or >= 300)
        {
            return false;
        }

        // Assets estáticos devem ser cacheados publicamente. A extensão sozinha não basta: /conta/perfil.css
        // devolvendo JSON ou HTML é justamente Web Cache Deception.
        if (!context.ResponseHeaders.ContainsKey("Set-Cookie") &&
            Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? uri) &&
            StaticAssetExtensions.Contains(Path.GetExtension(uri.AbsolutePath)) &&
            context.ResponseHeaders.TryGetValue("Content-Type", out string? contentType) &&
            StaticAssetTypes.Any(t => contentType.Contains(t, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return true;
    }

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        IReadOnlyDictionary<string, string> res = context.ResponseHeaders;
        bool isAuthenticated = context.Endpoint.SourceSession != SessionKind.Unauthenticated;

        res.TryGetValue("Cache-Control", out string? cacheControl);
        res.TryGetValue("Pragma", out string? pragma);
        res.TryGetValue("X-Cache", out string? xCache);
        res.TryGetValue("CF-Cache-Status", out string? cfCache);
        res.TryGetValue("Vary", out string? vary);

        string cc = cacheControl ?? string.Empty;
        bool hasPublic = cc.Contains("public", StringComparison.OrdinalIgnoreCase);
        bool hasSMaxAge = cc.Contains("s-maxage", StringComparison.OrdinalIgnoreCase);
        bool hasNoStoreOrPrivate = cc.Contains("no-store", StringComparison.OrdinalIgnoreCase) ||
                                   cc.Contains("private", StringComparison.OrdinalIgnoreCase);
        bool cacheHit = (xCache is not null && xCache.Contains("hit", StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(cfCache?.Trim(), "HIT", StringComparison.OrdinalIgnoreCase);

        if (isAuthenticated && (hasPublic || hasSMaxAge || (cacheHit && !hasNoStoreOrPrivate)))
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A05SecurityMisconfiguration,
                Title = "Authenticated Response Marked Cacheable (Web Cache Risk)",
                TargetUrl = context.Endpoint.Url,
                Severity = cacheHit ? Severity.High : Severity.Medium,
                Confidence = cacheHit ? ConfidenceLevel.High : ConfidenceLevel.Medium,
                Summary = $"Response captured under '{context.Endpoint.SourceSession}' may be cached by shared proxies/CDNs. Cache-Control='{cc}'" +
                          (xCache is not null ? $", X-Cache='{xCache}'" : string.Empty) +
                          (cfCache is not null ? $", CF-Cache-Status='{cfCache}'" : string.Empty) + ".",
                SanitizedEvidence = $"Session: {context.Endpoint.SourceSession}\nCache-Control: {cc}\nPragma: {pragma ?? "(missing)"}\nVary: {vary ?? "(missing)"}\nX-Cache: {xCache ?? "(missing)"}\nCF-Cache-Status: {cfCache ?? "(missing)"}",
                Remediation = "Send 'Cache-Control: no-store, private' on authenticated or user-specific responses and configure CDN rules to bypass caching when session cookies/tokens are present."
            });
        }
        else if (isAuthenticated && res.ContainsKey("Set-Cookie") && !hasNoStoreOrPrivate &&
                 !string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody))
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A05SecurityMisconfiguration,
                Title = "Authenticated Response with Set-Cookie Missing 'no-store'/'private'",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.Low,
                Confidence = ConfidenceLevel.Medium,
                Summary = "Authenticated endpoint returned Set-Cookie without explicit 'Cache-Control: no-store' or 'private'.",
                SanitizedEvidence = $"Cache-Control: {(string.IsNullOrWhiteSpace(cc) ? "(missing)" : cc)}\nSet-Cookie: [REDACTED]",
                Remediation = "Explicitly set 'Cache-Control: no-store, private' on responses that set session cookies or return user-specific data."
            });
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }
}
