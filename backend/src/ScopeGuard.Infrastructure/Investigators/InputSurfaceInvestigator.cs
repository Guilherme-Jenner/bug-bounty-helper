using System.Text.RegularExpressions;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A03: Passive classification of URL/body input parameters with elevated review priority
/// (e.g., redirect, url, file, sort, filter, sequential numeric IDs) without sending payloads.
/// </summary>
public sealed partial class InputSurfaceInvestigator : IVulnerabilityInvestigator
{
    private static readonly Dictionary<string, string> RiskyParamClassifications = new(StringComparer.OrdinalIgnoreCase)
    {
        ["redirect"] = "Open Redirect / SSRF review",
        ["redirect_uri"] = "OAuth Redirect URI review",
        ["next"] = "Open Redirect review",
        ["url"] = "SSRF / Open Redirect review",
        ["uri"] = "SSRF review",
        ["file"] = "Path Traversal / LFI review",
        ["path"] = "Path Traversal review",
        ["template"] = "SSTI / Path review",
        ["sort"] = "SQLi ORDER BY / Property Injection review",
        ["order"] = "SQLi ORDER BY review",
        ["filter"] = "NoSQL / OData / SQL filter review",
        ["query"] = "Injection / Search surface review"
    };

    [GeneratedRegex(@"^/\d{1,10}(?:/|$)")]
    private static partial Regex SequentialIdSegmentRegex();

    public string Id => "A03-InputSurface";
    public string Category => nameof(InvestigatorCategory.A03InjectionSurface);

    public bool CanInvestigate(EndpointContext context) =>
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out _);

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var uri = new Uri(context.Endpoint.Url);

        var matchedParams = new List<string>();
        if (!string.IsNullOrEmpty(uri.Query))
        {
            foreach (string pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                string key = Uri.UnescapeDataString(pair.Split('=', 2)[0]);
                if (RiskyParamClassifications.TryGetValue(key, out string? reason))
                {
                    matchedParams.Add($"{key} ({reason})");
                }
            }
        }

        if (matchedParams.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A03InjectionSurface,
                Title = $"High-Interest Input Parameters Detected ({matchedParams.Count})",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"Passive classification flagged parameters for manual review: {string.Join("; ", matchedParams)}.",
                SanitizedEvidence = $"{context.Endpoint.Method} {context.Endpoint.Url}",
                Remediation = "Validate redirect destinations against an allowlist, parameterize queries/sorting fields, and canonicalize file paths."
            });
        }

        if (SequentialIdSegmentRegex().IsMatch(uri.AbsolutePath) ||
            uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Any(s => int.TryParse(s, out _)))
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A03InjectionSurface,
                Title = "Sequential Numeric Identifier in Route Path",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.Medium,
                Summary = "Endpoint uses a numeric path segment, which is a prime candidate for BOLA/IDOR authorization review.",
                SanitizedEvidence = $"{context.Endpoint.Method} {uri.AbsolutePath}",
                Remediation = "Prefer non-guessable UUIDs where appropriate and always enforce server-side object ownership checks."
            });
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }
}
