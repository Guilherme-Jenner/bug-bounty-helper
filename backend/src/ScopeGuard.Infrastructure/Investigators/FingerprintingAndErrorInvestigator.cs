using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A06: Fingerprinting passivo de versões de servidor via headers (Server, X-Powered-By, etc.)
/// e detecção de stack traces vazadas em respostas de erro 4xx/5xx (deduplicadas por origem e assinatura).
/// </summary>
public sealed partial class FingerprintingAndErrorInvestigator : IVulnerabilityInvestigator
{
    private static readonly string[] VersionHeaders =
    [
        "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"
    ];

    [GeneratedRegex(@"\d+\.\d+")]
    private static partial Regex VersionNumberRegex();

    private static readonly (string Stack, string Marker)[] StackTraceSignatures =
    [
        (".NET / ASP.NET", "System.NullReferenceException"),
        (".NET / ASP.NET", "at Microsoft.AspNetCore."),
        ("Java / Spring", "java.lang."),
        ("Java / Spring", "org.springframework."),
        ("Node.js / Express", "node_modules/"),
        ("Python / Django", "Traceback (most recent call last):"),
        ("Python / Django", "django.core."),
        ("PHP / Laravel", "Fatal error:"),
        ("PHP / Laravel", "Illuminate\\"),
        ("Ruby on Rails", "ActionController::"),
        ("SQL Error", "SQL syntax; check the manual"),
        ("SQL Error", "ORA-00933"),
        ("SQL Error", "psycopg2.errors")
    ];

    private readonly ConcurrentDictionary<string, byte> _reportedFingerprints = new(StringComparer.OrdinalIgnoreCase);

    public string Id => "A06-Fingerprinting";
    public string Category => nameof(InvestigatorCategory.A06VulnerableComponents);

    public bool CanInvestigate(EndpointContext context) =>
        context.ResponseHeaders.Count > 0 ||
        (context.Endpoint.StatusCode >= 400 && !string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody));

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? uri);
        string origin = uri?.GetLeftPart(UriPartial.Authority) ?? context.Endpoint.Url;

        var exposedHeaders = new List<string>();
        foreach (string name in VersionHeaders)
        {
            if (context.ResponseHeaders.TryGetValue(name, out string? val) &&
                !string.IsNullOrWhiteSpace(val) &&
                VersionNumberRegex().IsMatch(val))
            {
                exposedHeaders.Add($"{name}: {val}");
            }
        }

        if (exposedHeaders.Count > 0 && _reportedFingerprints.TryAdd($"hdr|{origin}", 0))
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A06VulnerableComponents,
                Title = $"Server Technology Version Disclosed via Headers ({origin})",
                TargetUrl = origin,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"HTTP headers on {origin} disclose software versions: {string.Join(", ", exposedHeaders)}.",
                SanitizedEvidence = $"Example: {context.Endpoint.Url}\n{string.Join("\n", exposedHeaders)}",
                Remediation = "Strip version numbers from Server, X-Powered-By, and framework headers at the reverse proxy/application layer."
            });
        }

        if (context.Endpoint.StatusCode >= 400 && !string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody))
        {
            string body = context.Endpoint.ResponseBody;
            var hit = StackTraceSignatures.FirstOrDefault(s => body.Contains(s.Marker, StringComparison.OrdinalIgnoreCase));
            if (hit.Stack is not null && _reportedFingerprints.TryAdd($"err|{origin}|{hit.Marker}", 0))
            {
                string snippet = body.Length > 280 ? body[..280] + "..." : body;
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A06VulnerableComponents,
                    Title = $"Verbose Stack Trace / Error Disclosed ({hit.Stack})",
                    TargetUrl = origin,
                    Severity = hit.Stack == "SQL Error" ? Severity.High : Severity.Low,
                    Confidence = ConfidenceLevel.High,
                    Summary = $"HTTP {context.Endpoint.StatusCode} response on {origin} contains a verbose {hit.Stack} error marker ('{hit.Marker}').",
                    SanitizedEvidence = $"Example: {context.Endpoint.Url}\nStatus: {context.Endpoint.StatusCode}\nMarker: {hit.Marker}\nSnippet:\n{snippet}",
                    Remediation = "Disable detailed error pages and stack traces in production; return generic error messages with correlation IDs."
                });
            }
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }
}
