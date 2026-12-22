using System.Text;
using System.Text.RegularExpressions;
using ScopeGuard.Domain.Entities;

namespace ScopeGuard.Domain.Policies;

/// <summary>
/// Sanitizes sensitive credentials, session headers, and JWTs before persisting findings
/// or exporting Markdown reports (HackerOne / Bugcrowd style).
/// </summary>
public static partial class EvidenceSanitizer
{
    // por padrão de nome: cada alvo inventa o seu (X-Access-Token, X-Session-Id, X-Shopify-Access-Token...)
    [GeneratedRegex(@"(?i)token|secret|passw|api[_-]?key|access[_-]?key|session|cookie|csrf|xsrf|jwt|signature|authorization|(?:^|[_-])auth(?:$|[_-])")]
    private static partial Regex SensitiveHeaderNameRegex();

    public static bool IsSensitiveHeader(string name) => SensitiveHeaderNameRegex().IsMatch(name);

    [GeneratedRegex(@"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*")]
    private static partial Regex AuthSchemeTokenRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)(Cookie|Set-Cookie|Authorization|X-Auth-Token|X-Api-Key)\s*[:=]\s*[^\r\n]+")]
    private static partial Regex SensitiveHeaderLineRegex();

    // token=..., client_secret=... em URLs ou em trechos de evidência
    [GeneratedRegex(@"(?i)([\w.\[\]-]*(?:token|secret|passw|api[_-]?key)[\w.\[\]-]*)=[^\s,&#`""']+")]
    private static partial Regex SecretAssignmentRegex();

    // nomes curtos demais para casar fora de uma query string
    [GeneratedRegex(@"(?i)([?&](?:key|sig|signature|code|auth|session|sessionid)=)[^&#\s`""']+")]
    private static partial Regex SecretQueryRegex();

    public static string SanitizeText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string result = SensitiveHeaderLineRegex().Replace(raw, m => $"{m.Groups[1].Value}: [REDACTED]");
        result = JwtRegex().Replace(result, "[REDACTED_JWT]");
        result = AuthSchemeTokenRegex().Replace(result, m => $"{m.Groups[1].Value} [REDACTED]");
        result = SecretAssignmentRegex().Replace(result, "$1=[REDACTED]");
        result = SecretQueryRegex().Replace(result, "$1[REDACTED]");
        return result;
    }

    public static Dictionary<string, string> SanitizeHeaders(IReadOnlyDictionary<string, string> headers)
    {
        var sanitized = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in headers)
        {
            sanitized[key] = IsSensitiveHeader(key) ? "[REDACTED]" : SanitizeText(value);
        }
        return sanitized;
    }

    public static string ExportToMarkdown(Finding finding)
    {
        (string cwe, string steps) = MetadataFor(finding.InvestigatorId, finding.Title);
        var sb = new StringBuilder();
        sb.AppendLine($"## [{finding.Severity.ToString().ToUpperInvariant()}] {finding.Title}");
        sb.AppendLine();
        sb.AppendLine($"- **Target:** `{SanitizeText(finding.TargetUrl)}`");
        sb.AppendLine($"- **Category:** `{finding.Category}` (`{finding.InvestigatorId}`)");
        if (!string.IsNullOrEmpty(cwe))
        {
            sb.AppendLine($"- **CWE:** `{cwe}`");
        }
        sb.AppendLine($"- **Confidence:** `{finding.Confidence}`");
        sb.AppendLine($"- **Status:** `{finding.TriageStatus}`");
        sb.AppendLine($"- **Discovered (UTC):** {finding.CreatedAtUtc:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine();
        sb.AppendLine("### Summary");
        sb.AppendLine(SanitizeText(finding.Summary));
        sb.AppendLine();
        sb.AppendLine("### Steps to Reproduce");
        sb.AppendLine(steps);
        sb.AppendLine();
        sb.AppendLine("### Sanitized Request (cURL)");
        sb.AppendLine("```bash");
        sb.AppendLine(BuildSafeCurl(finding));
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("### Sanitized Evidence");
        sb.AppendLine("```text");
        sb.AppendLine(SanitizeText(finding.SanitizedEvidence));
        sb.AppendLine("```");
        if (!string.IsNullOrWhiteSpace(finding.Notes))
        {
            sb.AppendLine();
            sb.AppendLine("### Researcher Notes");
            sb.AppendLine(SanitizeText(finding.Notes));
        }
        sb.AppendLine();
        sb.AppendLine("### Remediation");
        sb.AppendLine(finding.Remediation);
        return sb.ToString();
    }

    private static string BuildSafeCurl(Finding finding)
    {
        string safeUrl = ShellSingleQuote(SanitizeText(finding.TargetUrl));

        if (finding.InvestigatorId.Equals("A02-TransportAndHeaders", StringComparison.OrdinalIgnoreCase) &&
            finding.Title.Contains("CORS", StringComparison.OrdinalIgnoreCase))
        {
            string probeOrigin = finding.Title.Contains("Null Origin", StringComparison.OrdinalIgnoreCase)
                ? "null"
                : "https://scopeguard-cors-probe.invalid";
            return $"curl -i -s {safeUrl} -H 'Origin: {probeOrigin}'";
        }

        if (finding.Title.Contains("via OPTIONS", StringComparison.OrdinalIgnoreCase))
        {
            return $"curl -i -s -X OPTIONS {safeUrl}";
        }

        if (finding.Title.Contains("Mass Assignment", StringComparison.OrdinalIgnoreCase))
        {
            return $"# Passive observation from captured request; review DTO binding on:\ncurl -i -s {safeUrl} -H 'Authorization: Bearer <AUTH_TOKEN>'";
        }

        bool needsAuth = finding.InvestigatorId is "API1-AuthDiff" or "API3-ExcessiveDataExposure" or "A05-CacheControl" &&
            !finding.Title.Contains("Without Credentials", StringComparison.OrdinalIgnoreCase);
        return needsAuth
            ? $"curl -i -s {safeUrl} -H 'Authorization: Bearer <AUTH_TOKEN>'"
            : $"curl -i -s {safeUrl}";
    }

    private static string ShellSingleQuote(string value) =>
        $"'{value.Replace("'", "'\\''", StringComparison.Ordinal)}'";

    private static (string Cwe, string Steps) MetadataFor(string investigatorId, string title) => investigatorId switch
    {
        "API1-AuthDiff" when title.Contains("Without Credentials", StringComparison.OrdinalIgnoreCase) => ("CWE-306 / CWE-639",
            "1. Access the target endpoint authenticated and note the sensitive fields.\n2. Send the same read-only request without any credential.\n3. Confirm the same sensitive values are returned."),
        "API1-AuthDiff" => ("CWE-639 / CWE-915",
            "1. Authenticate with the account that owns the resource (see evidence) and access the target endpoint.\n2. Replay the same read-only request with your other test account (or unauthenticated).\n3. Compare the sensitive fields returned in both responses."),
        "API2-JwtAndSession" => ("CWE-614 / CWE-347",
            "1. Capture the request/response containing the JWT or session cookie.\n2. Inspect the token header/payload or cookie attributes.\n3. Verify the weak configuration manually in an authorized test session."),
        "API3-ExcessiveDataExposure" => ("CWE-213 / CWE-359",
            "1. Send an authorized GET request to the target endpoint.\n2. Inspect the JSON response body for sensitive/excessive properties.\n3. Confirm whether the caller requires those fields."),
        "A02-TransportAndHeaders" => ("CWE-942 / CWE-319",
            "1. Send a read-only GET request to the target URL (with an arbitrary `Origin` header for CORS findings).\n2. Inspect the returned security/CORS response headers."),
        "A02-CspAndFraming" => ("CWE-1021 / CWE-693",
            "1. Request the target HTML page.\n2. Review `Content-Security-Policy`, `X-Frame-Options`, and `Referrer-Policy` headers."),
        "A03-InputSurface" => ("CWE-20",
            "1. Inspect the flagged query parameters or numeric path segments.\n2. Manually verify server-side validation and authorization for each input."),
        "A05-ExposedSurface" => ("CWE-200 / CWE-16",
            "1. Send a read-only GET request to the exposed endpoint.\n2. Confirm the response reveals documentation, introspection, or diagnostic metadata."),
        "A05-CacheControl" => ("CWE-524 / CWE-525",
            "1. Request the target endpoint while authenticated.\n2. Observe `Cache-Control`, `Vary`, and CDN cache headers indicating shared caching."),
        "A06-ClientAndWordPress" => ("CWE-1104",
            "1. Inspect the HTML/assets referencing the component version.\n2. Cross-check the version against public advisories (OSV.dev / vendor changelog)."),
        "A06-Fingerprinting" => ("CWE-200 / CWE-209",
            "1. Trigger or observe the target response.\n2. Note the version headers or verbose error/stack trace markers returned."),
        "A08-ClientSource" => ("CWE-798 / CWE-200",
            "1. Fetch the referenced JavaScript asset.\n2. Review the exposed source map reference, secret pattern, storage read, or embedded API routes."),
        _ => (string.Empty,
            "1. Send a read-only GET request to the target endpoint.\n2. Confirm the reported behavior against the sanitized evidence.")
    };
}
