using System.Text.RegularExpressions;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A08: Passive inspection of JS bundles, inline scripts, and HTML responses for source maps,
/// hardcoded secrets, Web Storage reads, embedded API routes, DOM XSS sinks/sources, and passive query reflection.
/// </summary>
public sealed partial class ClientSourceInvestigator : IVulnerabilityInvestigator
{
    [GeneratedRegex(@"sourceMappingURL=([^\s*]+\.map)", RegexOptions.IgnoreCase)]
    private static partial Regex SourceMapRegex();

    [GeneratedRegex(@"(sk_live_[0-9A-Za-z]{20,}|rk_live_[0-9A-Za-z]{20,}|ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")]
    private static partial Regex ExposedKeyRegex();

    // chaves de navegador do Google/Firebase são públicas por desenho; o risco é a falta de restrição
    [GeneratedRegex(@"AIza[0-9A-Za-z_-]{35}")]
    private static partial Regex GoogleBrowserKeyRegex();

    [GeneratedRegex(@"(localStorage|sessionStorage)\.getItem\(\s*[""']([^""']+)[""']\s*\)")]
    private static partial Regex StorageReadRegex();

    [GeneratedRegex(@"[""'](/(?:api|v[0-9]+|graphql|rest)/[a-zA-Z0-9_/?=&.{}-]+)[""']")]
    private static partial Regex HiddenApiRouteRegex();

    [GeneratedRegex(@"<script\b[^>]*>(.*?)</script>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex HtmlScriptBlockRegex();

    // Apenas escritas/chamadas (evita falso positivo de leitura em el.innerHTML)
    [GeneratedRegex(@"(?<sink>innerHTML|outerHTML)\s*\+?=(?!=)|(?<sink>insertAdjacentHTML|document\.write(?:ln)?|eval|new\s+Function|bypassSecurityTrustHtml)\s*\(|(?<sink>dangerouslySetInnerHTML)\b|(?<sink>v-html)\s*=|(?<wildcardPm>postMessage)\s*\([^;\r\n]{1,120}?,\s*['""]\*['""]\s*\)")]
    private static partial Regex DomXssSinkRegex();

    [GeneratedRegex(@"\b(?<src>location\.(?:search|hash|href|pathname)|document\.(?:referrer|URL|cookie)|window\.name)\b|addEventListener\s*\(\s*['""]message['""]")]
    private static partial Regex DomXssSourceRegex();

    [GeneratedRegex(@"addEventListener\s*\(\s*['""]message['""][\s\S]{0,260}")]
    private static partial Regex MessageListenerWindowRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]+$")]
    private static partial Regex SimpleAlphaNumRegex();

    private static readonly HashSet<string> BenignTrackingKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "lang", "locale", "hl", "page", "limit", "offset"
    };

    public string Id => "A08-ClientSource";
    public string Category => nameof(InvestigatorCategory.A08ClientSourceExposure);

    public bool CanInvestigate(EndpointContext context)
    {
        if (string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody))
        {
            return false;
        }

        if (IsJsResponse(context))
        {
            return true;
        }

        if (IsHtmlResponse(context) && context.Endpoint.Url.Contains('?'))
        {
            return true;
        }

        return context.Endpoint.ResponseBody.Contains("<script", StringComparison.OrdinalIgnoreCase) ||
               context.Endpoint.ResponseBody.Contains("sourceMappingURL", StringComparison.OrdinalIgnoreCase) ||
               context.Endpoint.ResponseBody.Contains("localStorage", StringComparison.OrdinalIgnoreCase);
    }

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        string rawBody = context.Endpoint.ResponseBody!;
        bool isHtml = IsHtmlResponse(context) && !IsJsResponse(context);
        string scriptSource = isHtml ? ExtractInlineScripts(rawBody) : rawBody;

        if (!string.IsNullOrWhiteSpace(scriptSource))
        {
            AnalyzeJavaScriptSource(context.Endpoint.Url, scriptSource, findings);
        }

        // Reflexão passiva de parâmetros da query string no HTML capturado (independe de ter <script>)
        if (isHtml && Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? htmlUri) && htmlUri.Query.Length > 1)
        {
            (List<string> inHtml, List<string> inScript) = FindReflectedQueryParams(htmlUri, rawBody, scriptSource);
            if (inScript.Count > 0 || inHtml.Count > 0)
            {
                bool scriptContext = inScript.Count > 0;
                List<string> allReflected = inScript.Concat(inHtml).Distinct(StringComparer.OrdinalIgnoreCase).Take(10).ToList();
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A08ClientSourceExposure,
                    Title = scriptContext
                        ? $"Query Parameter Reflected Inside Inline <script> ({inScript.Count})"
                        : $"Passive Query Parameter Reflection in HTML ({allReflected.Count})",
                    TargetUrl = context.Endpoint.Url,
                    Severity = scriptContext ? Severity.Low : Severity.Info,
                    Confidence = ConfidenceLevel.Medium,
                    Summary = scriptContext
                        ? $"Captured query parameter values ({string.Join(", ", inScript)}) appear inside an inline <script> block. Review JS string/JSON escaping manually."
                        : $"Captured query parameter values ({string.Join(", ", allReflected)}) appear verbatim in the HTML response body. Verify context-aware escaping and CSP manually.",
                    SanitizedEvidence = $"Reflected parameter names: {string.Join(", ", allReflected)}" +
                                        (scriptContext ? $"\nReflected inside <script>: {string.Join(", ", inScript)}" : string.Empty),
                    Remediation = "Apply context-aware output encoding (HTML, attribute, JS, URL) for all reflected inputs and enforce a strict CSP."
                });
            }
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    private void AnalyzeJavaScriptSource(string url, string js, List<Finding> findings)
    {
        Match mapMatch = SourceMapRegex().Match(js);
        if (mapMatch.Success)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = "JavaScript Source Map Reference Exposed",
                TargetUrl = url,
                Severity = Severity.Low,
                Confidence = ConfidenceLevel.High,
                Summary = $"Bundle references source map '{mapMatch.Groups[1].Value}', which may expose original client source code and internal routes.",
                SanitizedEvidence = $"sourceMappingURL={mapMatch.Groups[1].Value}",
                Remediation = "Strip sourceMappingURL comments and restrict .map files from public production CDNs."
            });
        }

        Match keyMatch = ExposedKeyRegex().Match(js);
        if (keyMatch.Success)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = "Potential Hardcoded API Key/Token in Client Bundle",
                TargetUrl = url,
                Severity = Severity.High,
                Confidence = ConfidenceLevel.Medium,
                Summary = "Client-side JavaScript contains a pattern matching a third-party API key or secret token.",
                SanitizedEvidence = $"Matched secret pattern prefix in {url}: {keyMatch.Value[..Math.Min(8, keyMatch.Value.Length)]}***",
                Remediation = "Move secret credentials to server-side proxies and rotate any exposed keys."
            });
        }

        Match googleKey = GoogleBrowserKeyRegex().Match(js);
        if (googleKey.Success)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = "Google/Firebase Browser API Key in Client Bundle",
                TargetUrl = url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = "Client code embeds a Google API key (AIza...). These keys are public by design; it is only an issue if the key lacks HTTP referrer and API restrictions.",
                SanitizedEvidence = $"Matched AIza key prefix in {url}: {googleKey.Value[..8]}***",
                Remediation = "Restrict the key by HTTP referrer and to the APIs the app needs, in Google Cloud Console."
            });
        }

        var storageKeys = StorageReadRegex().Matches(js)
            .Select(m => $"{m.Groups[1].Value}:{m.Groups[2].Value}")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(8)
            .ToList();

        var routes = HiddenApiRouteRegex().Matches(js)
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(12)
            .ToList();

        if (storageKeys.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = "Client Storage Reads Detected in JS",
                TargetUrl = url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"Client code reads Web Storage ({string.Join(", ", storageKeys)}).",
                SanitizedEvidence = $"Storage keys: {string.Join(", ", storageKeys)}",
                Remediation = "Avoid storing bearer tokens or sensitive session secrets in localStorage/sessionStorage; prefer HttpOnly cookies."
            });
        }

        if (routes.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = $"Embedded API Routes Discovered in Client Source ({routes.Count})",
                TargetUrl = url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"Client code references internal/API routes: {string.Join(", ", routes)}.",
                SanitizedEvidence = $"Routes:\n{string.Join("\n", routes)}",
                Remediation = "Ensure all referenced API endpoints enforce server-side authentication and authorization; do not rely on client-side obscurity."
            });
        }

        var sinks = DomXssSinkRegex().Matches(js)
            .Select(NormalizeSinkLabel)
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(10)
            .ToList();

        var sources = DomXssSourceRegex().Matches(js)
            .Select(m => m.Groups["src"].Success ? m.Groups["src"].Value : "message-listener")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(10)
            .ToList();

        bool hasUncheckedMessageListener = HasMessageListenerWithoutOriginCheck(js);

        if (sinks.Count > 0 && sources.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = $"DOM XSS Surface: Sources & Sinks Co-located ({sinks.Count} sinks, {sources.Count} sources)",
                TargetUrl = url,
                Severity = hasUncheckedMessageListener ? Severity.Medium : Severity.Low,
                Confidence = ConfidenceLevel.Low,
                Summary = $"Client code references both untrusted DOM sources ({string.Join(", ", sources)}) and dangerous sinks ({string.Join(", ", sinks)})." +
                          (hasUncheckedMessageListener ? " A 'message' listener was observed without a nearby '.origin' check." : string.Empty) +
                          " Manual data-flow review is required.",
                SanitizedEvidence = $"Sources: {string.Join(", ", sources)}\nSinks: {string.Join(", ", sinks)}",
                Remediation = "Avoid unsafe DOM sinks (use textContent/framework bindings), sanitize untrusted HTML with an up-to-date sanitizer, and validate event.origin in postMessage handlers."
            });
        }
        else if (sinks.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A08ClientSourceExposure,
                Title = $"DOM XSS Candidate Sinks in Client Source ({sinks.Count})",
                TargetUrl = url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.Low,
                Summary = $"Client code uses potentially unsafe DOM/eval sinks ({string.Join(", ", sinks)}). Review whether untrusted data reaches them.",
                SanitizedEvidence = $"Sinks: {string.Join(", ", sinks)}",
                Remediation = "Replace unsafe HTML/eval sinks with safe DOM APIs or context-aware encoding/sanitization."
            });
        }
    }

    private static string NormalizeSinkLabel(Match m)
    {
        if (m.Groups["wildcardPm"].Success)
        {
            return "postMessage(*)";
        }

        string raw = Regex.Replace(m.Groups["sink"].Value.Trim(), @"\s+", " ");
        return raw is "innerHTML" or "outerHTML" ? $"{raw}=" : raw;
    }

    private static bool HasMessageListenerWithoutOriginCheck(string js)
    {
        MatchCollection matches = MessageListenerWindowRegex().Matches(js);
        if (matches.Count == 0)
        {
            return false;
        }
        return matches.Any(m => !m.Value.Contains(".origin", StringComparison.OrdinalIgnoreCase));
    }

    private static string ExtractInlineScripts(string html) =>
        string.Join('\n', HtmlScriptBlockRegex().Matches(html).Select(m => m.Groups[1].Value));

    private static bool IsJsResponse(EndpointContext context) =>
        (context.ResponseHeaders.TryGetValue("Content-Type", out string? ct) &&
         (ct.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
          ct.Contains("ecmascript", StringComparison.OrdinalIgnoreCase))) ||
        (Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? u) &&
         u.AbsolutePath.EndsWith(".js", StringComparison.OrdinalIgnoreCase));

    private static bool IsHtmlResponse(EndpointContext context) =>
        context.ResponseHeaders.TryGetValue("Content-Type", out string? ct) &&
        ct.Contains("html", StringComparison.OrdinalIgnoreCase);

    private static (List<string> InHtml, List<string> InScript) FindReflectedQueryParams(
        Uri uri,
        string htmlBody,
        string inlineScripts)
    {
        var inHtml = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var inScript = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach ((string key, string value) in UrlSafety.QueryPairs(uri))
        {
            if (string.IsNullOrWhiteSpace(key) || value.Length < 5)
            {
                continue;
            }

            if (BenignTrackingKeys.Contains(key) && SimpleAlphaNumRegex().IsMatch(value))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(inlineScripts) && inlineScripts.Contains(value, StringComparison.Ordinal))
            {
                inScript.Add(key);
            }
            else if (htmlBody.Contains(value, StringComparison.Ordinal))
            {
                inHtml.Add(key);
            }
        }

        return (inHtml.Take(10).ToList(), inScript.Take(10).ToList());
    }
}
