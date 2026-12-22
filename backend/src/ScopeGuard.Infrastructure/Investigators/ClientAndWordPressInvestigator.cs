using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// A06: Passive detection of frontend JS library versions (cross-checked via OSV.dev public API)
/// and passive WordPress detection (wp-content/, wp-includes/, generator meta, /wp-json/, plugins/themes,
/// and public /wp-json/wp/v2/users enumeration check).
/// </summary>
public sealed partial class ClientAndWordPressInvestigator(
    IHttpClientFactory httpClientFactory,
    IRateLimitedHttpClient rateLimitedHttpClient) : IVulnerabilityInvestigator
{
    [GeneratedRegex(@"<meta\s+[^>]*name=[""']generator[""'][^>]*content=[""']WordPress\s*([0-9.]+)?[""']", RegexOptions.IgnoreCase)]
    private static partial Regex WordPressGeneratorRegex();

    [GeneratedRegex(@"wp-content/plugins/([a-zA-Z0-9_-]+)/[^""'\s>?]+(?:\?[^""'\s>]*?ver=([0-9.]+))?", RegexOptions.IgnoreCase)]
    private static partial Regex WordPressPluginRegex();

    [GeneratedRegex(@"wp-content/themes/([a-zA-Z0-9_-]+)/[^""'\s>?]+(?:\?[^""'\s>]*?ver=([0-9.]+))?", RegexOptions.IgnoreCase)]
    private static partial Regex WordPressThemeRegex();

    [GeneratedRegex(@"(jquery|lodash|angular|react|vue|bootstrap|dompurify|marked|handlebars|mustache|sanitize-html)[@/-]([0-9]+\.[0-9]+\.[0-9]+)", RegexOptions.IgnoreCase)]
    private static partial Regex JsLibraryVersionRegex();

    // vivem uma análise: um aviso de WordPress e uma consulta a /wp-json/wp/v2/users por origem,
    // e uma consulta ao OSV por biblioteca e versão
    private readonly ConcurrentDictionary<string, byte> _wordPressOrigins = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Task<List<string>>> _osvCache = new(StringComparer.OrdinalIgnoreCase);

    public string Id => "A06-ClientAndWordPress";
    public string Category => nameof(InvestigatorCategory.A06VulnerableComponents);

    public bool CanInvestigate(EndpointContext context) =>
        !string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody);

    public async Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        string body = context.Endpoint.ResponseBody!;

        // 1. Passive WordPress Detection from HTML / headers
        WordPressDetectionResult wp = AnalyzeWordPressHtml(body);
        Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? pageUri);
        string wpKey = pageUri?.GetLeftPart(UriPartial.Authority) ?? context.Endpoint.Url;
        if (wp.IsWordPress && _wordPressOrigins.TryAdd(wpKey, 0))
        {
            var details = new List<string>();
            if (!string.IsNullOrEmpty(wp.CoreVersion)) details.Add($"Core v{wp.CoreVersion}");
            if (wp.Plugins.Count > 0) details.Add($"Plugins: {string.Join(", ", wp.Plugins)}");
            if (wp.Themes.Count > 0) details.Add($"Themes: {string.Join(", ", wp.Themes)}");

            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.A06VulnerableComponents,
                Title = string.IsNullOrEmpty(wp.CoreVersion)
                    ? "WordPress Installation Detected (Passive HTML Analysis)"
                    : $"WordPress {wp.CoreVersion} Detected with Public Component Metadata",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.Info,
                Confidence = ConfidenceLevel.High,
                Summary = $"Detected WordPress indicators in public HTML. {(details.Count > 0 ? string.Join(" | ", details) : "Indicators: wp-content/wp-includes.")}",
                SanitizedEvidence = $"URL: {context.Endpoint.Url}\n{string.Join("\n", details)}",
                Remediation = "Keep WordPress core, plugins, and themes updated, and remove version query strings and generator meta tags if not required."
            });

            // Light passive check of /wp-json/wp/v2/users if in-scope
            if (Uri.TryCreate(context.Endpoint.Url, UriKind.Absolute, out Uri? uri))
            {
                string usersUrl = $"{uri.Scheme}://{uri.Authority}/wp-json/wp/v2/users";
                HttpResponseMessage? usersResp;
                try
                {
                    usersResp = await rateLimitedHttpClient.SendReadOnlyAsync(
                        HttpMethod.Get,
                        usersUrl,
                        context.Project.ScopeRules,
                        context.Project.MaxRequestsPerSecondPerHost,
                        ct: ct);
                }
                catch (ScopeBlockedException)
                {
                    usersResp = null; // /wp-json bloqueado no escopo do projeto
                }
                using HttpResponseMessage? disposeUsers = usersResp;

                if (usersResp is not null && usersResp.IsSuccessStatusCode)
                {
                    string usersJson = await usersResp.Content.ReadAsStringAsync(ct);
                    if (usersJson.TrimStart().StartsWith('[') && usersJson.Contains("\"slug\"", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new Finding
                        {
                            InvestigatorId = Id,
                            Category = InvestigatorCategory.A06VulnerableComponents,
                            Title = "WordPress Public User Enumeration via /wp-json/wp/v2/users",
                            TargetUrl = usersUrl,
                            Severity = Severity.Low,
                            Confidence = ConfidenceLevel.Confirmed,
                            Summary = "The WordPress REST API publicly exposes registered user accounts/slugs without authentication.",
                            SanitizedEvidence = $"GET {usersUrl} -> {(int)usersResp.StatusCode}",
                            Remediation = "Restrict /wp-json/wp/v2/users to authenticated administrators if public author listing is not intended."
                        });
                    }
                }
            }
        }

        // 2. JS Library Version Detection + OSV.dev CVE lookup
        var detectedLibs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in JsLibraryVersionRegex().Matches(body))
        {
            detectedLibs.TryAdd(m.Groups[1].Value.ToLowerInvariant(), m.Groups[2].Value);
        }

        foreach ((string lib, string version) in detectedLibs.Take(5))
        {
            string package = NpmPackage(lib, version);
            List<string> cves = await _osvCache.GetOrAdd($"{package}@{version}", _ => QueryOsvVulnerabilitiesAsync(package, version, ct));
            if (cves.Count > 0)
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.A06VulnerableComponents,
                    Title = $"Outdated JS Library '{lib}@{version}' with Known Advisories",
                    TargetUrl = context.Endpoint.Url,
                    Severity = Severity.Medium,
                    Confidence = ConfidenceLevel.Medium,
                    Summary = $"Detected {lib} {version} referenced in client response; OSV.dev lists advisories: {string.Join(", ", cves.Take(5))}.",
                    SanitizedEvidence = $"Component: {lib}@{version}\nAdvisories: {string.Join(", ", cves.Take(5))}",
                    Remediation = $"Upgrade {lib} to a patched release."
                });
            }
        }

        return findings;
    }

    /// <summary>Nome do pacote no npm. "angular" é o AngularJS (1.x); do 2 em diante, @angular/core.</summary>
    public static string NpmPackage(string lib, string version) =>
        lib == "angular" && int.TryParse(version.Split('.')[0], out int major) && major >= 2 ? "@angular/core" : lib;

    public static WordPressDetectionResult AnalyzeWordPressHtml(string html)
    {
        if (string.IsNullOrWhiteSpace(html))
        {
            return new WordPressDetectionResult(false, null, [], []);
        }

        bool hasWpPaths = html.Contains("wp-content/", StringComparison.OrdinalIgnoreCase) ||
                          html.Contains("wp-includes/", StringComparison.OrdinalIgnoreCase) ||
                          html.Contains("/wp-json/", StringComparison.OrdinalIgnoreCase);

        Match genMatch = WordPressGeneratorRegex().Match(html);
        string? coreVersion = genMatch.Success && genMatch.Groups[1].Success
            ? genMatch.Groups[1].Value
            : null;

        var plugins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in WordPressPluginRegex().Matches(html))
        {
            string slug = m.Groups[1].Value;
            string ver = m.Groups[2].Success ? $"@{m.Groups[2].Value}" : string.Empty;
            plugins.Add($"{slug}{ver}");
        }

        var themes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in WordPressThemeRegex().Matches(html))
        {
            string slug = m.Groups[1].Value;
            string ver = m.Groups[2].Success ? $"@{m.Groups[2].Value}" : string.Empty;
            themes.Add($"{slug}{ver}");
        }

        bool isWp = hasWpPaths || genMatch.Success || plugins.Count > 0 || themes.Count > 0;
        return new WordPressDetectionResult(isWp, coreVersion, plugins.ToList(), themes.ToList());
    }

    private async Task<List<string>> QueryOsvVulnerabilitiesAsync(string packageName, string version, CancellationToken ct)
    {
        try
        {
            HttpClient client = httpClientFactory.CreateClient("OsvApi");
            using var resp = await client.PostAsJsonAsync(
                "https://api.osv.dev/v1/query",
                new { version, package = new { name = packageName, ecosystem = "npm" } },
                ct);

            if (!resp.IsSuccessStatusCode)
            {
                return [];
            }

            using JsonDocument doc = await resp.Content.ReadFromJsonAsync<JsonDocument>(cancellationToken: ct)
                ?? throw new InvalidOperationException();
            if (!doc.RootElement.TryGetProperty("vulns", out JsonElement vulns) ||
                vulns.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var ids = new List<string>();
            foreach (JsonElement v in vulns.EnumerateArray().Take(5))
            {
                if (v.TryGetProperty("id", out JsonElement idEl) && idEl.GetString() is string id)
                {
                    ids.Add(id);
                }
            }
            return ids;
        }
        catch
        {
            return [];
        }
    }

    public sealed record WordPressDetectionResult(
        bool IsWordPress,
        string? CoreVersion,
        IReadOnlyList<string> Plugins,
        IReadOnlyList<string> Themes);
}
