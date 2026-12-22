using System.Text.Json;
using System.Text.RegularExpressions;
using CliWrap;
using CliWrap.Buffered;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Infrastructure.Recon;

/// <summary>
/// Recon leve: robots.txt, sitemap.xml, links da página inicial e um crawl curto (profundidade 2, até 30 páginas),
/// tudo pelo IRateLimitedHttpClient. O subfinder é opcional e só consulta fontes passivas, sem tocar o alvo.
/// </summary>
public sealed partial class ReconDiscoveryService(
    IRateLimitedHttpClient httpClient,
    IScopeValidator scopeValidator,
    IScopeGuardStore store) : IReconDiscoveryService
{
    [GeneratedRegex(@"<loc>\s*(https?://[^<\s]+)\s*</loc>", RegexOptions.IgnoreCase)]
    private static partial Regex SitemapLocRegex();

    [GeneratedRegex(@"(?:href|src|action)=[""']([^""'#\s>]+)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex HtmlLinkRegex();

    [GeneratedRegex(@"[""'](/(?:api|v[0-9]+|graphql|rest)/[a-zA-Z0-9_/?=&.{}-]+)[""']")]
    private static partial Regex ApiPathRegex();

    public async Task<ReconResult> DiscoverAsync(Guid projectId, RunReconRequest request, CancellationToken ct)
    {
        Project project = await store.GetProjectAsync(projectId, ct)
            ?? throw new KeyNotFoundException($"Project '{projectId}' not found.");

        string seedUrl = ResolveSeedUrl(project, request.SeedUrl)
            ?? throw new ArgumentException(
                "Nenhuma URL inicial dentro do escopo. Libere um host exato (ex.: app.alvo.com) ou importe uma captura.");

        scopeValidator.EnsureAllowedOrThrow(seedUrl, project.ScopeRules);
        var seedUri = new Uri(seedUrl);

        var toolsUsed = new List<string> { "PassiveHttp(robots/sitemap/html)" };
        var candidateUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { seedUri.ToString() };
        var discoveredResponses = new Dictionary<string, (int Status, string Body, Dictionary<string, string> Headers)>(
            StringComparer.OrdinalIgnoreCase);

        string origin = $"{seedUri.Scheme}://{seedUri.Authority}";

        // 1. Fetch seed page HTML and extract links/scripts
        if (await TryGetAsync(project, seedUri.ToString(), ct) is { } seed)
        {
            discoveredResponses[seedUri.ToString()] = seed;
            foreach (string extracted in ExtractLinksFromHtml(seedUri, seed.Body))
            {
                candidateUrls.Add(extracted);
            }
        }

        // 2. Fetch robots.txt and parse Allow/Disallow/Sitemap entries
        string robotsUrl = origin + "/robots.txt";
        if (await TryGetAsync(project, robotsUrl, ct) is { Status: >= 200 and < 300 } robots)
        {
            discoveredResponses[robotsUrl] = robots;
            foreach (string pathOrUrl in ParseRobotsTxt(origin, robots.Body))
            {
                candidateUrls.Add(pathOrUrl);
            }
        }

        // 3. Fetch sitemap.xml (and any sitemaps referenced in robots.txt)
        List<string> sitemapUrls = candidateUrls
            .Where(u => u.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) && u.Contains("sitemap", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (!sitemapUrls.Contains(origin + "/sitemap.xml", StringComparer.OrdinalIgnoreCase))
        {
            sitemapUrls.Add(origin + "/sitemap.xml");
        }

        foreach (string smUrl in sitemapUrls.Take(3))
        {
            if (await TryGetAsync(project, smUrl, ct) is { Status: >= 200 and < 300 } sitemap)
            {
                discoveredResponses[smUrl] = sitemap;
                foreach (string loc in ParseSitemapXml(sitemap.Body))
                {
                    candidateUrls.Add(loc);
                }
            }
        }

        // 3.5 OpenAPI/Swagger discovery: extrai rotas de contratos públicos
        foreach (string specPath in new[] { "/openapi.json", "/v3/api-docs", "/api-docs" })
        {
            string specUrl = origin + specPath;
            if (await TryGetAsync(project, specUrl, ct) is { Status: >= 200 and < 300 } spec)
            {
                IReadOnlyList<string> specRoutes = ParseOpenApiPaths(origin, spec.Body);
                if (specRoutes.Count > 0)
                {
                    toolsUsed.Add($"OpenAPI({specPath})");
                    discoveredResponses[specUrl] = spec;
                    foreach (string route in specRoutes)
                    {
                        candidateUrls.Add(route);
                    }
                    break;
                }
            }
        }

        // 4. Optional: subfinder (fontes passivas de terceiros; nenhuma requisição ao alvo)
        if (request.UseSubfinder && await IsCliAvailableAsync("subfinder", "-version", ct))
        {
            toolsUsed.Add("subfinder");
            foreach (string sub in await RunSubfinderAsync(seedUri.Host, ct))
            {
                candidateUrls.Add($"https://{sub}");
            }
        }

        // 5. Crawl curto pelo cliente do projeto: Scope Gate, denylist e rate limit em cada página
        if (request.Crawl)
        {
            toolsUsed.Add($"Crawl(depth {MaxCrawlDepth}, max {MaxCrawlPages})");
            await CrawlAsync(project, candidateUrls, discoveredResponses, ct);
        }

        // 6. Strict Scope Gate filtering before persisting
        var endpoints = new List<DiscoveredEndpoint>();
        int skipped = 0;

        foreach (string url in candidateUrls)
        {
            if (!scopeValidator.Validate(url, project.ScopeRules).IsAllowed)
            {
                skipped++;
                continue;
            }

            int status = 0;
            string? body = null;
            Dictionary<string, string> headers = HeaderMap.Create();
            if (discoveredResponses.TryGetValue(url, out var captured))
            {
                status = captured.Status;
                body = captured.Body;
                headers = captured.Headers;
            }

            endpoints.Add(new DiscoveredEndpoint
            {
                ProjectId = projectId,
                Method = "GET",
                Url = url,
                SourceSession = SessionKind.Unauthenticated,
                StatusCode = status,
                RequestHeadersJson = "{}",
                ResponseHeadersJson = JsonSerializer.Serialize(headers),
                ResponseBody = body
            });
        }

        int saved = await store.AddEndpointsAsync(endpoints, ct);
        return new ReconResult(saved, skipped, toolsUsed, endpoints);
    }

    /// <summary>
    /// A URL pedida vale como está. Sem ela, usa a primeira candidata que o escopo libera: a URL do programa costuma
    /// ser a página de regras em outra plataforma.
    /// </summary>
    public string? ResolveSeedUrl(Project project, string? requestedSeedUrl) =>
        string.IsNullOrWhiteSpace(requestedSeedUrl)
            ? SeedCandidates(project).FirstOrDefault(url => scopeValidator.Validate(url, project.ScopeRules).IsAllowed)
            : WithScheme(requestedSeedUrl);

    private static IEnumerable<string> SeedCandidates(Project project)
    {
        if (!string.IsNullOrWhiteSpace(project.ProgramUrl))
        {
            yield return WithScheme(project.ProgramUrl);
        }

        foreach (DiscoveredEndpoint ep in project.Endpoints.OrderBy(e => e.DiscoveredAtUtc))
        {
            if (EndpointUrl.Origin(ep.Url) is { } origin)
            {
                yield return origin;
            }
        }

        foreach (ScopeRule rule in project.ScopeRules.Where(r => r.IsAllowlist))
        {
            if (ScopePattern.TryParse(rule.Pattern, true, out ScopePattern p, out _) && !p.Wildcard)
            {
                yield return WithScheme(p.ToString());
            }
        }
    }

    // "alvo.com:8443" é uma URI absoluta válida, de esquema "alvo.com": por isso o teste é pelo "://"
    private static string WithScheme(string url) =>
        url.Contains("://", StringComparison.Ordinal) ? url.Trim() : $"https://{url.Trim()}";

    public static IReadOnlyList<string> ParseRobotsTxt(string origin, string robotsContent)
    {
        var urls = new List<string>();
        foreach (string rawLine in robotsContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Split('#', 2)[0].Trim();
            if (line.StartsWith("Allow:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Disallow:", StringComparison.OrdinalIgnoreCase))
            {
                string path = line[(line.IndexOf(':') + 1)..].Trim();
                if (!string.IsNullOrEmpty(path) && path != "/" && path.StartsWith('/'))
                {
                    string clean = path.TrimEnd('*');
                    if (Uri.TryCreate(origin + clean, UriKind.Absolute, out Uri? u))
                    {
                        urls.Add(u.ToString());
                    }
                }
            }
            else if (line.StartsWith("Sitemap:", StringComparison.OrdinalIgnoreCase))
            {
                string sm = line["Sitemap:".Length..].Trim();
                if (Uri.TryCreate(sm, UriKind.Absolute, out Uri? u))
                {
                    urls.Add(u.ToString());
                }
            }
        }
        return urls;
    }

    public static IReadOnlyList<string> ParseSitemapXml(string xmlContent) =>
        SitemapLocRegex().Matches(xmlContent)
            .Select(m => m.Groups[1].Value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(100)
            .ToList();

    public static IReadOnlyList<string> ExtractLinksFromHtml(Uri baseUri, string html)
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in HtmlLinkRegex().Matches(html))
        {
            string raw = m.Groups[1].Value.Trim();
            if (raw.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (Uri.TryCreate(baseUri, raw, out Uri? resolved))
            {
                results.Add(resolved.ToString());
            }
        }

        foreach (Match m in ApiPathRegex().Matches(html))
        {
            if (Uri.TryCreate(baseUri, m.Groups[1].Value, out Uri? resolved))
            {
                results.Add(resolved.ToString());
            }
        }

        return results.Take(120).ToList();
    }

    private static async Task<bool> IsCliAvailableAsync(string tool, string args, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            CommandResult result = await Cli.Wrap(tool)
                .WithArguments(args)
                .WithValidation(CommandResultValidation.None)
                .ExecuteAsync(cts.Token);
            return result.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<IReadOnlyList<string>> RunSubfinderAsync(string domain, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(30));
            BufferedCommandResult res = await Cli.Wrap("subfinder")
                .WithArguments(["-d", domain, "-silent"])
                .WithValidation(CommandResultValidation.None)
                .ExecuteBufferedAsync(cts.Token);

            return res.StandardOutput
                .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(50)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    public static IReadOnlyList<string> ParseOpenApiPaths(string origin, string json)
    {
        var urls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(json) || !json.TrimStart().StartsWith('{'))
        {
            return [];
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("paths", out JsonElement pathsEl) ||
                pathsEl.ValueKind != JsonValueKind.Object)
            {
                return [];
            }

            string basePrefix = ResolveOpenApiBaseUrl(origin, doc.RootElement);

            foreach (JsonProperty prop in pathsEl.EnumerateObject().Take(150))
            {
                string path = prop.Name;
                if (!path.StartsWith('/') || path.Contains('{'))
                {
                    continue;
                }
                if (Uri.TryCreate(basePrefix + path, UriKind.Absolute, out Uri? u))
                {
                    urls.Add(u.ToString());
                }
            }
        }
        catch (JsonException)
        {
            return [];
        }

        return urls.ToList();
    }

    private static string ResolveOpenApiBaseUrl(string origin, JsonElement root)
    {
        string trimmedOrigin = origin.TrimEnd('/');

        // OpenAPI 3.x: servers[0].url (relativo como "/api/v2" ou absoluto)
        if (root.TryGetProperty("servers", out JsonElement servers) &&
            servers.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement srv in servers.EnumerateArray())
            {
                if (srv.ValueKind == JsonValueKind.Object &&
                    srv.TryGetProperty("url", out JsonElement urlEl) &&
                    urlEl.GetString() is { Length: > 0 } srvUrl &&
                    !srvUrl.Contains('{'))
                {
                    if (srvUrl.StartsWith('/'))
                    {
                        return trimmedOrigin + srvUrl.TrimEnd('/');
                    }
                    if (Uri.TryCreate(srvUrl, UriKind.Absolute, out Uri? abs))
                    {
                        return abs.ToString().TrimEnd('/');
                    }
                }
            }
        }

        // Swagger 2.0: basePath (ex.: "/v2")
        if (root.TryGetProperty("basePath", out JsonElement basePathEl) &&
            basePathEl.GetString() is { Length: > 0 } basePath &&
            basePath.StartsWith('/'))
        {
            return trimmedOrigin + basePath.TrimEnd('/');
        }

        return trimmedOrigin;
    }

    public static IReadOnlyList<string> ExtractApiPathsFromJs(Uri baseUri, string js)
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in ApiPathRegex().Matches(js))
        {
            string path = m.Groups[1].Value;
            if (!path.Contains('{') && Uri.TryCreate(baseUri, path, out Uri? resolved))
            {
                results.Add(resolved.ToString());
            }
        }
        return results.Take(100).ToList();
    }

    private const int MaxCrawlDepth = 2;
    private const int MaxCrawlPages = 30;

    private static readonly HashSet<string> SkippedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".eot",
        ".pdf", ".zip", ".gz", ".mp4", ".mp3", ".webm", ".avi", ".mov", ".dmg", ".exe"
    };

    /// <summary>Busca as páginas candidatas e segue os links das que forem HTML, até a profundidade e o teto.</summary>
    private async Task CrawlAsync(
        Project project,
        HashSet<string> candidateUrls,
        Dictionary<string, (int Status, string Body, Dictionary<string, string> Headers)> responses,
        CancellationToken ct)
    {
        var queue = new Queue<(string Url, int Depth)>(candidateUrls.Select(u => (u, 1)));
        var visited = new HashSet<string>(responses.Keys, StringComparer.OrdinalIgnoreCase);
        int fetched = 0;

        while (queue.Count > 0 && fetched < MaxCrawlPages)
        {
            (string url, int depth) = queue.Dequeue();
            if (!visited.Add(url) || !IsCrawlable(url, project))
            {
                continue;
            }

            fetched++;
            if (await TryGetAsync(project, url, ct) is not { } page)
            {
                continue;
            }

            responses[url] = page;
            string contentType = page.Headers.TryGetValue("Content-Type", out string? type) ? type : string.Empty;
            bool isHtml = contentType.Contains("html", StringComparison.OrdinalIgnoreCase);
            bool isJs = contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
                        url.EndsWith(".js", StringComparison.OrdinalIgnoreCase);

            if (isJs)
            {
                foreach (string apiRoute in ExtractApiPathsFromJs(new Uri(url), page.Body))
                {
                    candidateUrls.Add(apiRoute);
                }
                continue;
            }

            if (!isHtml || depth >= MaxCrawlDepth)
            {
                continue;
            }

            foreach (string link in ExtractLinksFromHtml(new Uri(url), page.Body))
            {
                candidateUrls.Add(link);
                queue.Enqueue((link, depth + 1));
            }
        }
    }

    private bool IsCrawlable(string url, Project project) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) &&
        !SkippedExtensions.Contains(Path.GetExtension(uri.AbsolutePath)) &&
        !UrlSafety.HasOneTimeToken(url) &&
        scopeValidator.Validate(url, project.ScopeRules).IsAllowed;

    /// <summary>GET pelo cliente do projeto. Fora do escopo ou sem resposta, devolve null.</summary>
    private async Task<(int Status, string Body, Dictionary<string, string> Headers)?> TryGetAsync(
        Project project, string url, CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage? resp = await httpClient.SendReadOnlyAsync(
                HttpMethod.Get, url, project.ScopeRules, project.MaxRequestsPerSecondPerHost, ct: ct);
            if (resp is null)
            {
                return null;
            }
            return ((int)resp.StatusCode, await resp.Content.ReadAsStringAsync(ct), ExtractHeaders(resp));
        }
        catch (ScopeBlockedException)
        {
            return null;
        }
    }

    private static Dictionary<string, string> ExtractHeaders(HttpResponseMessage resp)
    {
        Dictionary<string, string> headers = HeaderMap.Create();
        foreach (var h in resp.Headers.Concat(resp.Content.Headers))
        {
            foreach (string value in h.Value)
            {
                HeaderMap.Add(headers, h.Key, value);
            }
        }
        return headers;
    }
}
