using System.Collections.Concurrent;
using System.Text.Json;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// API1 / A01: Deterministic comparison across Account A, Account B, and Unauthenticated responses,
/// plus detection of unexpected HTTP methods (Allow header) and Mass Assignment candidate fields.
/// </summary>
public sealed class AuthDiffInvestigator(
    IJsonAuthDiffService diffService,
    IRateLimitedHttpClient httpClient) : IVulnerabilityInvestigator
{
    private static readonly HashSet<string> MassAssignmentCandidateKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "role", "roles", "isAdmin", "is_admin", "admin", "permissions", "tier", "plan",
        "verified", "is_verified", "balance", "credit", "ownerId", "owner_id", "userId", "user_id"
    };

    private static readonly HashSet<string> GenericKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "name", "role", "roles", "permissions"
    };

    // o investigador vive o tempo de uma análise: um GET anônimo por URL, comparado com a captura de cada conta.
    // Lazy porque as rotas são analisadas em paralelo
    private readonly ConcurrentDictionary<string, Lazy<Task<(string Body, int Status)?>>> _anonymousReplays =
        new(StringComparer.Ordinal);

    public string Id => "API1-AuthDiff";
    public string Category => nameof(InvestigatorCategory.Api1BrokenObjectLevelAuth);

    public bool CanInvestigate(EndpointContext context) =>
        !string.IsNullOrWhiteSpace(context.Endpoint.Url);

    public async Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        DiscoveredEndpoint ep = context.Endpoint;

        // 1. Compare Account A vs Account B / Unauthenticated captured endpoints for same route or template
        List<DiscoveredEndpoint> siblingEndpoints = context.AllProjectEndpoints
            .Where(e => e.Id != ep.Id &&
                        string.Equals(e.Method, ep.Method, StringComparison.OrdinalIgnoreCase) &&
                        SameRouteTemplate(e.Url, ep.Url))
            .ToList();

        foreach (DiscoveredEndpoint sibling in siblingEndpoints)
        {
            if (ep.SourceSession == SessionKind.AccountA &&
                sibling.SourceSession is SessionKind.AccountB or SessionKind.Unauthenticated &&
                sibling.StatusCode is >= 200 and < 300 &&
                !string.IsNullOrWhiteSpace(ep.ResponseBody) &&
                !string.IsNullOrWhiteSpace(sibling.ResponseBody))
            {
                bool exactResource = ExactSameResource(ep.Url, sibling.Url);
                JsonDiffResult diff = diffService.Compare(ep.ResponseBody, sibling.ResponseBody);

                // Se os IDs na URL são distintos (/users/123 vs /users/456), ter o mesmo schema JSON é o esperado;
                // só há BOLA se valores sensíveis não-triviais coincidirem entre recursos distintos.
                bool isVulnerable = exactResource ? diff.HasAuthOverlap : diff.MatchingSensitiveValues.Count > 0;
                if (isVulnerable)
                {
                    findings.Add(new Finding
                    {
                        InvestigatorId = Id,
                        Category = InvestigatorCategory.Api1BrokenObjectLevelAuth,
                        Title = $"Potential BOLA/IDOR ({ep.SourceSession} vs {sibling.SourceSession})",
                        TargetUrl = ep.Url,
                        Severity = sibling.SourceSession == SessionKind.Unauthenticated ? Severity.Critical : Severity.High,
                        Confidence = diff.MatchingSensitiveValues.Count > 0 ? ConfidenceLevel.High : ConfidenceLevel.Medium,
                        Summary = $"{diff.Summary} Keys: {string.Join(", ", diff.SensitiveOverlappingKeys.Take(6))}.",
                        SanitizedEvidence = $"Session: {ep.SourceSession}\nEndpoint: {ep.Method} {ep.Url}\nBaseline: {ep.SourceSession} ({ep.StatusCode})\nComparison: {sibling.SourceSession} ({sibling.Url} -> {sibling.StatusCode})\nMatching values: {string.Join(", ", diff.MatchingSensitiveValues.Take(5))}",
                        Remediation = "Enforce object-level ownership checks on the server using the authenticated principal rather than client-supplied IDs."
                    });
                }
            }
        }

        // links de uso único (reset, confirmação, login mágico) nunca são repetidos: a repetição os consumiria
        bool replayable = !UrlSafety.HasOneTimeToken(ep.Url);

        // 2. Replay só-leitura de rota autenticada: com a outra conta (A→B e B→A) e sem credencial
        if (replayable &&
            ep.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
            ep.SourceSession != SessionKind.Unauthenticated &&
            !string.IsNullOrWhiteSpace(ep.ResponseBody))
        {
            SessionKind other = ep.SourceSession == SessionKind.AccountA ? SessionKind.AccountB : SessionKind.AccountA;

            // a credencial só vai para a mesma origem de onde foi capturada
            string? origin = EndpointUrl.Origin(ep.Url);
            SessionProfile? otherSession = context.Sessions.FirstOrDefault(s =>
                s.Kind == other && origin is not null &&
                string.Equals(s.Origin, origin, StringComparison.OrdinalIgnoreCase));

            if (otherSession is not null &&
                Match(ep, await GetAsync(context, HeaderMap.Parse(otherSession.HeadersJson), ct)) is { } cross)
            {
                string owner = AccountName(ep.SourceSession);
                findings.Add(ReplayFinding(ep, Severity.High,
                    $"Cross-Account Data Access via Read-Only Replay ({owner} vs {AccountName(other)})",
                    AccountName(other), cross,
                    "Verify resource ownership for the authenticated user on every GET/object endpoint."));
            }

            Lazy<Task<(string Body, int Status)?>> request = _anonymousReplays.GetOrAdd(
                ep.Url, _ => new(() => GetAsync(context, null, ct)));
            if (Match(ep, await request.Value) is { } anonymous)
            {
                findings.Add(ReplayFinding(ep, Severity.Critical,
                    "Authenticated Data Returned Without Credentials via Read-Only Replay",
                    "a request without credentials", anonymous,
                    "Require authentication on this endpoint and enforce ownership checks on the server."));
            }
        }

        // 3. Read-only OPTIONS check for unexpected HTTP methods advertised in Allow header
        if (replayable && ep.Method.Equals("GET", StringComparison.OrdinalIgnoreCase))
        {
            using HttpResponseMessage? optResp = await httpClient.SendReadOnlyAsync(
                HttpMethod.Options, ep.Url, context.Project.ScopeRules, context.Project.MaxRequestsPerSecondPerHost, ct: ct);

            if (optResp is not null &&
                optResp.Content.Headers.Allow.Count > 0)
            {
                string[] unexpected = optResp.Content.Headers.Allow
                    .Where(v => v.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
                                v.Equals("DELETE", StringComparison.OrdinalIgnoreCase) ||
                                v.Equals("PATCH", StringComparison.OrdinalIgnoreCase) ||
                                v.Equals("TRACE", StringComparison.OrdinalIgnoreCase))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();

                if (unexpected.Length > 0)
                {
                    findings.Add(new Finding
                    {
                        InvestigatorId = Id,
                        Category = InvestigatorCategory.Api1BrokenObjectLevelAuth,
                        Title = $"Unexpected HTTP Methods Advertised via OPTIONS ({string.Join(", ", unexpected)})",
                        TargetUrl = ep.Url,
                        Severity = unexpected.Contains("TRACE", StringComparer.OrdinalIgnoreCase) ? Severity.Medium : Severity.Info,
                        Confidence = ConfidenceLevel.High,
                        Summary = $"OPTIONS {ep.Url} advertised mutating/diagnostic methods in Allow header: {string.Join(", ", optResp.Content.Headers.Allow)}.",
                        SanitizedEvidence = $"OPTIONS {ep.Url} -> {(int)optResp.StatusCode}\nAllow: {string.Join(", ", optResp.Content.Headers.Allow)}",
                        Remediation = "Disable TRACE and restrict PUT/DELETE/PATCH methods unless explicitly required and authorized."
                    });
                }
            }
        }

        // 4. Detect potential Mass Assignment fields in captured request JSON
        if (!string.IsNullOrWhiteSpace(ep.RequestBody))
        {
            List<string> massFields = FindMassAssignmentKeys(ep.RequestBody);
            if (massFields.Count > 0)
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.Api1BrokenObjectLevelAuth,
                    Title = "Potential Mass Assignment Candidate Fields in Request Body",
                    TargetUrl = ep.Url,
                    Severity = Severity.Medium,
                    Confidence = ConfidenceLevel.Low,
                    Summary = $"Request body contains privileged/ownership fields ({string.Join(", ", massFields)}) that should be reviewed for server-side allowlisting.",
                    SanitizedEvidence = $"{ep.Method} {ep.Url} contains keys: {string.Join(", ", massFields)}",
                    Remediation = "Bind request payloads to explicit DTOs and reject or ignore privileged fields like role, isAdmin, balance, or userId."
                });
            }
        }

        return findings;
    }

    /// <summary>
    /// Caminhos com o mesmo valor sensível nas duas respostas. Formato igual não basta (/me devolve o de cada um)
    /// e id ou nome iguais também não (catálogo público).
    /// </summary>
    public static string[] SensitiveMatches(JsonDiffResult diff) => diff.MatchingSensitiveValues
        .Select(v => v.Split('=', 2)[0])
        .Where(path => !IsGeneric(path))
        .ToArray();

    public static bool IsGeneric(string path) => GenericKeys.Contains(LeafName(path));

    /// <summary>Repete o GET e devolve o corpo de uma resposta de sucesso.</summary>
    private async Task<(string Body, int Status)?> GetAsync(
        EndpointContext context,
        Dictionary<string, string>? headers,
        CancellationToken ct)
    {
        DiscoveredEndpoint ep = context.Endpoint;
        using HttpResponseMessage? response = await httpClient.SendReadOnlyAsync(
            HttpMethod.Get, ep.Url, context.Project.ScopeRules, context.Project.MaxRequestsPerSecondPerHost, headers, ct);
        if (response is null || !response.IsSuccessStatusCode)
        {
            return null;
        }

        return (await response.Content.ReadAsStringAsync(ct), (int)response.StatusCode);
    }

    /// <summary>O diff, só se a resposta repetida trouxer dados sensíveis da captura original.</summary>
    private (JsonDiffResult Diff, int Status, string[] Fields)? Match(
        DiscoveredEndpoint ep,
        (string Body, int Status)? replayed)
    {
        if (replayed is not { } response)
        {
            return null;
        }

        JsonDiffResult diff = diffService.Compare(ep.ResponseBody, response.Body);
        string[] fields = SensitiveMatches(diff);
        return fields.Length == 0 ? null : (diff, response.Status, fields);
    }

    private Finding ReplayFinding(
        DiscoveredEndpoint ep,
        Severity severity,
        string title,
        string caller,
        (JsonDiffResult Diff, int Status, string[] Fields) replay,
        string remediation) => new()
    {
        InvestigatorId = Id,
        Category = InvestigatorCategory.Api1BrokenObjectLevelAuth,
        Title = title,
        TargetUrl = ep.Url,
        Severity = severity,
        Confidence = ConfidenceLevel.High,
        Summary = replay.Diff.Summary,
        // só o caminho dos campos: o valor não sai do servidor. "Session:" é a conta dona, lida pela tela de achados
        SanitizedEvidence = $"Session: {ep.SourceSession}\n" +
                            $"GET {ep.Url} returned {replay.Status} for {caller} with the same sensitive values as " +
                            $"{AccountName(ep.SourceSession)} in: {string.Join(", ", replay.Fields.Take(5))}",
        Remediation = remediation
    };

    private static string AccountName(SessionKind kind) => kind == SessionKind.AccountA ? "Account A" : "Account B";

    private static string LeafName(string path) => path.Split('.').Last().Split('[')[0];

    private static bool ExactSameResource(string urlA, string urlB) =>
        Uri.TryCreate(urlA, UriKind.Absolute, out Uri? a) &&
        Uri.TryCreate(urlB, UriKind.Absolute, out Uri? b) &&
        string.Equals(a.Authority, b.Authority, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.AbsolutePath, b.AbsolutePath, StringComparison.OrdinalIgnoreCase);

    private static bool SameRouteTemplate(string urlA, string urlB)
    {
        if (!Uri.TryCreate(urlA, UriKind.Absolute, out Uri? a) ||
            !Uri.TryCreate(urlB, UriKind.Absolute, out Uri? b))
        {
            return false;
        }
        return string.Equals(a.Authority, b.Authority, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(NormalizeRouteTemplate(a.AbsolutePath), NormalizeRouteTemplate(b.AbsolutePath), StringComparison.OrdinalIgnoreCase);
    }

    public static string NormalizeRouteTemplate(string path)
    {
        string[] segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];
            if (long.TryParse(seg, out _) || Guid.TryParse(seg, out _) ||
                (seg.Length >= 16 && seg.All(c => char.IsAsciiHexDigit(c))))
            {
                segments[i] = "{id}";
            }
        }
        return "/" + string.Join('/', segments);
    }

    private static List<string> FindMassAssignmentKeys(string json)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            Walk(doc.RootElement, string.Empty);
        }
        catch
        {
            // Non-JSON body
        }
        return found.ToList();

        void Walk(JsonElement el, string prefix)
        {
            if (el.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty prop in el.EnumerateObject())
                {
                    string path = string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}.{prop.Name}";
                    if (MassAssignmentCandidateKeys.Contains(prop.Name))
                    {
                        found.Add(path);
                    }
                    Walk(prop.Value, path);
                }
            }
            else if (el.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in el.EnumerateArray().Take(5))
                {
                    Walk(item, prefix);
                }
            }
        }
    }
}
