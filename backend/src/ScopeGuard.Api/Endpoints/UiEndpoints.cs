using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Api.Endpoints;

public sealed record EndpointView(
    Guid Id,
    string Method,
    string Url,
    int StatusCode,
    SessionKind Session,
    DateTime? DiscoveredAtUtc = null);
public sealed record SessionResponseView(
    SessionKind Session,
    int StatusCode,
    string Body,
    Dictionary<string, string> RequestHeaders,
    Dictionary<string, string> ResponseHeaders,
    string RequestBody);
public sealed record ComparisonView(
    string Method,
    string Url,
    IReadOnlyList<SessionResponseView> Responses,
    IReadOnlyList<string> Leaked,
    IReadOnlyList<string> Changed,
    IReadOnlyList<string> Ignored);
public sealed record UpdateRateRequest(int MaxRequestsPerSecondPerHost);

/// <summary>Rotas consumidas pela interface. Máscaras ficam apenas na geração de relatórios.</summary>
public static partial class UiEndpoints
{
    public static void MapUiEndpoints(this WebApplication app)
    {
        app.MapGet("/api/scope/defaults", () => Results.Ok(ScopeValidator.SensitiveDenylist));

        app.MapGet("/api/scope/{projectId:guid}/check",
            async (Guid projectId, string url, IScopeGuardStore store, IScopeValidator validator, CancellationToken ct) =>
                Results.Ok(validator.Validate(url, await store.GetScopeRulesAsync(projectId, ct))));

        app.MapDelete("/api/scope/{projectId:guid}/rules/{ruleId:guid}",
            async (Guid projectId, Guid ruleId, ScopeGuardDbContext db, CancellationToken ct) =>
            {
                int removed = await db.ScopeRules
                    .Where(r => r.Id == ruleId && r.ProjectId == projectId)
                    .ExecuteDeleteAsync(ct);
                return removed == 0 ? Results.NotFound() : Results.NoContent();
            });

        app.MapPut("/api/projects/{projectId:guid}/rate",
            async (Guid projectId, UpdateRateRequest request, ScopeGuardDbContext db, CancellationToken ct) =>
            {
                Project? project = await db.Projects.FindAsync([projectId], ct);
                if (project is null)
                {
                    return Results.NotFound();
                }

                project.MaxRequestsPerSecondPerHost = Math.Clamp(request.MaxRequestsPerSecondPerHost, 1, 30);
                await db.SaveChangesAsync(ct);
                return Results.NoContent();
            });

        app.MapGet("/api/projects/{projectId:guid}/endpoints",
            async (Guid projectId, ScopeGuardDbContext db, CancellationToken ct) =>
            {
                var rows = await db.Endpoints.AsNoTracking()
                    .Where(e => e.ProjectId == projectId)
                    .OrderBy(e => e.Url)
                    .ToListAsync(ct);
                return Results.Ok(rows.Select(e =>
                    new EndpointView(
                        e.Id,
                        e.Method,
                        e.Url,
                        e.StatusCode,
                        e.SourceSession,
                        DateTime.SpecifyKind(e.DiscoveredAtUtc, DateTimeKind.Utc))));
            });

        app.MapGet("/api/endpoints/{id:guid}/comparison",
            async (Guid id, ScopeGuardDbContext db, IJsonAuthDiffService diff, CancellationToken ct) =>
            {
                DiscoveredEndpoint? target = await db.Endpoints.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id, ct);
                if (target is null)
                {
                    return Results.NotFound();
                }

                List<DiscoveredEndpoint> sameProject = await db.Endpoints.AsNoTracking()
                    .Where(e => e.ProjectId == target.ProjectId && e.Method == target.Method)
                    .ToListAsync(ct);
                return Results.Ok(Compare(target, sameProject, diff));
            });
    }

    /// <summary>Compara a resposta mais recente de cada sessão para o mesmo host e caminho.</summary>
    public static ComparisonView Compare(
        DiscoveredEndpoint target,
        IEnumerable<DiscoveredEndpoint> candidates,
        IJsonAuthDiffService diff)
    {
        string route = RouteKey(target.Url);
        List<DiscoveredEndpoint> latest = candidates
            .Where(e => RouteKey(e.Url) == route)
            .GroupBy(e => e.SourceSession)
            // a rota clicada representa a sua própria sessão
            .Select(g => g.OrderByDescending(e => e.Id == target.Id).ThenByDescending(e => e.DiscoveredAtUtc).First())
            .OrderBy(e => e.SourceSession == SessionKind.Unauthenticated ? 3 : (int)e.SourceSession)
            .ToList();

        var leaked = new HashSet<string>();
        var changed = new HashSet<string>();
        DiscoveredEndpoint? owner = latest.FirstOrDefault(e => e.SourceSession == SessionKind.AccountA);
        foreach (DiscoveredEndpoint other in latest.Where(e => owner is not null && e != owner))
        {
            // só o caminho sai daqui: o valor coincidente fica no servidor
            leaked.UnionWith(diff.Compare(owner!.ResponseBody, other.ResponseBody)
                .MatchingSensitiveValues.Select(v => v.Split('=', 2)[0]));

            Dictionary<string, string> a = Flatten(owner!.ResponseBody);
            Dictionary<string, string> b = Flatten(other.ResponseBody);
            changed.UnionWith(a.Keys.Where(k => b.TryGetValue(k, out string? v) && v != a[k]));
        }

        List<string> ignored = latest
            .SelectMany(e => Flatten(e.ResponseBody, includeVolatile: true).Keys)
            .Select(LeafName)
            .Where(JsonAuthDiffService.DefaultVolatileKeys.Contains)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new ComparisonView(
            target.Method,
            target.Url,
            latest.Select(e => new SessionResponseView(
                e.SourceSession,
                e.StatusCode,
                e.ResponseBody ?? string.Empty,
                HeaderMap.Parse(e.RequestHeadersJson),
                HeaderMap.Parse(e.ResponseHeadersJson),
                e.RequestBody ?? string.Empty)).ToList(),
            leaked.ToList(),
            changed.ToList(),
            ignored);
    }

    public static string MaskUrl(string url) => SensitiveQueryRegex().Replace(url, "$1=••••");

    internal static Dictionary<string, string> MaskHeaders(string headersJson) =>
        EvidenceSanitizer.SanitizeHeaders(HeaderMap.Parse(headersJson))
            .ToDictionary(h => h.Key, h => MaskPii(h.Value), StringComparer.OrdinalIgnoreCase);

    public static string MaskBody(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return string.Empty;
        }

        try
        {
            JsonNode? node = JsonNode.Parse(body);
            Mask(node);
            string json = node?.ToJsonString(new JsonSerializerOptions
            {
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            }) ?? "null";
            return EvidenceSanitizer.SanitizeText(json);
        }
        catch (JsonException)
        {
            return EvidenceSanitizer.SanitizeText(MaskPii(MaskFormFields(body)));
        }
        catch (ArgumentException)
        {
            // chave repetida: sem a árvore não há como mascarar campo a campo
            return "••••";
        }
    }

    /// <summary>Campos sensíveis de um formulário (urlencoded ou multipart), pelo nome da chave.</summary>
    internal static string MaskFormFields(string body)
    {
        string text = MultipartFieldRegex().Replace(body, m =>
            SensitiveKeyRegex().IsMatch(m.Groups["name"].Value) ? m.Groups["head"].Value + "••••" : m.Value);

        string[] pairs = text.Split('&');
        if (!pairs.All(p => FormPairRegex().IsMatch(p)))
        {
            return text;
        }

        return string.Join('&', pairs.Select(pair =>
        {
            string[] kv = pair.Split('=', 2);
            return kv.Length == 2 && SensitiveKeyRegex().IsMatch(Uri.UnescapeDataString(kv[0])) ? $"{kv[0]}=••••" : pair;
        }));
    }

    private static void Mask(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (string key in obj.Select(p => p.Key).ToList())
            {
                if (SensitiveKeyRegex().IsMatch(key))
                {
                    obj[key] = "••••";
                }
                else if (obj[key] is JsonValue value && value.TryGetValue(out string? text))
                {
                    obj[key] = MaskPii(text);
                }
                else
                {
                    Mask(obj[key]);
                }
            }
        }
        else if (node is JsonArray array)
        {
            for (int i = 0; i < array.Count; i++)
            {
                if (array[i] is JsonValue value && value.TryGetValue(out string? text))
                {
                    array[i] = MaskPii(text);
                }
                else
                {
                    Mask(array[i]);
                }
            }
        }
    }

    /// <summary>E-mail, CPF, CNPJ, telefone e cartão dentro de qualquer texto, mesmo sob uma chave neutra.</summary>
    public static string MaskPii(string text)
    {
        string masked = EmailRegex().Replace(text, "$1***@$2");
        masked = CpfRegex().Replace(masked, "•••.•••.•••-••");
        masked = CnpjRegex().Replace(masked, "••.•••.•••/••••-••");
        masked = CardRegex().Replace(masked, m => IsLuhn(m.Value) ? "•••• •••• •••• " + Digits(m.Value)[^4..] : m.Value);
        masked = PhoneRegex().Replace(masked, "(••) •••••-••••");
        return masked;
    }

    private static string Digits(string s) => new(s.Where(char.IsAsciiDigit).ToArray());

    private static bool IsLuhn(string candidate)
    {
        string digits = Digits(candidate);
        if (digits.Length is < 13 or > 19)
        {
            return false;
        }

        int sum = 0;
        for (int i = 0; i < digits.Length; i++)
        {
            int d = digits[^(i + 1)] - '0';
            if (i % 2 == 1)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
        }
        return sum % 10 == 0;
    }

    internal static string RouteKey(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? u) ? $"{u.Authority}{u.AbsolutePath}".ToLowerInvariant() : url;

    private static string LeafName(string path)
    {
        string leaf = path.Split('.').Last();
        int bracket = leaf.IndexOf('[');
        return bracket >= 0 ? leaf[..bracket] : leaf;
    }

    internal static Dictionary<string, string> Flatten(string? json, bool includeVolatile = false)
    {
        var map = new Dictionary<string, string>();
        if (string.IsNullOrWhiteSpace(json))
        {
            return map;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            Walk(doc.RootElement, string.Empty);
        }
        catch (JsonException)
        {
            // resposta que não é JSON não tem campos para comparar
        }

        return map;

        void Walk(JsonElement el, string prefix)
        {
            if (el.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty p in el.EnumerateObject())
                {
                    if (includeVolatile || !JsonAuthDiffService.DefaultVolatileKeys.Contains(p.Name))
                    {
                        Walk(p.Value, prefix.Length == 0 ? p.Name : $"{prefix}.{p.Name}");
                    }
                }
            }
            else if (el.ValueKind == JsonValueKind.Array)
            {
                int i = 0;
                foreach (JsonElement item in el.EnumerateArray())
                {
                    Walk(item, $"{prefix}[{i++}]");
                }
            }
            else
            {
                map[prefix] = el.ToString();
            }
        }
    }

    [GeneratedRegex(@"(?i)([?&][^=&#]*(?:token|key|secret|password|auth|sig|session|code)[^=&#]*)=[^&#]*")]
    private static partial Regex SensitiveQueryRegex();

    [GeneratedRegex(@"(?i)token|secret|passw|api[_-]?key|authorization|cookie|jwt|^session$|^sid$|session[_-]?id|cpf|cnpj|ssn|^rg$|document|documento|phone|telefone|celular|mobile|whatsapp|card|cartao|cvv|cvc|iban|account_?number|birth|nascimento")]
    private static partial Regex SensitiveKeyRegex();

    [GeneratedRegex(@"^[\w.%+\-\[\]]+=\S*$")]
    private static partial Regex FormPairRegex();

    [GeneratedRegex(@"(?<head>name=""(?<name>[^""\r\n]*)""[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(?<value>(?:(?!\r?\n--)[\s\S])*)")]
    private static partial Regex MultipartFieldRegex();

    [GeneratedRegex(@"\b\d{3}\.?\d{3}\.?\d{3}-\d{2}\b")]
    private static partial Regex CpfRegex();

    [GeneratedRegex(@"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-\d{2}\b")]
    private static partial Regex CnpjRegex();

    [GeneratedRegex(@"\b\d(?:[ -]?\d){12,18}\b")]
    private static partial Regex CardRegex();

    [GeneratedRegex(@"(?:\+\d{1,3}[\s-]?)?\(?\b\d{2}\)?[\s-]?9?\d{4}[\s-]\d{4}\b")]
    private static partial Regex PhoneRegex();

    [GeneratedRegex(@"([A-Za-z0-9])[A-Za-z0-9._%+-]*(?:@|%40)([A-Za-z0-9.-]+\.[A-Za-z]{2,})")]
    private static partial Regex EmailRegex();
}
