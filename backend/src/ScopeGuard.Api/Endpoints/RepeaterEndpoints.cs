using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Investigators;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.Api.Endpoints;

public sealed record CreateRepeaterTabRequest(Guid EndpointId);

public sealed record RepeaterAttachment(string FieldName, string FileName, string ContentType, string Base64);

/// <summary>Requisição como está na tela. Confirmed libera métodos de escrita e links de uso único.</summary>
public sealed record RepeaterDraft(
    string Method,
    string Url,
    Dictionary<string, string>? Headers,
    string? Body,
    SessionKind Session,
    bool Confirmed = false,
    RepeaterAttachment? Attachment = null);

public sealed record RepeaterTabView(
    Guid Id,
    string Name,
    string Method,
    string Url,
    Dictionary<string, string> Headers,
    string Body,
    SessionKind Session);

/// <summary>Campos sensíveis da resposta frente à captura de uma sessão, só pelo caminho.</summary>
public sealed record CaptureMatch(SessionKind Session, IReadOnlyList<string> Same, IReadOnlyList<string> Different);

public sealed record RepeaterExchangeView(
    Guid Id,
    string Method,
    string Url,
    Dictionary<string, string> RequestHeaders,
    string RequestBody,
    SessionKind Session,
    int StatusCode,
    Dictionary<string, string> ResponseHeaders,
    string ResponseBody,
    int DurationMs,
    DateTime SentAtUtc,
    IReadOnlyList<CaptureMatch> Matches);

/// <summary>
/// Repetidor: um clique, uma requisição. A requisição é guardada e devolvida sem máscara para não quebrar o fluxo.
/// </summary>
public static partial class RepeaterEndpoints
{
    private const int HistoryLimit = 20;
    private const int MaxAttachmentBytes = 20 * 1024 * 1024;

    private static readonly JsonAuthDiffService Diff = new();

    private static readonly HashSet<string> Methods =
        new(StringComparer.Ordinal) { "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE" };

    // não passam de uma captura para a aba: o HttpClient monta sozinho, ou mudariam a resposta
    private static readonly HashSet<string> NotCopiedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Length", "Connection", "Transfer-Encoding", "Accept-Encoding", "Expect", "Upgrade",
        "If-None-Match", "If-Modified-Since"
    };

    // só Authorization e Cookie vêm da sessão; CSRF/XSRF e afins precisam seguir na requisição
    private static readonly HashSet<string> CredentialHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "Cookie"
    };

    public static void MapRepeaterEndpoints(this WebApplication app)
    {
        app.MapGet("/api/projects/{projectId:guid}/repeater",
            (Guid projectId, ScopeGuardDbContext db, CancellationToken ct) => ListAsync(projectId, db, ct));
        app.MapPost("/api/projects/{projectId:guid}/repeater",
            (Guid projectId, CreateRepeaterTabRequest request, ScopeGuardDbContext db, CancellationToken ct) =>
                CreateAsync(projectId, request, db, ct));
        app.MapPut("/api/repeater/{tabId:guid}",
            (Guid tabId, RepeaterDraft draft, ScopeGuardDbContext db, CancellationToken ct) =>
                SaveAsync(tabId, draft, db, ct));
        app.MapDelete("/api/repeater/{tabId:guid}",
            (Guid tabId, ScopeGuardDbContext db, CancellationToken ct) => DeleteAsync(tabId, db, ct));
        app.MapPost("/api/repeater/{tabId:guid}/send",
            (HttpContext http, Guid tabId, RepeaterDraft draft, ScopeGuardDbContext db, IScopeGuardStore store,
                    IScopeValidator validator, IManualHttpClient client, CancellationToken ct) =>
                // só a própria interface envia: outra extensão ou página não pode alterar dados no alvo
                CaptureTokenAccess.IsAllowed(http.Request.Headers["Sec-Fetch-Site"].ToString())
                    ? SendAsync(tabId, draft, db, store, validator, client, ct)
                    : Task.FromResult(Refuse(StatusCodes.Status403Forbidden, "Envio disponível só na interface.")));
        app.MapGet("/api/repeater/{tabId:guid}/history",
            (Guid tabId, ScopeGuardDbContext db, CancellationToken ct) => HistoryAsync(tabId, db, ct));
    }

    public static async Task<IResult> ListAsync(Guid projectId, ScopeGuardDbContext db, CancellationToken ct)
    {
        List<RepeaterTab> tabs = await db.RepeaterTabs.AsNoTracking()
            .Where(t => t.ProjectId == projectId)
            .OrderBy(t => t.CreatedAtUtc)
            .ToListAsync(ct);
        return Results.Ok(tabs.Select(View).ToList());
    }

    public static async Task<IResult> CreateAsync(
        Guid projectId, CreateRepeaterTabRequest request, ScopeGuardDbContext db, CancellationToken ct)
    {
        DiscoveredEndpoint? endpoint = await db.Endpoints.AsNoTracking()
            .FirstOrDefaultAsync(e => e.Id == request.EndpointId && e.ProjectId == projectId, ct);
        if (endpoint is null)
        {
            return Results.NotFound();
        }

        Dictionary<string, string> headers = HeaderMap.From(HeaderMap.Parse(endpoint.RequestHeadersJson)
            .Where(h => !h.Key.StartsWith(':') && !NotCopiedHeaders.Contains(h.Key) &&
                        !CredentialHeaders.Contains(h.Key)));
        var tab = new RepeaterTab { ProjectId = projectId };
        Store(tab, new RepeaterDraft(endpoint.Method, endpoint.Url, headers, endpoint.RequestBody, endpoint.SourceSession));
        db.RepeaterTabs.Add(tab);
        await db.SaveChangesAsync(ct);
        return Results.Ok(View(tab));
    }

    public static async Task<IResult> SaveAsync(
        Guid tabId, RepeaterDraft draft, ScopeGuardDbContext db, CancellationToken ct)
    {
        RepeaterTab? tab = await db.RepeaterTabs.FirstOrDefaultAsync(t => t.Id == tabId, ct);
        if (tab is null)
        {
            return Results.NotFound();
        }

        if (!Methods.Contains(Method(draft)) || draft.Url is null)
        {
            return Refuse(StatusCodes.Status400BadRequest, "Informe um método suportado e a URL.");
        }

        Store(tab, draft);
        await db.SaveChangesAsync(ct);
        return Results.Ok(View(tab));
    }

    public static async Task<IResult> DeleteAsync(Guid tabId, ScopeGuardDbContext db, CancellationToken ct)
    {
        int removed = await db.RepeaterTabs.Where(t => t.Id == tabId).ExecuteDeleteAsync(ct);
        return removed == 0 ? Results.NotFound() : Results.NoContent();
    }

    public static async Task<IResult> SendAsync(
        Guid tabId,
        RepeaterDraft draft,
        ScopeGuardDbContext db,
        IScopeGuardStore store,
        IScopeValidator validator,
        IManualHttpClient client,
        CancellationToken ct)
    {
        RepeaterTab? tab = await db.RepeaterTabs.FirstOrDefaultAsync(t => t.Id == tabId, ct);
        if (tab is null)
        {
            return Results.NotFound();
        }

        string method = Method(draft);
        if (Invalid(method, draft) is { } invalid)
        {
            return Refuse(StatusCodes.Status400BadRequest, invalid);
        }

        IReadOnlyList<ScopeRule> rules = await store.GetScopeRulesAsync(tab.ProjectId, ct);
        ScopeValidationResult scope = validator.Validate(draft.Url, rules);
        if (!scope.IsAllowed)
        {
            return Refuse(StatusCodes.Status403Forbidden, scope.Reason);
        }

        bool changesState = method is not ("GET" or "HEAD" or "OPTIONS");
        if (!draft.Confirmed && (changesState || UrlSafety.HasOneTimeToken(draft.Url)))
        {
            return Results.Json(new
            {
                error = changesState
                    ? $"{method} pode alterar dados no alvo. Confirme o envio."
                    : "A URL tem um segredo de uso único, que pode ser consumido. Confirme o envio.",
                needsConfirmation = true
            }, statusCode: StatusCodes.Status409Conflict);
        }

        Dictionary<string, string> headers = HeaderMap.From(draft.Headers);
        if (draft.Session != SessionKind.Unauthenticated)
        {
            // credencial só vai para a origem de onde veio
            string? origin = EndpointUrl.Origin(draft.Url);
            SessionProfile? session = (await store.GetSessionsAsync(tab.ProjectId, ct))
                .FirstOrDefault(s => s.Kind == draft.Session && s.Origin == origin);
            if (session is null)
            {
                string label = draft.Session == SessionKind.AccountA ? "Sessão A" : "Sessão B";
                return Refuse(StatusCodes.Status400BadRequest,
                    $"Não há {label} salva para {origin}. Cadastre em Sessões & Import ou envie sem auth.");
            }

            foreach ((string name, string value) in HeaderMap.Parse(session.HeadersJson))
            {
                headers[name] = value;
            }
        }

        byte[]? rawBody = null;
        if (draft.Attachment is { } attachment)
        {
            if (!TryBuildMultipartWithAttachment(headers, draft.Body, attachment, out rawBody, out string? attachError))
            {
                return Refuse(StatusCodes.Status400BadRequest, attachError!);
            }
        }

        Project? project = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Id == tab.ProjectId, ct);
        var watch = Stopwatch.StartNew();
        using HttpResponseMessage? response = await client.SendManualAsync(
            new HttpMethod(method), draft.Url, rules, project?.MaxRequestsPerSecondPerHost ?? 1,
            headers, draft.Body, ct, rawBody);
        watch.Stop();

        Store(tab, draft);
        var exchange = new RepeaterExchange
        {
            TabId = tab.Id,
            Method = tab.Method,
            Url = tab.Url,
            RequestHeadersJson = tab.HeadersJson,
            RequestBody = tab.Body,
            Session = tab.Session,
            DurationMs = (int)watch.ElapsedMilliseconds
        };
        if (response is not null)
        {
            Dictionary<string, string> received = HeaderMap.Create();
            foreach ((string name, IEnumerable<string> values) in response.Headers.Concat(response.Content.Headers))
            {
                foreach (string value in values)
                {
                    HeaderMap.Add(received, name, value);
                }
            }
            exchange.StatusCode = (int)response.StatusCode;
            exchange.ResponseHeadersJson = JsonSerializer.Serialize(received);
            exchange.ResponseBody = Truncate(await ReadBodyAsync(response, ct));
        }

        db.RepeaterExchanges.Add(exchange);
        await db.SaveChangesAsync(ct);

        db.RepeaterExchanges.RemoveRange(await db.RepeaterExchanges
            .Where(e => e.TabId == tab.Id)
            .OrderByDescending(e => e.SentAtUtc)
            .Skip(HistoryLimit)
            .ToListAsync(ct));
        await db.SaveChangesAsync(ct);

        return Results.Ok(View(exchange, await CapturesAsync(db, tab.ProjectId, ct)));
    }

    public static async Task<IResult> HistoryAsync(Guid tabId, ScopeGuardDbContext db, CancellationToken ct)
    {
        Guid projectId = await db.RepeaterTabs.Where(t => t.Id == tabId).Select(t => t.ProjectId).FirstOrDefaultAsync(ct);
        List<DiscoveredEndpoint> captures = await CapturesAsync(db, projectId, ct);
        List<RepeaterExchange> rows = await db.RepeaterExchanges.AsNoTracking()
            .Where(e => e.TabId == tabId)
            .OrderByDescending(e => e.SentAtUtc)
            .ToListAsync(ct);
        return Results.Ok(rows.Select(e => View(e, captures)).ToList());
    }

    private static Task<List<DiscoveredEndpoint>> CapturesAsync(
        ScopeGuardDbContext db, Guid projectId, CancellationToken ct) =>
        db.Endpoints.AsNoTracking().Where(e => e.ProjectId == projectId).ToListAsync(ct);

    /// <summary>
    /// Compara com a captura mais recente de cada sessão para o mesmo método, host e caminho. É feito no servidor
    /// porque na tela os valores chegam mascarados, e pessoas diferentes ficam com a mesma máscara.
    /// </summary>
    private static List<CaptureMatch> Matches(RepeaterExchange exchange, IEnumerable<DiscoveredEndpoint> captures)
    {
        var matches = new List<CaptureMatch>();
        if (exchange.StatusCode is < 200 or >= 300)
        {
            return matches;
        }

        string route = UiEndpoints.RouteKey(exchange.Url);
        Dictionary<string, string> received = UiEndpoints.Flatten(exchange.ResponseBody);
        foreach (DiscoveredEndpoint capture in captures
                     .Where(c => c.Method == exchange.Method && UiEndpoints.RouteKey(c.Url) == route)
                     .GroupBy(c => c.SourceSession)
                     .Select(g => g.OrderByDescending(c => c.DiscoveredAtUtc).First())
                     .OrderBy(c => c.SourceSession))
        {
            JsonDiffResult diff = Diff.Compare(capture.ResponseBody, exchange.ResponseBody);
            Dictionary<string, string> captured = UiEndpoints.Flatten(capture.ResponseBody);
            string[] same = AuthDiffInvestigator.SensitiveMatches(diff);
            string[] different = diff.SensitiveOverlappingKeys
                .Where(path => !AuthDiffInvestigator.IsGeneric(path) &&
                               captured.GetValueOrDefault(path) != received.GetValueOrDefault(path))
                .ToArray();
            if (same.Length > 0 || different.Length > 0)
            {
                matches.Add(new CaptureMatch(capture.SourceSession, same, different));
            }
        }
        return matches;
    }

    private static string Method(RepeaterDraft draft) => (draft.Method ?? string.Empty).Trim().ToUpperInvariant();

    private static string? Invalid(string method, RepeaterDraft draft)
    {
        if (!Methods.Contains(method) || string.IsNullOrWhiteSpace(draft.Url))
        {
            return "Informe um método suportado e a URL.";
        }

        Dictionary<string, string> headers = draft.Headers ?? [];
        foreach ((string name, string value) in headers)
        {
            if (!HeaderNameRegex().IsMatch(name) || value is null || value.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
            {
                return $"Header inválido: {name}.";
            }
            if (CredentialHeaders.Contains(name))
            {
                return $"O header {name} é de credencial e vem da sessão escolhida. Remova-o da requisição.";
            }
        }

        return IsMasked(draft.Url) || IsMasked(draft.Body) || headers.Values.Any(IsMasked)
            ? "A requisição ainda tem um valor mascarado ([REDACTED], •••• ou ***@). Preencha o valor antes de enviar."
            : null;
    }

    private static bool IsMasked(string? text) =>
        text is not null &&
        (text.Contains("[REDACTED", StringComparison.Ordinal) ||
         text.Contains("•••", StringComparison.Ordinal) ||
         text.Contains("***@", StringComparison.Ordinal));

    /// <summary>Grava na aba o rascunho como veio, sem mascarar a requisição.</summary>
    private static void Store(RepeaterTab tab, RepeaterDraft draft)
    {
        tab.Method = Method(draft);
        tab.Url = draft.Url.Trim();
        tab.HeadersJson = JsonSerializer.Serialize(HeaderMap.From(draft.Headers));
        tab.Body = draft.Body is null ? null : Truncate(draft.Body);
        tab.Session = draft.Session;
        tab.UpdatedAtUtc = DateTime.UtcNow;
        string path = Uri.TryCreate(tab.Url, UriKind.Absolute, out Uri? uri) ? uri.AbsolutePath : tab.Url;
        tab.Name = $"{tab.Method} {path}";
    }

    private static string Truncate(string text) =>
        text.Length > CaptureSanitizer.MaxBodyChars ? text[..CaptureSanitizer.MaxBodyChars] : text;

    private static async Task<string> ReadBodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        byte[] bytes = await response.Content.ReadAsByteArrayAsync(ct);
        Encoding encoding = Encoding.UTF8;
        try
        {
            if (response.Content.Headers.ContentType?.CharSet is { Length: > 0 } charset)
            {
                encoding = Encoding.GetEncoding(charset.Trim('"'));
            }
        }
        catch (ArgumentException)
        {
            // charset desconhecido: lê como UTF-8
        }
        return encoding.GetString(bytes);
    }

    private static IResult Refuse(int status, string error) => Results.Json(new { error }, statusCode: status);

    private static RepeaterTabView View(RepeaterTab tab) => new(
        tab.Id,
        tab.Name,
        tab.Method,
        tab.Url,
        HeaderMap.Parse(tab.HeadersJson),
        tab.Body ?? string.Empty,
        tab.Session);

    private static RepeaterExchangeView View(RepeaterExchange e, IEnumerable<DiscoveredEndpoint> captures) => new(
        e.Id,
        e.Method,
        e.Url,
        HeaderMap.Parse(e.RequestHeadersJson),
        e.RequestBody ?? string.Empty,
        e.Session,
        e.StatusCode,
        HeaderMap.Parse(e.ResponseHeadersJson),
        e.ResponseBody ?? string.Empty,
        e.DurationMs,
        // o SQLite devolve a data sem fuso
        DateTime.SpecifyKind(e.SentAtUtc, DateTimeKind.Utc),
        Matches(e, captures));

    private static bool TryBuildMultipartWithAttachment(
        Dictionary<string, string> headers,
        string? body,
        RepeaterAttachment attachment,
        out byte[]? rawBody,
        out string? error)
    {
        rawBody = null;
        error = null;

        if (!headers.TryGetValue("Content-Type", out string? contentType) ||
            !TryExtractBoundary(contentType, out string boundary))
        {
            error = "Para enviar um anexo, informe o header Content-Type: multipart/form-data; boundary=...";
            return false;
        }

        byte[] fileBytes;
        try
        {
            fileBytes = Convert.FromBase64String(attachment.Base64 ?? string.Empty);
        }
        catch (FormatException)
        {
            error = "O anexo enviado está em Base64 inválido.";
            return false;
        }

        if (fileBytes.Length == 0)
        {
            error = "O anexo está vazio (0 bytes).";
            return false;
        }

        if (fileBytes.Length > MaxAttachmentBytes)
        {
            error = "O anexo ultrapassa o limite de 20 MB.";
            return false;
        }

        string field = CleanParam(string.IsNullOrWhiteSpace(attachment.FieldName) ? "file" : attachment.FieldName);
        string fileName = CleanParam(string.IsNullOrWhiteSpace(attachment.FileName) ? "upload.bin" : attachment.FileName);
        string fileType = CleanHeaderValue(string.IsNullOrWhiteSpace(attachment.ContentType)
            ? "application/octet-stream"
            : attachment.ContentType);

        string normalized = (body ?? string.Empty)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace("\r", "\n", StringComparison.Ordinal)
            .Replace("\n", "\r\n", StringComparison.Ordinal);

        string closing = $"--{boundary}--";
        int closingIdx = normalized.LastIndexOf(closing, StringComparison.Ordinal);
        string prefix = closingIdx >= 0 ? normalized[..closingIdx] : normalized;

        // se já houver uma parte vazia do mesmo campo no final (capturada sem binário), substitui
        string escapedField = Regex.Escape(field);
        string escapedBoundary = Regex.Escape($"--{boundary}");
        prefix = Regex.Replace(
            prefix,
            $@"{escapedBoundary}\r\nContent-Disposition:\s*form-data;\s*name=""{escapedField}""[^\r\n]*\r\n(?:Content-Type:[^\r\n]*\r\n)?\r\n\r\n\z",
            string.Empty,
            RegexOptions.IgnoreCase);

        if (prefix.Length > 0 && !prefix.EndsWith("\r\n", StringComparison.Ordinal))
        {
            prefix += "\r\n";
        }

        string partHeader =
            $"--{boundary}\r\n" +
            $"Content-Disposition: form-data; name=\"{field}\"; filename=\"{fileName}\"\r\n" +
            $"Content-Type: {fileType}\r\n\r\n";
        string partFooter = $"\r\n--{boundary}--\r\n";

        byte[] prefixBytes = Encoding.UTF8.GetBytes(prefix + partHeader);
        byte[] footerBytes = Encoding.UTF8.GetBytes(partFooter);
        rawBody = new byte[prefixBytes.Length + fileBytes.Length + footerBytes.Length];
        Buffer.BlockCopy(prefixBytes, 0, rawBody, 0, prefixBytes.Length);
        Buffer.BlockCopy(fileBytes, 0, rawBody, prefixBytes.Length, fileBytes.Length);
        Buffer.BlockCopy(footerBytes, 0, rawBody, prefixBytes.Length + fileBytes.Length, footerBytes.Length);
        return true;
    }

    private static bool TryExtractBoundary(string contentType, out string boundary)
    {
        boundary = string.Empty;
        if (!contentType.TrimStart().StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        Match match = BoundaryRegex().Match(contentType);
        if (!match.Success)
        {
            return false;
        }

        boundary = match.Groups["b"].Value.Trim();
        return boundary.Length > 0;
    }

    private static string CleanParam(string value) =>
        value.Replace("\"", string.Empty, StringComparison.Ordinal)
             .Replace("\r", string.Empty, StringComparison.Ordinal)
             .Replace("\n", string.Empty, StringComparison.Ordinal)
             .Trim();

    private static string CleanHeaderValue(string value) =>
        value.Replace("\r", string.Empty, StringComparison.Ordinal)
             .Replace("\n", string.Empty, StringComparison.Ordinal)
             .Trim();

    [GeneratedRegex(@"boundary=(?:""(?<b>[^""]+)""|(?<b>[^;\s]+))", RegexOptions.IgnoreCase)]
    private static partial Regex BoundaryRegex();

    [GeneratedRegex(@"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")]
    private static partial Regex HeaderNameRegex();
}
