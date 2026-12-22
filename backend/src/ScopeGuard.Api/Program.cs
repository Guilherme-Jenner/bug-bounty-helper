using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Api.Endpoints;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Application.Pipeline;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Investigators;
using ScopeGuard.Infrastructure.Parsing;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Recon;
using ScopeGuard.Infrastructure.Security;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

// só a interface e a extensão cadastrada falam com a API (ScopeGuard:AllowedOrigins em appsettings)
var allowedOrigins = new HashSet<string>(
    builder.Configuration.GetSection("ScopeGuard:AllowedOrigins").Get<string[]>() ?? [],
    StringComparer.OrdinalIgnoreCase);
string captureToken = builder.Configuration["ScopeGuard:CaptureToken"] ?? string.Empty;

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy
            .SetIsOriginAllowed(allowedOrigins.Contains)
            .AllowAnyHeader()
            .AllowAnyMethod();
    });
});
builder.Services.AddSingleton<ScanRegistry>();

string dbPath = builder.Configuration.GetConnectionString("ScopeGuardDb") ?? "Data Source=scopeguard.db";
builder.Services.AddDbContext<ScopeGuardDbContext>(opt => opt.UseSqlite(dbPath));

builder.Services.AddHttpClient("ScopeGuardReadOnly", client =>
{
    client.Timeout = TimeSpan.FromSeconds(8);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("ScopeGuard/1.0 (+authorized-security-audit)");
    client.MaxResponseContentBufferSize = RateLimitedHttpClient.MaxResponseBytes;
})
// sem redirecionamento automático (o salto precisa passar pelo Scope Gate) e sem cookie jar
// (um Set-Cookie de uma resposta não pode autenticar a requisição de outra sessão)
.ConfigurePrimaryHttpMessageHandler(ReadOnlyHandler.Create);
builder.Services.AddHttpClient("OsvApi", client =>
{
    client.Timeout = TimeSpan.FromSeconds(6);
    client.MaxResponseContentBufferSize = 2 * 1024 * 1024;
});

// Core services
builder.Services.AddSingleton<IScopeValidator, ScopeValidator>();
// uma só instância: o limite do projeto vale para o scanner e para o Repetidor juntos
builder.Services.AddSingleton<RateLimitedHttpClient>();
builder.Services.AddSingleton<IRateLimitedHttpClient>(sp => sp.GetRequiredService<RateLimitedHttpClient>());
builder.Services.AddSingleton<IManualHttpClient>(sp => sp.GetRequiredService<RateLimitedHttpClient>());
builder.Services.AddSingleton<IHarParser, HarParser>();
builder.Services.AddSingleton<IJsonAuthDiffService, JsonAuthDiffService>();
builder.Services.AddScoped<IScopeGuardStore, ScopeGuardStore>();
builder.Services.AddScoped<IReconDiscoveryService, ReconDiscoveryService>();
builder.Services.AddScoped<IScannerRunner, InvestigationPipeline>();

// OWASP Investigators (Plugin Pattern via DI)
builder.Services.AddScoped<IVulnerabilityInvestigator, AuthDiffInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, JwtAndSessionInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, ExcessiveDataExposureInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, TransportAndHeadersInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, CspAndFramingInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, ExposedSurfaceInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, CacheControlInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, InputSurfaceInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, ClientAndWordPressInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, FingerprintingAndErrorInvestigator>();
builder.Services.AddScoped<IVulnerabilityInvestigator, ClientSourceInvestigator>();

WebApplication app = builder.Build();

using (IServiceScope scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<ScopeGuardDbContext>();
    db.Database.EnsureCreated();
    // EnsureCreated não altera um banco existente: colunas novas entram aqui
    foreach (string ddl in new[]
    {
        "ALTER TABLE Snapshots ADD COLUMN FindingsSummaryJson TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE Sessions ADD COLUMN Origin TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE Findings ADD COLUMN TriageStatus INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE Findings ADD COLUMN Notes TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE Findings ADD COLUMN TriagedAtUtc TEXT NULL"
    })
    {
        try
        {
            db.Database.ExecuteSqlRaw(ddl);
        }
        catch
        {
            // a coluna já existe
        }
    }
    SchemaUpgrade.EnsureRepeaterTables(db);
}

// pedido vindo de outro site (inclusive outra porta de localhost) só passa com origem cadastrada:
// impede que uma página qualquer dispare uma análise com um GET
app.Use(async (context, next) =>
{
    string site = context.Request.Headers["Sec-Fetch-Site"].ToString();
    string origin = context.Request.Headers.Origin.ToString();
    if (site is "cross-site" or "same-site" && !allowedOrigins.Contains(origin))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsJsonAsync(new { error = "Origem não autorizada." });
        return;
    }
    await next();
});

app.UseCors();
app.MapUiEndpoints();
app.MapRepeaterEndpoints();

var sseJsonOptions = new JsonSerializerOptions
{
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    Converters = { new JsonStringEnumConverter() }
};

app.MapGet("/api/health", () => Results.Ok(new { status = "healthy", service = "ScopeGuard.Api" }));

// só a própria interface lê o token: ele existe para barrar as outras extensões com acesso a localhost
app.MapGet("/api/capture/token", (HttpContext http) =>
{
    if (!CaptureTokenAccess.IsAllowed(http.Request.Headers["Sec-Fetch-Site"].ToString()))
    {
        return Results.Json(new { error = "Token disponível só na interface." }, statusCode: StatusCodes.Status403Forbidden);
    }

    http.Response.Headers.CacheControl = "no-store";
    bool enabled = captureToken.Length >= 16;
    return Results.Ok(new { enabled, token = enabled ? captureToken : string.Empty });
});

app.MapGet("/api/projects", async (IScopeGuardStore store, CancellationToken ct) =>
    Results.Ok(await store.GetProjectsAsync(ct)));

app.MapPost("/api/projects", async (CreateProjectRequest request, IScopeGuardStore store, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(request.Name))
    {
        return Results.BadRequest(new { error = "Project name is required." });
    }
    Project created = await store.CreateProjectAsync(request, ct);
    return Results.Created($"/api/projects/{created.Id}", created);
});

app.MapPut("/api/projects/{projectId:guid}", async (Guid projectId, UpdateProjectRequest request, IScopeGuardStore store, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(request.Name))
    {
        return Results.BadRequest(new { error = "Project name is required." });
    }
    Project? updated = await store.UpdateProjectAsync(projectId, request, ct);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

app.MapDelete("/api/projects/{projectId:guid}", async (Guid projectId, IScopeGuardStore store, CancellationToken ct) =>
{
    bool deleted = await store.DeleteProjectAsync(projectId, ct);
    return deleted ? Results.NoContent() : Results.NotFound();
});

app.MapGet("/api/scope/{projectId:guid}", async (Guid projectId, IScopeGuardStore store, CancellationToken ct) =>
    Results.Ok(await store.GetScopeRulesAsync(projectId, ct)));

app.MapPost("/api/scope", async (AddScopeRuleRequest request, IScopeGuardStore store, ScopeGuardDbContext db, CancellationToken ct) =>
{
    if (!ScopeValidator.TryNormalizeRule(request.Pattern, request.IsAllowlist, out string normalized, out string error))
    {
        return Results.BadRequest(new { error });
    }
    if (!await db.Projects.AnyAsync(p => p.Id == request.ProjectId, ct))
    {
        return Results.NotFound();
    }
    ScopeRule rule = await store.AddScopeRuleAsync(request with { Pattern = normalized }, ct);
    return Results.Created($"/api/scope/{rule.ProjectId}", rule);
});

app.MapPost("/api/projects/{projectId:guid}/recon", async (
    Guid projectId,
    RunReconRequest? request,
    IReconDiscoveryService recon,
    CancellationToken ct) =>
{
    try
    {
        ReconResult result = await recon.DiscoverAsync(projectId, request ?? new RunReconRequest(), ct);
        // corpos e cabeçalhos ficam no banco; a interface só precisa dos totais
        return Results.Ok(new { result.DiscoveredCount, result.SkippedOutOfScopeCount, result.ToolsUsed });
    }
    catch (KeyNotFoundException)
    {
        return Results.NotFound();
    }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

app.MapPost("/api/import/har", async (
    ImportHarRequest request,
    IHarParser harParser,
    IScopeValidator scopeValidator,
    IScopeGuardStore store,
    CancellationToken ct) =>
{
    IReadOnlyList<ScopeRule> rules = await store.GetScopeRulesAsync(request.ProjectId, ct);
    IReadOnlyList<DiscoveredEndpoint> parsed;
    try
    {
        parsed = harParser.Parse(request.ProjectId, request.HarJson, request.SessionKind);
    }
    catch (JsonException)
    {
        return Results.BadRequest(new { error = "O arquivo não é um HAR válido." });
    }

    var inScope = new List<DiscoveredEndpoint>();
    int skipped = 0;

    foreach (DiscoveredEndpoint ep in parsed)
    {
        if (scopeValidator.ValidateForCapture(ep.Url, rules).IsAllowed)
        {
            inScope.Add(ep);
        }
        else
        {
            skipped++;
        }
    }

    int saved = await store.AddEndpointsAsync(inScope, ct);
    return Results.Ok(new HarImportResult(saved, skipped));
});

app.MapPost("/api/capture/extension", async (
    HttpContext httpContext,
    ExtensionCaptureEvent evt,
    IScopeValidator scopeValidator,
    IScopeGuardStore store,
    CancellationToken ct) =>
{
    // qualquer extensão com acesso a localhost poderia postar aqui: só a que tem o token grava
    if (!TokenMatches(httpContext.Request.Headers["X-ScopeGuard-Token"].ToString(), captureToken))
    {
        return Results.Json(
            new { error = "Captura desativada ou token inválido. Configure ScopeGuard:CaptureToken e envie X-ScopeGuard-Token." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    string method = (evt.Method ?? string.Empty).Trim().ToUpperInvariant();
    if (method.Length is 0 or > 10 || !method.All(char.IsAsciiLetterUpper) || string.IsNullOrWhiteSpace(evt.Url))
    {
        return Results.BadRequest(new { error = "Informe method (ex.: GET) e url." });
    }

    IReadOnlyList<ScopeRule> rules = await store.GetScopeRulesAsync(evt.ProjectId, ct);
    ScopeValidationResult validation = scopeValidator.ValidateForCapture(evt.Url, rules);
    if (!validation.IsAllowed)
    {
        return Results.BadRequest(new { error = validation.Reason });
    }

    // as credenciais vão para a sessão antes da limpeza que o store faz na captura
    if (evt.SessionKind != ScopeGuard.Domain.Enums.SessionKind.Unauthenticated &&
        evt.RequestHeaders is { Count: > 0 } &&
        EndpointUrl.Origin(evt.Url) is { } origin)
    {
        Dictionary<string, string> authHeaders = HeaderMap.From(evt.RequestHeaders
            .Where(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                        h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ||
                        h.Key.Equals("X-Auth-Token", StringComparison.OrdinalIgnoreCase) ||
                        h.Key.Equals("X-Api-Key", StringComparison.OrdinalIgnoreCase)));

        if (authHeaders.Count > 0)
        {
            await store.UpsertSessionAsync(new SessionProfile
            {
                ProjectId = evt.ProjectId,
                Name = $"{evt.SessionKind} @ {origin}",
                Kind = evt.SessionKind,
                Origin = origin,
                HeadersJson = JsonSerializer.Serialize(authHeaders),
                UpdatedAtUtc = DateTime.UtcNow
            }, ct);
        }
    }

    var endpoint = new DiscoveredEndpoint
    {
        ProjectId = evt.ProjectId,
        Method = method,
        Url = evt.Url,
        SourceSession = evt.SessionKind,
        StatusCode = evt.StatusCode,
        RequestHeadersJson = JsonSerializer.Serialize(HeaderMap.From(evt.RequestHeaders)),
        ResponseHeadersJson = JsonSerializer.Serialize(HeaderMap.From(evt.ResponseHeaders)),
        RequestBody = evt.RequestBody,
        ResponseBody = evt.ResponseBody
    };

    await store.AddEndpointsAsync([endpoint], ct);

    return Results.Accepted($"/api/projects/{evt.ProjectId}",
        new EndpointView(
            endpoint.Id,
            endpoint.Method,
            endpoint.Url,
            endpoint.StatusCode,
            endpoint.SourceSession,
            DateTime.SpecifyKind(endpoint.DiscoveredAtUtc, DateTimeKind.Utc)));
});

app.MapGet("/api/scan/stream", async (
    HttpContext httpContext,
    Guid projectId,
    string? investigatorId,
    IScannerRunner runner,
    ScanRegistry registry,
    ILogger<Program> logger,
    CancellationToken ct) =>
{
    // duas abas (ou uma reconexão) não podem dobrar o tráfego no alvo
    if (!registry.TryStart(projectId))
    {
        return Results.Conflict(new { error = "Já existe uma análise em andamento neste projeto." });
    }

    try
    {
        httpContext.Response.Headers.ContentType = "text/event-stream; charset=utf-8";
        httpContext.Response.Headers.CacheControl = "no-cache";
        httpContext.Response.Headers.Connection = "keep-alive";

        var channel = Channel.CreateUnbounded<ScanProgressEvent>();

        Task runTask = Task.Run(async () =>
        {
            try
            {
                await runner.RunAsync(
                    projectId,
                    evt => channel.Writer.WriteAsync(evt, ct).AsTask(),
                    ct,
                    investigatorId);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Scan failed for project {ProjectId}", projectId);
                string reason = ex switch
                {
                    KeyNotFoundException => "Projeto não encontrado.",
                    ArgumentException => "Investigador inválido.",
                    _ => "Falha interna na análise. Veja o log da API."
                };
                channel.Writer.TryWrite(new ScanProgressEvent("Failed", 0, 0, reason, 0, 1));
            }
            finally
            {
                channel.Writer.TryComplete();
            }
        }, ct);

        await foreach (ScanProgressEvent evt in channel.Reader.ReadAllAsync(ct))
        {
            string json = JsonSerializer.Serialize(evt, sseJsonOptions);
            await httpContext.Response.WriteAsync($"event: {evt.Phase}\n", ct);
            await httpContext.Response.WriteAsync($"data: {json}\n\n", ct);
            await httpContext.Response.Body.FlushAsync(ct);
        }

        await runTask;
        return Results.Empty;
    }
    finally
    {
        registry.Finish(projectId);
    }
});

app.MapGet("/api/projects/{projectId:guid}/snapshots", async (Guid projectId, IScopeGuardStore store, CancellationToken ct) =>
{
    IReadOnlyList<ScanSnapshot> snapshots = await store.GetSnapshotsAsync(projectId, ct);
    return Results.Ok(snapshots.Select(s => new
    {
        s.Id,
        s.ProjectId,
        s.StartedAtUtc,
        s.CompletedAtUtc,
        s.EndpointsEvaluated,
        s.FindingsCount,
        s.Status
    }));
});

app.MapGet("/api/projects/{projectId:guid}/baseline/diff", async (
    Guid projectId,
    Guid baseId,
    Guid targetId,
    IScopeGuardStore store,
    CancellationToken ct) =>
{
    IReadOnlyList<ScanSnapshot> snapshots = await store.GetSnapshotsAsync(projectId, ct);
    ScanSnapshot? baseSnap = snapshots.FirstOrDefault(s => s.Id == baseId);
    ScanSnapshot? targetSnap = snapshots.FirstOrDefault(s => s.Id == targetId);
    if (baseSnap is null || targetSnap is null)
    {
        return Results.NotFound();
    }

    List<SnapshotFindingRef> baseList = JsonSerializer.Deserialize<List<SnapshotFindingRef>>(baseSnap.FindingsSummaryJson) ?? [];
    List<SnapshotFindingRef> targetList = JsonSerializer.Deserialize<List<SnapshotFindingRef>>(targetSnap.FindingsSummaryJson) ?? [];

    var baseMap = baseList.DistinctBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(x => x.Key, StringComparer.OrdinalIgnoreCase);
    var targetMap = targetList.DistinctBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(x => x.Key, StringComparer.OrdinalIgnoreCase);

    var added = targetList.Where(t => !baseMap.ContainsKey(t.Key)).ToList();
    var resolved = baseList.Where(b => !targetMap.ContainsKey(b.Key)).ToList();
    var persistent = targetList.Where(t => baseMap.ContainsKey(t.Key)).ToList();

    return Results.Ok(new BaselineDiffResult(baseId, targetId, added, resolved, persistent));
});

// sempre por projeto: a lista de todos os projetos juntos não tem uso na interface
app.MapGet("/api/findings", async (Guid projectId, IScopeGuardStore store, CancellationToken ct) =>
    Results.Ok(await store.GetFindingsAsync(projectId, ct)));

app.MapPut("/api/findings/{id:guid}/triage", async (Guid id, UpdateFindingTriageRequest request, IScopeGuardStore store, CancellationToken ct) =>
{
    Finding? updated = await store.UpdateFindingTriageAsync(id, request, ct);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

var allowedSessionHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
{
    "Authorization", "Cookie", "X-Auth-Token", "X-Api-Key", "X-CSRF-Token", "X-XSRF-Token"
};

app.MapGet("/api/projects/{projectId:guid}/sessions", async (Guid projectId, IScopeGuardStore store, CancellationToken ct) =>
{
    IReadOnlyList<SessionProfile> sessions = await store.GetSessionsAsync(projectId, ct);
    // Credenciais nunca saem da API em claro: apenas metadados e nomes dos headers configurados.
    return Results.Ok(sessions.Select(s => new
    {
        s.Id,
        s.ProjectId,
        s.Name,
        s.Kind,
        s.Origin,
        HeaderNames = HeaderMap.Parse(s.HeadersJson).Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList(),
        s.UpdatedAtUtc
    }));
});

app.MapPost("/api/projects/{projectId:guid}/sessions", async (Guid projectId, UpsertSessionRequest request, IScopeGuardStore store, CancellationToken ct) =>
{
    Project? project = await store.GetProjectAsync(projectId, ct);
    if (project is null)
    {
        return Results.NotFound();
    }

    if (request.Kind == ScopeGuard.Domain.Enums.SessionKind.Unauthenticated)
    {
        return Results.BadRequest(new { error = "Escolha Sessão A ou Sessão B para guardar credenciais." });
    }

    string? origin = EndpointUrl.Origin(request.Origin);
    if (origin is null || !Uri.TryCreate(origin, UriKind.Absolute, out Uri? originUri) ||
        originUri.Scheme is not ("http" or "https"))
    {
        return Results.BadRequest(new { error = "Informe uma origem HTTP/HTTPS válida (ex.: https://alvo.test)." });
    }

    bool originInAllowlist = project.ScopeRules
        .Where(r => r.IsAllowlist)
        .Any(r => ScopePattern.TryParse(r.Pattern, true, out ScopePattern p, out _) &&
                  (p with { Path = null }).Matches(originUri, "/", isAllowlist: true));
    bool originDenied = project.ScopeRules
        .Where(r => !r.IsAllowlist)
        .Any(r => ScopePattern.TryParse(r.Pattern, false, out ScopePattern d, out _) &&
                  !d.PathOnly && d.Path is null && d.Matches(originUri, "/", isAllowlist: false));
    if (!originInAllowlist || originDenied)
    {
        return Results.BadRequest(new { error = "A origem da sessão precisa estar autorizada nas regras de escopo do projeto." });
    }

    Dictionary<string, string> rawHeaders = HeaderMap.From(request.Headers);
    if (rawHeaders.Count == 0 || rawHeaders.Keys.Any(k => !allowedSessionHeaders.Contains(k)))
    {
        return Results.BadRequest(new { error = "Informe apenas headers de sessão suportados (Authorization, Cookie, X-Auth-Token, X-Api-Key, X-CSRF-Token)." });
    }

    var session = new SessionProfile
    {
        ProjectId = projectId,
        Kind = request.Kind,
        Origin = origin,
        Name = string.IsNullOrWhiteSpace(request.Name) ? $"{request.Kind} @ {origin}" : request.Name.Trim(),
        HeadersJson = JsonSerializer.Serialize(rawHeaders),
        UpdatedAtUtc = DateTime.UtcNow
    };
    await store.UpsertSessionAsync(session, ct);
    List<string> savedHeaderNames = HeaderMap.Parse(session.HeadersJson)
        .Keys
        .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
        .ToList();

    return Results.Ok(new
    {
        session.Id,
        session.ProjectId,
        session.Name,
        session.Kind,
        session.Origin,
        HeaderNames = savedHeaderNames,
        session.UpdatedAtUtc
    });
});

app.MapDelete("/api/projects/{projectId:guid}/sessions/{sessionId:guid}", async (Guid projectId, Guid sessionId, IScopeGuardStore store, CancellationToken ct) =>
{
    bool deleted = await store.DeleteSessionAsync(projectId, sessionId, ct);
    return deleted ? Results.NoContent() : Results.NotFound();
});

app.MapGet("/api/findings/{id:guid}/export", async (Guid id, IScopeGuardStore store, CancellationToken ct) =>
{
    Finding? finding = await store.GetFindingAsync(id, ct);
    if (finding is null)
    {
        return Results.NotFound();
    }

    string markdown = EvidenceSanitizer.ExportToMarkdown(finding);
    return Results.Text(markdown, "text/markdown; charset=utf-8");
});

app.Run();

static bool TokenMatches(string sent, string expected) =>
    expected.Length >= 16 &&
    CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(sent), Encoding.UTF8.GetBytes(expected));

public partial class Program;

public static class CaptureTokenAccess
{
    /// <summary>O navegador define Sec-Fetch-Site e não deixa o fetch trocá-lo. Não protege de um programa local.</summary>
    public static bool IsAllowed(string fetchSite) => fetchSite == "same-origin";
}

/// <summary>Projetos com análise em andamento.</summary>
public sealed class ScanRegistry
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> _running = new();

    public bool TryStart(Guid projectId) => _running.TryAdd(projectId, 0);

    public void Finish(Guid projectId) => _running.TryRemove(projectId, out _);
}
