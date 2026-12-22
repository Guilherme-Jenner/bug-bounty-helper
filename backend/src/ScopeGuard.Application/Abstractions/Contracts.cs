using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Application.Abstractions;

public sealed record EndpointContext(
    Project Project,
    DiscoveredEndpoint Endpoint,
    IReadOnlyList<SessionProfile> Sessions,
    IReadOnlyList<DiscoveredEndpoint> AllProjectEndpoints,
    IReadOnlyDictionary<string, string> RequestHeaders,
    IReadOnlyDictionary<string, string> ResponseHeaders);

public sealed record ScopeValidationResult(
    bool IsAllowed,
    string Reason);

public sealed record JsonDiffResult(
    bool HasAuthOverlap,
    IReadOnlyList<string> SensitiveOverlappingKeys,
    IReadOnlyList<string> MatchingSensitiveValues,
    double StructuralSimilarity,
    string Summary);

public sealed record HarImportResult(
    int ImportedCount,
    int SkippedOutOfScopeCount);

public sealed record ScanProgressEvent(
    string Phase,
    int Processed,
    int Total,
    string CurrentTarget,
    int FindingsCount,
    int Errors = 0);

public sealed record CreateProjectRequest(
    string Name,
    string ProgramUrl,
    int MaxRequestsPerSecondPerHost = 5);

public sealed record UpdateProjectRequest(
    string Name,
    string ProgramUrl,
    int MaxRequestsPerSecondPerHost = 5);

public sealed record AddScopeRuleRequest(
    Guid ProjectId,
    string Pattern,
    bool IsAllowlist = true,
    string? Notes = null);

public sealed record ImportHarRequest(
    Guid ProjectId,
    string HarJson,
    SessionKind SessionKind = SessionKind.Unauthenticated,
    string? SessionName = null);

public sealed record ExtensionCaptureEvent(
    Guid ProjectId,
    string Method,
    string Url,
    int StatusCode,
    SessionKind SessionKind,
    Dictionary<string, string>? RequestHeaders,
    Dictionary<string, string>? ResponseHeaders,
    string? RequestBody,
    string? ResponseBody);

/// <summary>O Scope Gate recusou a URL. Quem sonda caminhos derivados trata e segue.</summary>
public sealed class ScopeBlockedException(string message) : InvalidOperationException(message);

public interface IVulnerabilityInvestigator
{
    string Id { get; }
    string Category { get; }
    bool CanInvestigate(EndpointContext context);
    Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct);
}

public interface IScopeValidator
{
    ScopeValidationResult Validate(string url, IReadOnlyList<ScopeRule> rules);
    /// <summary>Valida escopo para captura passiva (HAR/extensão): aplica allowlist e denylist do projeto, sem barrar rotas como /delete.</summary>
    ScopeValidationResult ValidateForCapture(string url, IReadOnlyList<ScopeRule> rules);
    void EnsureAllowedOrThrow(string url, IReadOnlyList<ScopeRule> rules);
}

public interface IRateLimitedHttpClient
{
    Task<HttpResponseMessage?> SendReadOnlyAsync(
        HttpMethod method,
        string url,
        IReadOnlyList<ScopeRule> scopeRules,
        int maxRequestsPerSecond,
        IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken ct = default);
}

/// <summary>
/// Envio do Repetidor: aceita métodos que alteram estado, um por chamada e sem seguir redirecionamentos.
/// Separado de <see cref="IRateLimitedHttpClient"/> para o scanner e os investigadores não o enxergarem.
/// </summary>
public interface IManualHttpClient
{
    Task<HttpResponseMessage?> SendManualAsync(
        HttpMethod method,
        string url,
        IReadOnlyList<ScopeRule> scopeRules,
        int maxRequestsPerSecond,
        IReadOnlyDictionary<string, string>? headers = null,
        string? body = null,
        CancellationToken ct = default,
        byte[]? rawBody = null);
}

public interface IHarParser
{
    IReadOnlyList<DiscoveredEndpoint> Parse(Guid projectId, string harJson, SessionKind sessionKind);
}

public interface IJsonAuthDiffService
{
    JsonDiffResult Compare(
        string? baselineJson,
        string? comparisonJson,
        IReadOnlySet<string>? volatileKeys = null);
}

public interface IScannerRunner
{
    Task<ScanSnapshot> RunAsync(
        Guid projectId,
        Func<ScanProgressEvent, Task>? onProgress,
        CancellationToken ct,
        string? investigatorId = null);
}

public sealed record UpdateRateRequest(int MaxRequestsPerSecondPerHost);

public sealed record RunReconRequest(
    string? SeedUrl = null,
    bool UseSubfinder = true,
    bool Crawl = true);

public sealed record ReconResult(
    int DiscoveredCount,
    int SkippedOutOfScopeCount,
    IReadOnlyList<string> ToolsUsed,
    IReadOnlyList<DiscoveredEndpoint> DiscoveredEndpoints);

public interface IReconDiscoveryService
{
    Task<ReconResult> DiscoverAsync(Guid projectId, RunReconRequest request, CancellationToken ct);
}

public sealed record SnapshotFindingRef(
    string Key,
    string InvestigatorId,
    string Title,
    string TargetUrl,
    Severity Severity);

public sealed record BaselineDiffResult(
    Guid BaseSnapshotId,
    Guid TargetSnapshotId,
    IReadOnlyList<SnapshotFindingRef> Added,
    IReadOnlyList<SnapshotFindingRef> Resolved,
    IReadOnlyList<SnapshotFindingRef> Persistent);

public sealed record UpdateFindingTriageRequest(
    TriageStatus TriageStatus,
    string? Notes = null);

public sealed record UpsertSessionRequest(
    SessionKind Kind,
    string Origin,
    string? Name,
    Dictionary<string, string>? Headers);

public interface IScopeGuardStore
{
    Task<IReadOnlyList<Project>> GetProjectsAsync(CancellationToken ct);
    Task<Project?> GetProjectAsync(Guid projectId, CancellationToken ct);
    Task<Project> CreateProjectAsync(CreateProjectRequest request, CancellationToken ct);
    Task<Project?> UpdateProjectAsync(Guid projectId, UpdateProjectRequest request, CancellationToken ct);
    Task<bool> DeleteProjectAsync(Guid projectId, CancellationToken ct);
    Task<ScopeRule> AddScopeRuleAsync(AddScopeRuleRequest request, CancellationToken ct);
    Task<bool> DeleteScopeRuleAsync(Guid projectId, Guid ruleId, CancellationToken ct);
    Task<bool> UpdateProjectRateAsync(Guid projectId, int maxRequestsPerSecondPerHost, CancellationToken ct);
    Task<IReadOnlyList<ScopeRule>> GetScopeRulesAsync(Guid projectId, CancellationToken ct);
    Task<IReadOnlyList<DiscoveredEndpoint>> GetProjectEndpointsAsync(Guid projectId, CancellationToken ct);
    Task<DiscoveredEndpoint?> GetEndpointAsync(Guid endpointId, CancellationToken ct);
    Task<IReadOnlyList<SessionProfile>> GetSessionsAsync(Guid projectId, CancellationToken ct);
    Task UpsertSessionAsync(SessionProfile session, CancellationToken ct);
    Task<bool> DeleteSessionAsync(Guid projectId, Guid sessionId, CancellationToken ct);
    Task<int> AddEndpointsAsync(IEnumerable<DiscoveredEndpoint> endpoints, CancellationToken ct);
    Task<IReadOnlyList<Finding>> GetFindingsAsync(Guid? projectId, CancellationToken ct);
    Task<Finding?> GetFindingAsync(Guid findingId, CancellationToken ct);
    Task<Finding?> UpdateFindingTriageAsync(Guid findingId, UpdateFindingTriageRequest request, CancellationToken ct);
    Task<IReadOnlyList<ScanSnapshot>> GetSnapshotsAsync(Guid projectId, CancellationToken ct);
    Task ReplaceFindingsAndAddSnapshotAsync(Guid projectId, IReadOnlyList<Finding> findings, ScanSnapshot snapshot, CancellationToken ct);
    Task MergeFindingsForInvestigatorAsync(Guid projectId, string investigatorId, IReadOnlyList<Finding> findings, CancellationToken ct);
}
