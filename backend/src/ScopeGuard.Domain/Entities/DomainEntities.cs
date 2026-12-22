using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Domain.Entities;

public sealed class Project
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string ProgramUrl { get; set; } = string.Empty;
    public int MaxRequestsPerSecondPerHost { get; set; } = 5;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public List<ScopeRule> ScopeRules { get; set; } = [];
    public List<SessionProfile> Sessions { get; set; } = [];
    public List<DiscoveredEndpoint> Endpoints { get; set; } = [];
    public List<Finding> Findings { get; set; } = [];
    public List<ScanSnapshot> Snapshots { get; set; } = [];
}

public sealed class ScopeRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string Pattern { get; set; } = string.Empty;
    public bool IsAllowlist { get; set; } = true;
    public string? Notes { get; set; }
}

public sealed class SessionProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string Name { get; set; } = string.Empty;
    public SessionKind Kind { get; set; } = SessionKind.Unauthenticated;

    /// <summary>Origem (https://host:porta) de onde as credenciais vieram. Elas só voltam para ela.</summary>
    public string Origin { get; set; } = string.Empty;
    public string HeadersJson { get; set; } = "{}";
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class DiscoveredEndpoint
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = string.Empty;
    public SessionKind SourceSession { get; set; } = SessionKind.Unauthenticated;
    public int StatusCode { get; set; }
    public string RequestHeadersJson { get; set; } = "{}";
    public string ResponseHeadersJson { get; set; } = "{}";
    public string? RequestBody { get; set; }
    public string? ResponseBody { get; set; }
    public DateTime DiscoveredAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>Aba do Repetidor. O que fica aqui já passou pela limpeza: segredos digitados não são gravados.</summary>
public sealed class RepeaterTab
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = string.Empty;
    public string HeadersJson { get; set; } = "{}";
    public string? Body { get; set; }
    public SessionKind Session { get; set; } = SessionKind.Unauthenticated;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>Um envio do Repetidor: retrato da requisição e a resposta. StatusCode 0 é alvo sem resposta.</summary>
public sealed class RepeaterExchange
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid TabId { get; set; }
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = string.Empty;
    public string RequestHeadersJson { get; set; } = "{}";
    public string? RequestBody { get; set; }
    public SessionKind Session { get; set; } = SessionKind.Unauthenticated;
    public int StatusCode { get; set; }
    public string ResponseHeadersJson { get; set; } = "{}";
    public string? ResponseBody { get; set; }
    public int DurationMs { get; set; }
    public DateTime SentAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string InvestigatorId { get; set; } = string.Empty;
    public InvestigatorCategory Category { get; set; }
    public string Title { get; set; } = string.Empty;
    public string TargetUrl { get; set; } = string.Empty;
    public Severity Severity { get; set; }
    public ConfidenceLevel Confidence { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string SanitizedEvidence { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
    public TriageStatus TriageStatus { get; set; } = TriageStatus.New;
    public string Notes { get; set; } = string.Empty;
    public DateTime? TriagedAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public static string BuildKey(string investigatorId, string targetUrl, string title) =>
        $"{investigatorId}|{targetUrl}|{title}";
}

public sealed class ScanSnapshot
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public DateTime StartedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedAtUtc { get; set; }
    public int EndpointsEvaluated { get; set; }
    public int FindingsCount { get; set; }
    public string Status { get; set; } = "Completed";
    public string FindingsSummaryJson { get; set; } = "[]";
}
