using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Policies;

namespace ScopeGuard.Infrastructure.Persistence;

public sealed class ScopeGuardStore(ScopeGuardDbContext db) : IScopeGuardStore
{
    public async Task<IReadOnlyList<Project>> GetProjectsAsync(CancellationToken ct) =>
        await db.Projects
            .Include(p => p.ScopeRules)
            .OrderByDescending(p => p.CreatedAtUtc)
            .ToListAsync(ct);

    public async Task<Project?> GetProjectAsync(Guid projectId, CancellationToken ct) =>
        await db.Projects
            .Include(p => p.ScopeRules)
            .Include(p => p.Sessions)
            .Include(p => p.Endpoints)
            .Include(p => p.Findings)
            .Include(p => p.Snapshots)
            .AsSplitQuery()
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);

    public async Task<Project> CreateProjectAsync(CreateProjectRequest request, CancellationToken ct)
    {
        var project = new Project
        {
            Name = request.Name.Trim(),
            ProgramUrl = request.ProgramUrl.Trim(),
            MaxRequestsPerSecondPerHost = Math.Clamp(request.MaxRequestsPerSecondPerHost, 1, 30)
        };
        db.Projects.Add(project);
        await db.SaveChangesAsync(ct);
        return project;
    }

    public async Task<Project?> UpdateProjectAsync(Guid projectId, UpdateProjectRequest request, CancellationToken ct)
    {
        Project? project = await db.Projects
            .Include(p => p.ScopeRules)
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null)
        {
            return null;
        }

        project.Name = request.Name.Trim();
        project.ProgramUrl = request.ProgramUrl.Trim();
        project.MaxRequestsPerSecondPerHost = Math.Clamp(request.MaxRequestsPerSecondPerHost, 1, 30);
        await db.SaveChangesAsync(ct);
        return project;
    }

    public async Task<bool> DeleteProjectAsync(Guid projectId, CancellationToken ct)
    {
        Project? project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null)
        {
            return false;
        }

        db.Projects.Remove(project);
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<ScopeRule> AddScopeRuleAsync(AddScopeRuleRequest request, CancellationToken ct)
    {
        var rule = new ScopeRule
        {
            ProjectId = request.ProjectId,
            Pattern = request.Pattern.Trim(),
            IsAllowlist = request.IsAllowlist,
            Notes = request.Notes?.Trim()
        };
        db.ScopeRules.Add(rule);
        await db.SaveChangesAsync(ct);
        return rule;
    }

    public async Task<IReadOnlyList<ScopeRule>> GetScopeRulesAsync(Guid projectId, CancellationToken ct) =>
        await db.ScopeRules.Where(r => r.ProjectId == projectId).ToListAsync(ct);

    public async Task<bool> DeleteScopeRuleAsync(Guid projectId, Guid ruleId, CancellationToken ct)
    {
        ScopeRule? rule = await db.ScopeRules.FirstOrDefaultAsync(r => r.ProjectId == projectId && r.Id == ruleId, ct);
        if (rule is null)
        {
            return false;
        }
        db.ScopeRules.Remove(rule);
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> UpdateProjectRateAsync(Guid projectId, int maxRequestsPerSecondPerHost, CancellationToken ct)
    {
        Project? project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null)
        {
            return false;
        }
        project.MaxRequestsPerSecondPerHost = Math.Clamp(maxRequestsPerSecondPerHost, 1, 30);
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<IReadOnlyList<DiscoveredEndpoint>> GetProjectEndpointsAsync(Guid projectId, CancellationToken ct) =>
        await db.Endpoints
            .AsNoTracking()
            .Where(e => e.ProjectId == projectId)
            .OrderByDescending(e => e.DiscoveredAtUtc)
            .ToListAsync(ct);

    public async Task<DiscoveredEndpoint?> GetEndpointAsync(Guid endpointId, CancellationToken ct) =>
        await db.Endpoints.AsNoTracking().FirstOrDefaultAsync(e => e.Id == endpointId, ct);

    public async Task<IReadOnlyList<SessionProfile>> GetSessionsAsync(Guid projectId, CancellationToken ct) =>
        await db.Sessions
            .AsNoTracking()
            .Where(s => s.ProjectId == projectId)
            .OrderBy(s => s.Origin)
            .ThenBy(s => s.Kind)
            .ToListAsync(ct);

    public async Task UpsertSessionAsync(SessionProfile session, CancellationToken ct)
    {
        // uma credencial por sessão e por origem: o cookie de um host nunca substitui nem acompanha o de outro
        SessionProfile? existing = await db.Sessions.FirstOrDefaultAsync(
            s => s.ProjectId == session.ProjectId && s.Kind == session.Kind && s.Origin == session.Origin,
            ct);

        if (existing is null)
        {
            db.Sessions.Add(session);
        }
        else
        {
            Dictionary<string, string> merged = HeaderMap.Parse(existing.HeadersJson);
            foreach ((string key, string value) in HeaderMap.Parse(session.HeadersJson))
            {
                merged[key] = value;
            }
            existing.Name = session.Name;
            existing.HeadersJson = JsonSerializer.Serialize(merged);
            existing.UpdatedAtUtc = DateTime.UtcNow;
            session.Id = existing.Id;
            session.HeadersJson = existing.HeadersJson;
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task<bool> DeleteSessionAsync(Guid projectId, Guid sessionId, CancellationToken ct)
    {
        SessionProfile? session = await db.Sessions.FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Id == sessionId, ct);
        if (session is null)
        {
            return false;
        }
        db.Sessions.Remove(session);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>
    /// Grava rotas capturadas sem mascarar (máscaras ficam apenas na geração de relatórios).
    /// Uma rota que volta (mesmo método, URL e sessão) tem a resposta atualizada.
    /// </summary>
    public async Task<int> AddEndpointsAsync(IEnumerable<DiscoveredEndpoint> endpoints, CancellationToken ct)
    {
        List<DiscoveredEndpoint> incoming = endpoints.ToList();
        if (incoming.Count == 0)
        {
            return 0;
        }

        Guid projectId = incoming[0].ProjectId;
        Dictionary<string, DiscoveredEndpoint> existing = (await db.Endpoints
                .Where(e => e.ProjectId == projectId)
                .ToListAsync(ct))
            .GroupBy(Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(e => e.DiscoveredAtUtc).First(), StringComparer.OrdinalIgnoreCase);

        int written = 0;
        foreach (DiscoveredEndpoint ep in incoming)
        {
            ep.Url = EndpointUrl.Normalize(ep.Url);
            if (ep.RequestBody is { Length: > CaptureSanitizer.MaxBodyChars })
            {
                ep.RequestBody = ep.RequestBody[..CaptureSanitizer.MaxBodyChars];
            }
            if (ep.ResponseBody is { Length: > CaptureSanitizer.MaxBodyChars })
            {
                ep.ResponseBody = ep.ResponseBody[..CaptureSanitizer.MaxBodyChars];
            }

            if (existing.TryGetValue(Key(ep), out DiscoveredEndpoint? current))
            {
                // recon sem corpo não apaga a resposta que uma captura autenticada trouxe
                if (ep.StatusCode == 0 && ep.ResponseBody is null)
                {
                    continue;
                }

                current.StatusCode = ep.StatusCode;
                current.RequestHeadersJson = ep.RequestHeadersJson;
                current.ResponseHeadersJson = ep.ResponseHeadersJson;
                current.RequestBody = ep.RequestBody;
                current.ResponseBody = ep.ResponseBody;
                current.DiscoveredAtUtc = DateTime.UtcNow;
                ep.Id = current.Id;
            }
            else
            {
                db.Endpoints.Add(ep);
                existing[Key(ep)] = ep;
            }
            written++;
        }

        await db.SaveChangesAsync(ct);
        return written;

        static string Key(DiscoveredEndpoint e) => $"{e.Method}|{EndpointUrl.Normalize(e.Url)}|{e.SourceSession}";
    }

    public async Task<IReadOnlyList<Finding>> GetFindingsAsync(Guid? projectId, CancellationToken ct)
    {
        IQueryable<Finding> query = db.Findings.AsNoTracking();
        if (projectId.HasValue)
        {
            query = query.Where(f => f.ProjectId == projectId.Value);
        }

        return await query
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.CreatedAtUtc)
            .ToListAsync(ct);
    }

    public async Task<Finding?> GetFindingAsync(Guid findingId, CancellationToken ct) =>
        await db.Findings.AsNoTracking().FirstOrDefaultAsync(f => f.Id == findingId, ct);

    public async Task<Finding?> UpdateFindingTriageAsync(Guid findingId, UpdateFindingTriageRequest request, CancellationToken ct)
    {
        Finding? finding = await db.Findings.FirstOrDefaultAsync(f => f.Id == findingId, ct);
        if (finding is null)
        {
            return null;
        }

        finding.TriageStatus = request.TriageStatus;
        if (request.Notes is not null)
        {
            finding.Notes = EvidenceSanitizer.SanitizeText(request.Notes.Trim());
        }
        finding.TriagedAtUtc = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
        return finding;
    }

    public async Task<IReadOnlyList<ScanSnapshot>> GetSnapshotsAsync(Guid projectId, CancellationToken ct) =>
        await db.Snapshots
            .AsNoTracking()
            .Where(s => s.ProjectId == projectId)
            .OrderByDescending(s => s.StartedAtUtc)
            .ToListAsync(ct);

    public async Task ReplaceFindingsAndAddSnapshotAsync(
        Guid projectId,
        IReadOnlyList<Finding> findings,
        ScanSnapshot snapshot,
        CancellationToken ct)
    {
        List<Finding> old = await db.Findings.Where(f => f.ProjectId == projectId).ToListAsync(ct);
        ReconcileFindings(old, findings);
        db.Snapshots.Add(snapshot);
        await db.SaveChangesAsync(ct);
    }

    public async Task MergeFindingsForInvestigatorAsync(
        Guid projectId,
        string investigatorId,
        IReadOnlyList<Finding> findings,
        CancellationToken ct)
    {
        List<Finding> old = await db.Findings
            .Where(f => f.ProjectId == projectId && f.InvestigatorId == investigatorId)
            .ToListAsync(ct);
        ReconcileFindings(old, findings);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Atualiza achados existentes no lugar (preservando Id, CreatedAtUtc, TriageStatus e Notes),
    /// adiciona os novos e remove os que deixaram de ocorrer no escopo avaliado.
    /// </summary>
    private void ReconcileFindings(List<Finding> existing, IReadOnlyList<Finding> incoming)
    {
        var existingByKey = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);
        foreach (Finding old in existing.OrderByDescending(x => x.TriagedAtUtc ?? x.CreatedAtUtc))
        {
            string key = Finding.BuildKey(old.InvestigatorId, old.TargetUrl, old.Title);
            if (!existingByKey.TryAdd(key, old))
            {
                db.Findings.Remove(old);
            }
        }

        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Finding next in incoming)
        {
            string key = Finding.BuildKey(next.InvestigatorId, next.TargetUrl, next.Title);
            if (!seenKeys.Add(key))
            {
                continue;
            }

            if (existingByKey.TryGetValue(key, out Finding? current))
            {
                current.Category = next.Category;
                current.InvestigatorId = next.InvestigatorId;
                current.TargetUrl = next.TargetUrl;
                current.Title = next.Title;
                current.Severity = next.Severity;
                current.Confidence = next.Confidence;
                current.Summary = next.Summary;
                current.SanitizedEvidence = next.SanitizedEvidence;
                current.Remediation = next.Remediation;
                next.Id = current.Id;
                next.TriageStatus = current.TriageStatus;
                next.Notes = current.Notes;
                next.TriagedAtUtc = current.TriagedAtUtc;
                next.CreatedAtUtc = current.CreatedAtUtc;
            }
            else
            {
                db.Findings.Add(next);
            }
        }

        foreach ((string key, Finding old) in existingByKey)
        {
            if (!seenKeys.Contains(key))
            {
                db.Findings.Remove(old);
            }
        }
    }
}
