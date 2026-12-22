using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Policies;

namespace ScopeGuard.Application.Pipeline;

/// <summary>
/// Orchestrates all registered IVulnerabilityInvestigator plugins over in-scope endpoints
/// using Channel&lt;T&gt; and Parallel.ForEachAsync.
/// </summary>
public sealed class InvestigationPipeline(
    IEnumerable<IVulnerabilityInvestigator> investigators,
    IScopeValidator scopeValidator,
    IScopeGuardStore store) : IScannerRunner
{
    private readonly IReadOnlyList<IVulnerabilityInvestigator> _investigators = investigators.ToList();

    public async Task<ScanSnapshot> RunAsync(
        Guid projectId,
        Func<ScanProgressEvent, Task>? onProgress,
        CancellationToken ct,
        string? investigatorId = null)
    {
        Project project = await store.GetProjectAsync(projectId, ct)
            ?? throw new KeyNotFoundException($"Project '{projectId}' not found.");

        bool isPartial = !string.IsNullOrWhiteSpace(investigatorId);

        IReadOnlyList<IVulnerabilityInvestigator> activeInvestigators = !isPartial
            ? _investigators
            : _investigators.Where(i => string.Equals(i.Id, investigatorId, StringComparison.OrdinalIgnoreCase)).ToList();

        if (isPartial && activeInvestigators.Count == 0)
        {
            throw new ArgumentException($"Unknown investigator '{investigatorId}'.", nameof(investigatorId));
        }

        var snapshot = new ScanSnapshot
        {
            ProjectId = projectId,
            StartedAtUtc = DateTime.UtcNow,
            Status = "Running"
        };

        List<DiscoveredEndpoint> inScopeEndpoints = project.Endpoints
            .Where(e => scopeValidator.Validate(e.Url, project.ScopeRules).IsAllowed)
            .ToList();

        var findingsBag = new ConcurrentBag<Finding>();
        var progressChannel = Channel.CreateUnbounded<ScanProgressEvent>();

        Task consumerTask = Task.Run(async () =>
        {
            await foreach (ScanProgressEvent evt in progressChannel.Reader.ReadAllAsync(ct))
            {
                if (onProgress is not null)
                {
                    await onProgress(evt);
                }
            }
        }, ct);

        int processed = 0;
        int errors = 0;
        int total = inScopeEndpoints.Count;

        await progressChannel.Writer.WriteAsync(
            new ScanProgressEvent("Starting", 0, total, project.Name, 0),
            ct);

        await Parallel.ForEachAsync(
            inScopeEndpoints,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 6),
                CancellationToken = ct
            },
            async (endpoint, token) =>
            {
                var context = new EndpointContext(
                    Project: project,
                    Endpoint: endpoint,
                    Sessions: project.Sessions,
                    AllProjectEndpoints: inScopeEndpoints,
                    RequestHeaders: HeaderMap.Parse(endpoint.RequestHeadersJson),
                    ResponseHeaders: HeaderMap.Parse(endpoint.ResponseHeadersJson));

                foreach (IVulnerabilityInvestigator investigator in activeInvestigators)
                {
                    token.ThrowIfCancellationRequested();
                    if (!investigator.CanInvestigate(context))
                    {
                        continue;
                    }

                    IReadOnlyList<Finding> found;
                    try
                    {
                        found = await investigator.InvestigateAsync(context, token);
                    }
                    catch (Exception) when (!token.IsCancellationRequested)
                    {
                        // um investigador que falha numa rota não leva a análise inteira junto
                        Interlocked.Increment(ref errors);
                        continue;
                    }

                    foreach (Finding f in found)
                    {
                        f.ProjectId = projectId;
                        f.SanitizedEvidence = EvidenceSanitizer.SanitizeText(f.SanitizedEvidence);
                        f.Summary = EvidenceSanitizer.SanitizeText(f.Summary);
                        f.TargetUrl = EvidenceSanitizer.SanitizeText(f.TargetUrl);
                        findingsBag.Add(f);
                    }
                }

                int current = Interlocked.Increment(ref processed);
                await progressChannel.Writer.WriteAsync(
                    new ScanProgressEvent("Investigating", current, total, endpoint.Url, findingsBag.Count, Volatile.Read(ref errors)),
                    token);
            });

        List<Finding> deduplicated = findingsBag
            .GroupBy(f => Finding.BuildKey(f.InvestigatorId, f.TargetUrl, f.Title), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Confidence)
            .ToList();

        snapshot.CompletedAtUtc = DateTime.UtcNow;
        snapshot.EndpointsEvaluated = total;
        snapshot.FindingsCount = deduplicated.Count;
        snapshot.Status = errors == 0 ? "Completed" : "CompletedWithErrors";
        snapshot.FindingsSummaryJson = JsonSerializer.Serialize(
            deduplicated.Select(f => new SnapshotFindingRef(
                Finding.BuildKey(f.InvestigatorId, f.TargetUrl, f.Title),
                f.InvestigatorId,
                f.Title,
                f.TargetUrl,
                f.Severity)));

        if (isPartial)
        {
            await store.MergeFindingsForInvestigatorAsync(projectId, activeInvestigators[0].Id, deduplicated, ct);
        }
        else
        {
            await store.ReplaceFindingsAndAddSnapshotAsync(projectId, deduplicated, snapshot, ct);
        }

        await progressChannel.Writer.WriteAsync(
            new ScanProgressEvent("Completed", total, total, project.Name, deduplicated.Count, errors),
            ct);

        progressChannel.Writer.Complete();
        await consumerTask;

        return snapshot;
    }
}
