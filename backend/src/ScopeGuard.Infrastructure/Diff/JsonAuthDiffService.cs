using System.Text.Json;
using ScopeGuard.Application.Abstractions;

namespace ScopeGuard.Infrastructure.Diff;

/// <summary>
/// 100% deterministic JSON comparison (zero LLM) that strips configurable volatile keys
/// and detects overlapping sensitive keys/values across authorization contexts.
/// </summary>
public sealed class JsonAuthDiffService : IJsonAuthDiffService
{
    public static readonly IReadOnlySet<string> DefaultVolatileKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "timestamp", "ts", "created_at", "updated_at", "request_id", "requestId",
        "trace_id", "traceId", "correlation_id", "correlationId", "nonce", "etag", "server_time"
    };

    private static readonly HashSet<string> SensitiveKeyMarkers = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "user_id", "userId", "account_id", "accountId", "email", "cpf", "cnpj",
        "ssn", "phone", "mobile", "name", "full_name", "fullName", "username",
        "address", "token", "secret", "role", "roles", "permissions", "balance"
    };

    // Valores genéricos que se repetem entre contas distintas sem indicar vazamento de BOLA/IDOR
    private static readonly HashSet<string> TrivialSensitiveValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "0", "1", "true", "false", "null", "user", "member", "viewer", "guest",
        "default", "basic", "free", "active", "enabled", "none", "[]", "{}"
    };

    public JsonDiffResult Compare(
        string? baselineJson,
        string? comparisonJson,
        IReadOnlySet<string>? volatileKeys = null)
    {
        if (string.IsNullOrWhiteSpace(baselineJson) || string.IsNullOrWhiteSpace(comparisonJson))
        {
            return new JsonDiffResult(false, [], [], 0, "One or both JSON payloads are empty.");
        }

        IReadOnlySet<string> ignored = volatileKeys ?? DefaultVolatileKeys;
        Dictionary<string, string> baselineMap;
        Dictionary<string, string> comparisonMap;

        try
        {
            using JsonDocument docA = JsonDocument.Parse(baselineJson);
            using JsonDocument docB = JsonDocument.Parse(comparisonJson);
            baselineMap = Flatten(docA.RootElement, ignored);
            comparisonMap = Flatten(docB.RootElement, ignored);
        }
        catch (JsonException ex)
        {
            return new JsonDiffResult(false, [], [], 0, $"Non-JSON or malformed payload: {ex.Message}");
        }

        if (baselineMap.Count == 0 || comparisonMap.Count == 0)
        {
            return new JsonDiffResult(false, [], [], 0, "No non-volatile JSON fields to compare.");
        }

        int sharedKeyCount = baselineMap.Keys.Intersect(comparisonMap.Keys, StringComparer.OrdinalIgnoreCase).Count();
        int unionKeyCount = baselineMap.Keys.Union(comparisonMap.Keys, StringComparer.OrdinalIgnoreCase).Count();
        double similarity = unionKeyCount == 0 ? 0 : (double)sharedKeyCount / unionKeyCount;

        var overlappingSensitiveKeys = new List<string>();
        var matchingValues = new List<string>();

        foreach ((string keyPath, string valA) in baselineMap)
        {
            if (!comparisonMap.TryGetValue(keyPath, out string? valB))
            {
                continue;
            }

            string leafKey = keyPath.Split('.').Last().TrimEnd(']');
            int bracketIdx = leafKey.IndexOf('[');
            if (bracketIdx >= 0)
            {
                leafKey = leafKey[..bracketIdx];
            }

            if (!SensitiveKeyMarkers.Contains(leafKey))
            {
                continue;
            }

            overlappingSensitiveKeys.Add(keyPath);
            if (!string.IsNullOrWhiteSpace(valA) &&
                !TrivialSensitiveValues.Contains(valA.Trim()) &&
                string.Equals(valA, valB, StringComparison.Ordinal))
            {
                matchingValues.Add($"{keyPath}={valA}");
            }
        }

        bool hasOverlap = matchingValues.Count > 0 || (similarity >= 0.75 && overlappingSensitiveKeys.Count > 0);
        string summary = hasOverlap
            ? $"Deterministic JSON overlap: {matchingValues.Count} identical sensitive values, {overlappingSensitiveKeys.Count} sensitive keys, {similarity:P0} structural similarity."
            : $"No authorization overlap ({similarity:P0} structural similarity).";

        return new JsonDiffResult(
            hasOverlap,
            overlappingSensitiveKeys,
            matchingValues,
            similarity,
            summary);
    }

    private static Dictionary<string, string> Flatten(JsonElement element, IReadOnlySet<string> ignored)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Walk(element, string.Empty, ignored, map);
        return map;
    }

    private static void Walk(
        JsonElement el,
        string prefix,
        IReadOnlySet<string> ignored,
        Dictionary<string, string> map)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty prop in el.EnumerateObject())
                {
                    if (ignored.Contains(prop.Name))
                    {
                        continue;
                    }
                    string next = string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}.{prop.Name}";
                    Walk(prop.Value, next, ignored, map);
                }
                break;
            case JsonValueKind.Array:
                int idx = 0;
                foreach (JsonElement item in el.EnumerateArray())
                {
                    Walk(item, $"{prefix}[{idx++}]", ignored, map);
                }
                break;
            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
                break;
            default:
                map[prefix] = el.ToString();
                break;
        }
    }
}
