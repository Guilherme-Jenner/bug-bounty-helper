using System.Text.Json;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;

namespace ScopeGuard.Infrastructure.Parsing;

/// <summary>
/// Parses standard HTTP Archive (.har) files exported from browser DevTools
/// into DiscoveredEndpoint records bound to a SessionProfile.
/// </summary>
public sealed class HarParser : IHarParser
{
    public IReadOnlyList<DiscoveredEndpoint> Parse(Guid projectId, string harJson, SessionKind sessionKind)
    {
        if (string.IsNullOrWhiteSpace(harJson))
        {
            return [];
        }

        using JsonDocument doc = JsonDocument.Parse(harJson);
        if (!doc.RootElement.TryGetProperty("log", out JsonElement logEl) ||
            !logEl.TryGetProperty("entries", out JsonElement entriesEl) ||
            entriesEl.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var endpoints = new List<DiscoveredEndpoint>();
        foreach (JsonElement entry in entriesEl.EnumerateArray())
        {
            if (!entry.TryGetProperty("request", out JsonElement reqEl))
            {
                continue;
            }

            string method = reqEl.TryGetProperty("method", out JsonElement mEl)
                ? mEl.GetString() ?? "GET"
                : "GET";
            string url = reqEl.TryGetProperty("url", out JsonElement uEl)
                ? uEl.GetString() ?? string.Empty
                : string.Empty;

            if (string.IsNullOrWhiteSpace(url))
            {
                continue;
            }

            var reqHeaders = ReadNameValueArray(reqEl, "headers");
            string? reqBody = reqEl.TryGetProperty("postData", out JsonElement postEl) &&
                              postEl.TryGetProperty("text", out JsonElement textEl)
                ? textEl.GetString()
                : null;

            int status = 0;
            Dictionary<string, string> resHeaders = HeaderMap.Create();
            string? resBody = null;

            if (entry.TryGetProperty("response", out JsonElement resEl))
            {
                if (resEl.TryGetProperty("status", out JsonElement sEl) && sEl.TryGetInt32(out int parsedStatus))
                {
                    status = parsedStatus;
                }

                resHeaders = ReadNameValueArray(resEl, "headers");
                if (resEl.TryGetProperty("content", out JsonElement contentEl) &&
                    contentEl.TryGetProperty("text", out JsonElement bodyTextEl))
                {
                    resBody = bodyTextEl.GetString();
                }
            }

            endpoints.Add(new DiscoveredEndpoint
            {
                ProjectId = projectId,
                Method = method.ToUpperInvariant(),
                Url = url,
                SourceSession = sessionKind,
                StatusCode = status,
                RequestHeadersJson = JsonSerializer.Serialize(reqHeaders),
                ResponseHeadersJson = JsonSerializer.Serialize(resHeaders),
                RequestBody = reqBody,
                ResponseBody = resBody
            });
        }

        return endpoints;
    }

    private static Dictionary<string, string> ReadNameValueArray(JsonElement parent, string propertyName)
    {
        Dictionary<string, string> dict = HeaderMap.Create();
        if (!parent.TryGetProperty(propertyName, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return dict;
        }

        foreach (JsonElement item in arr.EnumerateArray())
        {
            string? name = item.TryGetProperty("name", out JsonElement nEl) ? nEl.GetString() : null;
            string? value = item.TryGetProperty("value", out JsonElement vEl) ? vEl.GetString() : null;
            if (!string.IsNullOrWhiteSpace(name) && value is not null && !name.StartsWith(':'))
            {
                // vários Set-Cookie na mesma resposta: todos ficam, um por linha
                HeaderMap.Add(dict, name, value);
            }
        }

        return dict;
    }
}
