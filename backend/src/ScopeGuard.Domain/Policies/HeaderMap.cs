using System.Text.Json;

namespace ScopeGuard.Domain.Policies;

/// <summary>
/// Cabeçalhos HTTP como dicionário sem diferença de maiúsculas (HTTP/2 chega em minúsculas).
/// Repetições se juntam: Set-Cookie com quebra de linha (o valor pode ter vírgula em Expires), o resto com ", ".
/// </summary>
public static class HeaderMap
{
    public static Dictionary<string, string> Create() => new(StringComparer.OrdinalIgnoreCase);

    public static void Add(Dictionary<string, string> headers, string name, string value)
    {
        if (headers.TryGetValue(name, out string? existing))
        {
            string separator = name.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) ? "\n" : ", ";
            headers[name] = existing + separator + value;
        }
        else
        {
            headers[name] = value;
        }
    }

    public static Dictionary<string, string> From(IEnumerable<KeyValuePair<string, string>>? pairs)
    {
        Dictionary<string, string> headers = Create();
        foreach ((string name, string value) in pairs ?? [])
        {
            if (!string.IsNullOrWhiteSpace(name) && value is not null)
            {
                Add(headers, name.Trim(), value);
            }
        }
        return headers;
    }

    public static Dictionary<string, string> Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Create();
        }

        try
        {
            return From(JsonSerializer.Deserialize<Dictionary<string, string>>(json));
        }
        catch (JsonException)
        {
            return Create();
        }
    }

    /// <summary>Cada Set-Cookie em separado.</summary>
    public static IEnumerable<string> SetCookies(IReadOnlyDictionary<string, string> headers) =>
        headers.TryGetValue("Set-Cookie", out string? value)
            ? value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : [];
}
