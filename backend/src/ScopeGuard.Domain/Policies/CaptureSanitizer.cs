using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ScopeGuard.Domain.Entities;

namespace ScopeGuard.Domain.Policies;

/// <summary>
/// Limpa uma captura antes de gravá-la: credenciais da requisição, senhas do corpo e valores de Set-Cookie.
/// O que os investigadores precisam fica: cabeçalho e payload do JWT, nome e atributos dos cookies,
/// e o corpo da resposta (a comparação entre sessões depende dele).
/// </summary>
public static partial class CaptureSanitizer
{
    public const int MaxBodyChars = 1_000_000;
    public const string Redacted = "[REDACTED]";

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)passw|pwd|secret|token|otp|mfa|2fa|cvv|cvc|card_?number|cardnumber|^pan$|^pin$|api[_-]?key|private[_-]?key")]
    private static partial Regex SecretFieldRegex();

    /// <summary>Limpa a captura no lugar. Chamado por quem grava, para toda origem (HAR, extensão, recon).</summary>
    public static void Apply(DiscoveredEndpoint ep)
    {
        ep.RequestHeadersJson = Serialize(SanitizeRequestHeaders(Deserialize(ep.RequestHeadersJson)));
        ep.ResponseHeadersJson = Serialize(SanitizeResponseHeaders(Deserialize(ep.ResponseHeadersJson)));
        ep.RequestBody = Truncate(SanitizeRequestBody(ep.RequestBody));
        ep.ResponseBody = Truncate(ep.ResponseBody);
    }

    public static Dictionary<string, string> SanitizeRequestHeaders(IReadOnlyDictionary<string, string> headers)
    {
        var clean = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in headers)
        {
            if (key.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
            {
                // o investigador de JWT lê alg e claims; a assinatura não serve a ele e autenticaria quem a tiver
                Match jwt = JwtRegex().Match(value);
                clean[key] = jwt.Success
                    ? $"Bearer {jwt.Value[..(jwt.Value.LastIndexOf('.') + 1)]}redacted"
                    : Redacted;
            }
            else if (key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                // preserva apenas header+payload de JWTs em cookies (sem assinatura) e mascara os demais valores
                clean[key] = SanitizeRequestCookieHeader(value);
            }
            else
            {
                clean[key] = EvidenceSanitizer.IsSensitiveHeader(key) ? Redacted : value;
            }
        }
        return clean;
    }

    private static string SanitizeRequestCookieHeader(string cookieHeader)
    {
        string[] cookies = cookieHeader.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (cookies.Length == 0)
        {
            return Redacted;
        }

        var sanitized = new List<string>(cookies.Length);
        foreach (string pair in cookies)
        {
            string[] kv = pair.Split('=', 2);
            string name = kv[0].Trim();
            if (kv.Length == 2 && JwtRegex().Match(kv[1]) is { Success: true } jwt)
            {
                sanitized.Add($"{name}={jwt.Value[..(jwt.Value.LastIndexOf('.') + 1)]}redacted");
            }
            else
            {
                sanitized.Add($"{name}={Redacted}");
            }
        }
        return string.Join("; ", sanitized);
    }

    public static Dictionary<string, string> SanitizeResponseHeaders(IReadOnlyDictionary<string, string> headers)
    {
        var clean = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in headers)
        {
            clean[key] = key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)
                ? string.Join('\n', value.Split('\n').Select(RedactCookieValue))
                : EvidenceSanitizer.IsSensitiveHeader(key) ? Redacted : value;
        }
        return clean;
    }

    /// <summary>"sid=abc; HttpOnly" vira "sid=[REDACTED]; HttpOnly".</summary>
    public static string RedactCookieValue(string setCookie)
    {
        string[] parts = setCookie.Split(';', 2);
        string name = parts[0].Split('=', 2)[0].Trim();
        return parts.Length > 1 ? $"{name}={Redacted};{parts[1]}" : $"{name}={Redacted}";
    }

    public static string? SanitizeRequestBody(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return body;
        }

        string trimmed = body.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                JsonNode? node = JsonNode.Parse(body);
                RedactJson(node);
                return node?.ToJsonString() ?? body;
            }
            catch (JsonException)
            {
                return EvidenceSanitizer.SanitizeText(body);
            }
            catch (ArgumentException)
            {
                // chave repetida: sem a árvore não há como mascarar campo a campo
                return Redacted;
            }
        }

        // application/x-www-form-urlencoded
        if (body.Contains('=') && !body.Contains('\n') && !body.Contains('<'))
        {
            return string.Join('&', body.Split('&').Select(pair =>
            {
                string[] kv = pair.Split('=', 2);
                string key = Uri.UnescapeDataString(kv[0].Replace('+', ' '));
                return kv.Length == 2 && SecretFieldRegex().IsMatch(key) ? $"{kv[0]}={Redacted}" : pair;
            }));
        }

        return EvidenceSanitizer.SanitizeText(body);
    }

    private static void RedactJson(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (string key in obj.Select(p => p.Key).ToList())
            {
                if (SecretFieldRegex().IsMatch(key) && obj[key] is not JsonObject and not JsonArray)
                {
                    obj[key] = Redacted;
                }
                else
                {
                    RedactJson(obj[key]);
                }
            }
        }
        else if (node is JsonArray array)
        {
            foreach (JsonNode? item in array)
            {
                RedactJson(item);
            }
        }
    }

    private static string? Truncate(string? text) =>
        text is { Length: > MaxBodyChars } ? text[..MaxBodyChars] : text;

    private static Dictionary<string, string> Deserialize(string json) => HeaderMap.Parse(json);

    private static string Serialize(Dictionary<string, string> headers) => JsonSerializer.Serialize(headers);
}
