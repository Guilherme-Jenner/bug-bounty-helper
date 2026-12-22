using System.Text.RegularExpressions;

namespace ScopeGuard.Infrastructure.Security;

/// <summary>
/// Leituras de URL que decidem o que nunca é requisitado: rotas que mudam estado, ações na query string
/// e links de uso único. Tudo é comparado depois de decodificar (até três camadas de %XX).
/// </summary>
public static partial class UrlSafety
{
    public static IReadOnlyList<string> SensitivePathDenylist { get; } =
    [
        "/logout", "/log-out", "/signout", "/sign-out",
        "/delete", "/remove", "/destroy", "/purge",
        "/checkout", "/payment", "/billing/cancel", "/cancel",
        "/account/close", "/close-account",
        "/unsubscribe", "/revoke", "/deactivate", "/activate", "/disable",
        "/confirm", "/verify", "/reset", "/invite/accept", "/accept-invite", "/approve"
    ];

    // parâmetros que costumam escolher a ação executada pelo servidor
    private static readonly HashSet<string> ActionParams = new(StringComparer.OrdinalIgnoreCase)
    {
        "action", "op", "operation", "cmd", "command", "do", "task", "mode", "verb", "method", "_method"
    };

    // parâmetros que carregam um segredo de uso único: repetir a URL pode consumir o link
    private static readonly HashSet<string> OneTimeParams = new(StringComparer.OrdinalIgnoreCase)
    {
        "token", "code", "otp", "magic", "magic_link", "reset", "reset_token", "confirm", "confirmation",
        "confirmation_token", "verification", "verify", "verification_code", "invite", "invite_token",
        "invitation", "activation", "activation_token", "ticket", "nonce", "sig", "signature", "key",
        "auth", "login_token", "access_token", "id_token", "state"
    };

    [GeneratedRegex(@"(?i)delete|remove|destroy|purge|logout|log-out|signout|sign-out|unsubscribe|revoke|deactivate|activate|disable|cancel|reset|confirm|verify|approve|checkout|payment|transfer")]
    private static partial Regex DangerousVerbRegex();

    /// <summary>Remove até três camadas de codificação (%2564 → %64 → d).</summary>
    public static string DecodeFully(string value)
    {
        string current = value;
        for (int i = 0; i < 3; i++)
        {
            string next;
            try
            {
                next = Uri.UnescapeDataString(current.Replace('+', ' '));
            }
            catch (UriFormatException)
            {
                break;
            }

            if (next == current)
            {
                break;
            }
            current = next;
        }
        return current;
    }

    /// <summary>Caminho decodificado, com barras invertidas trocadas por barras.</summary>
    public static string DecodedPath(Uri uri) => DecodeFully(uri.AbsolutePath).Replace('\\', '/');

    /// <summary>Motivo do bloqueio, ou null se a URL não toca uma rota sensível.</summary>
    public static string? FindSensitiveRoute(Uri uri)
    {
        string path = DecodedPath(uri).ToLowerInvariant();
        foreach (string denied in SensitivePathDenylist)
        {
            if (path.Contains(denied, StringComparison.Ordinal))
            {
                return $"Blocked by hard-coded sensitive route denylist ('{denied}').";
            }
        }

        foreach ((string key, string value) in QueryPairs(uri))
        {
            if (!ActionParams.Contains(key))
            {
                continue;
            }

            bool overridesMethod = key.Equals("_method", StringComparison.OrdinalIgnoreCase) &&
                                   value.Trim().ToUpperInvariant() is not ("GET" or "HEAD" or "OPTIONS" or "");
            if (overridesMethod || DangerousVerbRegex().IsMatch(value))
            {
                return $"Blocked by hard-coded sensitive action in query ('{key}={value}').";
            }
        }

        return null;
    }

    /// <summary>A URL carrega um segredo de uso único (link mágico, reset, confirmação).</summary>
    public static bool HasOneTimeToken(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) &&
        QueryPairs(uri).Any(p => OneTimeParams.Contains(p.Key) && p.Value.Length > 0);

    public static IEnumerable<KeyValuePair<string, string>> QueryPairs(Uri uri)
    {
        string query = uri.Query.TrimStart('?');
        if (query.Length == 0)
        {
            yield break;
        }

        foreach (string pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] parts = pair.Split('=', 2);
            yield return new(DecodeFully(parts[0]), parts.Length > 1 ? DecodeFully(parts[1]) : string.Empty);
        }
    }
}
