namespace ScopeGuard.Domain.Policies;

/// <summary>Forma canônica da URL de uma rota capturada.</summary>
public static class EndpointUrl
{
    // parâmetros que só furam cache: sem tirá-los, cada captura da mesma rota vira uma rota nova
    private static readonly HashSet<string> CacheBusters = new(StringComparer.OrdinalIgnoreCase)
    {
        "_", "_t", "_ts", "cb", "cachebuster", "cache_buster", "cache-buster", "nocache", "no_cache",
        "rnd", "rand", "random", "timestamp", "ts"
    };

    public static string Normalize(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Query.Length <= 1)
        {
            return url;
        }

        string[] kept = uri.Query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Where(pair => !CacheBusters.Contains(Uri.UnescapeDataString(pair.Split('=', 2)[0])))
            .ToArray();
        if (kept.Length == uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries).Length)
        {
            return url;
        }

        var builder = new UriBuilder(uri) { Query = string.Join('&', kept) };
        // UriBuilder escreve a porta padrão; a URL original não a tinha
        if (uri.IsDefaultPort)
        {
            builder.Port = -1;
        }
        return builder.Uri.AbsoluteUri;
    }

    /// <summary>"https://host:porta", em minúsculas. Chave das credenciais de sessão.</summary>
    public static string? Origin(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
            ? uri.GetLeftPart(UriPartial.Authority).ToLowerInvariant()
            : null;
}
