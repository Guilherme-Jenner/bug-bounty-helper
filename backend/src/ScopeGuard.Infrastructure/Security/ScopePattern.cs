using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace ScopeGuard.Infrastructure.Security;

/// <summary>
/// Uma regra de escopo já interpretada. Formatos aceitos:
/// <c>/caminho</c> (só bloqueio), <c>host</c>, <c>*.dominio</c>, com esquema, porta e caminho opcionais:
/// <c>https://api.alvo.com:8443/v2</c>.
/// </summary>
public sealed partial record ScopePattern(string? Scheme, string Host, bool Wildcard, int? Port, string? Path)
{
    public bool PathOnly => Host.Length == 0;

    // sufixos de dois níveis e hospedagens compartilhadas: um curinga sobre eles libera sites de terceiros
    private static readonly HashSet<string> SharedSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
        "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "co.nz", "co.in", "co.za", "com.mx", "com.ar",
        "com.co", "com.pe", "com.cn", "com.tr", "co.kr", "com.sg", "com.hk", "com.tw", "co.id",
        "github.io", "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
        "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
        "blogspot.com", "wordpress.com", "fly.dev", "onrender.com", "ngrok.io", "ngrok-free.app"
    };

    [GeneratedRegex(@"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$")]
    private static partial Regex LabelRegex();

    /// <summary>Interpreta a regra. Com <paramref name="isAllowlist"/>, recusa também as largas demais.</summary>
    public static bool TryParse(string? raw, bool isAllowlist, out ScopePattern pattern, out string error)
    {
        pattern = new ScopePattern(null, string.Empty, false, null, null);
        string text = (raw ?? string.Empty).Trim().ToLowerInvariant();
        error = string.Empty;

        if (text.Length == 0 || text.Any(char.IsWhiteSpace) || text.Contains('?') || text.Contains('#'))
        {
            error = "Regra vazia ou com espaço, '?' ou '#'.";
            return false;
        }

        if (text.StartsWith('/'))
        {
            if (isAllowlist)
            {
                error = "Um caminho sozinho só vale para bloquear. Para liberar um caminho, informe o host: api.alvo.com/v2.";
                return false;
            }

            pattern = pattern with { Path = NormalizePath(text) ?? "/" };
            return true;
        }

        string? scheme = null;
        int schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            scheme = text[..schemeEnd];
            text = text[(schemeEnd + 3)..];
            if (scheme is not ("http" or "https"))
            {
                error = $"Esquema '{scheme}' não suportado. Use http ou https.";
                return false;
            }
        }

        int slash = text.IndexOf('/');
        string hostPort = slash >= 0 ? text[..slash] : text;
        string? path = slash >= 0 ? NormalizePath(text[slash..]) : null;

        int? port = null;
        string host = hostPort;
        int colon = hostPort.LastIndexOf(':');
        if (colon >= 0 && !hostPort.EndsWith(']'))
        {
            host = hostPort[..colon];
            if (!int.TryParse(hostPort[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int p) ||
                p is < 1 or > 65535)
            {
                error = "Porta inválida. Use um número de 1 a 65535.";
                return false;
            }
            port = p;
        }

        bool wildcard = host.StartsWith("*.", StringComparison.Ordinal);
        string baseHost = (wildcard ? host[2..] : host).TrimEnd('.');
        if (baseHost.Contains('*'))
        {
            error = "O curinga só vale no início: *.alvo.com.";
            return false;
        }

        if (!TryNormalizeHost(baseHost, out string normalized))
        {
            error = $"Host '{baseHost}' inválido.";
            return false;
        }

        if (isAllowlist && !IsSpecificEnough(normalized, wildcard, out error))
        {
            return false;
        }

        pattern = new ScopePattern(scheme, normalized, wildcard, port, path);
        return true;
    }

    /// <summary>Texto canônico da regra, gravado no banco.</summary>
    public override string ToString()
    {
        if (PathOnly)
        {
            return Path ?? "/";
        }

        string scheme = Scheme is null ? string.Empty : $"{Scheme}://";
        string host = Wildcard ? $"*.{Host}" : Host;
        string port = Port is null ? string.Empty : $":{Port}";
        return $"{scheme}{host}{port}{Path}";
    }

    public bool Matches(Uri uri, string decodedPath, bool isAllowlist)
    {
        if (PathOnly)
        {
            // caminho sozinho só bloqueia; como prefixo simples, também pega /admin-old
            return !isAllowlist && decodedPath.StartsWith(Path!, StringComparison.OrdinalIgnoreCase);
        }

        if (Scheme is not null && !uri.Scheme.Equals(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        bool hostMatches = Wildcard
            ? host.EndsWith("." + Host, StringComparison.Ordinal) // *.alvo.com não inclui alvo.com
            : host.Equals(Host, StringComparison.Ordinal);
        if (!hostMatches)
        {
            return false;
        }

        // sem porta na regra, a allowlist só libera a porta padrão do esquema; o bloqueio vale para todas
        if (Port is int port ? uri.Port != port : isAllowlist && !uri.IsDefaultPort)
        {
            return false;
        }

        if (Path is null)
        {
            return true;
        }

        return isAllowlist
            ? decodedPath.Equals(Path, StringComparison.OrdinalIgnoreCase) ||
              decodedPath.StartsWith(Path + "/", StringComparison.OrdinalIgnoreCase)
            : decodedPath.StartsWith(Path, StringComparison.OrdinalIgnoreCase);
    }

    private static string? NormalizePath(string path)
    {
        string clean = path.TrimEnd('*').TrimEnd('/');
        return clean.Length == 0 ? null : clean;
    }

    private static bool TryNormalizeHost(string host, out string normalized)
    {
        normalized = string.Empty;
        if (host.Length == 0)
        {
            return false;
        }

        if (host.StartsWith('[') && host.EndsWith(']') && IPAddress.TryParse(host[1..^1], out _))
        {
            normalized = host;
            return true;
        }

        if (IPAddress.TryParse(host, out IPAddress? ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            normalized = host;
            return true;
        }

        try
        {
            normalized = new IdnMapping().GetAscii(host).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return false;
        }

        return normalized.Split('.').All(l => LabelRegex().IsMatch(l));
    }

    private static bool IsSpecificEnough(string host, bool wildcard, out string error)
    {
        error = string.Empty;
        bool isIp = host.StartsWith('[') || IPAddress.TryParse(host, out _);
        if (isIp)
        {
            if (wildcard)
            {
                error = "Curinga não se aplica a endereço IP.";
                return false;
            }
            return true;
        }

        int labels = host.Split('.').Length;
        if (labels < 2 && host != "localhost")
        {
            error = $"'{host}' é largo demais: informe um domínio como alvo.com.";
            return false;
        }

        if (SharedSuffixes.Contains(host))
        {
            error = $"'{host}' é um sufixo público ou hospedagem compartilhada: o curinga liberaria sites de terceiros.";
            return false;
        }

        return true;
    }
}
