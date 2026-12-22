using System.Collections.Concurrent;
using System.Text;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;

namespace ScopeGuard.Infrastructure.Http;

/// <summary>
/// Cliente do tráfego para o alvo: passa cada salto pelo Scope Gate e aplica um único limite de requisições por projeto,
/// somando todos os hosts (programas de bug bounty limitam o total, não cada subdomínio).
/// O scanner usa só o caminho de leitura; o envio manual é do Repetidor.
/// </summary>
public sealed class RateLimitedHttpClient(
    IHttpClientFactory httpClientFactory,
    IScopeValidator scopeValidator) : IRateLimitedHttpClient, IManualHttpClient
{
    private const int MaxRedirects = 5;

    /// <summary>Teto do corpo lido do alvo. Acima disso a resposta é descartada.</summary>
    public const long MaxResponseBytes = 5 * 1024 * 1024;

    private static readonly HashSet<string> SafeCrossOriginHeaders =
        new(StringComparer.OrdinalIgnoreCase) { "Accept", "Accept-Language", "User-Agent", "Origin" };

    // cabeçalhos que fazem o servidor tratar um GET como outro método, ou que o HttpClient monta sozinho
    private static readonly HashSet<string> ForbiddenHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Length", "Content-Type", "Transfer-Encoding", "Connection", "Expect", "Upgrade",
        "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"
    };

    private static readonly HashSet<string> ManualMethods =
        new(StringComparer.Ordinal) { "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE" };

    // no envio manual o Content-Type vale; Accept-Encoding não, porque o handler não descomprime
    private static readonly HashSet<string> ManualForbiddenHeaders = new(
        ForbiddenHeaders.Where(h => h != "Content-Type").Append("Accept-Encoding"),
        StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, ProjectRateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);

    public async Task<HttpResponseMessage?> SendReadOnlyAsync(
        HttpMethod method,
        string url,
        IReadOnlyList<ScopeRule> scopeRules,
        int maxRequestsPerSecond,
        IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken ct = default)
    {
        if (method != HttpMethod.Get && method != HttpMethod.Head && method != HttpMethod.Options)
        {
            throw new InvalidOperationException($"Only read-only HTTP methods (GET, HEAD, OPTIONS) are permitted. Attempted: {method}.");
        }

        scopeValidator.EnsureAllowedOrThrow(url, scopeRules);
        var uri = new Uri(url);
        var origin = uri;
        int rps = Math.Clamp(maxRequestsPerSecond, 1, 30);
        ProjectRateLimiter limiter = LimiterFor(scopeRules, uri);

        HttpClient client = httpClientFactory.CreateClient("ScopeGuardReadOnly");

        // o handler não segue redirecionamentos: cada salto passa pelo Scope Gate e pelo rate limit
        for (int hop = 0; ; hop++)
        {
            using HttpRequestMessage request = ReadOnlyRequest(method, uri, origin, headers);
            HttpResponseMessage? response = await SendOnceAsync(client, limiter, request, rps, ct);
            if (response is null || hop >= MaxRedirects || RedirectTarget(response, uri) is not { } next ||
                !scopeValidator.Validate(next.AbsoluteUri, scopeRules).IsAllowed)
            {
                // destino bloqueado: devolve o próprio 3xx, sem requisitar o Location
                return response;
            }

            response.Dispose();
            uri = next;
        }
    }

    public async Task<HttpResponseMessage?> SendManualAsync(
        HttpMethod method,
        string url,
        IReadOnlyList<ScopeRule> scopeRules,
        int maxRequestsPerSecond,
        IReadOnlyDictionary<string, string>? headers = null,
        string? body = null,
        CancellationToken ct = default,
        byte[]? rawBody = null)
    {
        if (!ManualMethods.Contains(method.Method))
        {
            throw new InvalidOperationException($"HTTP method not supported: {method}.");
        }

        scopeValidator.EnsureAllowedOrThrow(url, scopeRules);
        var uri = new Uri(url);
        using var request = new HttpRequestMessage(method, uri);
        if (rawBody is { Length: > 0 })
        {
            request.Content = new ByteArrayContent(rawBody);
        }
        else if (!string.IsNullOrEmpty(body))
        {
            string payload = IsMultipart(headers)
                ? body.Replace("\r\n", "\n", StringComparison.Ordinal)
                      .Replace("\r", "\n", StringComparison.Ordinal)
                      .Replace("\n", "\r\n", StringComparison.Ordinal)
                : body;
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(payload));
        }

        foreach ((string k, string v) in headers ?? new Dictionary<string, string>())
        {
            // cabeçalhos de conteúdo (Content-Type) só entram quando há corpo
            if (!ManualForbiddenHeaders.Contains(k) && !request.Headers.TryAddWithoutValidation(k, v))
            {
                request.Content?.Headers.TryAddWithoutValidation(k, v);
            }
        }

        HttpClient client = httpClientFactory.CreateClient("ScopeGuardReadOnly");
        // um envio, uma requisição: o 3xx volta como resposta
        return await SendOnceAsync(client, LimiterFor(scopeRules, uri), request,
            Math.Clamp(maxRequestsPerSecond, 1, 30), ct);
    }

    private static bool IsMultipart(IReadOnlyDictionary<string, string>? headers) =>
        headers is not null &&
        headers.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) &&
                         h.Value.TrimStart().StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase));

    private ProjectRateLimiter LimiterFor(IReadOnlyList<ScopeRule> scopeRules, Uri uri)
    {
        // as regras carregam o projeto; sem projeto (testes), o host vira a chave
        Guid projectId = scopeRules.Select(r => r.ProjectId).FirstOrDefault(id => id != Guid.Empty);
        string limiterKey = projectId != Guid.Empty ? projectId.ToString() : uri.Host;
        return _limiters.GetOrAdd(limiterKey, _ => new ProjectRateLimiter());
    }

    private static HttpRequestMessage ReadOnlyRequest(
        HttpMethod method,
        Uri uri,
        Uri origin,
        IReadOnlyDictionary<string, string>? headers)
    {
        var request = new HttpRequestMessage(method, uri);
        if (headers is not null)
        {
            // credenciais e cabeçalhos da sessão valem só para a origem pedida
            bool sameOrigin = Uri.Compare(uri, origin, UriComponents.SchemeAndServer,
                UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;
            foreach ((string k, string v) in headers)
            {
                if (!ForbiddenHeaders.Contains(k) && (sameOrigin || SafeCrossOriginHeaders.Contains(k)))
                {
                    request.Headers.TryAddWithoutValidation(k, v);
                }
            }
        }
        return request;
    }

    private static async Task<HttpResponseMessage?> SendOnceAsync(
        HttpClient client,
        ProjectRateLimiter limiter,
        HttpRequestMessage request,
        int rps,
        CancellationToken ct)
    {
        // a taxa é lida a cada chamada: mudar o limite do projeto vale na requisição seguinte
        await limiter.WaitAsync(rps, ct);

        try
        {
            HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.Content.Headers.ContentLength > MaxResponseBytes)
            {
                response.Dispose();
                return null;
            }

            // lê o corpo com teto, sem depender da configuração do HttpClient
            try
            {
                await response.Content.LoadIntoBufferAsync(MaxResponseBytes, ct);
            }
            catch
            {
                response.Dispose();
                throw;
            }
            return response;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    private static Uri? RedirectTarget(HttpResponseMessage response, Uri current)
    {
        if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308) ||
            response.Headers.Location is not { } location)
        {
            return null;
        }

        return Uri.TryCreate(current, location, out Uri? next) ? next : null;
    }

    private sealed class ProjectRateLimiter
    {
        private readonly SemaphoreSlim _gate = new(1, 1);
        private long _nextAllowedTicks;

        public async Task WaitAsync(int rps, CancellationToken ct)
        {
            await _gate.WaitAsync(ct);
            try
            {
                long now = DateTime.UtcNow.Ticks;
                long waitTicks = _nextAllowedTicks - now;
                if (waitTicks > 0)
                {
                    await Task.Delay(TimeSpan.FromTicks(waitTicks), ct);
                }
                _nextAllowedTicks = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(1.0 / rps).Ticks;
            }
            finally
            {
                _gate.Release();
            }
        }
    }
}
