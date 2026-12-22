namespace ScopeGuard.Infrastructure.Http;

/// <summary>Handler do tráfego para o alvo.</summary>
public static class ReadOnlyHandler
{
    public static HttpMessageHandler Create() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false
    };
}
