using System.Net;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class RateLimitedHttpClientTests
{
    private static readonly List<ScopeRule> Rules = [new() { Pattern = "*.example.test", IsAllowlist = true }];

    [Theory]
    [InlineData("https://evil.test/x")]
    [InlineData("//evil.test/x")]
    [InlineData("/logout")]
    [InlineData("file:///etc/passwd")]
    public async Task Redirect_ToBlockedTarget_IsNotFollowed(string location)
    {
        var handler = new FakeHandler(_ => Redirect(location));

        using HttpResponseMessage? response = await Send(handler);

        Assert.Equal(HttpStatusCode.Found, response!.StatusCode);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task Redirect_InScope_IsFollowedAndKeepsCredentialsOnSameOrigin()
    {
        var handler = new FakeHandler(r => r.Url.EndsWith("/start") ? Redirect("/end") : new(HttpStatusCode.OK));

        using HttpResponseMessage? response = await Send(handler);

        Assert.Equal(HttpStatusCode.OK, response!.StatusCode);
        Assert.Equal("https://api.example.test/end", handler.Requests[1].Url);
        Assert.True(handler.Requests[1].HasCookie);
    }

    [Fact]
    public async Task Redirect_ToAnotherHost_DropsCredentials()
    {
        var handler = new FakeHandler(r =>
            r.Url.EndsWith("/start") ? Redirect("https://cdn.example.test/end") : new(HttpStatusCode.OK));

        using HttpResponseMessage? response = await Send(handler);

        Assert.Equal(2, handler.Requests.Count);
        Assert.False(handler.Requests[1].HasCookie);
    }

    [Fact]
    public async Task Redirect_Loop_StopsAfterFiveHops()
    {
        var handler = new FakeHandler(_ => Redirect("/start"));

        using HttpResponseMessage? response = await Send(handler);

        Assert.Equal(6, handler.Requests.Count);
    }

    [Fact]
    public void ReadOnlyHandler_NeitherRedirectsNorStoresCookies()
    {
        var handler = Assert.IsType<SocketsHttpHandler>(ReadOnlyHandler.Create());

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
    }

    private static Task<HttpResponseMessage?> Send(FakeHandler handler) =>
        new RateLimitedHttpClient(new FakeFactory(handler), new ScopeValidator()).SendReadOnlyAsync(
            HttpMethod.Get, "https://api.example.test/start", Rules, 30,
            new Dictionary<string, string> { ["Cookie"] = "s=1" });

    private static HttpResponseMessage Redirect(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        return response;
    }

    private sealed record Sent(string Url, bool HasCookie);

    private sealed class FakeHandler(Func<Sent, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Sent> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var sent = new Sent(request.RequestUri!.AbsoluteUri, request.Headers.Contains("Cookie"));
            Requests.Add(sent);
            return Task.FromResult(respond(sent));
        }
    }

    private sealed class FakeFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }
}
