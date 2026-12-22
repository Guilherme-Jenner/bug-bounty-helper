using System.Net;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class ManualHttpClientTests
{
    private static readonly List<ScopeRule> Rules = [new() { Pattern = "*.example.test", IsAllowlist = true }];

    [Theory]
    [InlineData("https://evil.test/x")]
    [InlineData("https://api.example.test/account/delete")]
    [InlineData("https://api.example.test/x?_method=DELETE")]
    public async Task OutOfScopeOrDenied_SendsNothing(string url)
    {
        var handler = new RecordingHandler();

        await Assert.ThrowsAsync<ScopeBlockedException>(
            () => Client(handler).SendManualAsync(HttpMethod.Post, url, Rules, 30));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Post_SendsBodyAndContentType_AndDropsForbiddenHeaders()
    {
        var handler = new RecordingHandler();

        using HttpResponseMessage? response = await Client(handler).SendManualAsync(
            HttpMethod.Post, "https://api.example.test/items", Rules, 30,
            new Dictionary<string, string>
            {
                ["Content-Type"] = "application/json",
                ["Host"] = "evil.test",
                ["X-HTTP-Method-Override"] = "DELETE",
                ["Accept-Encoding"] = "gzip",
                ["X-Trace"] = "1"
            },
            """{"a":1}""");

        RecordingHandler.Sent sent = Assert.Single(handler.Requests);
        Assert.Equal("POST", sent.Method);
        Assert.Equal("""{"a":1}""", sent.Body);
        Assert.Equal("application/json", sent.Headers["Content-Type"]);
        Assert.Equal("1", sent.Headers["X-Trace"]);
        Assert.DoesNotContain("Host", sent.Headers.Keys);
        Assert.DoesNotContain("X-HTTP-Method-Override", sent.Headers.Keys);
        Assert.DoesNotContain("Accept-Encoding", sent.Headers.Keys);
    }

    [Fact]
    public async Task Post_MultipartFormData_NormalizesLineEndingsToCrlf()
    {
        var handler = new RecordingHandler();

        using HttpResponseMessage? response = await Client(handler).SendManualAsync(
            HttpMethod.Post, "https://api.example.test/upload", Rules, 30,
            new Dictionary<string, string>
            {
                ["Content-Type"] = "multipart/form-data; boundary=----b"
            },
            "------b\nContent-Disposition: form-data; name=\"policy\"\n\nabc\r\n------b--");

        RecordingHandler.Sent sent = Assert.Single(handler.Requests);
        Assert.Equal("------b\r\nContent-Disposition: form-data; name=\"policy\"\r\n\r\nabc\r\n------b--", sent.Body);
    }

    [Fact]
    public async Task Redirect_IsReturnedNotFollowed()
    {
        var handler = new RecordingHandler(() =>
        {
            var redirect = new HttpResponseMessage(HttpStatusCode.Found);
            redirect.Headers.Location = new Uri("/next", UriKind.Relative);
            return redirect;
        });

        using HttpResponseMessage? response = await Client(handler).SendManualAsync(
            HttpMethod.Get, "https://api.example.test/start", Rules, 30);

        Assert.Equal(HttpStatusCode.Found, response!.StatusCode);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task UnknownMethod_IsRejected()
    {
        var handler = new RecordingHandler();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Client(handler).SendManualAsync(HttpMethod.Trace, "https://api.example.test/x", Rules, 30));

        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    public async Task ReadOnlySend_StillRejectsWriteMethods(string method)
    {
        var handler = new RecordingHandler();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Client(handler).SendReadOnlyAsync(new HttpMethod(method), "https://api.example.test/x", Rules, 30));

        Assert.Empty(handler.Requests);
    }

    private static RateLimitedHttpClient Client(RecordingHandler handler) =>
        new(new SingleHandlerFactory(handler), new ScopeValidator());
}

internal sealed class RecordingHandler(Func<HttpResponseMessage>? respond = null) : HttpMessageHandler
{
    public sealed record Sent(string Method, string Url, Dictionary<string, string> Headers, string Body, byte[] RawBody);

    public List<Sent> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var headers = request.Headers.Concat(request.Content?.Headers.AsEnumerable() ?? [])
            .ToDictionary(h => h.Key, h => string.Join(", ", h.Value), StringComparer.OrdinalIgnoreCase);
        byte[] rawBody = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct);
        string body = rawBody.Length == 0 ? string.Empty : System.Text.Encoding.UTF8.GetString(rawBody);
        Requests.Add(new Sent(request.Method.Method, request.RequestUri!.AbsoluteUri, headers, body, rawBody));
        return respond?.Invoke() ?? new HttpResponseMessage(HttpStatusCode.OK);
    }
}

internal sealed class SingleHandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
{
    public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
}
