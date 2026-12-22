using ScopeGuard.Api.Endpoints;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;

namespace ScopeGuard.UnitTests;

public sealed class UiEndpointsTests
{
    [Fact]
    public void MaskBody_HidesSecretsAndEmails()
    {
        string masked = UiEndpoints.MaskBody(
            """{"accessToken":"abc123","user":{"email":"maria@example.com","password":"hunter2"}}""");

        Assert.DoesNotContain("abc123", masked);
        Assert.DoesNotContain("hunter2", masked);
        Assert.DoesNotContain("maria@", masked);
        Assert.Contains("m***@example.com", masked);
    }

    [Fact]
    public void MaskUrl_HidesSensitiveQueryValuesOnly()
    {
        Assert.Equal(
            "https://a.test/x?access_token=••••&page=2",
            UiEndpoints.MaskUrl("https://a.test/x?access_token=abc&page=2"));
    }

    [Fact]
    public void Compare_ReturnsPathsAndNeverMatchingValues()
    {
        DiscoveredEndpoint a = Make(SessionKind.AccountA, """{"email":"a@example.com","viewer":"a","requestId":"1"}""");
        DiscoveredEndpoint b = Make(SessionKind.AccountB, """{"email":"a@example.com","viewer":"b","requestId":"2"}""");

        ComparisonView view = UiEndpoints.Compare(a, [b, a], new JsonAuthDiffService());

        Assert.Equal([SessionKind.AccountA, SessionKind.AccountB], view.Responses.Select(r => r.Session));
        Assert.Equal(["email"], view.Leaked);
        Assert.Equal(["viewer"], view.Changed);
        Assert.Equal(["requestId"], view.Ignored);
    }

    [Theory]
    [InlineData("https://a.test/x?access_token=abc123&page=2")]
    [InlineData("https://a.test/x?sig=abc123")]
    [InlineData("Matching values: token=abc123, id=4")]
    public void SanitizeText_RedactsSecretsOutsideHeaders(string raw)
    {
        string clean = EvidenceSanitizer.SanitizeText(raw);

        Assert.DoesNotContain("abc123", clean);
    }

    private static DiscoveredEndpoint Make(SessionKind kind, string body) => new()
    {
        Url = "https://api.example.com/v1/me",
        SourceSession = kind,
        StatusCode = 200,
        ResponseBody = body
    };
}
