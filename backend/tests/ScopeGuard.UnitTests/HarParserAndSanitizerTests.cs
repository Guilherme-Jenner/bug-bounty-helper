using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Parsing;

namespace ScopeGuard.UnitTests;

public sealed class HarParserAndSanitizerTests
{
    [Fact]
    public void HarParser_ExtractsEndpointsWithSessionProfile()
    {
        string har = """
        {
          "log": {
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/v1/profile",
                  "headers": [ { "name": "Authorization", "value": "Bearer secret-abc" } ]
                },
                "response": {
                  "status": 200,
                  "headers": [ { "name": "Content-Type", "value": "application/json" } ],
                  "content": { "text": "{\"id\":1,\"email\":\"alice@example.com\"}" }
                }
              }
            ]
          }
        }
        """;

        var parser = new HarParser();
        var endpoints = parser.Parse(Guid.NewGuid(), har, SessionKind.AccountA);

        var ep = Assert.Single(endpoints);
        Assert.Equal("GET", ep.Method);
        Assert.Equal("https://api.example.com/v1/profile", ep.Url);
        Assert.Equal(SessionKind.AccountA, ep.SourceSession);
        Assert.Equal(200, ep.StatusCode);
    }

    [Fact]
    public void ExportToMarkdown_MasksAuthorizationCookieAndJwtTokens()
    {
        var finding = new Finding
        {
            InvestigatorId = "API1-AuthDiff",
            Category = InvestigatorCategory.Api1BrokenObjectLevelAuth,
            Title = "BOLA on Profile Endpoint",
            TargetUrl = "https://api.example.com/v1/profile",
            Severity = Severity.High,
            Confidence = ConfidenceLevel.High,
            Summary = "Token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123 leaked.",
            SanitizedEvidence = "Authorization: Bearer super-secret-token\nCookie: session=xyz987",
            Remediation = "Check ownership."
        };

        string md = EvidenceSanitizer.ExportToMarkdown(finding);

        Assert.DoesNotContain("super-secret-token", md);
        Assert.DoesNotContain("xyz987", md);
        Assert.DoesNotContain("signature123", md);
        Assert.Contains("[REDACTED]", md);
        Assert.Contains("[REDACTED_JWT]", md);
    }
}
