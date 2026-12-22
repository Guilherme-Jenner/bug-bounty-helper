using System.Text.Json;
using ScopeGuard.Api.Endpoints;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;
using ScopeGuard.Infrastructure.Diff;
using ScopeGuard.Infrastructure.Investigators;
using ScopeGuard.Infrastructure.Recon;
using ScopeGuard.Infrastructure.Security;
using Xunit;

namespace ScopeGuard.UnitTests;

public sealed class ReviewFixesTests
{
    private static readonly Dictionary<string, string> SecretHeaders = new()
    {
        ["X-Access-Token"] = "PLAINSECRET1",
        ["X-Session-Id"] = "PLAINSECRET2",
        ["X-Shopify-Access-Token"] = "PLAINSECRET3"
    };

    [Fact]
    public void Inspector_PreservesRawHeadersAndFormPayload()
    {
        var ep = new DiscoveredEndpoint
        {
            Id = Guid.NewGuid(),
            Method = "POST",
            Url = "https://alvo.test/api/me",
            RequestHeadersJson = JsonSerializer.Serialize(new Dictionary<string, string>(SecretHeaders)
            {
                ["X-User-Email"] = "ana@alvo.test",
                ["Accept"] = "application/json"
            }),
            ResponseHeadersJson = """{"X-Refreshed-Token":"PLAINSECRET4","Access-Control-Allow-Credentials":"true"}""",
            RequestBody = "cpf=12345678901&phone=11999998888&session_id=PLAINSECRET5&email=ana%40alvo.test&page=2"
        };

        SessionResponseView view = Assert.Single(UiEndpoints.Compare(ep, [ep], new JsonAuthDiffService()).Responses);

        Assert.Equal("PLAINSECRET1", view.RequestHeaders["X-Access-Token"]);
        Assert.Equal("ana@alvo.test", view.RequestHeaders["X-User-Email"]);
        Assert.Equal("application/json", view.RequestHeaders["Accept"]);
        Assert.Equal("PLAINSECRET4", view.ResponseHeaders["X-Refreshed-Token"]);
        Assert.Equal("true", view.ResponseHeaders["Access-Control-Allow-Credentials"]);
        Assert.Equal(ep.RequestBody, view.RequestBody);
    }

    [Fact]
    public void MaskBody_MasksMultipartFieldsAndKeepsOtherText()
    {
        string masked = UiEndpoints.MaskBody(
            "--b\r\nContent-Disposition: form-data; name=\"cpf\"\r\n\r\n12345678901\r\n" +
            "--b\r\nContent-Disposition: form-data; name=\"page\"\r\n\r\n2\r\n--b--");
        Assert.DoesNotContain("12345678901", masked);
        Assert.Contains("name=\"page\"\r\n\r\n2", masked);

        const string html = "<a href=\"/x?a=1&b=2\">ok</a>";
        Assert.Equal(html, UiEndpoints.MaskBody(html));
    }

    [Fact]
    public void Capture_RedactsCustomCredentialHeadersBeforeSaving()
    {
        var ep = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/api/me",
            RequestHeadersJson = JsonSerializer.Serialize(SecretHeaders),
            ResponseHeadersJson = """{"X-Refreshed-Token":"PLAINSECRET4","Access-Control-Allow-Credentials":"true"}"""
        };

        CaptureSanitizer.Apply(ep);

        Assert.DoesNotContain("PLAINSECRET", ep.RequestHeadersJson + ep.ResponseHeadersJson);
        Assert.Equal("true", HeaderMap.Parse(ep.ResponseHeadersJson)["Access-Control-Allow-Credentials"]);
    }

    [Theory]
    [InlineData("application/json", true)]
    [InlineData("text/html", true)]
    [InlineData(null, true)]
    [InlineData("text/css; charset=utf-8", false)]
    public void CacheControl_OnlySkipsAssetsWithAssetContentType(string? contentType, bool investigates)
    {
        var ep = new DiscoveredEndpoint
        {
            Url = "https://alvo.test/account/profile.css",
            SourceSession = SessionKind.AccountA,
            StatusCode = 200
        };
        var headers = new Dictionary<string, string> { ["Cache-Control"] = "public", ["CF-Cache-Status"] = "HIT" };
        if (contentType is not null)
        {
            headers["Content-Type"] = contentType;
        }

        var ctx = new EndpointContext(new Project(), ep, [], [ep], new Dictionary<string, string>(), headers);
        Assert.Equal(investigates, new CacheControlInvestigator().CanInvestigate(ctx));
    }

    [Theory]
    [InlineData("https://hackerone.test/acme", "alvo.test", null, "https://alvo.test")]
    [InlineData("alvo.test:8443", "alvo.test:8443", null, "https://alvo.test:8443")]
    [InlineData("", "alvo.test/v2", "https://alvo.test/v2/me", "https://alvo.test/v2")]
    [InlineData("", "*.alvo.test", "https://api.alvo.test/v1/me", "https://api.alvo.test")]
    [InlineData("https://alvo.test/app", "alvo.test", null, "https://alvo.test/app")]
    [InlineData("https://hackerone.test/acme", "*.alvo.test", null, null)]
    public void Recon_PicksFirstSeedInsideScope(string programUrl, string allow, string? captured, string? expected)
    {
        var project = new Project
        {
            ProgramUrl = programUrl,
            ScopeRules = [new ScopeRule { Pattern = allow, IsAllowlist = true }],
            Endpoints = captured is null ? [] : [new DiscoveredEndpoint { Url = captured }]
        };
        var recon = new ReconDiscoveryService(null!, new ScopeValidator(), null!);

        Assert.Equal(expected, recon.ResolveSeedUrl(project, null));
    }

    [Theory]
    [InlineData("same-origin", true)]
    [InlineData("none", false)]
    [InlineData("same-site", false)]
    [InlineData("cross-site", false)]
    [InlineData("", false)]
    public void CaptureToken_OnlyForTheInterface(string fetchSite, bool allowed) =>
        Assert.Equal(allowed, CaptureTokenAccess.IsAllowed(fetchSite));

    [Fact]
    public void Export_ClientSourceHasCwe() =>
        Assert.Contains("CWE-798", EvidenceSanitizer.ExportToMarkdown(new Finding
        {
            InvestigatorId = new ClientSourceInvestigator().Id,
            TargetUrl = "https://alvo.test/app.js"
        }));
}
