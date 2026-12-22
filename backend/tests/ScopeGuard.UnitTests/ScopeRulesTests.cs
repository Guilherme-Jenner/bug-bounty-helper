using ScopeGuard.Domain.Entities;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class ScopeRulesTests
{
    private readonly ScopeValidator _validator = new();

    private static ScopeRule Allow(string p) => new() { Pattern = p, IsAllowlist = true };
    private static ScopeRule Deny(string p) => new() { Pattern = p, IsAllowlist = false };

    private bool Allowed(string url, params ScopeRule[] rules) => _validator.Validate(url, rules).IsAllowed;

    [Fact]
    public void Wildcard_CoversSubdomainsButNotApex()
    {
        Assert.True(Allowed("https://api.alvo.test/x", Allow("*.alvo.test")));
        Assert.False(Allowed("https://alvo.test/x", Allow("*.alvo.test")));
        Assert.True(Allowed("https://alvo.test/x", Allow("*.alvo.test"), Allow("alvo.test")));
    }

    [Fact]
    public void PathOnlyAllowRule_NeverOpensAnotherHost()
    {
        Assert.False(Allowed("https://evil.test/api/x", Allow("/api")));
    }

    [Theory]
    [InlineData("*.com")]
    [InlineData("*")]
    [InlineData("*.com.br")]
    [InlineData("*.github.io")]
    [InlineData("/api")]
    [InlineData("api.*.alvo.test")]
    [InlineData("ftp://alvo.test")]
    [InlineData("alvo.test:99999")]
    public void TooBroadOrInvalidAllowRule_IsRejectedAndIgnored(string pattern)
    {
        Assert.False(ScopeValidator.TryNormalizeRule(pattern, isAllowlist: true, out _, out string error));
        Assert.NotEmpty(error);
        Assert.False(Allowed("https://qualquer.com/", Allow(pattern)));
    }

    [Theory]
    [InlineData("/admin", false)]
    [InlineData("*.com", false)]
    [InlineData("alvo.test", true)]
    public void DenyRules_AcceptPathsAndBroadPatterns(string pattern, bool allow)
    {
        Assert.True(ScopeValidator.TryNormalizeRule(pattern, allow, out _, out _));
    }

    [Fact]
    public void NormalizedRule_IsCanonical()
    {
        Assert.True(ScopeValidator.TryNormalizeRule(" HTTPS://API.Alvo.test:8443/V2/* ", true, out string normalized, out _));
        Assert.Equal("https://api.alvo.test:8443/v2", normalized);
    }

    [Fact]
    public void RuleWithoutPort_AllowsOnlyDefaultPort()
    {
        Assert.True(Allowed("https://app.alvo.test/", Allow("app.alvo.test")));
        Assert.False(Allowed("http://app.alvo.test:6379/", Allow("app.alvo.test")));
        Assert.True(Allowed("https://app.alvo.test:8443/", Allow("app.alvo.test:8443")));
        Assert.False(Allowed("https://app.alvo.test/", Allow("app.alvo.test:8443")));
    }

    [Fact]
    public void DenyRuleWithoutPort_BlocksEveryPort()
    {
        Assert.False(Allowed("https://adm.alvo.test:8443/", Allow("*.alvo.test:8443"), Deny("adm.alvo.test")));
    }

    [Fact]
    public void RuleWithPath_RestrictsToThatPathBySegment()
    {
        ScopeRule rule = Allow("app.alvo.test/v2");
        Assert.True(Allowed("https://app.alvo.test/v2", rule));
        Assert.True(Allowed("https://app.alvo.test/v2/users", rule));
        Assert.False(Allowed("https://app.alvo.test/v20", rule));
        Assert.False(Allowed("https://app.alvo.test/admin", rule));
    }

    [Fact]
    public void RuleWithScheme_RestrictsScheme()
    {
        Assert.False(Allowed("http://app.alvo.test/", Allow("https://app.alvo.test")));
        Assert.True(Allowed("https://app.alvo.test/", Allow("https://app.alvo.test")));
    }

    [Theory]
    [InlineData("https://app.alvo.test/%64elete")]
    [InlineData("https://app.alvo.test/%2564elete")]
    [InlineData("https://app.alvo.test/api%2Flogout")]
    [InlineData("https://app.alvo.test/api%252Flogout")]
    [InlineData("https://app.alvo.test/LOGOUT")]
    [InlineData("https://app.alvo.test/api/unsubscribe")]
    [InlineData("https://app.alvo.test/session/revoke")]
    [InlineData("https://app.alvo.test/api?action=delete")]
    [InlineData("https://app.alvo.test/api?action=%2564elete")]
    [InlineData("https://app.alvo.test/api?op=deleteUser")]
    [InlineData("https://app.alvo.test/users/1?_method=DELETE")]
    public void SensitiveRoutes_AreBlockedEvenWhenEncoded(string url)
    {
        var result = _validator.Validate(url, [Allow("app.alvo.test")]);
        Assert.False(result.IsAllowed);
        Assert.Contains("sensitive", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("https://app.alvo.test/api?mode=display")]
    [InlineData("https://app.alvo.test/users/1?_method=GET")]
    [InlineData("https://app.alvo.test/activities")]
    public void HarmlessQueries_StayAllowed(string url)
    {
        Assert.True(Allowed(url, Allow("app.alvo.test")));
    }

    [Fact]
    public void DenyPathRule_MatchesDecodedPath()
    {
        Assert.False(Allowed("https://app.alvo.test/%61dmin/x", Allow("app.alvo.test"), Deny("/admin")));
    }

    [Fact]
    public void UrlWithUserInfo_IsBlocked()
    {
        Assert.False(Allowed("https://user:pass@app.alvo.test/", Allow("app.alvo.test")));
    }

    [Theory]
    [InlineData("https://a.test/reset?token=abc", true)]
    [InlineData("https://a.test/login?code=123", true)]
    [InlineData("https://a.test/items?page=2", false)]
    [InlineData("https://a.test/items?token=", false)]
    public void OneTimeTokens_AreDetected(string url, bool expected)
    {
        Assert.Equal(expected, UrlSafety.HasOneTimeToken(url));
    }
}
