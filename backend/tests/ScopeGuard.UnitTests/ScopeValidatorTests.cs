using ScopeGuard.Domain.Entities;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class ScopeValidatorTests
{
    private readonly ScopeValidator _validator = new();

    [Fact]
    public void Validate_OutOfScopeDomain_ReturnsBlocked()
    {
        var rules = new List<ScopeRule>
        {
            new() { Pattern = "*.example.com", IsAllowlist = true }
        };

        var result = _validator.Validate("https://evil-thirdparty.com/api/users", rules);

        Assert.False(result.IsAllowed);
        Assert.Contains("outside the authorized allowlist", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WildcardSubdomainInScope_ReturnsAllowed()
    {
        var rules = new List<ScopeRule>
        {
            new() { Pattern = "*.example.com", IsAllowlist = true }
        };

        var result = _validator.Validate("https://api.staging.example.com/v1/orders", rules);

        Assert.True(result.IsAllowed);
    }

    [Theory]
    [InlineData("https://api.example.com/auth/logout")]
    [InlineData("https://api.example.com/v1/users/delete")]
    [InlineData("https://shop.example.com/checkout/confirm")]
    public void Validate_SensitiveDenylistRoute_ReturnsBlocked(string url)
    {
        var rules = new List<ScopeRule>
        {
            new() { Pattern = "*.example.com", IsAllowlist = true }
        };

        var result = _validator.Validate(url, rules);

        Assert.False(result.IsAllowed);
        Assert.Contains("denylist", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("https://api.example.com/auth/logout")]
    [InlineData("https://api.example.com/v1/users/delete")]
    [InlineData("https://api.example.com/v1/items?action=delete")]
    public void ValidateForCapture_SensitiveRouteInAllowlist_ReturnsAllowed(string url)
    {
        var rules = new List<ScopeRule>
        {
            new() { Pattern = "*.example.com", IsAllowlist = true }
        };

        Assert.True(_validator.ValidateForCapture(url, rules).IsAllowed);
        Assert.False(_validator.Validate(url, rules).IsAllowed);
    }

    [Fact]
    public void ValidateForCapture_OutOfScopeOrProjectDenylist_ReturnsBlocked()
    {
        var rules = new List<ScopeRule>
        {
            new() { Pattern = "*.example.com", IsAllowlist = true },
            new() { Pattern = "/blocked", IsAllowlist = false }
        };

        Assert.False(_validator.ValidateForCapture("https://evil.com/api/delete", rules).IsAllowed);
        Assert.False(_validator.ValidateForCapture("https://api.example.com/blocked/item", rules).IsAllowed);
    }
}
