using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;

namespace ScopeGuard.Infrastructure.Security;

/// <summary>
/// Scope Gate: allowlist explícita por host (porta e caminho opcionais), denylist do projeto e uma denylist fixa
/// de rotas e ações sensíveis. A denylist vence a allowlist; sem allowlist, nada passa.
/// </summary>
public sealed class ScopeValidator : IScopeValidator
{
    public static IReadOnlyList<string> SensitiveDenylist => UrlSafety.SensitivePathDenylist;

    public static IReadOnlyList<string> GetDefaultDenylist() => SensitiveDenylist;

    /// <summary>Confere uma regra antes de gravá-la. Devolve o texto canônico ou o motivo da recusa.</summary>
    public static bool TryNormalizeRule(string pattern, bool isAllowlist, out string normalized, out string error)
    {
        normalized = string.Empty;
        if (!ScopePattern.TryParse(pattern, isAllowlist, out ScopePattern parsed, out error))
        {
            return false;
        }
        normalized = parsed.ToString();
        return true;
    }

    public ScopeValidationResult Validate(string url, IReadOnlyList<ScopeRule> rules) =>
        ValidateCore(url, rules, checkSensitiveDenylist: true);

    public ScopeValidationResult ValidateForCapture(string url, IReadOnlyList<ScopeRule> rules) =>
        ValidateCore(url, rules, checkSensitiveDenylist: false);

    private static ScopeValidationResult ValidateCore(string url, IReadOnlyList<ScopeRule> rules, bool checkSensitiveDenylist)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            return new ScopeValidationResult(false, "Invalid or non-absolute URL.");
        }

        if (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            return new ScopeValidationResult(false, $"Unsupported scheme '{uri.Scheme}'.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new ScopeValidationResult(false, "URLs with embedded credentials are not allowed.");
        }

        if (checkSensitiveDenylist && UrlSafety.FindSensitiveRoute(uri) is { } sensitive)
        {
            return new ScopeValidationResult(false, sensitive);
        }

        string decodedPath = UrlSafety.DecodedPath(uri);

        foreach (ScopeRule rule in rules.Where(r => !r.IsAllowlist))
        {
            if (ScopePattern.TryParse(rule.Pattern, false, out ScopePattern deny, out _) &&
                deny.Matches(uri, decodedPath, isAllowlist: false))
            {
                return new ScopeValidationResult(false, $"Blocked by project denylist rule '{rule.Pattern}'.");
            }
        }

        // uma regra antiga larga demais (/api, *.com) é ignorada aqui, não usada para liberar
        List<ScopePattern> allow = rules
            .Where(r => r.IsAllowlist)
            .Select(r => ScopePattern.TryParse(r.Pattern, true, out ScopePattern p, out _) ? p : null)
            .OfType<ScopePattern>()
            .ToList();

        if (allow.Count == 0)
        {
            return new ScopeValidationResult(false, "No allowlist scope rules configured for project.");
        }

        foreach (ScopePattern rule in allow)
        {
            if (rule.Matches(uri, decodedPath, isAllowlist: true))
            {
                return new ScopeValidationResult(true, $"Matched allowlist rule '{rule}'.");
            }
        }

        return new ScopeValidationResult(false,
            $"Host '{uri.Host}' (port {uri.Port}, path '{decodedPath}') is outside the authorized allowlist.");
    }

    public void EnsureAllowedOrThrow(string url, IReadOnlyList<ScopeRule> rules)
    {
        ScopeValidationResult result = Validate(url, rules);
        if (!result.IsAllowed)
        {
            throw new ScopeBlockedException($"ScopeGate blocked '{url}': {result.Reason}");
        }
    }
}
