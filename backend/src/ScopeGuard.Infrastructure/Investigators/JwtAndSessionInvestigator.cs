using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Domain.Policies;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// API2 / A07: Local passive inspection of JWTs (alg=none, missing exp, weak/missing claims)
/// and Set-Cookie security flags (HttpOnly, Secure, SameSite).
/// </summary>
public sealed partial class JwtAndSessionInvestigator : IVulnerabilityInvestigator
{
    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")]
    private static partial Regex JwtPattern();

    public string Id => "API2-JwtAndSession";
    public string Category => nameof(InvestigatorCategory.Api2BrokenAuthentication);

    public bool CanInvestigate(EndpointContext context) =>
        context.RequestHeaders.Count > 0 || context.ResponseHeaders.Count > 0;

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();

        // 1. Inspect JWTs in Authorization, Cookie headers, or response body
        var seenJwts = new HashSet<string>(StringComparer.Ordinal);
        foreach ((string key, string val) in context.RequestHeaders)
        {
            if (key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                foreach (Match m in JwtPattern().Matches(val))
                {
                    if (seenJwts.Add(m.Value))
                    {
                        AnalyzeJwt(m.Value, context.Endpoint.Url, findings);
                    }
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody))
        {
            foreach (Match m in JwtPattern().Matches(context.Endpoint.ResponseBody).Take(3))
            {
                if (seenJwts.Add(m.Value))
                {
                    AnalyzeJwt(m.Value, context.Endpoint.Url, findings);
                }
            }
        }

        // 2. Inspect Set-Cookie flags: cada cookie da resposta, olhando só os atributos (não o valor)
        foreach (string val in HeaderMap.SetCookies(context.ResponseHeaders))
        {
            string[] parts = val.Split(';');
            var attributes = new HashSet<string>(
                parts.Skip(1).Select(a => a.Split('=', 2)[0].Trim()),
                StringComparer.OrdinalIgnoreCase);

            var missing = new List<string>();
            if (!attributes.Contains("HttpOnly")) missing.Add("HttpOnly");
            if (!attributes.Contains("Secure")) missing.Add("Secure");
            if (!attributes.Contains("SameSite")) missing.Add("SameSite");

            if (missing.Count > 0)
            {
                string cookieName = parts[0].Split('=', 2)[0].Trim();
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.Api2BrokenAuthentication,
                    Title = $"Cookie '{cookieName}' Missing Security Flags ({string.Join(", ", missing)})",
                    TargetUrl = context.Endpoint.Url,
                    Severity = missing.Contains("HttpOnly") || missing.Contains("Secure") ? Severity.Medium : Severity.Low,
                    Confidence = ConfidenceLevel.High,
                    Summary = $"Cookie '{cookieName}' was set without {string.Join(", ", missing)} attributes.",
                    SanitizedEvidence = $"Set-Cookie: {cookieName}=[REDACTED]; missing flags: {string.Join(", ", missing)}",
                    Remediation = "Set HttpOnly, Secure, and SameSite=Lax/Strict on all session and authentication cookies."
                });
            }
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    private void AnalyzeJwt(string jwt, string url, List<Finding> findings)
    {
        string[] parts = jwt.Split('.');
        if (parts.Length < 2)
        {
            return;
        }

        try
        {
            using JsonDocument headerDoc = JsonDocument.Parse(DecodeBase64Url(parts[0]));
            using JsonDocument payloadDoc = JsonDocument.Parse(DecodeBase64Url(parts[1]));

            string alg = headerDoc.RootElement.TryGetProperty("alg", out JsonElement algEl)
                ? algEl.GetString() ?? "unknown"
                : "missing";

            if (alg.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.Api2BrokenAuthentication,
                    Title = "JWT Uses Insecure 'alg: none'",
                    TargetUrl = url,
                    Severity = Severity.Critical,
                    // só observado no tráfego: confirmar exige ver o servidor aceitar um token sem assinatura
                    Confidence = ConfidenceLevel.Medium,
                    Summary = "Observed a JWT whose header algorithm is 'none'. Confirm manually that the server accepts unsigned tokens.",
                    SanitizedEvidence = $"JWT header alg={alg}",
                    Remediation = "Reject unsigned tokens and enforce an explicit asymmetric/HMAC algorithm allowlist (e.g., RS256/ES256)."
                });
            }

            if (!payloadDoc.RootElement.TryGetProperty("exp", out _))
            {
                findings.Add(new Finding
                {
                    InvestigatorId = Id,
                    Category = InvestigatorCategory.Api2BrokenAuthentication,
                    Title = "JWT Missing Expiration ('exp') Claim",
                    TargetUrl = url,
                    Severity = Severity.Medium,
                    Confidence = ConfidenceLevel.High,
                    Summary = $"JWT (alg={alg}) does not contain an 'exp' claim, meaning tokens may remain valid indefinitely.",
                    SanitizedEvidence = $"JWT header alg={alg}; claims present without 'exp'",
                    Remediation = "Include a short-lived 'exp' claim and validate token expiration on every request."
                });
            }

            foreach (string riskHeader in new[] { "jku", "x5u", "jwk" })
            {
                if (headerDoc.RootElement.TryGetProperty(riskHeader, out _))
                {
                    findings.Add(new Finding
                    {
                        InvestigatorId = Id,
                        Category = InvestigatorCategory.Api2BrokenAuthentication,
                        Title = $"JWT Contains Risky Header Parameter ('{riskHeader}')",
                        TargetUrl = url,
                        Severity = Severity.Medium,
                        Confidence = ConfidenceLevel.Medium,
                        Summary = $"JWT header includes '{riskHeader}' (alg={alg}), which should be reviewed for key injection/SSRF if the server fetches or trusts embedded keys.",
                        SanitizedEvidence = $"JWT header alg={alg}; risky parameter present: {riskHeader}",
                        Remediation = "Ignore untrusted jku/x5u/jwk header parameters and resolve verification keys strictly from server-side configuration."
                    });
                }
            }
        }
        catch
        {
            // Malformed JWT
        }
    }

    private static string DecodeBase64Url(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Encoding.UTF8.GetString(Convert.FromBase64String(padded));
    }
}
