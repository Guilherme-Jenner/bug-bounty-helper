using System.Text.Json;
using ScopeGuard.Application.Abstractions;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;

namespace ScopeGuard.Infrastructure.Investigators;

/// <summary>
/// API3 / A01: Passive detection of excessive sensitive data exposed in JSON API responses.
/// </summary>
public sealed class ExcessiveDataExposureInvestigator : IVulnerabilityInvestigator
{
    private static readonly HashSet<string> HighRiskKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "passwordHash", "password_hash", "secret", "apiKey", "api_key",
        "privateKey", "private_key", "ssn", "cpf", "cnpj", "creditCard", "cvv", "salt", "mfaSecret"
    };

    private static readonly HashSet<string> MediumRiskKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "email", "phone", "mobile", "address", "birthDate", "birth_date", "salary", "internalNotes"
    };

    public string Id => "API3-ExcessiveDataExposure";
    public string Category => nameof(InvestigatorCategory.Api3BrokenObjectPropertyAuth);

    public bool CanInvestigate(EndpointContext context) =>
        !string.IsNullOrWhiteSpace(context.Endpoint.ResponseBody) &&
        context.Endpoint.ResponseBody.TrimStart() is ['{', ..] or ['[', ..];

    public Task<IReadOnlyList<Finding>> InvestigateAsync(EndpointContext context, CancellationToken ct)
    {
        var highKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mediumKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using JsonDocument doc = JsonDocument.Parse(context.Endpoint.ResponseBody!);
            ScanElement(doc.RootElement, highKeys, mediumKeys);
        }
        catch (JsonException)
        {
            return Task.FromResult<IReadOnlyList<Finding>>([]);
        }

        var findings = new List<Finding>();
        if (highKeys.Count > 0)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.Api3BrokenObjectPropertyAuth,
                Title = $"Sensitive Secret/PII Properties Exposed in JSON ({string.Join(", ", highKeys.Take(4))})",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.High,
                Confidence = ConfidenceLevel.High,
                Summary = $"JSON response includes sensitive keys: {string.Join(", ", highKeys)}.",
                SanitizedEvidence = $"{context.Endpoint.Method} {context.Endpoint.Url} exposed keys: {string.Join(", ", highKeys)}",
                Remediation = "Return explicit response DTOs containing only the fields required by the UI."
            });
        }
        else if (mediumKeys.Count >= 3)
        {
            findings.Add(new Finding
            {
                InvestigatorId = Id,
                Category = InvestigatorCategory.Api3BrokenObjectPropertyAuth,
                Title = "Broad PII Fields Returned in API Response",
                TargetUrl = context.Endpoint.Url,
                Severity = Severity.Low,
                Confidence = ConfidenceLevel.Medium,
                Summary = $"Response exposes multiple PII properties ({string.Join(", ", mediumKeys)}). Verify necessity for the caller.",
                SanitizedEvidence = $"{context.Endpoint.Method} {context.Endpoint.Url} keys: {string.Join(", ", mediumKeys)}",
                Remediation = "Apply property-level authorization and minimize PII in list/public responses."
            });
        }

        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    private static void ScanElement(JsonElement el, HashSet<string> highKeys, HashSet<string> mediumKeys)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty prop in el.EnumerateObject())
                {
                    if (HighRiskKeys.Contains(prop.Name)) highKeys.Add(prop.Name);
                    else if (MediumRiskKeys.Contains(prop.Name)) mediumKeys.Add(prop.Name);
                    ScanElement(prop.Value, highKeys, mediumKeys);
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in el.EnumerateArray().Take(10))
                {
                    ScanElement(item, highKeys, mediumKeys);
                }
                break;
        }
    }
}
