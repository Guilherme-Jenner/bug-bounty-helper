namespace ScopeGuard.Domain.Enums;

public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum ConfidenceLevel
{
    Low = 0,
    Medium = 1,
    High = 2,
    Confirmed = 3
}

public enum InvestigatorCategory
{
    Api1BrokenObjectLevelAuth = 0,
    Api2BrokenAuthentication = 1,
    Api3BrokenObjectPropertyAuth = 2,
    A02CryptographicAndTransport = 3,
    A03InjectionSurface = 4,
    A05SecurityMisconfiguration = 5,
    A06VulnerableComponents = 6,
    A08ClientSourceExposure = 7
}

public enum SessionKind
{
    Unauthenticated = 0,
    AccountA = 1,
    AccountB = 2
}

public enum TriageStatus
{
    New = 0,
    Investigating = 1,
    Confirmed = 2,
    FalsePositive = 3,
    Reported = 4,
    Ignored = 5
}
