using ScopeGuard.Infrastructure.Diff;

namespace ScopeGuard.UnitTests;

public sealed class JsonAuthDiffServiceTests
{
    private readonly JsonAuthDiffService _diff = new();

    [Fact]
    public void Compare_IgnoresVolatileFieldsAndDetectsSensitiveOverlap()
    {
        string userAResponse = """
        {
          "timestamp": "2026-12-16T10:00:00Z",
          "request_id": "req-aaa-111",
          "trace_id": "trace-1",
          "nonce": "abc",
          "user": {
            "id": 42,
            "email": "alice@example.com",
            "name": "Alice"
          }
        }
        """;

        string userBResponse = """
        {
          "timestamp": "2026-12-16T10:05:00Z",
          "request_id": "req-bbb-999",
          "trace_id": "trace-2",
          "nonce": "xyz",
          "user": {
            "id": 42,
            "email": "alice@example.com",
            "name": "Alice"
          }
        }
        """;

        var result = _diff.Compare(userAResponse, userBResponse);

        Assert.True(result.HasAuthOverlap);
        Assert.Contains("user.email=alice@example.com", result.MatchingSensitiveValues);
        Assert.DoesNotContain("timestamp", result.SensitiveOverlappingKeys);
        Assert.DoesNotContain("request_id", result.SensitiveOverlappingKeys);
    }

    [Fact]
    public void Compare_DistinctUserData_ReturnsNoOverlap()
    {
        string userAResponse = """{ "id": 1, "email": "alice@example.com", "timestamp": "1" }""";
        string userBResponse = """{ "id": 2, "email": "bob@example.com", "timestamp": "2" }""";

        var result = _diff.Compare(userAResponse, userBResponse);

        Assert.Empty(result.MatchingSensitiveValues);
    }
}
