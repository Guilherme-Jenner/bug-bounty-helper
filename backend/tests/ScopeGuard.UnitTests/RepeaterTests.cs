using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using ScopeGuard.Api.Endpoints;
using ScopeGuard.Domain.Entities;
using ScopeGuard.Domain.Enums;
using ScopeGuard.Infrastructure.Http;
using ScopeGuard.Infrastructure.Persistence;
using ScopeGuard.Infrastructure.Security;

namespace ScopeGuard.UnitTests;

public sealed class RepeaterTests : IDisposable
{
    private const string Url = "https://api.example.test/v1/me";

    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private readonly ScopeGuardDbContext _db;
    private readonly ScopeGuardStore _store;
    private readonly Project _project = new() { Name = "p", MaxRequestsPerSecondPerHost = 30 };
    private readonly DiscoveredEndpoint _endpoint;
    private Func<HttpResponseMessage> _respond = () => Json("""{"ok":true}""");
    private readonly RecordingHandler _handler;

    public RepeaterTests()
    {
        _connection.Open();
        _db = new ScopeGuardDbContext(new DbContextOptionsBuilder<ScopeGuardDbContext>().UseSqlite(_connection).Options);
        _db.Database.EnsureCreated();
        _store = new ScopeGuardStore(_db);
        _handler = new RecordingHandler(() => _respond());

        _project.ScopeRules.Add(new ScopeRule { Pattern = "*.example.test", IsAllowlist = true });
        _endpoint = new DiscoveredEndpoint
        {
            ProjectId = _project.Id,
            Method = "GET",
            Url = Url,
            SourceSession = SessionKind.AccountA,
            RequestHeadersJson = """
                {"Authorization":"Bearer x","Cookie":"sid=[REDACTED]","Accept":"application/json",
                 "Accept-Encoding":"gzip","Host":"api.example.test",":authority":"api.example.test"}
                """
        };
        _project.Endpoints.Add(_endpoint);
        _db.Projects.Add(_project);
        _db.SaveChanges();
    }

    public void Dispose()
    {
        _db.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task Create_FromEndpoint_KeepsOnlyEditableHeaders()
    {
        RepeaterTabView tab = await CreateTab();

        Assert.Equal("GET /v1/me", tab.Name);
        Assert.Equal(Url, tab.Url);
        Assert.Equal(SessionKind.AccountA, tab.Session);
        Assert.Equal(["Accept"], tab.Headers.Keys);
    }

    [Fact]
    public async Task Create_WithEndpointOfAnotherProject_IsNotFound()
    {
        IResult result = await RepeaterEndpoints.CreateAsync(
            Guid.NewGuid(), new CreateRepeaterTabRequest(_endpoint.Id), _db, default);

        Assert.Equal(404, Status(result));
    }

    [Theory]
    [InlineData("POST", Url)]
    [InlineData("DELETE", Url)]
    [InlineData("GET", "https://api.example.test/v1/me?token=abc")]
    public async Task Send_RiskyWithoutConfirmation_IsRefusedWithoutTraffic(string method, string url)
    {
        RepeaterTabView tab = await CreateTab();

        IResult refused = await Send(tab.Id, Draft(method, url));

        Assert.Equal(409, Status(refused));
        Assert.Contains("\"needsConfirmation\":true", Body(refused));
        Assert.Empty(_handler.Requests);

        IResult sent = await Send(tab.Id, Draft(method, url) with { Confirmed = true });

        Assert.Equal(200, Status(sent));
        Assert.Single(_handler.Requests);
    }

    [Theory]
    [InlineData("https://evil.test/x")]
    [InlineData("https://api.example.test/logout")]
    public async Task Send_OutOfScopeOrDenied_IsRefusedWithoutTraffic(string url)
    {
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("POST", url) with { Confirmed = true });

        Assert.Equal(403, Status(result));
        Assert.Empty(_handler.Requests);
    }

    [Theory]
    [InlineData(Url + "?token=••••", "")]
    [InlineData(Url, """{"password":"[REDACTED]"}""")]
    [InlineData(Url, """{"email":"m***@example.com"}""")]
    [InlineData(Url, """{"cpf":"•••.•••.•••-••"}""")]
    public async Task Send_WithMaskedValue_IsRefusedWithoutTraffic(string url, string body)
    {
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("POST", url) with { Body = body, Confirmed = true });

        Assert.Equal(400, Status(result));
        Assert.Empty(_handler.Requests);
    }

    [Theory]
    [InlineData("Authorization", "Bearer abc")]
    [InlineData("Cookie", "sid=1")]
    [InlineData("X-Test", "a\r\nHost: evil.test")]
    [InlineData("Bad Name", "a")]
    public async Task Send_WithCredentialOrMalformedHeader_IsRefused(string name, string value)
    {
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id,
            Draft("GET", Url) with { Headers = new() { [name] = value } });

        Assert.Equal(400, Status(result));
        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task Send_WithoutSessionForTheOrigin_IsRefused()
    {
        await AddSession("https://other.example.test");
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("GET", Url) with { Session = SessionKind.AccountA });

        Assert.Equal(400, Status(result));
        Assert.Contains("https://api.example.test", Error(result));
        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task Send_AppliesTheSessionOfTheOrigin()
    {
        await AddSession("https://api.example.test");
        RepeaterTabView tab = await CreateTab();

        await Send(tab.Id, Draft("GET", Url) with { Session = SessionKind.AccountA });

        Assert.Equal("sid=real", Assert.Single(_handler.Requests).Headers["Cookie"]);
    }

    [Fact]
    public async Task Create_FromEndpoint_CopiesCsrfAndCustomTokenHeaders()
    {
        _endpoint.RequestHeadersJson = """
            {"Authorization":"Bearer x","Cookie":"sid=1","X-CSRF-Token":"csrf-123","X-XSRF-Token":"xsrf-456","Accept":"application/json"}
            """;
        await _db.SaveChangesAsync();

        RepeaterTabView tab = await CreateTab();

        Assert.Equal("csrf-123", tab.Headers["X-CSRF-Token"]);
        Assert.Equal("xsrf-456", tab.Headers["X-XSRF-Token"]);
        Assert.False(tab.Headers.ContainsKey("Authorization"));
        Assert.False(tab.Headers.ContainsKey("Cookie"));

        IResult result = await Send(tab.Id, Draft("POST", Url) with
        {
            Headers = tab.Headers,
            Confirmed = true
        });
        Assert.Equal(200, Status(result));
        Assert.Equal("csrf-123", Assert.Single(_handler.Requests).Headers["X-CSRF-Token"]);
    }

    [Fact]
    public async Task Create_FromEndpoint_DoesNotMaskUrlOrBody()
    {
        _endpoint.Url = Url + "?token=abc123&email=maria@example.com";
        _endpoint.RequestBody = """{"email":"maria@example.com","cpf":"123.456.789-00"}""";
        await _db.SaveChangesAsync();

        RepeaterTabView tab = await CreateTab();

        Assert.Equal(_endpoint.Url, tab.Url);
        Assert.Equal(_endpoint.RequestBody, tab.Body);
    }

    [Fact]
    public async Task Send_PreservesRequestAndResponseInTabAndHistory()
    {
        _respond = () =>
        {
            HttpResponseMessage response = Json("""{"accessToken":"resp-secret","email":"maria@example.com"}""");
            response.Headers.TryAddWithoutValidation("Set-Cookie", "sid=cookie-secret; HttpOnly");
            return response;
        };
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("POST", Url + "?api_key=url-secret") with
        {
            Body = """{"password":"typed-secret","email":"maria@example.com"}""",
            Confirmed = true
        });

        RecordingHandler.Sent sent = Assert.Single(_handler.Requests);
        Assert.Contains("typed-secret", sent.Body);
        Assert.Contains("url-secret", sent.Url);

        string returned = Body(result) + Body(await RepeaterEndpoints.HistoryAsync(tab.Id, _db, default))
            + Body(await RepeaterEndpoints.ListAsync(_project.Id, _db, default));
        Assert.Contains("typed-secret", returned);
        Assert.Contains("url-secret", returned);
        Assert.Contains("cookie-secret", returned);
        Assert.Contains("resp-secret", returned);
    }

    [Theory]
    [InlineData("""{"password":"typed-secret","password":"typed-secret"}""")]
    [InlineData("--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\ntyped-secret\r\n--x--")]
    public async Task Send_SecretInUnusualBody_IsSentAndKeptInTab(string body)
    {
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("POST", Url) with { Body = body, Confirmed = true });

        Assert.Equal(200, Status(result));
        Assert.Contains("typed-secret", Assert.Single(_handler.Requests).Body);
        RepeaterTab stored = await _db.RepeaterTabs.AsNoTracking().SingleAsync();
        Assert.Contains("typed-secret", stored.Body);
    }

    [Fact]
    public async Task Send_WithAttachment_ReplacesEmptyFilePartWithBinaryBytes()
    {
        RepeaterTabView tab = await CreateTab();
        byte[] fileBytes = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        var draft = new RepeaterDraft(
            "POST",
            Url,
            new Dictionary<string, string>
            {
                ["Content-Type"] = "multipart/form-data; boundary=----b"
            },
            "------b\nContent-Disposition: form-data; name=\"policy\"\n\nabc==\n" +
            "------b\nContent-Disposition: form-data; name=\"file\"; filename=\"eu.jpeg\"\n" +
            "Content-Type: image/jpeg\n\n\n------b--",
            SessionKind.Unauthenticated,
            Confirmed: true,
            Attachment: new RepeaterAttachment("file", "eu.jpeg", "image/jpeg", Convert.ToBase64String(fileBytes)));

        IResult result = await Send(tab.Id, draft);

        Assert.Equal(200, Status(result));
        byte[] sentBytes = Assert.Single(_handler.Requests).RawBody;
        string asLatin1 = Encoding.Latin1.GetString(sentBytes);
        Assert.Contains("name=\"policy\"\r\n\r\nabc==\r\n------b\r\n", asLatin1);
        Assert.Contains(Encoding.Latin1.GetString(fileBytes), asLatin1);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(asLatin1, @"name=""file"""));
        Assert.EndsWith("\r\n------b--\r\n", asLatin1);
    }

    [Fact]
    public async Task Send_ReportsWhichSensitiveFieldsMatchTheCapture_WithoutValues()
    {
        _endpoint.ResponseBody = """{"id":"7","email":"maria@alvo.test","cpf":"111","name":"Ana"}""";
        await _db.SaveChangesAsync();
        _respond = () => Json("""{"id":"7","email":"marcos@alvo.test","cpf":"111","name":"Ana"}""");
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("GET", Url));

        CaptureMatch match = Assert.Single(Value<RepeaterExchangeView>(result).Matches);
        Assert.Equal(SessionKind.AccountA, match.Session);
        Assert.Equal(["cpf"], match.Same);
        Assert.Equal(["email"], match.Different);
        var history = Value<List<RepeaterExchangeView>>(await RepeaterEndpoints.HistoryAsync(tab.Id, _db, default));
        Assert.Equal(["cpf"], Assert.Single(history[0].Matches).Same);
    }

    [Theory]
    [InlineData("GET", Url + "/outra")]
    [InlineData("POST", Url)]
    public async Task Send_WithoutCaptureOfTheSameRouteAndMethod_ReportsNoMatch(string method, string url)
    {
        _endpoint.ResponseBody = """{"email":"maria@alvo.test"}""";
        await _db.SaveChangesAsync();
        _respond = () => Json("""{"email":"maria@alvo.test"}""");
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft(method, url) with { Confirmed = true });

        Assert.Empty(Value<RepeaterExchangeView>(result).Matches);
    }

    [Fact]
    public async Task Send_DoesNotCreateOrChangeCapturedRoutes()
    {
        RepeaterTabView tab = await CreateTab();

        await Send(tab.Id, Draft("POST", Url + "/other") with { Confirmed = true });

        DiscoveredEndpoint only = Assert.Single(await _db.Endpoints.AsNoTracking().ToListAsync());
        Assert.Equal(Url, only.Url);
        Assert.Equal("GET", only.Method);
    }

    [Fact]
    public async Task Send_WhenTargetDoesNotAnswer_RecordsStatusZero()
    {
        _respond = () => throw new HttpRequestException("refused");
        RepeaterTabView tab = await CreateTab();

        IResult result = await Send(tab.Id, Draft("GET", Url));

        Assert.Equal(0, Value<RepeaterExchangeView>(result).StatusCode);
    }

    [Fact]
    public async Task History_KeepsTheTwentyMostRecent()
    {
        RepeaterTabView tab = await CreateTab();

        for (int i = 0; i < 22; i++)
        {
            await Send(tab.Id, Draft("GET", $"{Url}?page={i}"));
        }

        var history = Value<List<RepeaterExchangeView>>(await RepeaterEndpoints.HistoryAsync(tab.Id, _db, default));
        Assert.Equal(20, history.Count);
        Assert.EndsWith("page=21", history[0].Url);
        Assert.EndsWith("page=2", history[^1].Url);
        Assert.Equal(20, await _db.RepeaterExchanges.CountAsync());
    }

    [Fact]
    public async Task DeletingTabOrProject_RemovesItsData()
    {
        RepeaterTabView first = await CreateTab();
        await Send(first.Id, Draft("GET", Url));

        await RepeaterEndpoints.DeleteAsync(first.Id, _db, default);

        Assert.Equal(0, await _db.RepeaterExchanges.CountAsync());

        RepeaterTabView second = await CreateTab();
        await Send(second.Id, Draft("GET", Url));
        _db.ChangeTracker.Clear();

        await _store.DeleteProjectAsync(_project.Id, default);

        Assert.Equal(0, await _db.RepeaterTabs.CountAsync());
        Assert.Equal(0, await _db.RepeaterExchanges.CountAsync());
    }

    [Fact]
    public async Task SchemaUpgrade_AddsTablesToAnOldDatabaseWithoutLosingData()
    {
        await _db.Database.ExecuteSqlRawAsync("DROP TABLE RepeaterExchanges; DROP TABLE RepeaterTabs;");

        SchemaUpgrade.EnsureRepeaterTables(_db);
        SchemaUpgrade.EnsureRepeaterTables(_db);

        Assert.Equal(1, await _db.Projects.CountAsync());
        Assert.Equal(1, await _db.Endpoints.CountAsync());
        RepeaterTabView tab = await CreateTab();
        Assert.Equal(200, Status(await Send(tab.Id, Draft("GET", Url))));
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static RepeaterDraft Draft(string method, string url) =>
        new(method, url, null, null, SessionKind.Unauthenticated);

    private async Task<RepeaterTabView> CreateTab() => Value<RepeaterTabView>(
        await RepeaterEndpoints.CreateAsync(_project.Id, new CreateRepeaterTabRequest(_endpoint.Id), _db, default));

    private Task<IResult> Send(Guid tabId, RepeaterDraft draft) => RepeaterEndpoints.SendAsync(
        tabId, draft, _db, _store, new ScopeValidator(),
        new RateLimitedHttpClient(new SingleHandlerFactory(_handler), new ScopeValidator()), default);

    private Task AddSession(string origin) => _store.UpsertSessionAsync(new SessionProfile
    {
        ProjectId = _project.Id,
        Kind = SessionKind.AccountA,
        Origin = origin,
        HeadersJson = """{"Cookie":"sid=real"}"""
    }, default);

    private static int? Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode;

    private static T Value<T>(IResult result) => Assert.IsType<T>(((IValueHttpResult)result).Value);

    private static string Body(IResult result) => JsonSerializer.Serialize(
        ((IValueHttpResult)result).Value,
        new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        });

    private static string Error(IResult result) => Body(result);
}
