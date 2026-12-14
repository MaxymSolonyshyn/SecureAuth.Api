using System.Net;
using System.Net.Http.Json;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

// The factory configures the app through process-wide environment variables: run sequentially.
[Collection("Sequential")]
public class AccountEndpointsTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public AccountEndpointsTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static RegisterDto NewRegisterDto(string email, string password = "Correct123!") => new()
    {
        Email = email,
        Password = password,
        ConfirmPassword = password
    };

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    [Fact]
    public async Task Register_WithNewEmail_Returns201()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(UniqueEmail("new")));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact]
    public async Task Register_WithDuplicateEmail_Returns400NotServerError()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("dupe");

        var first = await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);

        var second = await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));

        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        var body = await second.Content.ReadAsStringAsync();
        Assert.Contains("already exists", body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Register_ConcurrentDuplicateEmail_NeverReturns500()
    {
        // Race between FindByEmailAsync and CreateAsync: exactly one 201 and one 400, never a 500.
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("race");

        var responses = await Task.WhenAll(
            client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email)),
            client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email)));

        Assert.DoesNotContain(responses, r => r.StatusCode == HttpStatusCode.InternalServerError);
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Login_WithUnknownEmail_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = UniqueEmail("ghost"), Password = "whatever123!" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Login_WithWrongPassword_Returns401()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("wrongpw");
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));

        var response = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = email, Password = "definitely-wrong" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Login_WithCorrectCredentials_ReturnsAccessTokenAndRefreshCookie()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("gooduser");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);

        var response = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<AccessTokenResponseDto>();
        Assert.False(string.IsNullOrWhiteSpace(body!.AccessToken));
        Assert.True(response.Headers.TryGetValues("Set-Cookie", out var cookies));
        Assert.Contains(cookies!, c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Login_AfterMaxFailedAttempts_RefusesEvenTheCorrectPassword()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("locktest");
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));
        await _factory.ConfirmEmailInDbAsync(email);

        // MaxFailedAccessAttempts = 5: the 5th failure locks the account.
        for (var i = 0; i < 5; i++)
        {
            await client.PostAsJsonAsync("/api/account/login",
                new LoginDto { Email = email, Password = "wrong-password" });
        }

        var response = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = email, Password = "Correct123!" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Login_LockedAccount_LooksLikeAnUnknownEmail()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("lockoracle");
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));

        HttpResponseMessage? locked = null;
        for (var i = 0; i < 7; i++)
        {
            locked = await client.PostAsJsonAsync("/api/account/login",
                new LoginDto { Email = email, Password = "wrong-password" });
        }
        var unknown = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = UniqueEmail("nobody"), Password = "wrong-password" });

        // Same status and same message: failing 5 times must not reveal that the address is registered.
        Assert.Equal(HttpStatusCode.Unauthorized, locked!.StatusCode);
        Assert.Equal(unknown.StatusCode, locked.StatusCode);
        var lockedBody = await locked.Content.ReadFromJsonAsync<ProblemBody>();
        var unknownBody = await unknown.Content.ReadFromJsonAsync<ProblemBody>();
        Assert.Equal(unknownBody!.Title, lockedBody!.Title);
    }

    [Fact]
    public async Task Login_WithOverlongPassword_Returns400()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = UniqueEmail("long"), Password = new string('a', 201) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private sealed record ProblemBody(string? Title);

    [Fact]
    public async Task RefreshToken_WithoutCookie_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsync("/api/account/refresh-token", content: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task RefreshToken_Rotates_And_RejectsTheOldTokenAfterwards()
    {
        // HandleCookies (default true) resends the refresh cookie automatically.
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("rotate");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        var firstCookie = loginResponse.Headers.GetValues("Set-Cookie").First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase));

        var refreshResponse = await client.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.OK, refreshResponse.StatusCode);
        var secondCookie = refreshResponse.Headers.GetValues("Set-Cookie").First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase));
        Assert.NotEqual(firstCookie, secondCookie);

        // Replaying the rotated-out cookie must fail: rotation really invalidates the old token.
        using var replayClient = _factory.CreateAuthClient();
        replayClient.DefaultRequestHeaders.Add("Cookie", firstCookie.Split(';')[0]);
        var replayResponse = await replayClient.PostAsync("/api/account/refresh-token", content: null);

        Assert.Equal(HttpStatusCode.Unauthorized, replayResponse.StatusCode);
    }

    [Fact]
    public async Task RefreshToken_ReuseOfRotatedOutToken_RevokesTheTokenFamily()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("reuse");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        var firstCookie = loginResponse.Headers.GetValues("Set-Cookie").First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase));
        var firstCookieValue = firstCookie.Split(';')[0];

        using var legitClient = _factory.CreateAuthClient();
        legitClient.DefaultRequestHeaders.Add("Cookie", firstCookieValue);
        var rotateResponse = await legitClient.PostAsync("/api/account/refresh-token", content: null);
        var rotatedCookie = rotateResponse.Headers.GetValues("Set-Cookie").First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase)).Split(';')[0];

        // An attacker replays the original token after it was already rotated out.
        using var attackerClient = _factory.CreateAuthClient();
        attackerClient.DefaultRequestHeaders.Add("Cookie", firstCookieValue);
        var attackerResponse = await attackerClient.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.Unauthorized, attackerResponse.StatusCode);

        // The legitimate rotated token belongs to the same family, so it must be dead too.
        using var victimClient = _factory.CreateAuthClient();
        victimClient.DefaultRequestHeaders.Add("Cookie", rotatedCookie);
        var victimResponse = await victimClient.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.Unauthorized, victimResponse.StatusCode);
    }

    [Fact]
    public async Task Logout_WithoutCookie_StillReturnsOk()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsync("/api/account/logout", content: null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Logout_InvalidatesTheRefreshCookie()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("logout");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });

        var logoutResponse = await client.PostAsync("/api/account/logout", content: null);
        Assert.Equal(HttpStatusCode.OK, logoutResponse.StatusCode);

        var refreshAfterLogout = await client.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.Unauthorized, refreshAfterLogout.StatusCode);
    }

    [Fact]
    public async Task DeleteAccount_WithoutAuth_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.DeleteAsync("/api/account/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task DeleteAccount_WithValidToken_Returns200AndUserCannotLoginAfterward()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("deleteme");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        var accessToken = (await loginResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;

        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        var deleteRequest = new HttpRequestMessage(HttpMethod.Delete, "/api/account/me")
        {
            Content = JsonContent.Create(new DeleteAccountDto { Password = password })
        };
        var deleteResponse = await client.SendAsync(deleteRequest);
        Assert.Equal(HttpStatusCode.OK, deleteResponse.StatusCode);

        client.DefaultRequestHeaders.Authorization = null;
        var loginAfterDelete = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        Assert.Equal(HttpStatusCode.Unauthorized, loginAfterDelete.StatusCode);
    }

}

[Collection("Sequential")]
public class RateLimiterTests : IClassFixture<RateLimitedWebApplicationFactory>
{
    private readonly RateLimitedWebApplicationFactory _factory;

    public RateLimiterTests(RateLimitedWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Auth_RateLimiter_BlocksRequestsPastThePermitLimit()
    {
        // RateLimitedWebApplicationFactory sets PermitLimit = 3; all requests from this
        // client share one partition (same fixed RemoteIpAddress in TestServer).
        using var client = _factory.CreateAuthClient();

        HttpResponseMessage? lastResponse = null;
        for (var i = 0; i < 4; i++)
        {
            lastResponse = await client.PostAsJsonAsync("/api/account/login",
                new LoginDto { Email = "ratelimited@nope.com", Password = "irrelevant" });
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, lastResponse!.StatusCode);
    }
}
