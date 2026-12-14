using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

// Separate class so it gets its own factory and therefore its own rate-limit partition.
[Collection("Sequential")]
public class RateLimiterMeTests : IClassFixture<RateLimitedWebApplicationFactory>
{
    private readonly RateLimitedWebApplicationFactory _factory;

    public RateLimiterMeTests(RateLimitedWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task GetMyInfo_IsNotRateLimited()
    {
        const string email = "ratelimit-me@nope.com";
        const string password = "Correct123!";

        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = password, ConfirmPassword = password });
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = email, Password = password });
        var token = (await loginResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        // PermitLimit is 3 in this factory.
        for (var i = 0; i < 5; i++)
        {
            var response = await client.GetAsync("/api/account/me");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }
}
