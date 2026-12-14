using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Tests;

public class LeewayWebApplicationFactory : CustomWebApplicationFactory
{
    protected override int RefreshTokenReuseLeewaySeconds => 30;
}

internal static class RefreshTokenTestHelpers
{
    public const string Password = "Correct123!";

    public static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    public static async Task<string> RegisterAndLoginAsync(CustomWebApplicationFactory factory, string email)
    {
        using var client = factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await factory.ConfirmEmailInDbAsync(email);
        return await LoginAsync(factory, email);
    }

    public static async Task<string> LoginAsync(CustomWebApplicationFactory factory, string email)
    {
        using var client = factory.CreateAuthClient();
        var response = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        return GetRefreshCookie(response);
    }

    public static Task<HttpResponseMessage> RefreshAsync(CustomWebApplicationFactory factory, string cookie) =>
        PostWithCookieAsync(factory, "/api/account/refresh-token", cookie);

    public static async Task<HttpResponseMessage> PostWithCookieAsync(CustomWebApplicationFactory factory, string url, string cookie)
    {
        using var client = factory.CreateAuthClient();
        client.DefaultRequestHeaders.Add("Cookie", cookie);
        return await client.PostAsync(url, content: null);
    }

    public static string GetRefreshCookie(HttpResponseMessage response) =>
        response.Headers.GetValues("Set-Cookie")
            .First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase))
            .Split(';')[0];
}

[Collection("Sequential")]
public class RefreshTokenFamilyTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public RefreshTokenFamilyTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Reuse_RevokesOnlyThatFamily_OtherSessionsSurvive()
    {
        var email = RefreshTokenTestHelpers.UniqueEmail("family");
        var laptopCookie = await RefreshTokenTestHelpers.RegisterAndLoginAsync(_factory, email);
        var phoneCookie = await RefreshTokenTestHelpers.LoginAsync(_factory, email);

        var rotated = await RefreshTokenTestHelpers.RefreshAsync(_factory, laptopCookie);
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);

        // The rotated-out laptop token comes back: that family is compromised.
        var replay = await RefreshTokenTestHelpers.RefreshAsync(_factory, laptopCookie);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);

        var laptopAfter = await RefreshTokenTestHelpers.RefreshAsync(_factory, RefreshTokenTestHelpers.GetRefreshCookie(rotated));
        Assert.Equal(HttpStatusCode.Unauthorized, laptopAfter.StatusCode);

        var phoneAfter = await RefreshTokenTestHelpers.RefreshAsync(_factory, phoneCookie);
        Assert.Equal(HttpStatusCode.OK, phoneAfter.StatusCode);
    }
}

[Collection("Sequential")]
public class RefreshTokenLeewayTests : IClassFixture<LeewayWebApplicationFactory>
{
    private readonly LeewayWebApplicationFactory _factory;

    public RefreshTokenLeewayTests(LeewayWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ConcurrentRefreshWithinLeeway_BothSucceedAndBothTokensWork()
    {
        var cookie = await RefreshTokenTestHelpers.RegisterAndLoginAsync(_factory, RefreshTokenTestHelpers.UniqueEmail("tabs"));

        var responses = await Task.WhenAll(
            RefreshTokenTestHelpers.RefreshAsync(_factory, cookie),
            RefreshTokenTestHelpers.RefreshAsync(_factory, cookie));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));

        foreach (var response in responses)
        {
            var next = await RefreshTokenTestHelpers.RefreshAsync(_factory, RefreshTokenTestHelpers.GetRefreshCookie(response));
            Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        }
    }

    [Fact]
    public async Task ReplayAfterLeeway_RevokesTheFamily()
    {
        var email = RefreshTokenTestHelpers.UniqueEmail("late-replay");
        var cookie = await RefreshTokenTestHelpers.RegisterAndLoginAsync(_factory, email);

        var rotated = await RefreshTokenTestHelpers.RefreshAsync(_factory, cookie);
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);

        // Pretend the rotation happened long ago, outside the leeway.
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var userId = await db.Users.Where(u => u.Email == email).Select(u => u.Id).SingleAsync();
            await db.RefreshTokens
                .Where(t => t.UserId == userId && t.IsUsed)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.UsedAt, DateTime.UtcNow.AddHours(-1)));
        }

        var replay = await RefreshTokenTestHelpers.RefreshAsync(_factory, cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);

        var current = await RefreshTokenTestHelpers.RefreshAsync(_factory, RefreshTokenTestHelpers.GetRefreshCookie(rotated));
        Assert.Equal(HttpStatusCode.Unauthorized, current.StatusCode);
    }

    [Fact]
    public async Task Logout_RevokesSiblingTokensOfTheSameSession()
    {
        var cookie = await RefreshTokenTestHelpers.RegisterAndLoginAsync(_factory, RefreshTokenTestHelpers.UniqueEmail("siblings"));

        var responses = await Task.WhenAll(
            RefreshTokenTestHelpers.RefreshAsync(_factory, cookie),
            RefreshTokenTestHelpers.RefreshAsync(_factory, cookie));
        Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        var first = RefreshTokenTestHelpers.GetRefreshCookie(responses[0]);
        var second = RefreshTokenTestHelpers.GetRefreshCookie(responses[1]);

        var logout = await RefreshTokenTestHelpers.PostWithCookieAsync(_factory, "/api/account/logout", first);
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);

        var siblingAfter = await RefreshTokenTestHelpers.RefreshAsync(_factory, second);
        Assert.Equal(HttpStatusCode.Unauthorized, siblingAfter.StatusCode);
    }
}
