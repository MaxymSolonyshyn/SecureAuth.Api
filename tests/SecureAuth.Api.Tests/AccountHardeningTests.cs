using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class AccountHardeningTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";

    private readonly CustomWebApplicationFactory _factory;

    public AccountHardeningTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private static void UseToken(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    private async Task<HttpClient> GoogleClientAsync(string email, string subject)
    {
        var client = _factory.CreateAuthClient();
        var response = await client.PostAsJsonAsync("/api/account/google-login",
            new GoogleLoginDto { IdToken = _factory.Google.IssueToken(email, subject) });
        UseToken(client, (await response.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        return client;
    }

    private async Task<HttpClient> PasswordClientAsync(string email)
    {
        var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        UseToken(client, (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        return client;
    }

    private static Task<HttpResponseMessage> DeleteMeAsync(HttpClient client, DeleteAccountDto dto) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Delete, "/api/account/me") { Content = JsonContent.Create(dto) });

    // ---------- Deleting a Google-only account ----------

    [Fact]
    public async Task DeleteGoogleOnlyAccount_WithAccessTokenAlone_Returns400()
    {
        using var client = await GoogleClientAsync(UniqueEmail("del-none"), $"sub-{Guid.NewGuid():N}");

        var response = await DeleteMeAsync(client, new DeleteAccountDto());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/account/me")).StatusCode);
    }

    [Fact]
    public async Task DeleteGoogleOnlyAccount_WithAnotherGoogleAccount_Returns401()
    {
        var email = UniqueEmail("del-other");
        using var client = await GoogleClientAsync(email, $"sub-{Guid.NewGuid():N}");

        var response = await DeleteMeAsync(client,
            new DeleteAccountDto { GoogleIdToken = _factory.Google.IssueToken(email, $"sub-{Guid.NewGuid():N}") });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/account/me")).StatusCode);
    }

    [Fact]
    public async Task DeleteGoogleOnlyAccount_WithFreshGoogleToken_Succeeds()
    {
        var email = UniqueEmail("del-ok");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await GoogleClientAsync(email, subject);

        var response = await DeleteMeAsync(client, new DeleteAccountDto { GoogleIdToken = _factory.Google.IssueToken(email, subject) });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---------- Reset password proves the address ----------

    [Fact]
    public async Task ResetPassword_OnUnconfirmedAccount_ConfirmsEmailAndAllowsLogin()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("reset-confirms");
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });

        await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var reset = await client.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email, Code = _factory.Emails.GetLastCode(email), NewPassword = "Brand-New123!", ConfirmNewPassword = "Brand-New123!"
        });
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);

        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = "Brand-New123!" });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    // ---------- confirm-email doesn't reveal confirmed accounts ----------

    [Fact]
    public async Task ConfirmEmail_ForConfirmedAccount_LooksLikeAWrongCode()
    {
        var confirmedEmail = UniqueEmail("already");
        using var _ = await PasswordClientAsync(confirmedEmail);
        using var anonymous = _factory.CreateAuthClient();

        var confirmed = await anonymous.PostAsJsonAsync("/api/account/confirm-email",
            new ConfirmEmailDto { Email = confirmedEmail, Code = "123456" });
        var missing = await anonymous.PostAsJsonAsync("/api/account/confirm-email",
            new ConfirmEmailDto { Email = UniqueEmail("missing"), Code = "123456" });

        // Same status and same message as for an address nobody registered.
        Assert.Equal(HttpStatusCode.BadRequest, confirmed.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        Assert.Contains("Invalid or expired confirmation code.", await confirmed.Content.ReadAsStringAsync());
        Assert.Contains("Invalid or expired confirmation code.", await missing.Content.ReadAsStringAsync());
    }

    // ---------- Expired email change ----------

    [Fact]
    public async Task ExpiredEmailChange_IsHiddenAndThenCleanedUp()
    {
        var email = UniqueEmail("stale");
        using var client = await PasswordClientAsync(email);
        await client.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = UniqueEmail("stale-new"), CurrentPassword = Password });

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.EmailVerificationCodes
            .Where(c => c.User.Email == email && c.Purpose == EmailVerificationPurpose.ChangeEmail)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.Expiration, DateTime.UtcNow.AddMinutes(-1)));

        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Null(me!.PendingEmail);

        await new ExpiredTokenCleanupService(
            _factory.Services.GetRequiredService<IServiceScopeFactory>(),
            _factory.Services.GetRequiredService<IConfiguration>(),
            NullLogger<ExpiredTokenCleanupService>.Instance).CleanupAsync();

        Assert.Null(await db.Users.Where(u => u.Email == email).Select(u => u.PendingEmail).SingleAsync());
    }

    // ---------- Hard session limit ----------

    [Fact]
    public async Task Refresh_NeverExtendsSessionPastMaxSessionDays()
    {
        var email = UniqueEmail("session-cap");
        using var client = await PasswordClientAsync(email);

        // Pretend this login happened 29 days and 23 hours ago (MaxSessionDays is 30).
        var started = DateTime.UtcNow.AddDays(-30).AddHours(1);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.RefreshTokens.Where(t => t.User.Email == email)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.SessionStarted, started));

        var refresh = await client.PostAsync("/api/account/refresh-token", null);
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);

        var newest = await db.RefreshTokens.Where(t => t.User.Email == email && !t.IsUsed).SingleAsync();
        Assert.Equal(started, newest.SessionStarted, TimeSpan.FromSeconds(1));
        Assert.True(newest.Expires <= started.AddDays(30).AddSeconds(1), "Rotation extended the session past its limit.");
        Assert.True(newest.Expires < DateTime.UtcNow.AddHours(2));
    }
}

public class AccountLimitWebApplicationFactory : CustomWebApplicationFactory
{
    protected override int AccountPermitLimit => 3;
}

[Collection("Sequential")]
public class AccountRateLimitTests : IClassFixture<AccountLimitWebApplicationFactory>
{
    private const string Password = "Correct123!";

    private readonly AccountLimitWebApplicationFactory _factory;

    public AccountRateLimitTests(AccountLimitWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private async Task<HttpClient> SignedInClientAsync()
    {
        var email = $"limit-{Guid.NewGuid():N}@nope.com";
        var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        var token = (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    [Fact]
    public async Task SensitiveEndpoints_AreLimitedPerUser()
    {
        using var first = await SignedInClientAsync();
        using var second = await SignedInClientAsync();

        for (var i = 0; i < 3; i++)
            Assert.NotEqual(HttpStatusCode.TooManyRequests,
                (await first.PostAsJsonAsync("/api/account/me/email/confirm", new ConfirmEmailChangeDto { Code = "123456" })).StatusCode);

        var blocked = await first.PostAsJsonAsync("/api/account/me/email/confirm", new ConfirmEmailChangeDto { Code = "123456" });
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);

        // Another user on the same IP has their own budget, and reading the profile is never limited.
        var other = await second.PostAsJsonAsync("/api/account/me/email/confirm", new ConfirmEmailChangeDto { Code = "123456" });
        Assert.NotEqual(HttpStatusCode.TooManyRequests, other.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await first.GetAsync("/api/account/me")).StatusCode);
    }
}
