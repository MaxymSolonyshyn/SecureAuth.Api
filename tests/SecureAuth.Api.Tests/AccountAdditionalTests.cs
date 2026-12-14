using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

// Complements AccountEndpointsTests: validation at the HTTP boundary, concurrent refresh,
// cascade delete and role assignment failures.
[Collection("Sequential")]
public class AccountAdditionalTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public AccountAdditionalTests(CustomWebApplicationFactory factory)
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

    // ---------- FluentValidation boundary (RegisterValidator / LoginValidator) ----------

    [Fact]
    public async Task Register_WithMalformedEmail_Returns400FromValidator()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/register", NewRegisterDto("not-an-email"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_WithTooShortPassword_Returns400FromValidator()
    {
        // Shorter than the minimum, so the validator rejects it before UserManager is reached.
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync(
            "/api/account/register",
            NewRegisterDto(UniqueEmail("shortpw"), "Ab1!xy"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_WithMismatchedConfirmPassword_Returns400FromValidator()
    {
        using var client = _factory.CreateAuthClient();
        var dto = new RegisterDto
        {
            Email = UniqueEmail("mismatch"),
            Password = "Correct123!",
            ConfirmPassword = "Different123!"
        };

        var response = await client.PostAsJsonAsync("/api/account/register", dto);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("Longenough!", "digit")]
    [InlineData("Longenough1", "non-alphanumeric")]
    [InlineData("longenough1!", "uppercase")]
    [InlineData("LONGENOUGH1!", "lowercase")]
    public async Task Register_PasswordViolatingIdentityPolicy_IsRejectedByValidator(string password, string expectedRule)
    {
        // The validator mirrors IdentityOptions.Password, so the request never reaches UserManager.
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync(
            "/api/account/register",
            NewRegisterDto(UniqueEmail("weakpw"), password));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(expectedRule, body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_WithMalformedEmail_Returns400FromValidator()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = "not-an-email", Password = "whatever123!" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ---------- AddToRoleAsync failure handling ----------

    [Fact]
    public async Task Register_WhenRoleIsMissing_RollsBackAndReturns400()
    {
        // A missing role row makes AddToRoleAsync throw InvalidOperationException, not return a failure.
        // Register must turn that into a 400 (not a 500) and roll the user back.
        using var scope = _factory.Services.CreateScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
        var userRole = await roleManager.FindByNameAsync(Role.User);
        Assert.NotNull(userRole);
        var deleteResult = await roleManager.DeleteAsync(userRole!);
        Assert.True(deleteResult.Succeeded);

        try
        {
            using var client = _factory.CreateAuthClient();
            var email = UniqueEmail("norole");

            var response = await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

            // The transaction must have rolled back: no half-created user left behind.
            // A fresh scope, so disposing it doesn't affect the RoleManager still needed in `finally`.
            using var verifyScope = _factory.Services.CreateScope();
            var db = verifyScope.ServiceProvider.GetRequiredService<AppDbContext>();
            var userExists = await db.Users.AnyAsync(u => u.Email == email);
            Assert.False(userExists);
        }
        finally
        {
            // Restore the role so it doesn't poison other tests sharing this factory/DB.
            await roleManager.CreateAsync(new IdentityRole<Guid>(Role.User));
        }
    }

    // ---------- Genuine concurrent refresh-token race ----------

    [Fact]
    public async Task RefreshToken_ConcurrentReplayOfSameToken_NeverErrorsAndLeavesNoLiveToken()
    {
        // Two requests race on the atomic claim: nothing may 500, the token is never honored twice
        // and no token of the family survives. Repeated because bad interleavings are timing-dependent.
        for (var attempt = 0; attempt < 10; attempt++)
        {
            using var client = _factory.CreateAuthClient();
            var email = UniqueEmail("concurrent");
            var password = "Correct123!";
            await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
            await _factory.ConfirmEmailInDbAsync(email);
            var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
            var cookieValue = loginResponse.Headers.GetValues("Set-Cookie")
                .First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase)).Split(';')[0];

            using var clientA = _factory.CreateAuthClient();
            clientA.DefaultRequestHeaders.Add("Cookie", cookieValue);
            using var clientB = _factory.CreateAuthClient();
            clientB.DefaultRequestHeaders.Add("Cookie", cookieValue);

            var responses = await Task.WhenAll(
                clientA.PostAsync("/api/account/refresh-token", content: null),
                clientB.PostAsync("/api/account/refresh-token", content: null));

            var statusCodes = string.Join(",", responses.Select(r => (int)r.StatusCode));
            Assert.True(responses.All(r => r.StatusCode is HttpStatusCode.OK or HttpStatusCode.Unauthorized),
                $"attempt {attempt}, statuses: {statusCodes}");
            Assert.True(responses.Count(r => r.StatusCode == HttpStatusCode.OK) <= 1,
                $"attempt {attempt}, statuses: {statusCodes}");

            foreach (var winner in responses.Where(r => r.StatusCode == HttpStatusCode.OK))
            {
                var winnerCookie = winner.Headers.GetValues("Set-Cookie")
                    .First(c => c.StartsWith("refreshToken=", StringComparison.OrdinalIgnoreCase)).Split(';')[0];

                using var followUpClient = _factory.CreateAuthClient();
                followUpClient.DefaultRequestHeaders.Add("Cookie", winnerCookie);
                var followUpResponse = await followUpClient.PostAsync("/api/account/refresh-token", content: null);

                Assert.Equal(HttpStatusCode.Unauthorized, followUpResponse.StatusCode);
            }
        }
    }

    // ---------- DeleteAccount cascade delete, verified directly against the DB ----------

    [Fact]
    public async Task DeleteAccount_CascadeDeletesRefreshTokensAndVerificationCodes()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("cascade");
        var password = "Correct123!";
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        var accessToken = (await loginResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;

        Guid userId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var user = await db.Users.SingleAsync(u => u.Email == email);
            userId = user.Id;

            // Both a refresh token and a verification code must exist before deleting.
            Assert.True(await db.RefreshTokens.AnyAsync(t => t.UserId == userId));

            db.EmailVerificationCodes.Add(new EmailVerificationCode
            {
                UserId = userId,
                CodeHash = "irrelevant-hash",
                Purpose = default,
                Expiration = DateTime.UtcNow.AddMinutes(10)
            });
            await db.SaveChangesAsync();
            Assert.True(await db.EmailVerificationCodes.AnyAsync(c => c.UserId == userId));
        }

        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        var deleteRequest = new HttpRequestMessage(HttpMethod.Delete, "/api/account/me")
        {
            Content = JsonContent.Create(new DeleteAccountDto { Password = password })
        };
        var deleteResponse = await client.SendAsync(deleteRequest);
        Assert.Equal(HttpStatusCode.OK, deleteResponse.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            Assert.False(await db.Users.AnyAsync(u => u.Id == userId));
            Assert.False(await db.RefreshTokens.AnyAsync(t => t.UserId == userId));
            Assert.False(await db.EmailVerificationCodes.AnyAsync(c => c.UserId == userId));
        }
    }
}
