using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using SecureAuth.Api.Authorization;
using SecureAuth.Api.Constants;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class AccessTokenValidationTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";
    private const string NewPassword = "Another123!";

    private readonly CustomWebApplicationFactory _factory;

    public AccessTokenValidationTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private static void UseToken(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    private async Task RegisterConfirmedAsync(string email)
    {
        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);
    }

    // Each call is a separate device with its own session and refresh cookie.
    private async Task<HttpClient> SignInAsync(string email, string password = Password)
    {
        var client = _factory.CreateAuthClient();
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        UseToken(client, (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        return client;
    }

    private async Task<User> FindUserAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<UserManager<User>>().FindByEmailAsync(email))!;
    }

    // Signed with the real key, so only the claims decide whether it passes.
    private string SignToken(IEnumerable<Claim> claims)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("test-only-signing-key-at-least-32-bytes-long!!"));
        var token = new JwtSecurityToken(
            issuer: "secureauth-tests",
            audience: "secureauth-tests",
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(5),
            signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private Task<HttpResponseMessage> GetMeAsync(HttpClient client) => client.GetAsync("/api/account/me");

    // ---------- Default authorization ----------

    [Fact]
    public async Task EndpointWithoutAuthorizationMetadata_RequiresSignIn()
    {
        // No endpoint matches, so nothing says [AllowAnonymous]: the fallback policy applies.
        using var client = _factory.CreateAuthClient();

        var response = await client.GetAsync("/api/not-mapped-anywhere");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task HealthCheck_StaysAnonymous()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(Policies.ViewUsers, new[] { Role.Admin, Role.Manager })]
    [InlineData(Policies.ManageUsers, new[] { Role.Admin })]
    public async Task Policies_RequireExpectedRoles(string policyName, string[] roles)
    {
        var provider = _factory.Services.GetRequiredService<IAuthorizationPolicyProvider>();

        var policy = await provider.GetPolicyAsync(policyName);

        Assert.NotNull(policy);
        var requirement = Assert.Single(policy.Requirements.OfType<RolesAuthorizationRequirement>());
        Assert.Equal(roles.OrderBy(r => r), requirement.AllowedRoles.OrderBy(r => r));
    }

    // ---------- Security stamp ----------

    [Fact]
    public async Task TokenWithoutStampClaim_Returns401()
    {
        var email = UniqueEmail("nostamp");
        await RegisterConfirmedAsync(email);
        var user = await FindUserAsync(email);
        using var client = _factory.CreateAuthClient();
        UseToken(client, SignToken([new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString())]));

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(client)).StatusCode);
    }

    [Fact]
    public async Task TokenWithStaleStamp_Returns401()
    {
        var email = UniqueEmail("stalestamp");
        await RegisterConfirmedAsync(email);
        var user = await FindUserAsync(email);
        var tokens = _factory.Services.GetRequiredService<ITokenService>();
        using var client = _factory.CreateAuthClient();
        UseToken(client, SignToken(
        [
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(CustomClaims.SecurityStamp, tokens.HashSecurityStamp(Guid.NewGuid().ToString()))
        ]));

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(client)).StatusCode);
    }

    [Fact]
    public async Task ChangePassword_KillsAccessTokensOfOtherDevices()
    {
        var email = UniqueEmail("otherdevice");
        await RegisterConfirmedAsync(email);
        using var phone = await SignInAsync(email);
        using var laptop = await SignInAsync(email);

        var change = await laptop.PutAsJsonAsync("/api/account/me/password",
            new ChangePasswordDto { CurrentPassword = Password, NewPassword = NewPassword, ConfirmNewPassword = NewPassword });
        Assert.Equal(HttpStatusCode.OK, change.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(phone)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await phone.PostAsync("/api/account/refresh-token", null)).StatusCode);

        UseToken(laptop, (await change.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await GetMeAsync(laptop)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await laptop.PostAsync("/api/account/refresh-token", null)).StatusCode);
    }

    [Fact]
    public async Task ResetPassword_KillsExistingAccessToken()
    {
        var email = UniqueEmail("resetkill");
        await RegisterConfirmedAsync(email);
        using var signedIn = await SignInAsync(email);

        using var anonymous = _factory.CreateAuthClient();
        await anonymous.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var reset = await anonymous.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email,
            Code = _factory.Emails.GetLastCode(email),
            NewPassword = NewPassword,
            ConfirmNewPassword = NewPassword
        });
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(signedIn)).StatusCode);
    }

    [Fact]
    public async Task EmailChange_KillsAccessTokensOfOtherDevices()
    {
        var email = UniqueEmail("emailkill-old");
        var newEmail = UniqueEmail("emailkill-new");
        await RegisterConfirmedAsync(email);
        using var phone = await SignInAsync(email);
        using var laptop = await SignInAsync(email);

        var request = await laptop.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = newEmail, CurrentPassword = Password });
        Assert.Equal(HttpStatusCode.OK, request.StatusCode);
        var confirm = await laptop.PostAsJsonAsync("/api/account/me/email/confirm",
            new ConfirmEmailChangeDto { Code = _factory.Emails.GetLastCode(newEmail) });
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(phone)).StatusCode);
        UseToken(laptop, (await confirm.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await GetMeAsync(laptop)).StatusCode);
    }

    [Fact]
    public async Task DeletedAccount_AccessTokenReturns401()
    {
        var email = UniqueEmail("deletedkill");
        await RegisterConfirmedAsync(email);
        using var client = await SignInAsync(email);

        var delete = await client.SendAsync(new HttpRequestMessage(HttpMethod.Delete, "/api/account/me")
        {
            Content = JsonContent.Create(new DeleteAccountDto { Password = Password })
        });
        Assert.Equal(HttpStatusCode.OK, delete.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetMeAsync(client)).StatusCode);
    }
}
