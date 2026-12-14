using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class GoogleLoginTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";

    private readonly CustomWebApplicationFactory _factory;

    public GoogleLoginTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private Task<HttpResponseMessage> GoogleLoginAsync(HttpClient client, string idToken) =>
        client.PostAsJsonAsync("/api/account/google-login", new GoogleLoginDto { IdToken = idToken });

    private static Task<HttpResponseMessage> LoginAsync(HttpClient client, string email, string password = Password) =>
        client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });

    private async Task<User> FindUserAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        return (await userManager.FindByEmailAsync(email))!;
    }

    private async Task<bool> HasPasswordAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        return await userManager.HasPasswordAsync((await userManager.FindByEmailAsync(email))!);
    }

    [Fact]
    public async Task NewGoogleUser_IsCreatedConfirmedWithoutPassword()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("google-new");

        var response = await GoogleLoginAsync(client, _factory.Google.IssueToken(email));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((await FindUserAsync(email)).EmailConfirmed);
        Assert.False(await HasPasswordAsync(email));
    }

    [Fact]
    public async Task SameGoogleAccountTwice_SignsIntoTheSameUser()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("google-repeat");
        var subject = $"sub-{Guid.NewGuid():N}";

        await GoogleLoginAsync(client, _factory.Google.IssueToken(email, subject));
        var firstId = (await FindUserAsync(email)).Id;
        var second = await GoogleLoginAsync(client, _factory.Google.IssueToken(email, subject));

        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(firstId, (await FindUserAsync(email)).Id);
    }

    [Fact]
    public async Task UnverifiedGoogleEmail_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await GoogleLoginAsync(client, _factory.Google.IssueToken(UniqueEmail("google-unverified"), emailVerified: false));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task InvalidGoogleToken_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await GoogleLoginAsync(client, "not-a-real-token");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ExistingConfirmedAccount_IsLinkedAndKeepsItsPassword()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("google-link");
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);

        var response = await GoogleLoginAsync(client, _factory.Google.IssueToken(email));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);
    }

    [Fact]
    public async Task PreRegisteredUnconfirmedAccount_IsClaimedAndAttackerPasswordStopsWorking()
    {
        // Attacker registers the victim's address with their own password and never confirms it.
        using var attacker = _factory.CreateAuthClient();
        var victimEmail = UniqueEmail("victim");
        const string attackerPassword = "Attacker123!";
        await attacker.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = victimEmail, Password = attackerPassword, ConfirmPassword = attackerPassword });

        using var victim = _factory.CreateAuthClient();
        var response = await GoogleLoginAsync(victim, _factory.Google.IssueToken(victimEmail));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((await FindUserAsync(victimEmail)).EmailConfirmed);
        Assert.False(await HasPasswordAsync(victimEmail));
        // Now confirmed, so a still-valid attacker password would log straight in.
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(attacker, victimEmail, attackerPassword)).StatusCode);
    }

    [Fact]
    public async Task EmailChangeToAddressOwnerThenClaims_CannotBeCompleted()
    {
        // A user asks to move their account to an address someone else owns.
        using var mover = _factory.CreateAuthClient();
        var moverEmail = UniqueEmail("mover");
        var ownerEmail = UniqueEmail("owner");
        await mover.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = moverEmail, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(moverEmail);
        var login = await LoginAsync(mover, moverEmail);
        var accessToken = (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        mover.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var request = await mover.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = ownerEmail, CurrentPassword = Password });
        Assert.Equal(HttpStatusCode.OK, request.StatusCode);
        var code = _factory.Emails.GetLastCode(ownerEmail);

        // Nothing moved yet: the owner signs in with Google and gets their own fresh account.
        using var owner = _factory.CreateAuthClient();
        Assert.Equal(HttpStatusCode.OK, (await GoogleLoginAsync(owner, _factory.Google.IssueToken(ownerEmail))).StatusCode);

        // Even the real code can't take the address from its owner now.
        var confirm = await mover.PostAsJsonAsync("/api/account/me/email/confirm", new ConfirmEmailChangeDto { Code = code });
        Assert.Equal(HttpStatusCode.BadRequest, confirm.StatusCode);
        var me = await mover.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Equal(moverEmail, me!.Email);
    }
}
