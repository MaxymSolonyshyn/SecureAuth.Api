using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

// Accounts created through Google sign-in have no local password.
[Collection("Sequential")]
public class PasswordlessAccountTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string NewPassword = "Fresh-Pass123!";

    // Above Lockout:MaxFailedAccessAttempts (5), so any counting would lock the account.
    private const int Attempts = 7;

    private readonly CustomWebApplicationFactory _factory;

    public PasswordlessAccountTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private async Task<HttpClient> SignInWithGoogleAsync(string email, string subject)
    {
        var client = _factory.CreateAuthClient();
        var response = await client.PostAsJsonAsync("/api/account/google-login",
            new GoogleLoginDto { IdToken = _factory.Google.IssueToken(email, subject) });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var token = (await response.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private async Task AssertGoogleSignInStillWorksAsync(string email, string subject)
    {
        using var client = _factory.CreateAuthClient();
        var response = await client.PostAsJsonAsync("/api/account/google-login",
            new GoogleLoginDto { IdToken = _factory.Google.IssueToken(email, subject) });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task UseRefreshedTokenAsync(HttpClient client)
    {
        var refresh = await client.PostAsync("/api/account/refresh-token", null);
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        var token = (await refresh.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    }

    [Fact]
    public async Task PasswordLoginAttempts_DoNotLockOutGoogleSignIn()
    {
        var email = UniqueEmail("pwless-login");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var _ = await SignInWithGoogleAsync(email, subject);

        using var attacker = _factory.CreateAuthClient();
        for (var i = 0; i < Attempts; i++)
        {
            var response = await attacker.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = "Guess123!" });
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        await AssertGoogleSignInStillWorksAsync(email, subject);
    }

    [Fact]
    public async Task ChangePassword_WithoutPassword_Returns400AndDoesNotLockOut()
    {
        var email = UniqueEmail("pwless-change");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await SignInWithGoogleAsync(email, subject);

        for (var i = 0; i < Attempts; i++)
        {
            var response = await client.PutAsJsonAsync("/api/account/me/password", new ChangePasswordDto
            {
                CurrentPassword = "Guess123!", NewPassword = NewPassword, ConfirmNewPassword = NewPassword
            });
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        await AssertGoogleSignInStillWorksAsync(email, subject);
    }

    [Fact]
    public async Task ChangeEmail_WithoutPassword_Returns400AndDoesNotLockOut()
    {
        var email = UniqueEmail("pwless-email");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await SignInWithGoogleAsync(email, subject);

        for (var i = 0; i < Attempts; i++)
        {
            var response = await client.PutAsJsonAsync("/api/account/me/email",
                new ChangeEmailDto { NewEmail = UniqueEmail("other"), CurrentPassword = "Guess123!" });
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        await AssertGoogleSignInStillWorksAsync(email, subject);
    }

    [Fact]
    public async Task SetPassword_WithFreshGoogleToken_EnablesPasswordLogin()
    {
        var email = UniqueEmail("pwless-set");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await SignInWithGoogleAsync(email, subject);

        var before = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.False(before!.HasPassword);

        var response = await client.PostAsJsonAsync("/api/account/me/password", new SetPasswordDto
        {
            GoogleIdToken = _factory.Google.IssueToken(email, subject),
            NewPassword = NewPassword,
            ConfirmNewPassword = NewPassword
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // Setting a password rotates the security stamp: the old access token is rejected and
        // this device continues with the new pair from the response.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/account/me")).StatusCode);
        var newToken = (await response.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", newToken);
        var after = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.True(after!.HasPassword);
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = NewPassword });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [Fact]
    public async Task GoogleLogin_WithOverlongToken_Returns400()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/google-login",
            new GoogleLoginDto { IdToken = new string('a', 4097) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task SetPassword_RevokesSessionsOnOtherDevices()
    {
        var email = UniqueEmail("pwless-devices");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var phone = await SignInWithGoogleAsync(email, subject);
        using var laptop = await SignInWithGoogleAsync(email, subject);

        var response = await phone.PostAsJsonAsync("/api/account/me/password", new SetPasswordDto
        {
            GoogleIdToken = _factory.Google.IssueToken(email, subject),
            NewPassword = NewPassword,
            ConfirmNewPassword = NewPassword
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        // The laptop's refresh token was issued before the password existed and must be dead,
        // while the phone keeps working with the cookie it just received.
        Assert.Equal(HttpStatusCode.Unauthorized, (await laptop.PostAsync("/api/account/refresh-token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await phone.PostAsync("/api/account/refresh-token", null)).StatusCode);
    }

    [Fact]
    public async Task SetPassword_WithAnotherGoogleAccountsToken_Returns401()
    {
        var email = UniqueEmail("pwless-mismatch");
        using var client = await SignInWithGoogleAsync(email, $"sub-{Guid.NewGuid():N}");

        // A valid Google token, but for a different Google account than the one linked here.
        var response = await client.PostAsJsonAsync("/api/account/me/password", new SetPasswordDto
        {
            GoogleIdToken = _factory.Google.IssueToken(email, $"sub-{Guid.NewGuid():N}"),
            NewPassword = NewPassword,
            ConfirmNewPassword = NewPassword
        });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.False(me!.HasPassword);
    }

    [Fact]
    public async Task SetPassword_WhenPasswordAlreadyExists_Returns400()
    {
        var email = UniqueEmail("pwless-twice");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await SignInWithGoogleAsync(email, subject);
        var set = new SetPasswordDto
        {
            GoogleIdToken = _factory.Google.IssueToken(email, subject),
            NewPassword = NewPassword,
            ConfirmNewPassword = NewPassword
        };
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/account/me/password", set)).StatusCode);

        await UseRefreshedTokenAsync(client);
        set.GoogleIdToken = _factory.Google.IssueToken(email, subject);
        var second = await client.PostAsJsonAsync("/api/account/me/password", set);

        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
    }

    [Fact]
    public async Task SetPassword_WithWeakPassword_Returns400()
    {
        var email = UniqueEmail("pwless-weak");
        var subject = $"sub-{Guid.NewGuid():N}";
        using var client = await SignInWithGoogleAsync(email, subject);

        var response = await client.PostAsJsonAsync("/api/account/me/password", new SetPasswordDto
        {
            GoogleIdToken = _factory.Google.IssueToken(email, subject),
            NewPassword = "weakpassword",
            ConfirmNewPassword = "weakpassword"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
