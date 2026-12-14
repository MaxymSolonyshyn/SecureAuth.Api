using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class AccountEmailFlowTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";

    private readonly CustomWebApplicationFactory _factory;

    public AccountEmailFlowTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private static Task<HttpResponseMessage> RegisterAsync(HttpClient client, string email) =>
        client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });

    private static Task<HttpResponseMessage> ConfirmAsync(HttpClient client, string email, string code) =>
        client.PostAsJsonAsync("/api/account/confirm-email", new ConfirmEmailDto { Email = email, Code = code });

    private static Task<HttpResponseMessage> LoginAsync(HttpClient client, string email, string password = Password) =>
        client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });

    [Fact]
    public async Task ConfirmEmail_WithCorrectCode_AllowsLogin()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("confirm");
        await RegisterAsync(client, email);

        var confirmResponse = await ConfirmAsync(client, email, _factory.Emails.GetLastCode(email));

        Assert.Equal(HttpStatusCode.OK, confirmResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);
    }

    [Fact]
    public async Task ConfirmEmail_WithWrongCode_Returns400()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("wrongcode");
        await RegisterAsync(client, email);

        var confirmResponse = await ConfirmAsync(client, email, "not-the-code");

        Assert.Equal(HttpStatusCode.BadRequest, confirmResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await LoginAsync(client, email)).StatusCode);
    }

    [Fact]
    public async Task ResendConfirmation_SendsNewCodeThatWorks()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("resend");
        await RegisterAsync(client, email);
        var firstCode = _factory.Emails.GetLastCode(email);

        var resendResponse = await client.PostAsJsonAsync("/api/account/resend-confirmation",
            new ResendConfirmationDto { Email = email });

        Assert.Equal(HttpStatusCode.OK, resendResponse.StatusCode);
        Assert.Equal(2, _factory.Emails.SentTo(email).Count);
        var newCode = _factory.Emails.GetLastCode(email);
        Assert.NotEqual(firstCode, newCode);
        Assert.Equal(HttpStatusCode.OK, (await ConfirmAsync(client, email, newCode)).StatusCode);
    }

    [Fact]
    public async Task ForgotPassword_ForUnknownEmail_GivesSameResponseAndSendsNothing()
    {
        using var client = _factory.CreateAuthClient();
        var knownEmail = UniqueEmail("known");
        var unknownEmail = UniqueEmail("unknown");
        await RegisterAsync(client, knownEmail);

        var knownResponse = await client.PostAsJsonAsync("/api/account/forgot-password",
            new ForgotPasswordDto { Email = knownEmail });
        var unknownResponse = await client.PostAsJsonAsync("/api/account/forgot-password",
            new ForgotPasswordDto { Email = unknownEmail });

        Assert.Equal(knownResponse.StatusCode, unknownResponse.StatusCode);
        var knownBody = await knownResponse.Content.ReadFromJsonAsync<MessageResponseDto>();
        var unknownBody = await unknownResponse.Content.ReadFromJsonAsync<MessageResponseDto>();
        Assert.Equal(knownBody!.Message, unknownBody!.Message);
        Assert.Empty(_factory.Emails.SentTo(unknownEmail));
    }

    [Fact]
    public async Task ResetPassword_ReplacesPasswordAndRevokesRefreshTokens()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("reset");
        const string newPassword = "Brand-New456!";
        await RegisterAsync(client, email);
        await ConfirmAsync(client, email, _factory.Emails.GetLastCode(email));
        // Leaves a refresh cookie on this client.
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);

        await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var resetResponse = await client.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email,
            Code = _factory.Emails.GetLastCode(email),
            NewPassword = newPassword,
            ConfirmNewPassword = newPassword
        });

        Assert.Equal(HttpStatusCode.OK, resetResponse.StatusCode);
        var refreshResponse = await client.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.Unauthorized, refreshResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(client, email)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email, newPassword)).StatusCode);
    }

    [Fact]
    public async Task ResetPassword_WithWeakPassword_KeepsOldPasswordAndCode()
    {
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("reset-weak");
        await RegisterAsync(client, email);
        await ConfirmAsync(client, email, _factory.Emails.GetLastCode(email));
        await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var code = _factory.Emails.GetLastCode(email);

        var weakResponse = await client.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email, Code = code, NewPassword = "weakpassword", ConfirmNewPassword = "weakpassword"
        });

        Assert.Equal(HttpStatusCode.BadRequest, weakResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);

        // The code wasn't spent by the failed attempt.
        const string strongPassword = "Strong-New789!";
        var retryResponse = await client.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email, Code = code, NewPassword = strongPassword, ConfirmNewPassword = strongPassword
        });
        Assert.Equal(HttpStatusCode.OK, retryResponse.StatusCode);
    }

    [Fact]
    public async Task ResetPassword_ServiceRejectingPassword_NeverLeavesAccountWithoutPassword()
    {
        // Bypasses the validator on purpose: even if it and Identity ever disagree,
        // a rejected password must leave the old one in place.
        using var client = _factory.CreateAuthClient();
        var email = UniqueEmail("reset-service");
        await RegisterAsync(client, email);
        await ConfirmAsync(client, email, _factory.Emails.GetLastCode(email));
        await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var code = _factory.Emails.GetLastCode(email);

        using (var scope = _factory.Services.CreateScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<IAuthService>();
            await Assert.ThrowsAsync<ApplicationException>(() => service.ResetPassword(new ResetPasswordDto
            {
                Email = email, Code = code, NewPassword = "weakpassword", ConfirmNewPassword = "weakpassword"
            }));
        }

        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);
    }
}
