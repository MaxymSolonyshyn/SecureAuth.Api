using System.Net;
using System.Net.Http.Json;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class AccountProfileTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public AccountProfileTests(CustomWebApplicationFactory factory)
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

    private async Task<HttpClient> CreateAuthenticatedClientAsync(string email, string password = "Correct123!")
    {
        var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email, password));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        var accessToken = (await loginResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        return client;
    }

    [Fact]
    public async Task GetMyInfo_WithoutAuth_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.GetAsync("/api/account/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task GetMyInfo_BeforeAnyUpdate_ReturnsAllNullProfileFields()
    {
        var email = UniqueEmail("myinfo");
        using var client = await CreateAuthenticatedClientAsync(email);

        var response = await client.GetAsync("/api/account/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<MyInfoResponseDto>();
        Assert.Equal(email, body!.Email);
        Assert.True(body.EmailConfirmed);
        Assert.Equal(["User"], body.Roles);
        Assert.Null(body.FirstName);
        Assert.Null(body.LastName);
        Assert.Null(body.PhoneNumber);
        Assert.Null(body.Address);
    }

    [Fact]
    public async Task UpdateProfile_WithValidData_PersistsAndReflectsInGetMyInfo()
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("updprofile"));

        var updateResponse = await client.PutAsJsonAsync("/api/account/me/profile",
            new UpdateProfileDto { FirstName = "Max", LastName = "Solo", PhoneNumber = "+380501234567" });
        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);

        var getResponse = await client.GetAsync("/api/account/me");
        var body = await getResponse.Content.ReadFromJsonAsync<MyInfoResponseDto>();
        Assert.Equal("Max", body!.FirstName);
        Assert.Equal("Solo", body.LastName);
        Assert.Equal("+380501234567", body.PhoneNumber);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task UpdateProfile_WithoutPhoneNumber_StoresNull(string? phoneNumber)
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("nophone"));

        var response = await client.PutAsJsonAsync("/api/account/me/profile",
            new UpdateProfileDto { FirstName = "Max", LastName = "Solo", PhoneNumber = phoneNumber });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<MyInfoResponseDto>();
        Assert.Null(body!.PhoneNumber);
    }

    [Fact]
    public async Task UpdateProfile_WithEmptyFirstName_Returns400()
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("badprofile"));

        var response = await client.PutAsJsonAsync("/api/account/me/profile",
            new UpdateProfileDto { FirstName = "", LastName = "Solo", PhoneNumber = "+380501234567" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateAddress_WithValidData_PersistsAndReflectsInGetMyInfo()
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("updaddress"));

        var updateResponse = await client.PutAsJsonAsync("/api/account/me/address",
            new UpdateAddressDto { Street = "Shevchenka 1", City = "Kyiv", PostalCode = "01001", Country = "Ukraine" });
        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);

        var getResponse = await client.GetAsync("/api/account/me");
        var body = await getResponse.Content.ReadFromJsonAsync<MyInfoResponseDto>();
        Assert.NotNull(body!.Address);
        Assert.Equal("Kyiv", body.Address!.City);
    }

    [Fact]
    public async Task ChangePassword_WithWrongCurrentPassword_Returns401()
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("chpwwrong"));

        var response = await client.PutAsJsonAsync("/api/account/me/password",
            new ChangePasswordDto { CurrentPassword = "WrongPass1!", NewPassword = "NewCorrect123!", ConfirmNewPassword = "NewCorrect123!" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ChangePassword_Success_OldPasswordStopsWorkingAndNewOneLogsIn()
    {
        var email = UniqueEmail("chpwok");
        using var client = await CreateAuthenticatedClientAsync(email);

        var changeResponse = await client.PutAsJsonAsync("/api/account/me/password",
            new ChangePasswordDto { CurrentPassword = "Correct123!", NewPassword = "NewCorrect123!", ConfirmNewPassword = "NewCorrect123!" });
        Assert.Equal(HttpStatusCode.OK, changeResponse.StatusCode);

        using var freshClient = _factory.CreateAuthClient();
        var oldLogin = await freshClient.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = "Correct123!" });
        Assert.Equal(HttpStatusCode.Unauthorized, oldLogin.StatusCode);

        var newLogin = await freshClient.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = "NewCorrect123!" });
        Assert.Equal(HttpStatusCode.OK, newLogin.StatusCode);
    }

    [Fact]
    public async Task ChangePassword_Success_RevokesExistingRefreshToken()
    {
        var email = UniqueEmail("chpwrevoke");
        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register", NewRegisterDto(email));
        await _factory.ConfirmEmailInDbAsync(email);
        var loginResponse = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = "Correct123!" });
        var accessToken = (await loginResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);

        var changeResponse = await client.PutAsJsonAsync("/api/account/me/password",
            new ChangePasswordDto { CurrentPassword = "Correct123!", NewPassword = "NewCorrect123!", ConfirmNewPassword = "NewCorrect123!" });
        Assert.Equal(HttpStatusCode.OK, changeResponse.StatusCode);

        // The old access token is dead at once (security stamp), and the session it came from
        // is revoked. The response carries a fresh session for this device that works.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/account/me")).StatusCode);
        var fresh = (await changeResponse.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", fresh);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/account/me")).StatusCode);
    }

    [Fact]
    public async Task ChangeEmail_WithWrongCurrentPassword_Returns401()
    {
        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("chemailwrong"));

        var response = await client.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = UniqueEmail("chemailwrong-new"), CurrentPassword = "WrongPass1!" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ChangeEmail_ToAlreadyRegisteredEmail_Returns400()
    {
        var takenEmail = UniqueEmail("chemailtaken");
        using var otherClient = _factory.CreateAuthClient();
        await otherClient.PostAsJsonAsync("/api/account/register", NewRegisterDto(takenEmail));

        using var client = await CreateAuthenticatedClientAsync(UniqueEmail("chemailrequester"));
        var response = await client.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = takenEmail, CurrentPassword = "Correct123!" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ChangeEmail_Success_OldEmailStopsWorkingAndNewOneLogsIn()
    {
        var oldEmail = UniqueEmail("chemailok-old");
        var newEmail = UniqueEmail("chemailok-new");
        using var client = await CreateAuthenticatedClientAsync(oldEmail);

        var changeResponse = await client.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = newEmail, CurrentPassword = "Correct123!" });
        Assert.Equal(HttpStatusCode.OK, changeResponse.StatusCode);
        var confirmResponse = await client.PostAsJsonAsync("/api/account/me/email/confirm",
            new ConfirmEmailChangeDto { Code = _factory.Emails.GetLastCode(newEmail) });
        Assert.Equal(HttpStatusCode.OK, confirmResponse.StatusCode);

        using var freshClient = _factory.CreateAuthClient();
        var oldLogin = await freshClient.PostAsJsonAsync("/api/account/login", new LoginDto { Email = oldEmail, Password = "Correct123!" });
        Assert.Equal(HttpStatusCode.Unauthorized, oldLogin.StatusCode);

        var newLogin = await freshClient.PostAsJsonAsync("/api/account/login", new LoginDto { Email = newEmail, Password = "Correct123!" });
        Assert.Equal(HttpStatusCode.OK, newLogin.StatusCode);
    }
}
