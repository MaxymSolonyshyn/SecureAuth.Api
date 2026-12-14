using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class EmailChangeTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";

    private readonly CustomWebApplicationFactory _factory;

    public EmailChangeTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private async Task<HttpClient> SignedInClientAsync(string email)
    {
        var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        var token = (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private static Task<HttpResponseMessage> RequestAsync(HttpClient client, string newEmail) =>
        client.PutAsJsonAsync("/api/account/me/email", new ChangeEmailDto { NewEmail = newEmail, CurrentPassword = Password });

    private static Task<HttpResponseMessage> ConfirmAsync(HttpClient client, string code) =>
        client.PostAsJsonAsync("/api/account/me/email/confirm", new ConfirmEmailChangeDto { Code = code });

    private async Task<HttpResponseMessage> LoginAsync(string email)
    {
        using var client = _factory.CreateAuthClient();
        return await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
    }

    [Fact]
    public async Task Request_ChangesNothingUntilConfirmed()
    {
        var oldEmail = UniqueEmail("pending-old");
        var newEmail = UniqueEmail("pending-new");
        using var client = await SignedInClientAsync(oldEmail);

        Assert.Equal(HttpStatusCode.OK, (await RequestAsync(client, newEmail)).StatusCode);

        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Equal(oldEmail, me!.Email);
        Assert.Equal(newEmail, me.PendingEmail);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(oldEmail)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(newEmail)).StatusCode);
    }

    [Fact]
    public async Task Request_SendsCodeToNewAddressAndNoticeToOldOne()
    {
        var oldEmail = UniqueEmail("notice-old");
        var newEmail = UniqueEmail("notice-new");
        using var client = await SignedInClientAsync(oldEmail);

        await RequestAsync(client, newEmail);

        Assert.Matches(@"^\d{6}$", _factory.Emails.GetLastCode(newEmail));
        var notice = _factory.Emails.SentTo(oldEmail)[^1];
        Assert.Contains("change", notice.Subject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"\d{6}", notice.HtmlBody);
    }

    [Fact]
    public async Task Confirm_SwitchesEmailConfirmedAndSignsOutOtherSessions()
    {
        var oldEmail = UniqueEmail("confirm-old");
        var newEmail = UniqueEmail("confirm-new");
        using var client = await SignedInClientAsync(oldEmail);
        using var otherSession = _factory.CreateAuthClient();
        await otherSession.PostAsJsonAsync("/api/account/login", new LoginDto { Email = oldEmail, Password = Password });

        await RequestAsync(client, newEmail);
        var confirm = await ConfirmAsync(client, _factory.Emails.GetLastCode(newEmail));

        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        var token = (await confirm.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Equal(newEmail, me!.Email);
        Assert.True(me.EmailConfirmed);
        Assert.Null(me.PendingEmail);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(newEmail)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await otherSession.PostAsync("/api/account/refresh-token", null)).StatusCode);
        Assert.Contains(_factory.Emails.SentTo(oldEmail), m => m.Subject.Contains("was changed"));
    }

    [Fact]
    public async Task Confirm_WithWrongCode_Returns400AndKeepsOldEmail()
    {
        var oldEmail = UniqueEmail("wrong-old");
        var newEmail = UniqueEmail("wrong-new");
        using var client = await SignedInClientAsync(oldEmail);
        await RequestAsync(client, newEmail);
        var code = _factory.Emails.GetLastCode(newEmail);

        var response = await ConfirmAsync(client, VerificationTestHelpers.WrongCode(code));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(oldEmail, (await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me"))!.Email);
    }

    [Fact]
    public async Task Confirm_WithoutPendingChange_Returns400()
    {
        using var client = await SignedInClientAsync(UniqueEmail("nopending"));

        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(client, "123456")).StatusCode);
    }

    [Fact]
    public async Task CodeForEarlierAddress_DoesNotConfirmALaterRequest()
    {
        var oldEmail = UniqueEmail("rebind-old");
        var firstTarget = UniqueEmail("rebind-first");
        var secondTarget = UniqueEmail("rebind-second");
        using var client = await SignedInClientAsync(oldEmail);

        await RequestAsync(client, firstTarget);
        var firstCode = _factory.Emails.GetLastCode(firstTarget);
        await RequestAsync(client, secondTarget);

        // The code sent to the first address only ever confirms that address.
        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(client, firstCode)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ConfirmAsync(client, _factory.Emails.GetLastCode(secondTarget))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(secondTarget)).StatusCode);
    }

    [Fact]
    public async Task AddressTakenBeforeConfirmation_Returns400()
    {
        var oldEmail = UniqueEmail("race-old");
        var newEmail = UniqueEmail("race-new");
        using var client = await SignedInClientAsync(oldEmail);
        await RequestAsync(client, newEmail);
        var code = _factory.Emails.GetLastCode(newEmail);

        using var someoneElse = _factory.CreateAuthClient();
        await someoneElse.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = newEmail, Password = Password, ConfirmPassword = Password });

        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(client, code)).StatusCode);
        Assert.Equal(oldEmail, (await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me"))!.Email);
    }

    [Fact]
    public async Task PasswordChange_CancelsPendingEmailChange()
    {
        var oldEmail = UniqueEmail("cancel-old");
        var newEmail = UniqueEmail("cancel-new");
        using var client = await SignedInClientAsync(oldEmail);
        await RequestAsync(client, newEmail);
        var code = _factory.Emails.GetLastCode(newEmail);

        var change = await client.PutAsJsonAsync("/api/account/me/password", new ChangePasswordDto
        {
            CurrentPassword = Password, NewPassword = "Another123!", ConfirmNewPassword = "Another123!"
        });
        Assert.Equal(HttpStatusCode.OK, change.StatusCode);
        // The old access token died with the password; the response carries a fresh one.
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            (await change.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);

        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(client, code)).StatusCode);
        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Equal(oldEmail, me!.Email);
        Assert.Null(me.PendingEmail);
    }
}
