using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

public class CooldownWebApplicationFactory : CustomWebApplicationFactory
{
    protected override int VerificationResendCooldownSeconds => 60;
}

internal static class VerificationTestHelpers
{
    public const string Password = "Correct123!";

    public static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    public static Task<HttpResponseMessage> RegisterAsync(HttpClient client, string email) =>
        client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });

    public static Task<HttpResponseMessage> ConfirmAsync(HttpClient client, string email, string code) =>
        client.PostAsJsonAsync("/api/account/confirm-email", new ConfirmEmailDto { Email = email, Code = code });

    public static Task<HttpResponseMessage> ResendAsync(HttpClient client, string email) =>
        client.PostAsJsonAsync("/api/account/resend-confirmation", new ResendConfirmationDto { Email = email });

    // Any 6-digit code other than the real one.
    public static string WrongCode(string realCode) => realCode == "000000" ? "000001" : "000000";
}

[Collection("Sequential")]
public class VerificationCodeTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public VerificationCodeTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Code_IsSixDigits()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("six");

        await VerificationTestHelpers.RegisterAsync(client, email);

        Assert.Matches(@"^\d{6}$", _factory.Emails.GetLastCode(email));
    }

    [Fact]
    public async Task Code_StopsWorkingAfterMaxAttempts_EvenIfCorrect()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("attempts");
        await VerificationTestHelpers.RegisterAsync(client, email);
        var code = _factory.Emails.GetLastCode(email);

        // MaxAttempts is 5; the fifth wrong guess uses up the code.
        for (var i = 0; i < 5; i++)
        {
            var wrong = await VerificationTestHelpers.ConfirmAsync(client, email, VerificationTestHelpers.WrongCode(code));
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        }

        var correct = await VerificationTestHelpers.ConfirmAsync(client, email, code);
        Assert.Equal(HttpStatusCode.BadRequest, correct.StatusCode);

        // A new code brings the account back.
        await VerificationTestHelpers.ResendAsync(client, email);
        var fresh = await VerificationTestHelpers.ConfirmAsync(client, email, _factory.Emails.GetLastCode(email));
        Assert.Equal(HttpStatusCode.OK, fresh.StatusCode);
    }

    [Fact]
    public async Task ParallelGuesses_CannotExceedMaxAttempts()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("parallel");
        await VerificationTestHelpers.RegisterAsync(client, email);
        var code = _factory.Emails.GetLastCode(email);

        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ =>
            VerificationTestHelpers.ConfirmAsync(client, email, VerificationTestHelpers.WrongCode(code))));

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var attempts = await db.EmailVerificationCodes
            .Where(c => c.User.Email == email && c.Purpose == EmailVerificationPurpose.ConfirmEmail)
            .Select(c => c.Attempts)
            .SingleAsync();
        Assert.Equal(5, attempts);
    }

    [Fact]
    public async Task NewCode_ReplacesThePreviousOne()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("replace");
        await VerificationTestHelpers.RegisterAsync(client, email);
        var oldCode = _factory.Emails.GetLastCode(email);

        await VerificationTestHelpers.ResendAsync(client, email);
        var newCode = _factory.Emails.GetLastCode(email);

        if (oldCode != newCode)
            Assert.Equal(HttpStatusCode.BadRequest, (await VerificationTestHelpers.ConfirmAsync(client, email, oldCode)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await VerificationTestHelpers.ConfirmAsync(client, email, newCode)).StatusCode);
    }

    [Fact]
    public async Task ExpiredCode_IsRejected()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("expired");
        await VerificationTestHelpers.RegisterAsync(client, email);
        var code = _factory.Emails.GetLastCode(email);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await db.EmailVerificationCodes
                .Where(c => c.User.Email == email)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.Expiration, DateTime.UtcNow.AddMinutes(-1)));
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await VerificationTestHelpers.ConfirmAsync(client, email, code)).StatusCode);
    }

    [Theory]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("abcdef")]
    public async Task MalformedCode_IsRejectedWithoutUsingAnAttempt(string malformed)
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("malformed");
        await VerificationTestHelpers.RegisterAsync(client, email);

        Assert.Equal(HttpStatusCode.BadRequest, (await VerificationTestHelpers.ConfirmAsync(client, email, malformed)).StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Assert.Equal(0, await db.EmailVerificationCodes.Where(c => c.User.Email == email).Select(c => c.Attempts).SingleAsync());
    }

    [Fact]
    public void CodeHash_IsBoundToUserAndPurpose()
    {
        using var scope = _factory.Services.CreateScope();
        var tokens = scope.ServiceProvider.GetRequiredService<ITokenService>();
        var user = Guid.NewGuid();

        var hash = tokens.HashVerificationCode(user, EmailVerificationPurpose.ConfirmEmail, "123456");

        Assert.Equal(hash, tokens.HashVerificationCode(user, EmailVerificationPurpose.ConfirmEmail, "123456"));
        Assert.NotEqual(hash, tokens.HashVerificationCode(Guid.NewGuid(), EmailVerificationPurpose.ConfirmEmail, "123456"));
        Assert.NotEqual(hash, tokens.HashVerificationCode(user, EmailVerificationPurpose.ResetPassword, "123456"));
    }
}

[Collection("Sequential")]
public class VerificationCooldownTests : IClassFixture<CooldownWebApplicationFactory>
{
    private readonly CooldownWebApplicationFactory _factory;

    public VerificationCooldownTests(CooldownWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ResendWithinCooldown_SendsNothingAndKeepsTheCodeValid()
    {
        using var client = _factory.CreateAuthClient();
        var email = VerificationTestHelpers.UniqueEmail("cooldown");
        await VerificationTestHelpers.RegisterAsync(client, email);
        var code = _factory.Emails.GetLastCode(email);

        var resend = await VerificationTestHelpers.ResendAsync(client, email);

        // Same generic answer as always, but no second email.
        Assert.Equal(HttpStatusCode.OK, resend.StatusCode);
        Assert.Single(_factory.Emails.SentTo(email));
        Assert.Equal(HttpStatusCode.OK, (await VerificationTestHelpers.ConfirmAsync(client, email, code)).StatusCode);
    }
}
