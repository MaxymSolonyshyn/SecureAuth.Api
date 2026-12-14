using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class EmailValidationTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";
    private readonly CustomWebApplicationFactory _factory;

    public EmailValidationTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public static TheoryData<string> InvalidEmails => new()
    {
        "a@<a href='https://evil.example'>x</a>",
        "a@<b>evil</b>.com",
        "a@b",
        "a b@example.com",
        "\"quoted\"@example.com",
        "a@-example.com",
        "a@example..com",
        "o'brien@example.com",
        new string('a', 245) + "@example.com"
    };

    [Theory]
    [MemberData(nameof(InvalidEmails))]
    public async Task Register_InvalidEmail_Returns400(string email)
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_factory.Emails.SentTo(email));
    }

    [Theory]
    [MemberData(nameof(InvalidEmails))]
    public async Task ForgotPassword_InvalidEmail_Returns400(string email)
    {
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task RequestEmailChange_MarkupInNewEmail_Returns400_AndSendsNothing()
    {
        var email = $"markup-{Guid.NewGuid():N}@nope.com";
        using var client = await LoggedInClientAsync(email);

        var response = await client.PutAsJsonAsync("/api/account/me/email", new ChangeEmailDto
        {
            NewEmail = "a@<a href='https://evil.example'>x</a>",
            CurrentPassword = Password
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain(_factory.Emails.SentTo(email), m => m.Subject.Contains("change requested"));
    }

    [Theory]
    [InlineData("first.last+tag@sub.example.co")]
    [InlineData("under_score@example.com")]
    [InlineData("UPPER_case-1@Example-Host.org")]
    public async Task Register_UnusualButValidEmail_Succeeds(string localAndDomain)
    {
        // Unique per run, without breaking the shape under test.
        var email = $"{Guid.NewGuid():N}.{localAndDomain}";
        using var client = _factory.CreateAuthClient();

        var response = await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });

        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
    }

    private async Task<HttpClient> LoggedInClientAsync(string email)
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
}

public class AccountEmailsEncodingTests
{
    private sealed class CapturingQueue : IEmailQueue
    {
        public List<QueuedEmail> Emails { get; } = [];

        public void Enqueue(string to, string subject, string htmlBody) =>
            Emails.Add(new QueuedEmail(to, subject, htmlBody));
    }

    [Fact]
    public void Notices_HtmlEncodeTheNewAddress()
    {
        // Validation rejects this today; the encoding must hold even if a check is ever loosened.
        const string newEmail = "x@<a href='https://evil.example'>y</a>";
        var queue = new CapturingQueue();
        var emails = new AccountEmails(queue);

        emails.QueueEmailChangeRequestedNotice("owner@nope.com", newEmail);
        emails.QueueEmailChangedNotice("owner@nope.com", newEmail);

        Assert.Equal(2, queue.Emails.Count);
        Assert.All(queue.Emails, m =>
        {
            Assert.DoesNotContain("<a", m.HtmlBody);
            Assert.Contains("&lt;a href=", m.HtmlBody);
        });
    }
}

// The real queue: requests must not wait for the provider, and its failures must not reach them.
public class BackgroundEmailWebApplicationFactory : CustomWebApplicationFactory
{
    public GatedEmailService Gated { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IEmailService>();
            services.AddSingleton<IEmailService>(Gated);

            services.RemoveAll<IEmailQueue>();
            services.AddSingleton<IEmailQueue>(sp => sp.GetRequiredService<BackgroundEmailQueue>());
        });
    }
}

// Holds every send until Release(); or fails every send.
public class GatedEmailService : IEmailService
{
    private TaskCompletionSource _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool Fail { get; set; }

    public ConcurrentQueue<string> Started { get; } = new();
    public ConcurrentQueue<string> Sent { get; } = new();

    public void Hold() => _gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Release() => _gate.TrySetResult();

    public async Task SendEmailAsync(string to, string subject, string htmlBody, CancellationToken ct = default)
    {
        Started.Enqueue(to);
        await _gate.Task.WaitAsync(ct);

        if (Fail)
            throw new InvalidOperationException("Email provider rejected the message.");

        Sent.Enqueue(to);
    }
}

[Collection("Sequential")]
public class BackgroundEmailQueueTests : IClassFixture<BackgroundEmailWebApplicationFactory>
{
    private const string Password = "Correct123!";
    private readonly BackgroundEmailWebApplicationFactory _factory;

    public BackgroundEmailQueueTests(BackgroundEmailWebApplicationFactory factory)
    {
        _factory = factory;
        _factory.Gated.Fail = false;
        _factory.Gated.Release();
    }

    [Fact]
    public async Task ForgotPassword_DoesNotWaitForTheEmail()
    {
        var email = await RegisterConfirmedAsync();
        using var client = _factory.CreateAuthClient();
        // The confirmation email from registration must be out of the way first.
        await WaitUntilAsync(() => _factory.Gated.Sent.Contains(email));
        var sentBefore = SentCount(email);
        _factory.Gated.Hold();

        try
        {
            // The provider is stuck; the answer for a registered address must still come right away,
            // exactly as it does for an unknown one.
            var known = await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email })
                .WaitAsync(TimeSpan.FromSeconds(10));
            var unknown = await client.PostAsJsonAsync("/api/account/forgot-password",
                new ForgotPasswordDto { Email = $"nobody-{Guid.NewGuid():N}@nope.com" });

            Assert.Equal(HttpStatusCode.OK, known.StatusCode);
            Assert.Equal(await unknown.Content.ReadAsStringAsync(), await known.Content.ReadAsStringAsync());
            Assert.Equal(sentBefore, SentCount(email));
        }
        finally
        {
            _factory.Gated.Release();
        }

        await WaitUntilAsync(() => SentCount(email) > sentBefore);
    }

    [Fact]
    public async Task ResendConfirmation_DoesNotWaitForTheEmail()
    {
        var email = $"bg-resend-{Guid.NewGuid():N}@nope.com";
        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        _factory.Gated.Hold();

        try
        {
            var response = await client.PostAsJsonAsync("/api/account/resend-confirmation", new ResendConfirmationDto { Email = email })
                .WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        finally
        {
            _factory.Gated.Release();
        }
    }

    [Fact]
    public async Task RequestEmailChange_ProviderFails_Returns200_WithoutProviderDetails()
    {
        var email = await RegisterConfirmedAsync();
        using var client = await LoginAsync(email);
        _factory.Gated.Fail = true;

        var newEmail = $"bg-new-{Guid.NewGuid():N}@nope.com";
        var response = await client.PutAsJsonAsync("/api/account/me/email",
            new ChangeEmailDto { NewEmail = newEmail, CurrentPassword = Password });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("provider", await response.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        // The failure stays in the sender; the queue goes on with the next email.
        await WaitUntilAsync(() => _factory.Gated.Started.Contains(newEmail));
        _factory.Gated.Fail = false;
        var after = await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        await WaitUntilAsync(() => _factory.Gated.Sent.Contains(email));
    }

    private async Task<string> RegisterConfirmedAsync()
    {
        var email = $"bg-{Guid.NewGuid():N}@nope.com";
        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        await _factory.ConfirmEmailInDbAsync(email);
        return email;
    }

    private async Task<HttpClient> LoginAsync(string email)
    {
        var client = _factory.CreateAuthClient();
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        var token = (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private int SentCount(string email) => _factory.Gated.Sent.Count(to => to == email);

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
                throw new TimeoutException("The queued email was not handled in time.");
            await Task.Delay(20);
        }
    }
}
