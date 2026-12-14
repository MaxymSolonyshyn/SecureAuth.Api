using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

// Sends at once instead of in the background, so tests don't have to wait for emails.
public class InlineEmailQueue : IEmailQueue
{
    private readonly IEmailService _emailService;

    public InlineEmailQueue(IEmailService emailService)
    {
        _emailService = emailService;
    }

    public void Enqueue(string to, string subject, string htmlBody) =>
        _emailService.SendEmailAsync(to, subject, htmlBody).GetAwaiter().GetResult();
}
