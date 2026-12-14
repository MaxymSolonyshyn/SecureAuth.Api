using SecureAuth.Api.Extensions;
using SecureAuth.Api.Services.Interfaces;
using Resend;

namespace SecureAuth.Api.Services;

public class EmailService : IEmailService
{
    private readonly IResend _resend;
    private readonly IConfiguration _configuration;
    private readonly ILogger<EmailService> _logger;

    public EmailService(IResend resend, IConfiguration configuration, ILogger<EmailService> logger)
    {
        _resend = resend;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task SendEmailAsync(string to, string subject, string htmlBody, CancellationToken ct = default)
    {
        // Checked here, not in the constructor: the account services depend on IEmailService,
        // so failing at construction would break every request, not only those that send email.
        if (string.IsNullOrEmpty(_configuration["Resend:ApiKey"]))
            throw new InvalidOperationException("Resend:ApiKey not configured.");

        var fromEmail = _configuration["Resend:FromEmail"]
            ?? throw new InvalidOperationException("Resend:FromEmail not configured.");

        var message = new EmailMessage
        {
            From = fromEmail,
            Subject = subject,
            HtmlBody = htmlBody
        };
        message.To.Add(to);

        // Transient failures are already retried by the resilience handler (see Program.cs).
        var response = await _resend.EmailSendAsync(message, ct);

        if (!response.Success)
        {
            // The provider's answer goes to the log only: it is no business of an API client.
            _logger.LogError("Resend rejected email to {Recipient}: {ResendError}", to.MaskEmail(), response.Content);
            throw new InvalidOperationException("Email provider rejected the message.");
        }

        _logger.LogInformation("Email sent to {Recipient} with subject '{Subject}'", to.MaskEmail(), subject);
    }
}
