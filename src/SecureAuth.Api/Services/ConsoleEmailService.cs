using System.Net;
using System.Text.RegularExpressions;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Services;

// Development only: the body holds live codes, so it must never reach other environments' logs.
public class ConsoleEmailService : IEmailService
{
    private readonly ILogger<ConsoleEmailService> _logger;

    public ConsoleEmailService(ILogger<ConsoleEmailService> logger)
    {
        _logger = logger;
    }

    public Task SendEmailAsync(string to, string subject, string htmlBody, CancellationToken ct = default)
    {
        var text = WebUtility.HtmlDecode(Regex.Replace(htmlBody.Replace("</p>", "</p> "), "<[^>]+>", string.Empty));

        // The address is not masked: the developer needs to see which account the code is for.
        _logger.LogInformation("Email to {Recipient} | {Subject} | {Body}", to, subject, text.Trim());
        return Task.CompletedTask;
    }
}
