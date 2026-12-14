using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

public record SentEmail(string To, string Subject, string HtmlBody);

public class FakeEmailService : IEmailService
{
    private readonly ConcurrentQueue<SentEmail> _sent = new();

    public Task SendEmailAsync(string to, string subject, string htmlBody, CancellationToken ct = default)
    {
        _sent.Enqueue(new SentEmail(to, subject, htmlBody));
        return Task.CompletedTask;
    }

    public IReadOnlyList<SentEmail> SentTo(string email) =>
        _sent.Where(m => string.Equals(m.To, email, StringComparison.OrdinalIgnoreCase)).ToList();

    // Takes whatever is inside <strong>, so it doesn't depend on the code format.
    public string GetLastCode(string email) =>
        Regex.Match(SentTo(email)[^1].HtmlBody, "<strong>(.*?)</strong>").Groups[1].Value;
}
