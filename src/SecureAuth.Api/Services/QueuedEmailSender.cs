using SecureAuth.Api.Extensions;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Services;

// Sends what BackgroundEmailQueue holds, one email at a time.
public class QueuedEmailSender : BackgroundService
{
    private readonly BackgroundEmailQueue _queue;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<QueuedEmailSender> _logger;

    public QueuedEmailSender(
        BackgroundEmailQueue queue,
        IServiceScopeFactory scopeFactory,
        ILogger<QueuedEmailSender> logger)
    {
        _queue = queue;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var email in _queue.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    // IEmailService is scoped; this service lives as long as the app.
                    using var scope = _scopeFactory.CreateScope();
                    var sender = scope.ServiceProvider.GetRequiredService<IEmailService>();
                    await sender.SendEmailAsync(email.To, email.Subject, email.HtmlBody, stoppingToken);
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    // Transient failures were already retried by the resilience handler.
                    _logger.LogWarning(ex, "Failed to send email to {Recipient} with subject '{Subject}'",
                        email.To.MaskEmail(), email.Subject);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }
}
