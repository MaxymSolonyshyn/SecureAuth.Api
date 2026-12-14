using System.Threading.Channels;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

// In memory: emails still queued when the process stops are lost. The codes they carry can be
// requested again (resend confirmation, forgot password, a new email change request).
public class BackgroundEmailQueue : IEmailQueue
{
    public const int Capacity = 1000;

    private readonly Channel<QueuedEmail> _channel = Channel.CreateBounded<QueuedEmail>(
        new BoundedChannelOptions(Capacity) { SingleReader = true });

    private readonly ILogger<BackgroundEmailQueue> _logger;

    public BackgroundEmailQueue(ILogger<BackgroundEmailQueue> logger)
    {
        _logger = logger;
    }

    public ChannelReader<QueuedEmail> Reader => _channel.Reader;

    public void Enqueue(string to, string subject, string htmlBody)
    {
        // TryWrite instead of waiting for room: a full queue must not hold requests up.
        if (!_channel.Writer.TryWrite(new QueuedEmail(to, subject, htmlBody)))
            _logger.LogWarning("Email queue is full; email to {Recipient} with subject '{Subject}' dropped",
                to.MaskEmail(), subject);
    }
}
