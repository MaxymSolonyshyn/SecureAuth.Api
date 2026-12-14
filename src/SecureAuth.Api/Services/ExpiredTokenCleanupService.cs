using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;

namespace SecureAuth.Api.Services;

public class ExpiredTokenCleanupService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IConfiguration _configuration;
    private readonly ILogger<ExpiredTokenCleanupService> _logger;

    public ExpiredTokenCleanupService(
        IServiceScopeFactory scopeFactory,
        IConfiguration configuration,
        ILogger<ExpiredTokenCleanupService> logger)
    {
        _scopeFactory = scopeFactory;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromHours(_configuration.GetValue<int>("TokenCleanup:IntervalHours"));
        using var timer = new PeriodicTimer(interval);

        do
        {
            try
            {
                await CleanupAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                // An unhandled exception here would stop the whole host.
                _logger.LogError(ex, "Expired token cleanup failed.");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task CleanupAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = DateTime.UtcNow;

        // Used but unexpired tokens stay: reuse detection depends on them.
        var tokens = await db.RefreshTokens.Where(t => t.Expires < now).ExecuteDeleteAsync(ct);
        var codes = await db.EmailVerificationCodes.Where(c => c.Expiration < now).ExecuteDeleteAsync(ct);

        // An email change whose code has expired can never be confirmed.
        var pendingEmails = await db.Users
            .Where(u => u.PendingEmail != null
                && !db.EmailVerificationCodes.Any(c => c.UserId == u.Id
                    && c.Purpose == EmailVerificationPurpose.ChangeEmail && c.Expiration >= now))
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.PendingEmail, (string?)null), ct);

        _logger.LogInformation("Removed {Tokens} expired refresh tokens, {Codes} expired codes and {PendingEmails} stale email changes.", tokens, codes, pendingEmails);
    }
}
