using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class ExpiredTokenCleanupTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public ExpiredTokenCleanupTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Cleanup_RemovesOnlyExpiredTokensAndCodes()
    {
        var past = DateTime.UtcNow.AddMinutes(-10);
        var future = DateTime.UtcNow.AddMinutes(10);
        var user = new User { Id = Guid.NewGuid(), Email = "cleanup@nope.com", UserName = "cleanup@nope.com" };

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        db.Users.Add(user);
        db.RefreshTokens.AddRange(
            new RefreshToken { UserId = user.Id, TokenHash = "expired", Expires = past },
            new RefreshToken { UserId = user.Id, TokenHash = "active", Expires = future },
            new RefreshToken { UserId = user.Id, TokenHash = "used", Expires = future, IsUsed = true });
        db.EmailVerificationCodes.AddRange(
            new EmailVerificationCode
            {
                UserId = user.Id, CodeHash = "expired", Purpose = EmailVerificationPurpose.ConfirmEmail, Expiration = past
            },
            new EmailVerificationCode
            {
                UserId = user.Id, CodeHash = "active", Purpose = EmailVerificationPurpose.ConfirmEmail, Expiration = future
            });
        await db.SaveChangesAsync();

        var cleanup = new ExpiredTokenCleanupService(
            _factory.Services.GetRequiredService<IServiceScopeFactory>(),
            _factory.Services.GetRequiredService<IConfiguration>(),
            NullLogger<ExpiredTokenCleanupService>.Instance);
        await cleanup.CleanupAsync();

        var tokens = await db.RefreshTokens.Where(t => t.UserId == user.Id)
            .Select(t => t.TokenHash).OrderBy(h => h).ToListAsync();
        var codes = await db.EmailVerificationCodes.Where(c => c.UserId == user.Id)
            .Select(c => c.CodeHash).ToListAsync();
        Assert.Equal(["active", "used"], tokens);
        Assert.Equal(["active"], codes);
    }
}
