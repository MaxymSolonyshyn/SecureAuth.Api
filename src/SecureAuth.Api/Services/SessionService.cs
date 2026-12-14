using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Data;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class SessionService : ISessionService
{
    private readonly UserManager<User> _userManager;
    private readonly AppDbContext _context;
    private readonly ITokenService _tokenService;
    private readonly IConfiguration _configuration;
    private readonly ILogger<SessionService> _logger;

    public SessionService(
        UserManager<User> userManager,
        AppDbContext context,
        ITokenService tokenService,
        IConfiguration configuration,
        ILogger<SessionService> logger)
    {
        _userManager = userManager;
        _context = context;
        _tokenService = tokenService;
        _configuration = configuration;
        _logger = logger;
    }

    // A fresh login starts a new token family (one per device/session).
    public Task<LoginResult> StartSessionAsync(User user, CancellationToken ct = default) =>
        IssueAsync(user, Guid.NewGuid(), DateTime.UtcNow, ct);

    public async Task<LoginResult> RefreshAsync(string refreshToken, CancellationToken ct = default)
    {
        var hashedToken = _tokenService.HashToken(refreshToken);
        var now = DateTime.UtcNow;

        // Read up front: a concurrent reuse detection may delete this row at any point below.
        var entry = await _context.RefreshTokens
            .Where(t => t.TokenHash == hashedToken)
            .Select(t => new { t.UserId, t.FamilyId, t.Expires, t.SessionStarted })
            .FirstOrDefaultAsync(ct);

        if (entry == null || entry.Expires < now)
            throw new UnauthorizedAccessException("Invalid refresh token.");

        // Atomic claim: only one request can flip IsUsed, so two requests with the same
        // token can never both pass as a normal rotation.
        var claimed = await _context.RefreshTokens
            .Where(t => t.TokenHash == hashedToken && !t.IsUsed)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(t => t.IsUsed, true)
                .SetProperty(t => t.UsedAt, now), ct);

        if (claimed == 0)
        {
            var used = await _context.RefreshTokens
                .Where(t => t.TokenHash == hashedToken)
                .Select(t => new { t.UsedAt })
                .FirstOrDefaultAsync(ct);

            // Row gone: the family has already been revoked.
            if (used == null)
                throw new UnauthorizedAccessException("Invalid refresh token.");

            // Several tabs refreshing with the same cookie at once is normal, not theft.
            var leeway = TimeSpan.FromSeconds(_configuration.GetValue<int>("Jwt:RefreshTokenReuseLeewaySeconds"));
            var withinLeeway = leeway > TimeSpan.Zero && used.UsedAt >= now - leeway;

            if (!withinLeeway)
            {
                // A rotated-out token came back: it leaked. Kill the whole session chain.
                await RevokeFamilyAsync(entry.UserId, entry.FamilyId, ct);
                _logger.LogWarning("Refresh token reuse detected for user {UserId}, token family revoked.", entry.UserId);
                throw new UnauthorizedAccessException("Invalid refresh token.");
            }
        }

        var user = await _userManager.FindByIdAsync(entry.UserId.ToString())
            ?? throw new UnauthorizedAccessException("Invalid refresh token.");

        // A ban revokes every session, but a refresh racing with it must not mint a new pair.
        if (user.BannedAt != null)
        {
            await RevokeFamilyAsync(entry.UserId, entry.FamilyId, ct);
            throw new UnauthorizedAccessException("Invalid refresh token.");
        }

        var result = await IssueAsync(user, entry.FamilyId, entry.SessionStarted, ct);

        // The family may have been revoked between our claim and saving the new token;
        // if so, the new token must not outlive it.
        if (!await _context.RefreshTokens.AnyAsync(t => t.TokenHash == hashedToken, ct))
        {
            await RevokeFamilyAsync(entry.UserId, entry.FamilyId, ct);
            throw new UnauthorizedAccessException("Invalid refresh token.");
        }

        _logger.LogInformation("Token refreshed for user {UserId}", entry.UserId);

        return result;
    }

    public async Task<MessageResponseDto> LogoutAsync(string refreshToken, CancellationToken ct = default)
    {
        var hashedToken = _tokenService.HashToken(refreshToken);

        var entry = await _context.RefreshTokens
            .Where(t => t.TokenHash == hashedToken)
            .Select(t => new { t.UserId, t.FamilyId })
            .FirstOrDefaultAsync(ct);

        // The whole family: sibling tokens issued within the reuse leeway belong to this session too.
        if (entry != null)
            await RevokeFamilyAsync(entry.UserId, entry.FamilyId, ct);

        return new MessageResponseDto { Message = "Logged out successfully." };
    }

    public Task RevokeAllAsync(Guid userId, CancellationToken ct = default) =>
        _context.RefreshTokens.Where(t => t.UserId == userId).ExecuteDeleteAsync(ct);

    private Task<int> RevokeFamilyAsync(Guid userId, Guid familyId, CancellationToken ct) =>
        _context.RefreshTokens
            .Where(t => t.UserId == userId && t.FamilyId == familyId)
            .ExecuteDeleteAsync(ct);

    private async Task<LoginResult> IssueAsync(User user, Guid familyId, DateTime sessionStarted, CancellationToken ct)
    {
        var roles = await _userManager.GetRolesAsync(user);
        var (jwtString, tokenExpiration) = _tokenService.TokenGeneration(user, roles);

        var refreshToken = _tokenService.GenerateRefreshToken();
        var refreshTokenDays = _configuration.GetValue<int>("Jwt:RefreshTokenDays");
        var maxSessionDays = _configuration.GetValue<int>("Jwt:MaxSessionDays");
        var now = DateTime.UtcNow;

        // Sliding expiry, but never past the session's hard limit. Once that is reached the
        // last token simply expires and the user has to sign in again.
        var expires = now.AddDays(refreshTokenDays);
        var sessionEnd = sessionStarted.AddDays(maxSessionDays);
        if (expires > sessionEnd)
            expires = sessionEnd;

        _context.RefreshTokens.Add(new RefreshToken
        {
            UserId = user.Id,
            FamilyId = familyId,
            SessionStarted = sessionStarted,
            TokenHash = _tokenService.HashToken(refreshToken),
            Expires = expires,
            Created = now
        });

        await _context.SaveChangesAsync(ct);

        return new LoginResult
        {
            AccessToken = jwtString,
            Expiration = tokenExpiration,
            RefreshToken = refreshToken,
            RefreshTokenExpiration = expires
        };
    }
}
