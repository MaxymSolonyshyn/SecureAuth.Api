using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class VerificationCodeService : IVerificationCodeService
{
    private readonly UserManager<User> _userManager;
    private readonly AppDbContext _context;
    private readonly ITokenService _tokenService;
    private readonly IConfiguration _configuration;
    private readonly ILogger<VerificationCodeService> _logger;

    public VerificationCodeService(
        UserManager<User> userManager,
        AppDbContext context,
        ITokenService tokenService,
        IConfiguration configuration,
        ILogger<VerificationCodeService> logger)
    {
        _userManager = userManager;
        _context = context;
        _tokenService = tokenService;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<IssuedCode?> IssueAsync(
        User user, EmailVerificationPurpose purpose, string? target = null, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        var cooldown = TimeSpan.FromSeconds(_configuration.GetValue<int>("EmailVerification:ResendCooldownSeconds"));

        // Each new code would bring a fresh set of attempts, so issuing must be throttled too.
        var lastIssued = await _context.EmailVerificationCodes
            .Where(c => c.UserId == user.Id && c.Purpose == purpose)
            .MaxAsync(c => (DateTime?)c.Created, ct);
        if (lastIssued > now - cooldown)
        {
            _logger.LogInformation("Verification code for user {UserId} not resent: cooldown active.", user.Id);
            return null;
        }

        // Only the newest code is valid, so attempts can't be spread across several codes.
        await DeleteAsync(user.Id, purpose, ct);

        var code = _tokenService.GenerateVerificationCode();
        var expirationHours = ExpirationHours(purpose);

        _context.EmailVerificationCodes.Add(new EmailVerificationCode
        {
            UserId = user.Id,
            CodeHash = _tokenService.HashVerificationCode(user.Id, purpose, code, target),
            Purpose = purpose,
            Expiration = now.AddHours(expirationHours),
            Created = now
        });
        await _context.SaveChangesAsync(ct);

        return new IssuedCode(code, expirationHours);
    }

    public async Task<bool> VerifyAsync(
        User user, EmailVerificationPurpose purpose, string code, string? target = null, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        var maxAttempts = _configuration.GetValue<int>("EmailVerification:MaxAttempts");

        // Reserve the attempt before comparing: parallel guesses can't overshoot the limit.
        var reserved = await _context.EmailVerificationCodes
            .Where(c => c.UserId == user.Id && c.Purpose == purpose && c.Expiration >= now && c.Attempts < maxAttempts)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.Attempts, c => c.Attempts + 1), ct);
        if (reserved == 0)
            return false;

        var codeHash = _tokenService.HashVerificationCode(user.Id, purpose, code, target);
        var matches = await _context.EmailVerificationCodes
            .AnyAsync(c => c.UserId == user.Id && c.Purpose == purpose && c.CodeHash == codeHash
                && c.Expiration >= now && c.Attempts <= maxAttempts, ct);

        if (!matches)
            _logger.LogWarning("Wrong {Purpose} code for user {UserId}.", purpose, user.Id);

        return matches;
    }

    public Task<bool> HasActiveAsync(Guid userId, EmailVerificationPurpose purpose, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        return _context.EmailVerificationCodes
            .AnyAsync(c => c.UserId == userId && c.Purpose == purpose && c.Expiration >= now, ct);
    }

    public Task DeleteAsync(Guid userId, EmailVerificationPurpose? purpose = null, CancellationToken ct = default) =>
        _context.EmailVerificationCodes
            .Where(c => c.UserId == userId && (purpose == null || c.Purpose == purpose))
            .ExecuteDeleteAsync(ct);

    public async Task CancelEmailChangeAsync(User user, CancellationToken ct = default)
    {
        await DeleteAsync(user.Id, EmailVerificationPurpose.ChangeEmail, ct);

        if (user.PendingEmail == null)
            return;

        user.PendingEmail = null;
        var result = await _userManager.UpdateAsync(user);
        if (!result.Succeeded)
            throw result.ToException();
    }

    private int ExpirationHours(EmailVerificationPurpose purpose) => _configuration.GetValue<int>(purpose switch
    {
        EmailVerificationPurpose.ConfirmEmail => "EmailVerification:ConfirmEmailExpirationHours",
        EmailVerificationPurpose.ResetPassword => "EmailVerification:ResetPasswordExpirationHours",
        EmailVerificationPurpose.ChangeEmail => "EmailVerification:ChangeEmailExpirationHours",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose), purpose, null)
    });
}
