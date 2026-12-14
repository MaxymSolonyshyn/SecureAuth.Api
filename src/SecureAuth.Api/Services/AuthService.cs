using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Exceptions;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class AuthService : IAuthService
{
    // Lets the "user not found" branch of Login spend the same CPU time as a wrong password,
    // so response timing doesn't allow enumerating registered emails.
    private static readonly string DummyPasswordHash =
        new PasswordHasher<User>().HashPassword(new User(), Guid.NewGuid().ToString());

    private readonly UserManager<User> _userManager;
    private readonly AppDbContext _context;
    private readonly ISessionService _sessions;
    private readonly IVerificationCodeService _codes;
    private readonly IAccountEmails _emails;
    private readonly IGoogleTokenValidator _googleTokenValidator;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        UserManager<User> userManager,
        AppDbContext context,
        ISessionService sessions,
        IVerificationCodeService codes,
        IAccountEmails emails,
        IGoogleTokenValidator googleTokenValidator,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _context = context;
        _sessions = sessions;
        _codes = codes;
        _emails = emails;
        _googleTokenValidator = googleTokenValidator;
        _logger = logger;
    }

    public async Task<MessageResponseDto> Register(RegisterDto dto, CancellationToken ct = default)
    {
        if (await _userManager.FindByEmailAsync(dto.Email) != null)
            throw new ApplicationException("Email already exists.");

        await using var transaction = await _context.Database.BeginTransactionAsync(ct);
        try
        {
            var newUser = new User
            {
                Email = dto.Email,
                UserName = dto.Email,
                EmailConfirmed = false
            };

            var result = await _userManager.CreateAsync(newUser, dto.Password);
            if (!result.Succeeded)
                throw result.ToException();

            await AddDefaultRoleAsync(newUser);

            await transaction.CommitAsync(ct);

            _logger.LogInformation("User created successfully: {UserEmail}", newUser.Email.MaskEmail());

            try
            {
                // The account already exists (transaction committed above): failing to issue the code
                // must not fail the request, and must never reach the rollback handlers below.
                await SendConfirmationCodeAsync(newUser, ct);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to issue confirmation code for {UserEmail}", newUser.Email.MaskEmail());
            }

            return new MessageResponseDto { Message = $"User with email '{newUser.Email}' created successfully." };
        }
        catch (DbUpdateException)
        {
            // Two registrations for the same email raced past the FindByEmailAsync check above;
            // the unique index on NormalizedEmail is the only constraint that can fail here.
            await transaction.RollbackAsync(ct);
            throw new ApplicationException("Email already exists.");
        }
        catch
        {
            await transaction.RollbackAsync(ct);
            throw;
        }
    }

    public async Task<MessageResponseDto> ConfirmEmail(ConfirmEmailDto dto, CancellationToken ct = default)
    {
        var user = await _userManager.FindByEmailAsync(dto.Email);

        // One answer for an unknown address, a confirmed account (its codes are gone) and a wrong
        // code, so this endpoint can't be used to find out which addresses have accounts.
        if (user == null || user.EmailConfirmed)
            throw new ApplicationException("Invalid or expired confirmation code.");

        if (!await _codes.VerifyAsync(user, EmailVerificationPurpose.ConfirmEmail, dto.Code, ct: ct))
            throw new ApplicationException("Invalid or expired confirmation code.");

        user.EmailConfirmed = true;
        var updateResult = await _userManager.UpdateAsync(user);
        if (!updateResult.Succeeded)
            throw updateResult.ToException();

        await _codes.DeleteAsync(user.Id, EmailVerificationPurpose.ConfirmEmail, ct);

        _logger.LogInformation("Email confirmed for user {UserId}", user.Id);

        return new MessageResponseDto { Message = "Email confirmed successfully." };
    }

    public async Task<MessageResponseDto> ResendConfirmation(ResendConfirmationDto dto, CancellationToken ct = default)
    {
        // The same answer whether the address is unknown, already confirmed or really gets a code.
        // This is the only way back for a user whose first code expired: Register refuses the address.
        var genericResponse = new MessageResponseDto
        {
            Message = "If that email is registered and not yet confirmed, a new confirmation code has been sent."
        };

        var user = await _userManager.FindByEmailAsync(dto.Email);
        if (user == null || user.EmailConfirmed)
            return genericResponse;

        try
        {
            await SendConfirmationCodeAsync(user, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to issue confirmation code for {UserEmail}", user.Email.MaskEmail());
        }

        return genericResponse;
    }

    public async Task<MessageResponseDto> ForgotPassword(ForgotPasswordDto dto, CancellationToken ct = default)
    {
        // Always the same answer, so this endpoint doesn't reveal which addresses are registered.
        var genericResponse = new MessageResponseDto
        {
            Message = "If that email is registered, a password reset code has been sent."
        };

        var user = await _userManager.FindByEmailAsync(dto.Email);
        if (user == null)
            return genericResponse;

        try
        {
            var code = await _codes.IssueAsync(user, EmailVerificationPurpose.ResetPassword, ct: ct);
            if (code != null)
                _emails.QueuePasswordResetCode(user.Email!, code);
        }
        catch (Exception ex)
        {
            // A failure must not change the answer, or it would reveal that the address exists.
            _logger.LogWarning(ex, "Failed to issue password reset code for {UserEmail}", user.Email.MaskEmail());
        }

        return genericResponse;
    }

    public async Task<MessageResponseDto> ResetPassword(ResetPasswordDto dto, CancellationToken ct = default)
    {
        var user = await _userManager.FindByEmailAsync(dto.Email);

        // Same message whether the account doesn't exist or the code is wrong or expired.
        if (user == null)
            throw new ApplicationException("Invalid or expired reset code.");

        if (!await _codes.VerifyAsync(user, EmailVerificationPurpose.ResetPassword, dto.Code, ct: ct))
            throw new ApplicationException("Invalid or expired reset code.");

        // Our code already proved ownership. ResetPasswordAsync with Identity's token validates
        // the new password first, so a rejected one leaves the old hash intact.
        var identityResetToken = await _userManager.GeneratePasswordResetTokenAsync(user);
        var resetResult = await _userManager.ResetPasswordAsync(user, identityResetToken, dto.NewPassword);
        if (!resetResult.Succeeded)
            throw resetResult.ToException();

        // Whoever locked the account by guessing can no longer use the old password anyway.
        await _userManager.ResetAccessFailedCountAsync(user);
        await _userManager.SetLockoutEndDateAsync(user, null);

        // The code reached this address, which proves ownership just like a confirmation code.
        if (!user.EmailConfirmed)
        {
            user.EmailConfirmed = true;
            var confirmResult = await _userManager.UpdateAsync(user);
            if (!confirmResult.Succeeded)
                throw confirmResult.ToException();

            await _codes.DeleteAsync(user.Id, EmailVerificationPurpose.ConfirmEmail, ct);
        }

        await _codes.DeleteAsync(user.Id, EmailVerificationPurpose.ResetPassword, ct);

        // The owner may be taking the account back: end every session and any email change
        // that was started with the old password.
        await _sessions.RevokeAllAsync(user.Id, ct);
        await _codes.CancelEmailChangeAsync(user, ct);

        _logger.LogInformation("Password reset for user {UserId}", user.Id);

        return new MessageResponseDto { Message = "Password reset successfully." };
    }

    public async Task<LoginResult> Login(LoginDto dto, CancellationToken ct = default)
    {
        var user = await _userManager.FindByEmailAsync(dto.Email);

        if (user == null)
        {
            // Burn the same CPU time a real password check would take, so response
            // time doesn't reveal whether this email is registered.
            _userManager.PasswordHasher.VerifyHashedPassword(new User(), DummyPasswordHash, dto.Password);
            throw new UnauthorizedAccessException("Invalid login attempt.");
        }

        // Google-only account: no guess can ever be right, so don't feed the lockout counter —
        // otherwise anyone could lock such a user out of Google sign-in with wrong passwords.
        if (!await _userManager.HasPasswordAsync(user))
        {
            _userManager.PasswordHasher.VerifyHashedPassword(new User(), DummyPasswordHash, dto.Password);
            throw new UnauthorizedAccessException("Invalid login attempt.");
        }

        // A locked account answers exactly like an unknown email or a wrong password: a distinct
        // status (423) would tell anyone who fails 5 times that the address is registered.
        // The password is not checked either, or a "correct" answer would leak during lockout.
        if (await _userManager.IsLockedOutAsync(user))
        {
            _userManager.PasswordHasher.VerifyHashedPassword(new User(), DummyPasswordHash, dto.Password);
            throw new UnauthorizedAccessException("Invalid login attempt.");
        }

        if (!await _userManager.CheckPasswordAsync(user, dto.Password))
        {
            await _userManager.AccessFailedAsync(user);
            throw new UnauthorizedAccessException("Invalid login attempt.");
        }

        await _userManager.ResetAccessFailedCountAsync(user);

        // Also only after a correct password, so the ban itself is not an enumeration oracle.
        EnsureNotBanned(user);

        // Only after a correct password, so "unconfirmed" is revealed only to someone who knows it.
        if (!user.EmailConfirmed)
            throw new EmailNotConfirmedException("Please confirm your email before logging in.");

        var loginResult = await _sessions.StartSessionAsync(user, ct);

        _logger.LogInformation("User logged in: {UserEmail}", user.Email.MaskEmail());

        return loginResult;
    }

    public async Task<LoginResult> GoogleLogin(GoogleLoginDto dto, CancellationToken ct = default)
    {
        var payload = await _googleTokenValidator.ValidateAsync(dto.IdToken);

        if (!payload.EmailVerified)
            throw new UnauthorizedAccessException("Google account email is not verified.");

        var user = await _userManager.FindByLoginAsync(ExternalLoginProvider.Google, payload.Subject);

        if (user == null)
        {
            await using var transaction = await _context.Database.BeginTransactionAsync(ct);
            try
            {
                // A user who registered with email/password and later signs in with Google
                // using the same address lands on the same account, not a duplicate.
                user = await _userManager.FindByEmailAsync(payload.Email);

                if (user == null)
                {
                    user = new User
                    {
                        Email = payload.Email,
                        UserName = payload.Email,
                        // Google already verified this address.
                        EmailConfirmed = true,
                        // Google names aren't bounded to the 50-char columns; an oversized one
                        // would surface as a DbUpdateException misreported below.
                        FirstName = Truncate(payload.GivenName, 50),
                        LastName = Truncate(payload.FamilyName, 50)
                    };

                    var createResult = await _userManager.CreateAsync(user);
                    if (!createResult.Succeeded)
                        throw createResult.ToException();

                    await AddDefaultRoleAsync(user);
                }
                else if (!user.EmailConfirmed)
                {
                    await ClaimUnconfirmedAccountAsync(user, ct);
                }

                var addLoginResult = await _userManager.AddLoginAsync(
                    user, new UserLoginInfo(ExternalLoginProvider.Google, payload.Subject, ExternalLoginProvider.Google));
                if (!addLoginResult.Succeeded)
                    throw addLoginResult.ToException();

                await transaction.CommitAsync(ct);
            }
            catch (DbUpdateConcurrencyException)
            {
                await transaction.RollbackAsync(ct);
                throw;
            }
            catch (DbUpdateException)
            {
                // A concurrent request claimed the same new email or linked the same
                // Google account first.
                await transaction.RollbackAsync(ct);
                throw new ApplicationException("This Google account or email is already linked to another user.");
            }
            catch
            {
                await transaction.RollbackAsync(ct);
                throw;
            }
        }

        // Every other sign-in path refuses a locked account; Google must too, or a lockout
        // would be a no-op for accounts that also have Google linked.
        if (await _userManager.IsLockedOutAsync(user))
            throw new AccountLockedException("Account is temporarily locked due to multiple failed attempts. Try again later.");

        EnsureNotBanned(user);

        var loginResult = await _sessions.StartSessionAsync(user, ct);

        _logger.LogInformation("User logged in via Google: {UserEmail}", user.Email.MaskEmail());

        return loginResult;
    }

    private static void EnsureNotBanned(User user)
    {
        if (user.BannedAt != null)
            throw new AccountSuspendedException("This account has been suspended.");
    }

    // An unconfirmed address may have been pre-registered by an attacker. Google has just proven
    // ownership, so every credential of the previous holder (password, sessions, codes) is dropped.
    private async Task ClaimUnconfirmedAccountAsync(User user, CancellationToken ct)
    {
        user.EmailConfirmed = true;
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
        user.PendingEmail = null;

        // Both persist the changes above and rotate the security stamp.
        var result = await _userManager.HasPasswordAsync(user)
            ? await _userManager.RemovePasswordAsync(user)
            : await _userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        await _sessions.RevokeAllAsync(user.Id, ct);
        await _codes.DeleteAsync(user.Id, ct: ct);

        _logger.LogWarning("Unconfirmed account {UserId} claimed via Google sign-in; local password and sessions removed.", user.Id);
    }

    private async Task SendConfirmationCodeAsync(User user, CancellationToken ct)
    {
        var code = await _codes.IssueAsync(user, EmailVerificationPurpose.ConfirmEmail, ct: ct);
        if (code != null)
            _emails.QueueConfirmationCode(user.Email!, code);
    }

    private async Task AddDefaultRoleAsync(User user)
    {
        IdentityResult roleResult;
        try
        {
            roleResult = await _userManager.AddToRoleAsync(user, Role.User);
        }
        catch (InvalidOperationException)
        {
            // UserStore throws instead of returning a failed result when the role row itself is missing.
            throw new ApplicationException($"Role '{Role.User}' does not exist.");
        }

        if (!roleResult.Succeeded)
            throw roleResult.ToException();
    }

    private static string? Truncate(string? value, int maxLength) =>
        value == null || value.Length <= maxLength ? value : value[..maxLength];
}
