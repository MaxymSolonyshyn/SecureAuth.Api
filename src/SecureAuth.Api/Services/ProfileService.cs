using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Exceptions;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class ProfileService : IProfileService
{
    private const string LockedOutMessage = "Account is temporarily locked due to multiple failed attempts. Try again later.";

    private readonly UserManager<User> _userManager;
    private readonly AppDbContext _context;
    private readonly ISessionService _sessions;
    private readonly IVerificationCodeService _codes;
    private readonly IAccountEmails _emails;
    private readonly IGoogleTokenValidator _googleTokenValidator;
    private readonly ILogger<ProfileService> _logger;

    public ProfileService(
        UserManager<User> userManager,
        AppDbContext context,
        ISessionService sessions,
        IVerificationCodeService codes,
        IAccountEmails emails,
        IGoogleTokenValidator googleTokenValidator,
        ILogger<ProfileService> logger)
    {
        _userManager = userManager;
        _context = context;
        _sessions = sessions;
        _codes = codes;
        _emails = emails;
        _googleTokenValidator = googleTokenValidator;
        _logger = logger;
    }

    public async Task<MyInfoResponseDto> GetMyInfo(Guid userId, CancellationToken ct = default) =>
        await MapToMyInfoAsync(await FindUserAsync(userId), ct);

    public async Task<MyInfoResponseDto> UpdateProfile(Guid userId, UpdateProfileDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        user.FirstName = dto.FirstName;
        user.LastName = dto.LastName;
        user.PhoneNumber = string.IsNullOrWhiteSpace(dto.PhoneNumber) ? null : dto.PhoneNumber;

        var result = await _userManager.UpdateAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        return await MapToMyInfoAsync(user, ct);
    }

    public async Task<MyInfoResponseDto> UpdateAddress(Guid userId, UpdateAddressDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        user.DefaultAddress = new Address
        {
            Street = dto.Street,
            City = dto.City,
            PostalCode = dto.PostalCode,
            Country = dto.Country
        };

        var result = await _userManager.UpdateAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        return await MapToMyInfoAsync(user, ct);
    }

    public async Task<LoginResult> ChangePassword(Guid userId, ChangePasswordDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        await EnsureHasPasswordAsync(user);

        if (await _userManager.IsLockedOutAsync(user))
            throw new AccountLockedException(LockedOutMessage);

        var result = await _userManager.ChangePasswordAsync(user, dto.CurrentPassword, dto.NewPassword);
        if (!result.Succeeded)
        {
            // A wrong current password is a 401 and counts toward lockout, like Login: otherwise
            // a stolen access token could brute-force the real password here unthrottled.
            if (result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.PasswordMismatch)))
            {
                await _userManager.AccessFailedAsync(user);
                throw new UnauthorizedAccessException("Current password is incorrect.");
            }

            throw result.ToException();
        }

        await _userManager.ResetAccessFailedCountAsync(user);

        // Sessions and email changes started with the old password must not survive it (the new
        // security stamp already kills access tokens); this device gets a fresh pair.
        await _sessions.RevokeAllAsync(userId, ct);
        await _codes.CancelEmailChangeAsync(user, ct);
        var loginResult = await _sessions.StartSessionAsync(user, ct);

        _logger.LogInformation("Password changed for user {UserId}", userId);

        return loginResult;
    }

    public async Task<LoginResult> SetPassword(Guid userId, SetPasswordDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        if (await _userManager.HasPasswordAsync(user))
            throw new ApplicationException("Password is already set. Use change password instead.");

        // An access token alone isn't enough: a stolen one would let an attacker plant a
        // password and keep access for good.
        await EnsureFreshGoogleSignInAsync(user, dto.GoogleIdToken);

        var result = await _userManager.AddPasswordAsync(user, dto.NewPassword);
        if (!result.Succeeded)
            throw result.ToException();

        // Same as ChangePassword: the new security stamp already kills access tokens, so the
        // refresh tokens of other devices must go too; this device gets a fresh pair.
        await _sessions.RevokeAllAsync(userId, ct);
        await _codes.CancelEmailChangeAsync(user, ct);
        var loginResult = await _sessions.StartSessionAsync(user, ct);

        _logger.LogInformation("Password set for user {UserId}", user.Id);

        return loginResult;
    }

    // Step 1: the address changes only after a code sent to it is confirmed, so a stolen session
    // can't move the account to an unseen address and a typo can't lock the owner out.
    public async Task<MessageResponseDto> RequestEmailChange(Guid userId, ChangeEmailDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        await EnsureHasPasswordAsync(user);
        await VerifyCurrentPasswordAsync(user, dto.CurrentPassword);

        var normalizedNewEmail = _userManager.NormalizeEmail(dto.NewEmail);
        if (normalizedNewEmail == user.NormalizedEmail)
            throw new ApplicationException("New email must be different from the current one.");

        if (await _userManager.FindByEmailAsync(dto.NewEmail) != null)
            throw new ApplicationException("Email already exists.");

        // Bound to the requested address: a code sent to one address can't confirm another.
        var code = await _codes.IssueAsync(user, EmailVerificationPurpose.ChangeEmail, normalizedNewEmail, ct)
            ?? throw new ApplicationException("A code was sent recently. Please wait before requesting another one.");

        user.PendingEmail = dto.NewEmail;
        var updateResult = await _userManager.UpdateAsync(user);
        if (!updateResult.Succeeded)
            throw updateResult.ToException();

        _emails.QueueEmailChangeCode(dto.NewEmail, code);
        _emails.QueueEmailChangeRequestedNotice(user.Email!, dto.NewEmail);

        _logger.LogInformation("Email change requested for user {UserId}", user.Id);

        return new MessageResponseDto { Message = "A confirmation code was sent to the new email address." };
    }

    // Step 2: the code proves the new address is reachable, so it is confirmed straight away.
    public async Task<LoginResult> ConfirmEmailChange(Guid userId, ConfirmEmailChangeDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        if (user.PendingEmail == null)
            throw new ApplicationException("There is no pending email change.");

        var newEmail = user.PendingEmail;
        var normalizedNewEmail = _userManager.NormalizeEmail(newEmail);

        if (!await _codes.VerifyAsync(user, EmailVerificationPurpose.ChangeEmail, dto.Code, normalizedNewEmail, ct))
            throw new ApplicationException("Invalid or expired code.");

        var oldEmail = user.Email!;

        await using var transaction = await _context.Database.BeginTransactionAsync(ct);
        try
        {
            // Set directly and saved once: SetEmailAsync + SetUserNameAsync would persist separately
            // and reset EmailConfirmed. UserName is kept equal to Email.
            user.Email = newEmail;
            user.NormalizedEmail = normalizedNewEmail;
            user.UserName = newEmail;
            user.NormalizedUserName = _userManager.NormalizeName(newEmail);
            user.EmailConfirmed = true;
            user.PendingEmail = null;

            var updateResult = await _userManager.UpdateAsync(user);
            if (!updateResult.Succeeded)
                throw updateResult.ToException();

            await transaction.CommitAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // Derives from DbUpdateException: must be caught first, or a genuine conflict
            // would be mislabeled as a duplicate email.
            await transaction.RollbackAsync(ct);
            throw;
        }
        catch (DbUpdateException)
        {
            // Someone registered the address between the request and this confirmation.
            await transaction.RollbackAsync(ct);
            throw new ApplicationException("Email already exists.");
        }
        catch
        {
            await transaction.RollbackAsync(ct);
            throw;
        }

        await _codes.DeleteAsync(user.Id, EmailVerificationPurpose.ChangeEmail, ct);

        // Every other session is signed out, as after a password change, and the new stamp
        // kills their access tokens. This one gets a fresh pair that carries the new email.
        var stampResult = await _userManager.UpdateSecurityStampAsync(user);
        if (!stampResult.Succeeded)
            throw stampResult.ToException();

        await _sessions.RevokeAllAsync(user.Id, ct);
        var loginResult = await _sessions.StartSessionAsync(user, ct);

        _logger.LogInformation("Email changed for user {UserId}", user.Id);

        _emails.QueueEmailChangedNotice(oldEmail, newEmail);

        return loginResult;
    }

    public async Task<MessageResponseDto> DeleteAccount(Guid userId, DeleteAccountDto dto, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        if (user.IsProtected)
            throw new ApplicationException("The root administrator account cannot be deleted.");

        // A stolen access token alone must never be enough to delete an account:
        // password accounts re-enter the password, Google-only ones sign in with Google again.
        if (await _userManager.HasPasswordAsync(user))
        {
            await VerifyCurrentPasswordAsync(user, dto.Password);
        }
        else
        {
            if (string.IsNullOrEmpty(dto.GoogleIdToken))
                throw new ApplicationException("Google ID token is required to delete this account.");

            await EnsureFreshGoogleSignInAsync(user, dto.GoogleIdToken);
        }

        var result = await _userManager.DeleteAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        _logger.LogInformation("User deleted: {UserEmail}", user.Email.MaskEmail());

        return new MessageResponseDto { Message = "Account deleted successfully." };
    }

    private async Task<User> FindUserAsync(Guid userId) =>
        await _userManager.FindByIdAsync(userId.ToString())
            ?? throw new KeyNotFoundException("User not found.");

    // Checked before any password comparison, so it never counts as a failed attempt.
    private async Task EnsureHasPasswordAsync(User user)
    {
        if (!await _userManager.HasPasswordAsync(user))
            throw new ApplicationException("This account has no password yet. Set one first.");
    }

    // Re-entering the password: a wrong one counts toward lockout, the same as on Login.
    private async Task VerifyCurrentPasswordAsync(User user, string? password)
    {
        if (await _userManager.IsLockedOutAsync(user))
            throw new AccountLockedException(LockedOutMessage);

        if (string.IsNullOrEmpty(password) || !await _userManager.CheckPasswordAsync(user, password))
        {
            await _userManager.AccessFailedAsync(user);
            throw new UnauthorizedAccessException("Current password is incorrect.");
        }

        await _userManager.ResetAccessFailedCountAsync(user);
    }

    // Re-authentication for accounts without a password: the caller must hold a fresh
    // Google ID token for the very Google account linked to this user.
    private async Task EnsureFreshGoogleSignInAsync(User user, string idToken)
    {
        var payload = await _googleTokenValidator.ValidateAsync(idToken);
        var linkedUser = await _userManager.FindByLoginAsync(ExternalLoginProvider.Google, payload.Subject);
        if (linkedUser?.Id != user.Id)
            throw new UnauthorizedAccessException("Google account does not match this user.");
    }

    private async Task<MyInfoResponseDto> MapToMyInfoAsync(User user, CancellationToken ct) => new()
    {
        Email = user.Email!,
        EmailConfirmed = user.EmailConfirmed,
        HasPassword = await _userManager.HasPasswordAsync(user),
        // The background cleanup clears expired requests only periodically; never show one meanwhile.
        PendingEmail = user.PendingEmail != null
            && await _codes.HasActiveAsync(user.Id, EmailVerificationPurpose.ChangeEmail, ct)
                ? user.PendingEmail
                : null,
        Roles = [.. await _userManager.GetRolesAsync(user)],
        FirstName = user.FirstName,
        LastName = user.LastName,
        PhoneNumber = user.PhoneNumber,
        Address = user.DefaultAddress == null
            ? null
            : new AddressResponseDto
            {
                Street = user.DefaultAddress.Street,
                City = user.DefaultAddress.City,
                PostalCode = user.DefaultAddress.PostalCode,
                Country = user.DefaultAddress.Country
            }
    };
}
