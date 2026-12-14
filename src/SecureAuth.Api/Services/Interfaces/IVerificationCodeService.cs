using SecureAuth.Api.Constants;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

// Emailed 6-digit codes: one live code per user and purpose, limited attempts, resend cooldown.
public interface IVerificationCodeService
{
    // Null while the resend cooldown is running. The optional target binds the code to a value,
    // e.g. the new email address it was sent to.
    Task<IssuedCode?> IssueAsync(User user, EmailVerificationPurpose purpose, string? target = null, CancellationToken ct = default);
    Task<bool> VerifyAsync(User user, EmailVerificationPurpose purpose, string code, string? target = null, CancellationToken ct = default);
    Task<bool> HasActiveAsync(Guid userId, EmailVerificationPurpose purpose, CancellationToken ct = default);

    // Every purpose when purpose is null.
    Task DeleteAsync(Guid userId, EmailVerificationPurpose? purpose = null, CancellationToken ct = default);

    // Drops a pending email change: its code and User.PendingEmail.
    Task CancelEmailChangeAsync(User user, CancellationToken ct = default);
}
