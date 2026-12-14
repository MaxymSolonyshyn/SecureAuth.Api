using FluentValidation;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class DeleteAccountValidator : AbstractValidator<DeleteAccountDto>
{
    public DeleteAccountValidator()
    {
        // Which credential is required depends on the account, so ProfileService decides.
        RuleFor(x => x.Password)
            .MaximumLength(200).WithMessage("Password too long.");

        RuleFor(x => x.GoogleIdToken)
            .MaximumLength(4096).WithMessage("Google ID token too long.");
    }
}
