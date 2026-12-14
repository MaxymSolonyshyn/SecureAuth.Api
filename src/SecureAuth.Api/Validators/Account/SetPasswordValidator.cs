using FluentValidation;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class SetPasswordValidator : AbstractValidator<SetPasswordDto>
{
    public SetPasswordValidator(IOptions<IdentityOptions> identityOptions)
    {
        RuleFor(x => x.GoogleIdToken)
            .NotEmpty().WithMessage("Google ID token is required.")
            .MaximumLength(4096).WithMessage("Google ID token too long.");

        RuleFor(x => x.NewPassword)
            .StrongPassword(identityOptions.Value.Password);

        RuleFor(x => x.ConfirmNewPassword)
            .Equal(x => x.NewPassword).WithMessage("Passwords do not match.");
    }
}
