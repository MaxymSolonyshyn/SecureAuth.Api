using FluentValidation;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class ChangePasswordValidator : AbstractValidator<ChangePasswordDto>
{
    public ChangePasswordValidator(IOptions<IdentityOptions> identityOptions)
    {
        var policy = identityOptions.Value.Password;

        RuleFor(x => x.CurrentPassword)
            .NotEmpty().WithMessage("Current password is required.")
            .MaximumLength(200).WithMessage("Password too long.");

        RuleFor(x => x.NewPassword)
            .StrongPassword(policy)
            .NotEqual(x => x.CurrentPassword).WithMessage("New password must be different from the current one.");

        RuleFor(x => x.ConfirmNewPassword)
            .Equal(x => x.NewPassword).WithMessage("Passwords do not match.");
    }
}
