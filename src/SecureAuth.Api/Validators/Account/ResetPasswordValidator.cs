using FluentValidation;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class ResetPasswordValidator : AbstractValidator<ResetPasswordDto>
{
    public ResetPasswordValidator(IOptions<IdentityOptions> identityOptions)
    {
        var policy = identityOptions.Value.Password;

        RuleFor(x => x.Email)
            .ValidEmail();

        RuleFor(x => x.Code)
            .NotEmpty().WithMessage("Reset code is required.")
            .Matches(@"^\d{6}$").WithMessage("Code must be 6 digits.");

        RuleFor(x => x.NewPassword)
            .StrongPassword(policy);

        RuleFor(x => x.ConfirmNewPassword)
            .Equal(x => x.NewPassword).WithMessage("Passwords do not match.");
    }
}
