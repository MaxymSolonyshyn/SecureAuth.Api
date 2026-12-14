using FluentValidation;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class ConfirmEmailValidator : AbstractValidator<ConfirmEmailDto>
{
    public ConfirmEmailValidator()
    {
        RuleFor(x => x.Email)
            .ValidEmail();

        RuleFor(x => x.Code)
            .NotEmpty().WithMessage("Confirmation code is required.")
            .Matches(@"^\d{6}$").WithMessage("Code must be 6 digits.");
    }
}
