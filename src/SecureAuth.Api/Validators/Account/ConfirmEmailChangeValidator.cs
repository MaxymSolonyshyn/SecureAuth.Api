using FluentValidation;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class ConfirmEmailChangeValidator : AbstractValidator<ConfirmEmailChangeDto>
{
    public ConfirmEmailChangeValidator()
    {
        RuleFor(x => x.Code)
            .NotEmpty().WithMessage("Code is required.")
            .Matches(@"^\d{6}$").WithMessage("Code must be 6 digits.");
    }
}
