using FluentValidation;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class ResendConfirmationValidator : AbstractValidator<ResendConfirmationDto>
{
    public ResendConfirmationValidator()
    {
        RuleFor(x => x.Email)
            .ValidEmail();
    }
}
