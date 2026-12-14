using FluentValidation;
using SecureAuth.Api.DTOs.Admin;

namespace SecureAuth.Api.Validators.Admin;

public class BanUserValidator : AbstractValidator<BanUserDto>
{
    public BanUserValidator()
    {
        RuleFor(x => x.Reason)
            .MaximumLength(500).WithMessage("Reason too long.");
    }
}
