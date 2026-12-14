using FluentValidation;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class LoginValidator : AbstractValidator<LoginDto>
{
    public LoginValidator()
    {
        RuleFor(x => x.Email).ValidEmail();
        RuleFor(x => x.Password).NotEmpty().WithMessage("Password is required.")
            .MaximumLength(200).WithMessage("Password too long.");
    }
}
