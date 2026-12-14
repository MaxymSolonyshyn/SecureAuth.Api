using FluentValidation;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SecureAuth.Api.DTOs.Account;

namespace SecureAuth.Api.Validators.Account;

public class RegisterValidator : AbstractValidator<RegisterDto>
{
    public RegisterValidator(IOptions<IdentityOptions> identityOptions)
    {
        var policy = identityOptions.Value.Password;

        RuleFor(x => x.Email)
            .ValidEmail();

        RuleFor(x => x.Password)
            .StrongPassword(policy);

        RuleFor(x => x.ConfirmPassword)
            .Equal(x => x.Password).WithMessage("Passwords do not match.");
    }
}
