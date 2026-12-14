using FluentValidation;
using SecureAuth.Api.Constants;
using SecureAuth.Api.DTOs.Admin;

namespace SecureAuth.Api.Validators.Admin;

public class UpdateUserRolesValidator : AbstractValidator<UpdateUserRolesDto>
{
    public UpdateUserRolesValidator()
    {
        RuleFor(x => x.Roles)
            .NotNull().WithMessage("Roles are required.")
            .NotEmpty().WithMessage("A user needs at least one role.")
            .Must(roles => roles.Distinct(StringComparer.Ordinal).Count() == roles.Count)
                .WithMessage("Roles must not repeat.");

        RuleForEach(x => x.Roles)
            .Must(role => Role.All.Contains(role))
            .WithMessage(role => $"Unknown role. Allowed: {string.Join(", ", Role.All)}.");
    }
}
