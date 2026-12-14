using FluentValidation;
using Microsoft.AspNetCore.Identity;

namespace SecureAuth.Api.Validators;

public static class PasswordRuleExtensions
{
    // Mirrors IdentityOptions.Password, so a password that passes here is never rejected
    // later by UserManager, and there is one source of truth for the policy.
    public static IRuleBuilderOptions<T, string> StrongPassword<T>(this IRuleBuilder<T, string> rule, PasswordOptions policy) =>
        rule
            .NotEmpty().WithMessage("Password is required.")
            .MinimumLength(policy.RequiredLength).WithMessage($"Password must be at least {policy.RequiredLength} characters long.")
            // Hashing is deliberately slow; an unbounded input is a cheap way to burn CPU.
            .MaximumLength(128).WithMessage("Password must be at most 128 characters long.")
            .Must(p => !policy.RequireDigit || p.Any(char.IsDigit))
                .WithMessage("Password must contain at least one digit.")
            .Must(p => !policy.RequireLowercase || p.Any(char.IsLower))
                .WithMessage("Password must contain at least one lowercase letter.")
            .Must(p => !policy.RequireUppercase || p.Any(char.IsUpper))
                .WithMessage("Password must contain at least one uppercase letter.")
            .Must(p => !policy.RequireNonAlphanumeric || p.Any(c => !char.IsLetterOrDigit(c)))
                .WithMessage("Password must contain at least one non-alphanumeric character.")
            .Must(p => p.Distinct().Count() >= policy.RequiredUniqueChars)
                .WithMessage($"Password must contain at least {policy.RequiredUniqueChars} different characters.");
}
