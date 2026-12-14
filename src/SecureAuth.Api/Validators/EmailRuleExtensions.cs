using System.Text.RegularExpressions;
using FluentValidation;

namespace SecureAuth.Api.Validators;

public static class EmailRuleExtensions
{
    // The length of Identity's Email column.
    public const int MaxLength = 256;

    // EmailAddress() only checks that there is one '@' with text on both sides, so markup like
    // a@<a href='...'>x</a> passes it and then lands in the HTML of our emails. The local part takes
    // only what Identity allows in a user name (UserName is the email), the host must be dotted.
    private static readonly Regex Pattern = new(
        @"^[A-Za-z0-9._+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$",
        RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    public static IRuleBuilderOptions<T, string> ValidEmail<T>(this IRuleBuilder<T, string> rule) =>
        rule
            .NotEmpty().WithMessage("Email is required.")
            .MaximumLength(MaxLength).WithMessage("Email too long.")
            .Matches(Pattern).WithMessage("Incorrect email.");
}
