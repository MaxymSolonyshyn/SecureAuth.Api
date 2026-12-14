using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace SecureAuth.Api.Extensions;

public static class IdentityResultExtensions
{
    // A concurrency failure becomes a 409 like EF's own; anything else is a 400 with Identity's message.
    public static Exception ToException(this IdentityResult result) =>
        result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure))
            ? new DbUpdateConcurrencyException("Identity concurrency failure.")
            : new ApplicationException(result.Errors.First().Description);
}
