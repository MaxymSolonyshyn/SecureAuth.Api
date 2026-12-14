using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace SecureAuth.Api.Extensions;

public static class ClaimsPrincipalExtensions
{
    public static Guid GetUserId(this ClaimsPrincipal user) =>
        Guid.TryParse(user.FindFirstValue(JwtRegisteredClaimNames.Sub), out var userId)
            ? userId
            : throw new UnauthorizedAccessException("Invalid user identifier.");
}
