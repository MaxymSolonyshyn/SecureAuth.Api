using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Authorization;

public static class AccessTokenValidation
{
    // A valid JWT is not enough: the user must exist, not be banned and keep the same security stamp,
    // so password, email and role changes apply at once (costs one user lookup per request).
    public static async Task OnTokenValidated(TokenValidatedContext context)
    {
        var userId = context.Principal?.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
        var stampHash = context.Principal?.FindFirst(CustomClaims.SecurityStamp)?.Value;
        if (userId == null || stampHash == null)
        {
            context.Fail("Access token is missing required claims.");
            return;
        }

        var services = context.HttpContext.RequestServices;
        var user = await services.GetRequiredService<UserManager<User>>().FindByIdAsync(userId);
        var tokens = services.GetRequiredService<ITokenService>();

        if (user?.SecurityStamp == null || user.BannedAt != null
            || tokens.HashSecurityStamp(user.SecurityStamp) != stampHash)
            context.Fail("Access token is no longer valid.");
    }
}
