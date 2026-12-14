using Microsoft.AspNetCore.Authorization;
using SecureAuth.Api.Constants;

namespace SecureAuth.Api.Authorization;

public static class Policies
{
    // Read-only access to other users' accounts (support staff).
    public const string ViewUsers = nameof(ViewUsers);

    // Changing other users' roles and access.
    public const string ManageUsers = nameof(ManageUsers);

    public static void AddPolicies(this AuthorizationOptions options)
    {
        // Secure by default: an endpoint without [Authorize] still needs a signed-in user,
        // so a forgotten attribute can't expose it. Public endpoints opt out with [AllowAnonymous].
        options.FallbackPolicy = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .Build();

        options.AddPolicy(ViewUsers, policy => policy
            .RequireAuthenticatedUser()
            .RequireRole(Role.Admin, Role.Manager));

        options.AddPolicy(ManageUsers, policy => policy
            .RequireAuthenticatedUser()
            .RequireRole(Role.Admin));
    }
}
