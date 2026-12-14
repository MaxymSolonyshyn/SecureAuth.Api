using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Models.Account;

namespace SecureAuth.Api.Data;

public static class DbInitializer
{
    public static async Task SeedRolesAsync(IServiceProvider services)
    {
        var roleManager = services.GetRequiredService<RoleManager<IdentityRole<Guid>>>();

        foreach (var role in Role.All)
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole<Guid>(role));
        }
    }

    // Seeds the root administrator from RootAdmin:* once; after that the config is ignored,
    // so the root can change email or password and the password can be removed from config.
    public static async Task SeedRootAdminAsync(IServiceProvider services, IConfiguration configuration, ILogger logger)
    {
        var userManager = services.GetRequiredService<UserManager<User>>();

        var root = await userManager.Users.FirstOrDefaultAsync(u => u.IsProtected);
        if (root != null)
        {
            // Nothing in the API can take the role away; repair it if the database was edited by hand.
            if (!await userManager.IsInRoleAsync(root, Role.Admin))
            {
                EnsureSucceeded(await userManager.AddToRoleAsync(root, Role.Admin), "restore the root administrator's Admin role");
                logger.LogWarning("Root administrator {UserId} had lost the Admin role; restored.", root.Id);
            }
            return;
        }

        var email = configuration["RootAdmin:Email"];
        if (string.IsNullOrWhiteSpace(email))
        {
            logger.LogWarning("No root administrator yet: set RootAdmin:Email and RootAdmin:Password to create one.");
            return;
        }

        var user = await userManager.FindByEmailAsync(email);
        if (user == null)
        {
            var password = configuration["RootAdmin:Password"];
            if (string.IsNullOrWhiteSpace(password))
                throw new InvalidOperationException("RootAdmin:Password is required to create the root administrator.");

            user = new User
            {
                Email = email,
                UserName = email,
                EmailConfirmed = true,
                IsProtected = true
            };
            EnsureSucceeded(await userManager.CreateAsync(user, password), "create the root administrator");
        }
        else
        {
            // Nobody has proven they own an unconfirmed account's address: it may have been
            // registered by someone else, who would then hold the root account's password.
            if (!user.EmailConfirmed)
                throw new InvalidOperationException(
                    "RootAdmin:Email belongs to an account whose email is not confirmed; refusing to make it the root administrator.");

            user.IsProtected = true;
            user.BannedAt = null;
            user.BanReason = null;
            EnsureSucceeded(await userManager.UpdateAsync(user), "promote the root administrator");
        }

        var missingRoles = new[] { Role.User, Role.Admin }.Except(await userManager.GetRolesAsync(user)).ToList();
        if (missingRoles.Count > 0)
            EnsureSucceeded(await userManager.AddToRolesAsync(user, missingRoles), "assign the root administrator's roles");

        logger.LogInformation("Root administrator {UserId} seeded from configuration.", user.Id);
    }

    private static void EnsureSucceeded(IdentityResult result, string action)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                $"Could not {action}: {string.Join(" ", result.Errors.Select(e => e.Description))}");
    }
}
