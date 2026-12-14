using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.DTOs.Admin;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.ResponseDTOs.Admin;

namespace SecureAuth.Api.Tests;

public class RootAdminWebApplicationFactory : CustomWebApplicationFactory
{
    public const string Email = "root@secureauth.test";
    public const string Password = "RootAdmin123!";

    protected override string? RootAdminEmail => Email;
    protected override string? RootAdminPassword => Password;
}

[Collection("Sequential")]
public class RootAdminTests : IClassFixture<RootAdminWebApplicationFactory>
{
    private const string Password = "Correct123!";
    private const string Users = "/api/admin/users";

    private readonly RootAdminWebApplicationFactory _factory;

    public RootAdminTests(RootAdminWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private async Task<HttpClient> SignInAsync(string email, string password)
    {
        var client = _factory.CreateAuthClient();
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        return client;
    }

    private Task<HttpClient> SignInRootAsync() =>
        SignInAsync(RootAdminWebApplicationFactory.Email, RootAdminWebApplicationFactory.Password);

    // A second, ordinary administrator: the root is protected from other admins, not only from itself.
    private async Task<HttpClient> SignInOtherAdminAsync()
    {
        var email = UniqueEmail("admin");
        using (var client = _factory.CreateAuthClient())
        {
            await client.PostAsJsonAsync("/api/account/register",
                new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        }
        await _factory.ConfirmEmailInDbAsync(email);
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
            Assert.True((await userManager.AddToRoleAsync((await userManager.FindByEmailAsync(email))!, Role.Admin)).Succeeded);
        }
        return await SignInAsync(email, Password);
    }

    private async Task<Guid> RootIdAsync()
    {
        using var scope = _factory.Services.CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<UserManager<User>>()
            .FindByEmailAsync(RootAdminWebApplicationFactory.Email))!.Id;
    }

    [Fact]
    public async Task Root_IsSeededAsProtectedAdmin()
    {
        using var root = await SignInRootAsync();

        var me = await root.GetFromJsonAsync<AdminUserResponseDto>($"{Users}/{await RootIdAsync()}");

        Assert.True(me!.IsProtected);
        Assert.True(me.EmailConfirmed);
        Assert.Equal([Role.Admin, Role.User], me.Roles);
    }

    [Fact]
    public async Task OtherAdmin_CannotTakeAdminFromRoot()
    {
        using var admin = await SignInOtherAdminAsync();
        var rootId = await RootIdAsync();

        var demote = await admin.PutAsJsonAsync($"{Users}/{rootId}/roles",
            new UpdateUserRolesDto { Roles = [Role.User, Role.Manager] });

        Assert.Equal(HttpStatusCode.BadRequest, demote.StatusCode);
        using var root = await SignInRootAsync();
        Assert.Equal(HttpStatusCode.OK, (await root.GetAsync(Users)).StatusCode);
    }

    [Fact]
    public async Task OtherAdmin_CanChangeRootsOtherRoles_AsLongAsAdminStays()
    {
        using var admin = await SignInOtherAdminAsync();
        var rootId = await RootIdAsync();

        var add = await admin.PutAsJsonAsync($"{Users}/{rootId}/roles",
            new UpdateUserRolesDto { Roles = [Role.User, Role.Manager, Role.Admin] });
        var restore = await admin.PutAsJsonAsync($"{Users}/{rootId}/roles",
            new UpdateUserRolesDto { Roles = [Role.User, Role.Admin] });

        Assert.Equal(HttpStatusCode.OK, add.StatusCode);
        Assert.Equal(HttpStatusCode.OK, restore.StatusCode);
        Assert.Equal([Role.Admin, Role.User], (await restore.Content.ReadFromJsonAsync<AdminUserResponseDto>())!.Roles);
    }

    [Fact]
    public async Task OtherAdmin_CannotBanRoot()
    {
        using var admin = await SignInOtherAdminAsync();

        var ban = await admin.PostAsJsonAsync($"{Users}/{await RootIdAsync()}/ban", new BanUserDto { Reason = "Coup" });

        Assert.Equal(HttpStatusCode.BadRequest, ban.StatusCode);
        // Still able to sign in, i.e. not banned.
        using var root = await SignInRootAsync();
    }

    [Fact]
    public async Task Root_CannotDeleteOwnAccount()
    {
        using var root = await SignInRootAsync();

        var delete = await root.SendAsync(new HttpRequestMessage(HttpMethod.Delete, "/api/account/me")
        {
            Content = JsonContent.Create(new DeleteAccountDto { Password = RootAdminWebApplicationFactory.Password })
        });

        Assert.Equal(HttpStatusCode.BadRequest, delete.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await root.GetAsync("/api/account/me")).StatusCode);
    }

    [Fact]
    public async Task Restart_DoesNotCreateSecondRoot()
    {
        using var scope = _factory.Services.CreateScope();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["RootAdmin:Email"] = UniqueEmail("another-root"),
            ["RootAdmin:Password"] = Password
        }).Build();

        await DbInitializer.SeedRootAdminAsync(scope.ServiceProvider, config, NullLogger.Instance);

        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var roots = await db.Users.Where(u => u.IsProtected).Select(u => u.Email).ToListAsync();
        Assert.Equal([RootAdminWebApplicationFactory.Email], roots);
    }
}

// Bootstrapping on a database without a root yet. Each test gets its own fresh app and database.
[Collection("Sequential")]
public class RootAdminSeedingTests
{
    private const string Password = "Correct123!";

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private static Task SeedAsync(IServiceProvider services, string? email, string? password = null) =>
        DbInitializer.SeedRootAdminAsync(services,
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RootAdmin:Email"] = email,
                ["RootAdmin:Password"] = password
            }).Build(),
            NullLogger.Instance);

    private static async Task RegisterAsync(CustomWebApplicationFactory factory, string email)
    {
        using var client = factory.CreateAuthClient();
        var register = await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
        Assert.Equal(HttpStatusCode.Created, register.StatusCode);
    }

    private static async Task<User?> FindRootAsync(IServiceProvider services) =>
        await services.GetRequiredService<AppDbContext>().Users.FirstOrDefaultAsync(u => u.IsProtected);

    [Fact]
    public async Task WithoutConfig_NoRootIsCreated()
    {
        using var factory = new CustomWebApplicationFactory();
        using var scope = factory.Services.CreateScope();

        await SeedAsync(scope.ServiceProvider, email: null);

        Assert.Null(await FindRootAsync(scope.ServiceProvider));
    }

    [Fact]
    public async Task NewAccount_WithoutPassword_Throws()
    {
        using var factory = new CustomWebApplicationFactory();
        using var scope = factory.Services.CreateScope();

        await Assert.ThrowsAsync<InvalidOperationException>(() => SeedAsync(scope.ServiceProvider, UniqueEmail("root")));
        Assert.Null(await FindRootAsync(scope.ServiceProvider));
    }

    [Fact]
    public async Task NewAccount_WithWeakPassword_Throws()
    {
        using var factory = new CustomWebApplicationFactory();
        using var scope = factory.Services.CreateScope();

        await Assert.ThrowsAsync<InvalidOperationException>(() => SeedAsync(scope.ServiceProvider, UniqueEmail("root"), "weak"));
        Assert.Null(await FindRootAsync(scope.ServiceProvider));
    }

    [Fact]
    public async Task ExistingUnconfirmedAccount_IsNotPromoted()
    {
        using var factory = new CustomWebApplicationFactory();
        var email = UniqueEmail("squatter");
        // Someone registered the future admin address first and knows its password.
        await RegisterAsync(factory, email);
        using var scope = factory.Services.CreateScope();

        await Assert.ThrowsAsync<InvalidOperationException>(() => SeedAsync(scope.ServiceProvider, email, "Different123!"));
        Assert.Null(await FindRootAsync(scope.ServiceProvider));
    }

    [Fact]
    public async Task ExistingConfirmedAccount_IsPromotedWithItsOwnPassword()
    {
        using var factory = new CustomWebApplicationFactory();
        var email = UniqueEmail("owner");
        await RegisterAsync(factory, email);
        await factory.ConfirmEmailInDbAsync(email);
        using (var scope = factory.Services.CreateScope())
        {
            await SeedAsync(scope.ServiceProvider, email, "Ignored123!");

            var root = await FindRootAsync(scope.ServiceProvider);
            Assert.Equal(email, root!.Email);
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
            Assert.True(await userManager.IsInRoleAsync(root, Role.Admin));
        }

        using var client = factory.CreateAuthClient();
        var login = await client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = Password });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [Fact]
    public async Task LostAdminRole_IsRestoredOnNextStart()
    {
        using var factory = new CustomWebApplicationFactory();
        var email = UniqueEmail("root");
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        await SeedAsync(scope.ServiceProvider, email, Password);
        var root = (await userManager.FindByEmailAsync(email))!;
        Assert.True((await userManager.RemoveFromRoleAsync(root, Role.Admin)).Succeeded);

        await SeedAsync(scope.ServiceProvider, email: null);

        Assert.True(await userManager.IsInRoleAsync(root, Role.Admin));
    }
}
