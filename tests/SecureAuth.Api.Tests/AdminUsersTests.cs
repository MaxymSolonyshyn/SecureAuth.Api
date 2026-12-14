using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using SecureAuth.Api.Constants;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.DTOs.Admin;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.ResponseDTOs.Admin;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class AdminUsersTests : IClassFixture<CustomWebApplicationFactory>
{
    private const string Password = "Correct123!";
    private const string Users = "/api/admin/users";

    private readonly CustomWebApplicationFactory _factory;

    public AdminUsersTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static string UniqueEmail(string prefix) => $"{prefix}-{Guid.NewGuid():N}@nope.com";

    private static void UseToken(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    // A confirmed account with exactly the given roles, placed straight in the database:
    // the role endpoints under test are not used to set up their own preconditions.
    private async Task<Guid> CreateUserAsync(string email, params string[] roles)
    {
        using (var client = _factory.CreateAuthClient())
        {
            var register = await client.PostAsJsonAsync("/api/account/register",
                new RegisterDto { Email = email, Password = Password, ConfirmPassword = Password });
            Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        }
        await _factory.ConfirmEmailInDbAsync(email);

        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        var user = (await userManager.FindByEmailAsync(email))!;
        var extra = roles.Except(await userManager.GetRolesAsync(user)).ToList();
        if (extra.Count > 0)
            Assert.True((await userManager.AddToRolesAsync(user, extra)).Succeeded);
        return user.Id;
    }

    private Task<HttpResponseMessage> LoginAsync(HttpClient client, string email, string password = Password) =>
        client.PostAsJsonAsync("/api/account/login", new LoginDto { Email = email, Password = password });

    private async Task<HttpClient> SignInAsync(string email)
    {
        var client = _factory.CreateAuthClient();
        var login = await LoginAsync(client, email);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        UseToken(client, (await login.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        return client;
    }

    private async Task<HttpClient> AdminAsync()
    {
        var email = UniqueEmail("admin");
        await CreateUserAsync(email, Role.Admin);
        return await SignInAsync(email);
    }

    private static Task<HttpResponseMessage> SetRolesAsync(HttpClient client, Guid id, params string[] roles) =>
        client.PutAsJsonAsync($"{Users}/{id}/roles", new UpdateUserRolesDto { Roles = roles.ToList() });

    private static Task<HttpResponseMessage> BanAsync(HttpClient client, Guid id, string? reason = null) =>
        client.PostAsJsonAsync($"{Users}/{id}/ban", new BanUserDto { Reason = reason });

    // ---------- Who may call what ----------

    [Fact]
    public async Task Anonymous_Returns401()
    {
        using var client = _factory.CreateAuthClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(Users)).StatusCode);
    }

    [Fact]
    public async Task PlainUser_Returns403()
    {
        var email = UniqueEmail("plain");
        var id = await CreateUserAsync(email);
        using var client = await SignInAsync(email);

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Users)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync($"{Users}/{id}")).StatusCode);
    }

    [Fact]
    public async Task Manager_CanView_ButNotManage()
    {
        var email = UniqueEmail("manager");
        await CreateUserAsync(email, Role.Manager);
        var targetId = await CreateUserAsync(UniqueEmail("managed"));
        using var client = await SignInAsync(email);

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync(Users)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync($"{Users}/{targetId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SetRolesAsync(client, targetId, Role.User, Role.Manager)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await BanAsync(client, targetId)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync($"{Users}/{targetId}/ban")).StatusCode);
    }

    // ---------- Listing ----------

    [Fact]
    public async Task List_SearchesAndPages()
    {
        using var admin = await AdminAsync();
        var marker = Guid.NewGuid().ToString("N")[..12];
        for (var i = 0; i < 3; i++)
            await CreateUserAsync($"list{i}-{marker}@nope.com");

        var firstPage = await admin.GetFromJsonAsync<PagedResponseDto<AdminUserResponseDto>>($"{Users}?search={marker}&pageSize=2");
        var secondPage = await admin.GetFromJsonAsync<PagedResponseDto<AdminUserResponseDto>>($"{Users}?search={marker}&pageSize=2&page=2");

        Assert.Equal(3, firstPage!.TotalCount);
        Assert.Equal(2, firstPage.Items.Count);
        var last = Assert.Single(secondPage!.Items);
        Assert.DoesNotContain(firstPage.Items, u => u.Id == last.Id);
        Assert.All(firstPage.Items.Concat(secondPage.Items), u =>
        {
            Assert.Contains(marker, u.Email);
            Assert.Equal([Role.User], u.Roles);
            Assert.True(u.HasPassword);
        });
    }

    [Theory]
    [InlineData("page=0")]
    [InlineData("pageSize=0")]
    [InlineData("pageSize=101")]
    public async Task List_InvalidPaging_Returns400(string queryString)
    {
        using var admin = await AdminAsync();

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync($"{Users}?{queryString}")).StatusCode);
    }

    [Fact]
    public async Task Get_UnknownUser_Returns404()
    {
        using var admin = await AdminAsync();

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{Users}/{Guid.NewGuid()}")).StatusCode);
    }

    // ---------- Roles ----------

    [Fact]
    public async Task UpdateRoles_TakesEffectAfterRefresh()
    {
        using var admin = await AdminAsync();
        var email = UniqueEmail("promoted");
        var id = await CreateUserAsync(email);
        using var user = await SignInAsync(email);
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync(Users)).StatusCode);

        var response = await SetRolesAsync(admin, id, Role.User, Role.Manager);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<AdminUserResponseDto>();
        Assert.Equal([Role.Manager, Role.User], body!.Roles);

        // The token with the old roles is rejected at once; the session survives and its
        // next refresh carries the new role.
        Assert.Equal(HttpStatusCode.Unauthorized, (await user.GetAsync(Users)).StatusCode);
        var refresh = await user.PostAsync("/api/account/refresh-token", null);
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        UseToken(user, (await refresh.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync(Users)).StatusCode);
    }

    [Fact]
    public async Task UpdateRoles_CanRemoveRole()
    {
        using var admin = await AdminAsync();
        var id = await CreateUserAsync(UniqueEmail("demoted"), Role.Manager);

        var response = await SetRolesAsync(admin, id, Role.User);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([Role.User], (await response.Content.ReadFromJsonAsync<AdminUserResponseDto>())!.Roles);
    }

    [Fact]
    public async Task UpdateRoles_OwnRoles_Returns400()
    {
        var email = UniqueEmail("selfadmin");
        var id = await CreateUserAsync(email, Role.Admin);
        using var admin = await SignInAsync(email);

        Assert.Equal(HttpStatusCode.BadRequest, (await SetRolesAsync(admin, id, Role.User)).StatusCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Owner")]
    [InlineData("User,User")]
    [InlineData("admin")]
    public async Task UpdateRoles_InvalidSet_Returns400(string rolesCsv)
    {
        using var admin = await AdminAsync();
        var id = await CreateUserAsync(UniqueEmail("badroles"));
        var roles = rolesCsv.Split(',', StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(HttpStatusCode.BadRequest, (await SetRolesAsync(admin, id, roles)).StatusCode);
    }

    [Fact]
    public async Task UpdateRoles_UnknownUser_Returns404()
    {
        using var admin = await AdminAsync();

        Assert.Equal(HttpStatusCode.NotFound, (await SetRolesAsync(admin, Guid.NewGuid(), Role.User)).StatusCode);
    }

    // ---------- Ban ----------

    [Fact]
    public async Task Ban_EndsSessions_AndBlocksSignIn()
    {
        using var admin = await AdminAsync();
        var email = UniqueEmail("banned");
        var id = await CreateUserAsync(email);
        using var user = await SignInAsync(email);

        var response = await BanAsync(admin, id, "Spam");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<AdminUserResponseDto>();
        Assert.NotNull(body!.BannedAt);
        Assert.Equal("Spam", body.BanReason);

        Assert.Equal(HttpStatusCode.Unauthorized, (await user.GetAsync("/api/account/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await user.PostAsync("/api/account/refresh-token", null)).StatusCode);

        using var fresh = _factory.CreateAuthClient();
        Assert.Equal(HttpStatusCode.Forbidden, (await LoginAsync(fresh, email)).StatusCode);
        // A wrong password still looks like any wrong password: the ban is not an oracle.
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(fresh, email, "Wrong123!")).StatusCode);
    }

    [Fact]
    public async Task Ban_BlocksGoogleSignIn()
    {
        using var admin = await AdminAsync();
        var email = UniqueEmail("banned-google");
        var id = await CreateUserAsync(email);
        Assert.Equal(HttpStatusCode.OK, (await BanAsync(admin, id)).StatusCode);

        using var client = _factory.CreateAuthClient();
        var response = await client.PostAsJsonAsync("/api/account/google-login",
            new GoogleLoginDto { IdToken = _factory.Google.IssueToken(email) });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Ban_SurvivesPasswordReset()
    {
        using var admin = await AdminAsync();
        var email = UniqueEmail("banned-reset");
        var id = await CreateUserAsync(email);
        Assert.Equal(HttpStatusCode.OK, (await BanAsync(admin, id)).StatusCode);

        using var client = _factory.CreateAuthClient();
        await client.PostAsJsonAsync("/api/account/forgot-password", new ForgotPasswordDto { Email = email });
        var reset = await client.PostAsJsonAsync("/api/account/reset-password", new ResetPasswordDto
        {
            Email = email,
            Code = _factory.Emails.GetLastCode(email),
            NewPassword = "Another123!",
            ConfirmNewPassword = "Another123!"
        });
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await LoginAsync(client, email, "Another123!")).StatusCode);
    }

    [Fact]
    public async Task Unban_AllowsSignInAgain()
    {
        using var admin = await AdminAsync();
        var email = UniqueEmail("unbanned");
        var id = await CreateUserAsync(email);
        Assert.Equal(HttpStatusCode.OK, (await BanAsync(admin, id, "Mistake")).StatusCode);

        var response = await admin.DeleteAsync($"{Users}/{id}/ban");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<AdminUserResponseDto>();
        Assert.Null(body!.BannedAt);
        Assert.Null(body.BanReason);
        using var client = _factory.CreateAuthClient();
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, email)).StatusCode);
    }

    [Fact]
    public async Task Ban_RefusesSelfAdminsAndRepeats()
    {
        var adminEmail = UniqueEmail("banadmin");
        var adminId = await CreateUserAsync(adminEmail, Role.Admin);
        using var admin = await SignInAsync(adminEmail);
        var otherAdminId = await CreateUserAsync(UniqueEmail("otheradmin"), Role.Admin);
        var userId = await CreateUserAsync(UniqueEmail("banonce"));

        Assert.Equal(HttpStatusCode.BadRequest, (await BanAsync(admin, adminId)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await BanAsync(admin, otherAdminId)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await BanAsync(admin, userId)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await BanAsync(admin, userId)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"{Users}/{userId}/ban")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.DeleteAsync($"{Users}/{userId}/ban")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await BanAsync(admin, Guid.NewGuid())).StatusCode);
    }

    [Fact]
    public async Task Ban_ReasonTooLong_Returns400()
    {
        using var admin = await AdminAsync();
        var id = await CreateUserAsync(UniqueEmail("longreason"));

        Assert.Equal(HttpStatusCode.BadRequest, (await BanAsync(admin, id, new string('x', 501))).StatusCode);
    }
}
