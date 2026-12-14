using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;

namespace SecureAuth.Api.Tests;

// The OpenAPI endpoint is only mapped in Development.
public class DevelopmentWebApplicationFactory : CustomWebApplicationFactory
{
    protected override bool UseFakeEmail => false;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        base.ConfigureWebHost(builder);
        // Wins over a key from the developer's appsettings.Local.json.
        builder.ConfigureAppConfiguration(config => config.AddInMemoryCollection(
            new Dictionary<string, string?> { ["Resend:ApiKey"] = "" }));
    }
}

[Collection("Sequential")]
public class OpenApiTests : IClassFixture<DevelopmentWebApplicationFactory>
{
    private readonly DevelopmentWebApplicationFactory _factory;

    public OpenApiTests(DevelopmentWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Document_RequiresBearerOnlyOnAuthorizedOperations()
    {
        using var client = _factory.CreateAuthClient();

        var document = await client.GetFromJsonAsync<JsonElement>("/openapi/v1.json");

        Assert.True(document.GetProperty("components").GetProperty("securitySchemes").TryGetProperty("Bearer", out _));

        var paths = document.GetProperty("paths");
        var login = paths.GetProperty("/api/account/login").GetProperty("post");
        Assert.False(login.TryGetProperty("security", out _));

        var me = paths.GetProperty("/api/account/me").GetProperty("get");
        Assert.True(me.GetProperty("security")[0].TryGetProperty("Bearer", out _));
    }
}
