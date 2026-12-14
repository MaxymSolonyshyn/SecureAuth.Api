using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace SecureAuth.Api.Tests;

[Collection("Sequential")]
public class LocalSettingsPriorityTests
{
    // Runs from a temporary content root, so a developer's real appsettings.Local.json is never touched.
    private sealed class TempContentRootFactory(string contentRoot) : DevelopmentWebApplicationFactory
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseContentRoot(contentRoot);
            base.ConfigureWebHost(builder);
        }
    }

    [Fact]
    public void EnvironmentVariables_WinOverAppSettingsLocal()
    {
        var contentRoot = Directory.CreateTempSubdirectory("secureauth-content-").FullName;
        try
        {
            File.Copy(Path.Combine(AppContext.BaseDirectory, "appsettings.json"),
                Path.Combine(contentRoot, "appsettings.json"));
            File.WriteAllText(Path.Combine(contentRoot, "appsettings.Local.json"),
                """{ "Jwt": { "Key": "garbage-key-from-appsettings-local-json!!" }, "LocalFileMarker": "loaded" }""");

            using var factory = new TempContentRootFactory(contentRoot);
            var configuration = factory.Services.GetRequiredService<IConfiguration>();
            var signingKey = (SymmetricSecurityKey)factory.Services
                .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
                .Get(JwtBearerDefaults.AuthenticationScheme)
                .TokenValidationParameters.IssuerSigningKey;

            // Proves the file was read at all; without this the test could pass vacuously.
            Assert.Equal("loaded", configuration["LocalFileMarker"]);
            Assert.Equal(Environment.GetEnvironmentVariable("Jwt__Key"), Encoding.UTF8.GetString(signingKey.Key));
        }
        finally
        {
            Directory.Delete(contentRoot, recursive: true);
        }
    }
}
