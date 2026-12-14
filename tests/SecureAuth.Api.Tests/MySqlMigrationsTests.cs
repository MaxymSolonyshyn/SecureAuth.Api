using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs.Account;
using Testcontainers.MySql;

namespace SecureAuth.Api.Tests;

// Skips without a Linux Docker daemon. CI sets MYSQL_TESTS_REQUIRED so it can't skip silently there.
public sealed class DockerFactAttribute : FactAttribute
{
    public DockerFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("MYSQL_TESTS_REQUIRED") != "true" && !IsDockerAvailable())
            Skip = "Docker with Linux containers is not available, so MySQL can't be started.";
    }

    private static bool IsDockerAvailable()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("docker", "info --format {{.OSType}}")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true
            })!;
            var output = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit(TimeSpan.FromSeconds(30)))
            {
                process.Kill();
                return false;
            }

            return process.ExitCode == 0 && output.Result.Trim() == "linux";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false; // No docker executable.
        }
    }
}

[Collection("Sequential")]
[Trait("Category", "MySql")]
public class MySqlMigrationsTests
{
    private sealed class MySqlWebApplicationFactory(string connectionString) : CustomWebApplicationFactory
    {
        // The schema comes from the migrations the test has already applied.
        protected override void ConfigureDatabase(IServiceCollection services)
        {
            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<IDbContextOptionsConfiguration<AppDbContext>>();
            services.AddDbContext<AppDbContext>(o =>
                o.UseMySql(connectionString, ServerVersion.AutoDetect(connectionString)));
        }
    }

    [DockerFact]
    public async Task Migrations_ApplyToEmptyDatabase_AndAccountFlowWorks()
    {
        await using var mysql = new MySqlBuilder("mysql:8.0").Build();
        await mysql.StartAsync();
        var connectionString = mysql.GetConnectionString();

        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseMySql(connectionString, ServerVersion.AutoDetect(connectionString))
            .Options;
        await using (var db = new AppDbContext(options))
        {
            await db.Database.MigrateAsync();
            Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        }

        using var factory = new MySqlWebApplicationFactory(connectionString);
        using var client = factory.CreateAuthClient();
        const string email = "mysql-flow@nope.com";
        const string password = "Correct123!";

        var register = await client.PostAsJsonAsync("/api/account/register",
            new RegisterDto { Email = email, Password = password, ConfirmPassword = password });
        Assert.Equal(HttpStatusCode.Created, register.StatusCode);

        var confirm = await client.PostAsJsonAsync("/api/account/confirm-email",
            new ConfirmEmailDto { Email = email, Code = factory.Emails.GetLastCode(email) });
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);

        var login = await client.PostAsJsonAsync("/api/account/login",
            new LoginDto { Email = email, Password = password });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);

        var refresh = await client.PostAsync("/api/account/refresh-token", content: null);
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        var token = (await refresh.Content.ReadFromJsonAsync<AccessTokenResponseDto>())!.AccessToken;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var me = await client.GetFromJsonAsync<MyInfoResponseDto>("/api/account/me");
        Assert.Equal(email, me!.Email);
        Assert.True(me.EmailConfirmed);
    }
}
