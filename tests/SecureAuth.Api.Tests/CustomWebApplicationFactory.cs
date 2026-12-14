using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SecureAuth.Api.Data;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

// SQLite and env-var config instead of MySQL and local secrets. Env vars are process-wide,
// so every test class using a factory must be in [Collection("Sequential")].
public class CustomWebApplicationFactory : WebApplicationFactory<Program>
{
    // File-based, so concurrent requests get separate connections like on MySQL;
    // a shared in-memory connection rejects concurrent transactions.
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"secureauth-tests-{Guid.NewGuid():N}.db");

    // TestServer clients share one IP and so one rate-limit partition: the limit stays out of
    // the way here, rate-limit tests lower it in their own factories.
    protected virtual int AuthPermitLimit => 1000;

    // Same idea for the per-user "account" policy.
    protected virtual int AccountPermitLimit => 1000;

    public CustomWebApplicationFactory()
    {
        // Program.cs reads configuration before Build(), so only real environment variables are early
        // enough. A non-Development environment also keeps appsettings.Local.json from being loaded.
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
        Environment.SetEnvironmentVariable("ConnectionStrings__DefaultConnection", "unused-in-tests");
        // A developer's appsettings.Local.json must not migrate the SQLite test database.
        Environment.SetEnvironmentVariable("Database__MigrateOnStartup", "false");
        Environment.SetEnvironmentVariable("Jwt__Key", "test-only-signing-key-at-least-32-bytes-long!!");
        Environment.SetEnvironmentVariable("Jwt__Issuer", "secureauth-tests");
        Environment.SetEnvironmentVariable("Jwt__Audience", "secureauth-tests");
        Environment.SetEnvironmentVariable("Jwt__AccessTokenMinutes", "15");
        Environment.SetEnvironmentVariable("Jwt__RefreshTokenDays", "7");
        Environment.SetEnvironmentVariable("RateLimiting__Auth__PermitLimit", AuthPermitLimit.ToString());
        Environment.SetEnvironmentVariable("RateLimiting__Account__PermitLimit", AccountPermitLimit.ToString());
    }

    // Most tests exercise strict reuse detection; the leeway has its own factory.
    protected virtual int RefreshTokenReuseLeewaySeconds => 0;

    // Tests send several codes in a row; the cooldown has its own factory.
    protected virtual int VerificationResendCooldownSeconds => 0;

    // Off for tests that check which IEmailService the app itself registers.
    protected virtual bool UseFakeEmail => true;

    // Null: no root administrator is seeded, as on a fresh install without RootAdmin:* set.
    protected virtual string? RootAdminEmail => null;
    protected virtual string? RootAdminPassword => null;

    public FakeEmailService Emails { get; } = new();

    public FakeGoogleTokenValidator Google { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        // The services read this per request, so a Build()-time source is early enough.
        builder.ConfigureAppConfiguration(config => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Jwt:RefreshTokenReuseLeewaySeconds"] = RefreshTokenReuseLeewaySeconds.ToString(),
            ["EmailVerification:ResendCooldownSeconds"] = VerificationResendCooldownSeconds.ToString(),
            ["RootAdmin:Email"] = RootAdminEmail,
            ["RootAdmin:Password"] = RootAdminPassword
        }));

        builder.ConfigureServices(services =>
        {
            if (UseFakeEmail)
            {
                services.RemoveAll<IEmailService>();
                services.AddSingleton<IEmailService>(Emails);

                // Sent before the request returns, so a test can read the code right away.
                // The real background queue has its own tests.
                services.RemoveAll<IEmailQueue>();
                services.AddSingleton<IEmailQueue>(new InlineEmailQueue(Emails));
            }

            services.RemoveAll<IGoogleTokenValidator>();
            services.AddSingleton<IGoogleTokenValidator>(Google);

            ConfigureDatabase(services);
        });
    }

    protected virtual void ConfigureDatabase(IServiceCollection services)
    {
        // AddDbContext options actions accumulate: removing only DbContextOptions would keep
        // UseMySql next to UseSqlite, and EF refuses two database providers.
        services.RemoveAll<DbContextOptions<AppDbContext>>();
        services.RemoveAll<IDbContextOptionsConfiguration<AppDbContext>>();

        var connectionString = $"Data Source={_dbPath};Default Timeout=5";

        // Create the schema before Program.cs seeds roles right after the host is built.
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(connectionString).Options;
        using (var schemaContext = new AppDbContext(options))
        {
            schemaContext.Database.EnsureCreated();
        }

        services.AddDbContext<AppDbContext>(o => o.UseSqlite(connectionString));
    }

    public HttpClient CreateAuthClient() =>
        CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost")
        });

    // Shortcut for tests that just need a confirmed user and don't care about the email flow.
    public async Task ConfirmEmailInDbAsync(string email)
    {
        using var scope = Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.FirstAsync(u => u.Email == email);
        user.EmailConfirmed = true;
        await db.SaveChangesAsync();
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        // Clear the SQLite connection pool first, or the file handle may still block deletion.
        SqliteConnection.ClearAllPools();
        File.Delete(_dbPath);
    }
}
