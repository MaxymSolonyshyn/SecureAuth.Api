using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Text;
using FluentValidation;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.IdentityModel.Tokens;
using SecureAuth.Api.Authorization;
using SecureAuth.Api.Data;
using SecureAuth.Api.Middleware;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services;
using SecureAuth.Api.Services.Interfaces;
using System.Threading.RateLimiting;
using SharpGrip.FluentValidation.AutoValidation.Mvc.Extensions;
using Microsoft.OpenApi;
using Resend;

var builder = WebApplication.CreateBuilder(args);

if (builder.Environment.IsDevelopment())
{
    // Below environment variables, so the file can't override them or the command line.
    var sources = builder.Configuration.Sources;
    var environmentVariables = sources.FirstOrDefault(s => s is EnvironmentVariablesConfigurationSource { Prefix: null or "" });
    var index = environmentVariables is null ? sources.Count : sources.IndexOf(environmentVariables);
    sources.Insert(index, new JsonConfigurationSource
    {
        Path = "appsettings.Local.json",
        Optional = true,
        ReloadOnChange = true
    });
}

// ---------- Services ----------

// The refresh cookie path is "/api/account" and browsers match it case-sensitively,
// so generated routes must be lowercase too, not "/api/Account/...".
builder.Services.Configure<RouteOptions>(options => options.LowercaseUrls = true);

builder.Services.AddControllers();
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer((document, context, cancellationToken) =>
    {
        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes["Bearer"] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT"
        };

        return Task.CompletedTask;
    });

    options.AddOperationTransformer((operation, context, cancellationToken) =>
    {
        var metadata = context.Description.ActionDescriptor.EndpointMetadata;
        if (metadata.OfType<IAuthorizeData>().Any() && !metadata.OfType<IAllowAnonymous>().Any())
        {
            operation.Security ??= [];
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference("Bearer", context.Document)] = []
            });
        }

        return Task.CompletedTask;
    });
});

builder.Services.AddValidatorsFromAssemblyContaining<Program>();
builder.Services.AddFluentValidationAutoValidation();

builder.Services.AddScoped<ITokenService, TokenService>();
builder.Services.AddScoped<ISessionService, SessionService>();
builder.Services.AddScoped<IVerificationCodeService, VerificationCodeService>();
builder.Services.AddScoped<IAccountEmails, AccountEmails>();
builder.Services.AddSingleton<BackgroundEmailQueue>();
builder.Services.AddSingleton<IEmailQueue>(services => services.GetRequiredService<BackgroundEmailQueue>());
builder.Services.AddHostedService<QueuedEmailSender>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<IProfileService, ProfileService>();
builder.Services.AddScoped<IUserAdminService, UserAdminService>();
if (builder.Environment.IsDevelopment())
{
    // Decided at resolve time, so configuration added while the host is built counts too.
    builder.Services.AddScoped<IEmailService>(services =>
        string.IsNullOrEmpty(services.GetRequiredService<IConfiguration>()["Resend:ApiKey"])
            ? ActivatorUtilities.CreateInstance<ConsoleEmailService>(services)
            : ActivatorUtilities.CreateInstance<EmailService>(services));
}
else
{
    builder.Services.AddScoped<IEmailService, EmailService>();
}

builder.Services.AddSingleton<IGoogleTokenValidator, GoogleTokenValidator>();

builder.Services
    // The API key is checked lazily on send, so the app and tests run without a Resend account.
    .AddResend(options => options.ApiToken = builder.Configuration["Resend:ApiKey"] ?? string.Empty)
    // Retry, circuit breaker and timeout for transient Resend failures.
    .AddStandardResilienceHandler();

builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");

// A fixed version instead of ServerVersion.AutoDetect: AutoDetect opens a connection while
// services are registered, so the API could not even start while MySQL is unreachable.
var mySqlVersion = builder.Configuration["Database:MySqlVersion"]
    ?? throw new InvalidOperationException("Database:MySqlVersion not configured.");

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseMySql(connectionString, new MySqlServerVersion(Version.Parse(mySqlVersion))));

// Data Protection keys sign Identity tokens. Without a persistent folder they live inside the
// container and are regenerated on every restart (ASP.NET logs a warning about it).
var dataProtectionKeysPath = builder.Configuration["DataProtection:KeysPath"];
if (!string.IsNullOrEmpty(dataProtectionKeysPath))
{
    builder.Services.AddDataProtection()
        .SetApplicationName("SecureAuth.Api")
        .PersistKeysToFileSystem(new DirectoryInfo(dataProtectionKeysPath));
}

// Fail fast on missing keys: GetValue<int>/<bool> would default to 0/false
// and silently weaken the password policy.
var passwordRequiredLength = builder.Configuration.GetValue<int?>("PasswordPolicy:RequiredLength")
    ?? throw new InvalidOperationException("PasswordPolicy:RequiredLength not configured.");
var passwordRequireDigit = builder.Configuration.GetValue<bool?>("PasswordPolicy:RequireDigit")
    ?? throw new InvalidOperationException("PasswordPolicy:RequireDigit not configured.");
var passwordRequireNonAlphanumeric = builder.Configuration.GetValue<bool?>("PasswordPolicy:RequireNonAlphanumeric")
    ?? throw new InvalidOperationException("PasswordPolicy:RequireNonAlphanumeric not configured.");

var lockoutMaxFailedAccessAttempts = builder.Configuration.GetValue<int?>("Lockout:MaxFailedAccessAttempts")
    ?? throw new InvalidOperationException("Lockout:MaxFailedAccessAttempts not configured.");
var lockoutDurationMinutes = builder.Configuration.GetValue<int?>("Lockout:DurationMinutes")
    ?? throw new InvalidOperationException("Lockout:DurationMinutes not configured.");

builder.Services
    .AddIdentity<User, IdentityRole<Guid>>(options =>
    {
        options.Password.RequiredLength = passwordRequiredLength;
        options.Password.RequireDigit = passwordRequireDigit;
        options.Password.RequireNonAlphanumeric = passwordRequireNonAlphanumeric;

        options.Lockout.MaxFailedAccessAttempts = lockoutMaxFailedAccessAttempts;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(lockoutDurationMinutes);
    })
    .AddEntityFrameworkStores<AppDbContext>()
    .AddDefaultTokenProviders();

var jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("Jwt:Key not configured.");
var jwtIssuer = builder.Configuration["Jwt:Issuer"]
    ?? throw new InvalidOperationException("Jwt:Issuer not configured.");
var jwtAudience = builder.Configuration["Jwt:Audience"]
    ?? throw new InvalidOperationException("Jwt:Audience not configured.");

if (Encoding.UTF8.GetByteCount(jwtKey) < 32)
    throw new InvalidOperationException("Jwt:Key must be at least 256 bits (32 bytes).");

var jwtAccessTokenMinutes = builder.Configuration.GetValue<int?>("Jwt:AccessTokenMinutes")
    ?? throw new InvalidOperationException("Jwt:AccessTokenMinutes not configured.");
if (jwtAccessTokenMinutes <= 0)
    throw new InvalidOperationException("Jwt:AccessTokenMinutes must be a positive number.");

var jwtRefreshTokenDays = builder.Configuration.GetValue<int?>("Jwt:RefreshTokenDays")
    ?? throw new InvalidOperationException("Jwt:RefreshTokenDays not configured.");
if (jwtRefreshTokenDays <= 0)
    throw new InvalidOperationException("Jwt:RefreshTokenDays must be a positive number.");

var refreshTokenReuseLeewaySeconds = builder.Configuration.GetValue<int?>("Jwt:RefreshTokenReuseLeewaySeconds")
    ?? throw new InvalidOperationException("Jwt:RefreshTokenReuseLeewaySeconds not configured.");
if (refreshTokenReuseLeewaySeconds < 0)
    throw new InvalidOperationException("Jwt:RefreshTokenReuseLeewaySeconds must not be negative.");

var jwtMaxSessionDays = builder.Configuration.GetValue<int?>("Jwt:MaxSessionDays")
    ?? throw new InvalidOperationException("Jwt:MaxSessionDays not configured.");
if (jwtMaxSessionDays < jwtRefreshTokenDays)
    throw new InvalidOperationException("Jwt:MaxSessionDays must not be shorter than Jwt:RefreshTokenDays.");

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        // Keep claim types as TokenService emits them ("sub", "role"), without legacy remapping.
        options.MapInboundClaims = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtIssuer,
            ValidateAudience = true,
            ValidAudience = jwtAudience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero,
            NameClaimType = JwtRegisteredClaimNames.Sub,
            RoleClaimType = "role"
        };

        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = AccessTokenValidation.OnTokenValidated
        };
    });

builder.Services.AddAuthorization(options => options.AddPolicies());

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>()
    ?? throw new InvalidOperationException("Cors:AllowedOrigins not configured.");

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.WithOrigins(allowedOrigins)
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials();
    });
});

// Services read these per call; validating at startup too avoids codes
// that would expire immediately (AddHours(0)).
var confirmEmailExpirationHours = builder.Configuration.GetValue<int?>("EmailVerification:ConfirmEmailExpirationHours")
    ?? throw new InvalidOperationException("EmailVerification:ConfirmEmailExpirationHours not configured.");
if (confirmEmailExpirationHours <= 0)
    throw new InvalidOperationException("EmailVerification:ConfirmEmailExpirationHours must be a positive number.");

var resetPasswordExpirationHours = builder.Configuration.GetValue<int?>("EmailVerification:ResetPasswordExpirationHours")
    ?? throw new InvalidOperationException("EmailVerification:ResetPasswordExpirationHours not configured.");
if (resetPasswordExpirationHours <= 0)
    throw new InvalidOperationException("EmailVerification:ResetPasswordExpirationHours must be a positive number.");

var changeEmailExpirationHours = builder.Configuration.GetValue<int?>("EmailVerification:ChangeEmailExpirationHours")
    ?? throw new InvalidOperationException("EmailVerification:ChangeEmailExpirationHours not configured.");
if (changeEmailExpirationHours <= 0)
    throw new InvalidOperationException("EmailVerification:ChangeEmailExpirationHours must be a positive number.");

var verificationMaxAttempts = builder.Configuration.GetValue<int?>("EmailVerification:MaxAttempts")
    ?? throw new InvalidOperationException("EmailVerification:MaxAttempts not configured.");
if (verificationMaxAttempts <= 0)
    throw new InvalidOperationException("EmailVerification:MaxAttempts must be a positive number.");

var verificationResendCooldownSeconds = builder.Configuration.GetValue<int?>("EmailVerification:ResendCooldownSeconds")
    ?? throw new InvalidOperationException("EmailVerification:ResendCooldownSeconds not configured.");
if (verificationResendCooldownSeconds < 0)
    throw new InvalidOperationException("EmailVerification:ResendCooldownSeconds must not be negative.");

var tokenCleanupIntervalHours = builder.Configuration.GetValue<int?>("TokenCleanup:IntervalHours")
    ?? throw new InvalidOperationException("TokenCleanup:IntervalHours not configured.");
if (tokenCleanupIntervalHours <= 0)
    throw new InvalidOperationException("TokenCleanup:IntervalHours must be a positive number.");

builder.Services.AddHostedService<ExpiredTokenCleanupService>();

builder.Services.AddHealthChecks()
    .AddDbContextCheck<AppDbContext>();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    var authPermitLimit = builder.Configuration.GetValue<int?>("RateLimiting:Auth:PermitLimit")
        ?? throw new InvalidOperationException("RateLimiting:Auth:PermitLimit not configured.");
    if (authPermitLimit <= 0)
        throw new InvalidOperationException("RateLimiting:Auth:PermitLimit must be a positive number.");

    var authWindowMinutes = builder.Configuration.GetValue<int?>("RateLimiting:Auth:WindowMinutes")
        ?? throw new InvalidOperationException("RateLimiting:Auth:WindowMinutes not configured.");
    if (authWindowMinutes <= 0)
        // A zero window would otherwise only throw on the first request.
        throw new InvalidOperationException("RateLimiting:Auth:WindowMinutes must be a positive number.");

    var authWindow = TimeSpan.FromMinutes(authWindowMinutes);

    options.AddPolicy("auth", httpContext =>
    {
        var partitionKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        return RateLimitPartition.GetFixedWindowLimiter(partitionKey, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = authPermitLimit,
            Window = authWindow,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            QueueLimit = 0
        });
    });

    var accountPermitLimit = builder.Configuration.GetValue<int?>("RateLimiting:Account:PermitLimit")
        ?? throw new InvalidOperationException("RateLimiting:Account:PermitLimit not configured.");
    if (accountPermitLimit <= 0)
        throw new InvalidOperationException("RateLimiting:Account:PermitLimit must be a positive number.");

    var accountWindowMinutes = builder.Configuration.GetValue<int?>("RateLimiting:Account:WindowMinutes")
        ?? throw new InvalidOperationException("RateLimiting:Account:WindowMinutes not configured.");
    if (accountWindowMinutes <= 0)
        throw new InvalidOperationException("RateLimiting:Account:WindowMinutes must be a positive number.");

    var accountWindow = TimeSpan.FromMinutes(accountWindowMinutes);

    // Keyed by user, not IP: these endpoints need a valid token, and one account
    // shouldn't be able to send unlimited emails or guesses from many addresses.
    options.AddPolicy("account", httpContext =>
    {
        var partitionKey = httpContext.User.FindFirst(JwtRegisteredClaimNames.Sub)?.Value
            ?? $"ip:{httpContext.Connection.RemoteIpAddress}";

        return RateLimitPartition.GetFixedWindowLimiter(partitionKey, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = accountPermitLimit,
            Window = accountWindow,
            QueueLimit = 0
        });
    });
});

var knownProxies = (builder.Configuration.GetSection("ReverseProxy:KnownProxies").Get<string[]>() ?? [])
    .Select(value => IPAddress.TryParse(value, out var address)
        ? address
        : throw new InvalidOperationException($"ReverseProxy:KnownProxies contains an invalid IP address: '{value}'."))
    .ToList();
var knownNetworks = (builder.Configuration.GetSection("ReverseProxy:KnownNetworks").Get<string[]>() ?? [])
    .Select(value => System.Net.IPNetwork.TryParse(value, out var network)
        ? network
        : throw new InvalidOperationException($"ReverseProxy:KnownNetworks contains an invalid CIDR: '{value}'."))
    .ToList();

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    // Walk the whole chain of trusted proxies (e.g. Cloudflare -> nginx), not just one hop.
    options.ForwardLimit = null;

    // Appended to the defaults, so loopback stays trusted.
    foreach (var proxy in knownProxies)
        options.KnownProxies.Add(proxy);
    foreach (var network in knownNetworks)
        options.KnownIPNetworks.Add(network);
});

var app = builder.Build();

if (app.Environment.IsDevelopment() && string.IsNullOrEmpty(app.Configuration["Resend:ApiKey"]))
    app.Logger.LogWarning("Resend:ApiKey is not set: emails are written to the log instead of being sent.");

using (var scope = app.Services.CreateScope())
{
    // Off by default: several instances migrating the same database at once is unsafe.
    if (app.Configuration.GetValue<bool>("Database:MigrateOnStartup"))
        await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();

    await DbInitializer.SeedRolesAsync(scope.ServiceProvider);
    await DbInitializer.SeedRootAdminAsync(scope.ServiceProvider, app.Configuration,
        app.Services.GetRequiredService<ILoggerFactory>().CreateLogger(nameof(DbInitializer)));
}

// ---------- Middleware pipeline ----------

// Must run first so everything below sees the real client IP and scheme.
app.UseForwardedHeaders();

app.UseExceptionHandler();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi().AllowAnonymous();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/openapi/v1.json", "SecureAuth.Api v1");
        options.RoutePrefix = "swagger";
    });
}
else
{
    app.UseHsts();
}

// Off when TLS ends at a reverse proxy and the container listens only on HTTP: there is no
// HTTPS port to redirect to, so the middleware would only log warnings.
if (app.Configuration.GetValue("HttpsRedirection:Enabled", true))
    app.UseHttpsRedirection();

app.UseRouting();

app.UseCors();

// After authentication, so the per-user "account" policy can see who is calling.
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

app.MapControllers();
app.MapHealthChecks("/health").AllowAnonymous();

app.Run();

// Exposes the top-level-statement entry point to WebApplicationFactory<Program> in tests.
public partial class Program;
