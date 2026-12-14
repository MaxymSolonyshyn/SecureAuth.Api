using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecureAuth.Api.Services;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Tests;

public class RealEmailWebApplicationFactory : CustomWebApplicationFactory
{
    protected override bool UseFakeEmail => false;
}

[Collection("Sequential")]
public class ConsoleEmailServiceTests
{
    private sealed class CapturingLogger : ILogger<ConsoleEmailService>
    {
        public string Message { get; private set; } = string.Empty;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Message = formatter(state, exception);
    }

    private static IEmailService Resolve(CustomWebApplicationFactory factory)
    {
        using var scope = factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<IEmailService>();
    }

    [Fact]
    public void Development_WithoutApiKey_UsesConsoleEmailService()
    {
        using var factory = new DevelopmentWebApplicationFactory();

        Assert.IsType<ConsoleEmailService>(Resolve(factory));
    }

    [Fact]
    public void OtherEnvironments_UseEmailService()
    {
        using var factory = new RealEmailWebApplicationFactory();

        Assert.IsType<EmailService>(Resolve(factory));
    }

    [Fact]
    public async Task SendEmail_LogsPlainTextWithCode()
    {
        var logger = new CapturingLogger();

        await new ConsoleEmailService(logger).SendEmailAsync("dev@nope.com", "Confirm",
            "<p>Your code is: <strong>123456</strong></p><p>It expires soon.</p>");

        Assert.Equal("Email to dev@nope.com | Confirm | Your code is: 123456 It expires soon.", logger.Message);
    }
}
