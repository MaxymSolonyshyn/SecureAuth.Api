using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Logging.Abstractions;
using SecureAuth.Api.Middleware;

namespace SecureAuth.Api.Tests;

public class GlobalExceptionHandlerTests
{
    private sealed class CapturingProblemDetailsService : IProblemDetailsService
    {
        public ProblemDetailsContext? Written { get; private set; }

        public ValueTask WriteAsync(ProblemDetailsContext context)
        {
            Written = context;
            return ValueTask.CompletedTask;
        }

        public ValueTask<bool> TryWriteAsync(ProblemDetailsContext context)
        {
            Written = context;
            return ValueTask.FromResult(true);
        }
    }

    private readonly CapturingProblemDetailsService _problemDetails = new();

    private GlobalExceptionHandler CreateHandler() => new(
        _problemDetails,
        NullLogger<GlobalExceptionHandler>.Instance,
        new HostingEnvironment { EnvironmentName = "Production" });

    [Fact]
    public async Task ConcurrencyException_Returns409()
    {
        var httpContext = new DefaultHttpContext();

        var handled = await CreateHandler().TryHandleAsync(
            httpContext, new DbUpdateConcurrencyException("internal details"), CancellationToken.None);

        Assert.True(handled);
        Assert.Equal(StatusCodes.Status409Conflict, httpContext.Response.StatusCode);
        Assert.Equal("The resource was modified by another request. Please retry.",
            _problemDetails.Written!.ProblemDetails.Title);
    }

    [Fact]
    public async Task AbortedRequest_Returns499WithoutBody()
    {
        var httpContext = new DefaultHttpContext { RequestAborted = new CancellationToken(canceled: true) };

        var handled = await CreateHandler().TryHandleAsync(
            httpContext, new OperationCanceledException(), CancellationToken.None);

        Assert.True(handled);
        Assert.Equal(StatusCodes.Status499ClientClosedRequest, httpContext.Response.StatusCode);
        Assert.Null(_problemDetails.Written);
    }
}
