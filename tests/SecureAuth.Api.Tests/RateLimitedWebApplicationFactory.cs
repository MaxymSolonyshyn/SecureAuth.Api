namespace SecureAuth.Api.Tests;

// Own factory and database, so the low permit limit doesn't affect functional tests
// that call /login and /register from the same TestServer address.
public class RateLimitedWebApplicationFactory : CustomWebApplicationFactory
{
    protected override int AuthPermitLimit => 3;
}
