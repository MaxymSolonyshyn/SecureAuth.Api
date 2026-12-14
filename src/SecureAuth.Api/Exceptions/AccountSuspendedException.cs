namespace SecureAuth.Api.Exceptions;

public class AccountSuspendedException : Exception
{
    public AccountSuspendedException(string message) : base(message)
    {
    }
}
