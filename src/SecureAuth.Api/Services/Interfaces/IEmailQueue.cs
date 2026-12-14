namespace SecureAuth.Api.Services.Interfaces;

// Hands an email over to be sent outside the request. Never waits and never throws, so how long
// a request takes and how it ends don't depend on the email provider.
public interface IEmailQueue
{
    void Enqueue(string to, string subject, string htmlBody);
}
