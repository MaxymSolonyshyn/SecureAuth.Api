using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

// Every email the account flows send, with their wording in one place. The emails are queued
// and sent in the background (see IEmailQueue), so none of these wait or throw.
public interface IAccountEmails
{
    void QueueConfirmationCode(string to, IssuedCode code);
    void QueuePasswordResetCode(string to, IssuedCode code);
    void QueueEmailChangeCode(string to, IssuedCode code);
    void QueueEmailChangeRequestedNotice(string to, string newEmail);
    void QueueEmailChangedNotice(string to, string newEmail);
}
