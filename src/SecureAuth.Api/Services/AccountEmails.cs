using System.Net;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class AccountEmails : IAccountEmails
{
    private const string AppName = "SecureAuth";

    private readonly IEmailQueue _queue;

    public AccountEmails(IEmailQueue queue)
    {
        _queue = queue;
    }

    public void QueueConfirmationCode(string to, IssuedCode code) =>
        _queue.Enqueue(
            to,
            $"Confirm your {AppName} account",
            $"<p>Your confirmation code is: <strong>{code.Code}</strong></p>"
            + $"<p>It expires in {code.ExpirationHours} hours.</p>");

    public void QueuePasswordResetCode(string to, IssuedCode code) =>
        _queue.Enqueue(
            to,
            $"Reset your {AppName} password",
            $"<p>Your password reset code is: <strong>{code.Code}</strong></p>"
            + $"<p>It expires in {code.ExpirationHours} hour(s). If you didn't request this, you can ignore this email.</p>");

    public void QueueEmailChangeCode(string to, IssuedCode code) =>
        _queue.Enqueue(
            to,
            $"Confirm your new {AppName} email",
            $"<p>Your code to confirm this email address is: <strong>{code.Code}</strong></p>"
            + $"<p>It expires in {code.ExpirationHours} hour(s). If you didn't request this, you can ignore this email.</p>");

    public void QueueEmailChangeRequestedNotice(string to, string newEmail) =>
        _queue.Enqueue(
            to,
            $"Email change requested on your {AppName} account",
            $"<p>Someone asked to change your account email to <strong>{Html(newEmail.MaskEmail())}</strong>.</p>"
            + "<p>If this wasn't you, change your password right away. Your email stays the same until the new address is confirmed.</p>");

    public void QueueEmailChangedNotice(string to, string newEmail) =>
        _queue.Enqueue(
            to,
            $"Your {AppName} account email was changed",
            $"<p>Your account email was changed to <strong>{Html(newEmail.MaskEmail())}</strong>.</p>"
            + "<p>If this wasn't you, contact support right away.</p>");

    // Anything user-supplied is encoded before it goes into the HTML, even after validation.
    private static string Html(string value) => WebUtility.HtmlEncode(value);
}
