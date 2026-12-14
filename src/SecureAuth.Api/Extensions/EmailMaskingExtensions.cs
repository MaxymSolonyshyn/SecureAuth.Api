namespace SecureAuth.Api.Extensions;

public static class EmailMaskingExtensions
{
    // Keeps the first letter and the domain: enough to correlate logs, not to identify.
    public static string MaskEmail(this string? email)
    {
        if (string.IsNullOrEmpty(email))
            return string.Empty;

        var at = email.LastIndexOf('@');
        if (at < 0)
            return "***";

        // A one-letter local part would otherwise be shown in full.
        return (at > 1 ? email[..1] : string.Empty) + "***" + email[at..];
    }
}
