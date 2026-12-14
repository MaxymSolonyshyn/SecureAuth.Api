namespace SecureAuth.Api.Services.Results;

public record QueuedEmail(string To, string Subject, string HtmlBody);
