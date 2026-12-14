namespace SecureAuth.Api.Services.Results;

// A freshly issued verification code, in plain text only until it is emailed.
public record IssuedCode(string Code, int ExpirationHours);
