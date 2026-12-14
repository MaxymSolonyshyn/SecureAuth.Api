namespace SecureAuth.Api.Services.Results;

public record GoogleUserInfo(
    string Subject,
    string Email,
    bool EmailVerified,
    string? GivenName,
    string? FamilyName);
