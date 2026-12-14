using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

public interface IGoogleTokenValidator
{
    // Throws UnauthorizedAccessException when the token is not a valid Google ID token for this app.
    Task<GoogleUserInfo> ValidateAsync(string idToken);
}
