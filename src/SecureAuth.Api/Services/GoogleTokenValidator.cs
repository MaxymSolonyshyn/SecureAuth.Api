using Google.Apis.Auth;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services;

public class GoogleTokenValidator : IGoogleTokenValidator
{
    private readonly IConfiguration _configuration;

    public GoogleTokenValidator(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public async Task<GoogleUserInfo> ValidateAsync(string idToken)
    {
        var clientId = _configuration["Google:ClientId"];
        if (string.IsNullOrEmpty(clientId))
            // Server misconfiguration, not a caller error: falls through to 500.
            throw new InvalidOperationException("Google sign-in is not configured.");

        GoogleJsonWebSignature.Payload payload;
        try
        {
            // Checks signature against Google's public keys, audience and expiry.
            payload = await GoogleJsonWebSignature.ValidateAsync(idToken, new GoogleJsonWebSignature.ValidationSettings
            {
                Audience = [clientId]
            });
        }
        catch (Exception ex) when (ex is InvalidJwtException or FormatException or Newtonsoft.Json.JsonException)
        {
            // Garbage input surfaces as a format/JSON error rather than InvalidJwtException.
            throw new UnauthorizedAccessException("Invalid Google token.");
        }

        return new GoogleUserInfo(payload.Subject, payload.Email, payload.EmailVerified, payload.GivenName, payload.FamilyName);
    }
}
