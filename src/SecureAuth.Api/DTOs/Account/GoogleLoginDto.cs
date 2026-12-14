namespace SecureAuth.Api.DTOs.Account;

// ID token from Google Identity Services; the backend never needs a client secret.
public class GoogleLoginDto
{
    public string IdToken { get; set; } = null!;
}
