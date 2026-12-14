namespace SecureAuth.Api.Services.Results;

// Never serialized directly: the controller puts RefreshToken into an httpOnly cookie
// and returns AccessTokenResponseDto as the body.
public class LoginResult
{
    public required string AccessToken { get; set; }
    public DateTime Expiration { get; set; }
    public required string RefreshToken { get; set; }
    public DateTime RefreshTokenExpiration { get; set; }
}
