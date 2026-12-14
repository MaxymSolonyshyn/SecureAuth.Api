namespace SecureAuth.Api.ResponseDTOs.Account;

public class AccessTokenResponseDto
{
    public required string AccessToken { get; set; }
    public DateTime Expiration { get; set; }
}
