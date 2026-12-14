namespace SecureAuth.Api.DTOs.Account;

public class ConfirmEmailDto
{
    public string Email { get; set; } = null!;
    public string Code { get; set; } = null!;
}
