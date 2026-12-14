namespace SecureAuth.Api.DTOs.Account;

public class ChangeEmailDto
{
    public string NewEmail { get; set; } = null!;
    public string CurrentPassword { get; set; } = null!;
}
