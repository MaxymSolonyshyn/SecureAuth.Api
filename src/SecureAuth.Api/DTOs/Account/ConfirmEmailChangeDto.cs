namespace SecureAuth.Api.DTOs.Account;

public class ConfirmEmailChangeDto
{
    // The 6-digit code sent to the new address.
    public string Code { get; set; } = null!;
}
