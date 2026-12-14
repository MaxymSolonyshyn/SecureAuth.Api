namespace SecureAuth.Api.ResponseDTOs.Account;

// Email is read-only here; changing it has its own endpoint.
public class MyInfoResponseDto
{
    public string Email { get; set; } = null!;
    public bool EmailConfirmed { get; set; }
    // Lets the client choose between "change password" and "set password".
    public bool HasPassword { get; set; }
    // Requested address still waiting for its code; null when no change is pending.
    public string? PendingEmail { get; set; }
    public string[] Roles { get; set; } = [];
    public string? FirstName { get; set; }
    public string? LastName { get; set; }
    public string? PhoneNumber { get; set; }
    public AddressResponseDto? Address { get; set; }
}
