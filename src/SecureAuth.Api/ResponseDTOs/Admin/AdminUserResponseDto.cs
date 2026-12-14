namespace SecureAuth.Api.ResponseDTOs.Admin;

public class AdminUserResponseDto
{
    public Guid Id { get; set; }
    public string Email { get; set; } = null!;
    public bool EmailConfirmed { get; set; }
    public bool HasPassword { get; set; }
    public string? FirstName { get; set; }
    public string? LastName { get; set; }
    public string[] Roles { get; set; } = [];
    public DateTime CreatedAt { get; set; }
    // The root administrator: keeps Admin, cannot be banned or deleted.
    public bool IsProtected { get; set; }
    // Temporary lockout after failed sign-ins; expires on its own.
    public DateTimeOffset? LockoutEnd { get; set; }
    public DateTime? BannedAt { get; set; }
    public string? BanReason { get; set; }
}
