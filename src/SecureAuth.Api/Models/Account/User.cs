using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;

namespace SecureAuth.Api.Models.Account;

public class User : IdentityUser<Guid>
{
    [MaxLength(50)]
    public string? FirstName { get; set; }

    [MaxLength(50)]
    public string? LastName { get; set; }

    // Requested new address; becomes Email only after a code sent to it is confirmed.
    [MaxLength(256)]
    public string? PendingEmail { get; set; }

    public Address? DefaultAddress { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    // Set by an administrator. Unlike a lockout it has no end date and a password reset
    // does not lift it; only an administrator can.
    public DateTime? BannedAt { get; set; }

    [MaxLength(500)]
    public string? BanReason { get; set; }

    // The root administrator, seeded from RootAdmin:* on first start. It always keeps the Admin
    // role and can be neither banned nor deleted, so the system can never lose its last admin.
    public bool IsProtected { get; set; }
}
