using System.ComponentModel.DataAnnotations;

namespace SecureAuth.Api.Models.Account;

public class RefreshToken
{
    public int Id { get; set; }

    [Required]
    public Guid UserId { get; set; }
    public User User { get; set; } = null!;

    // Shared by every token rotated from the same login; revoked together on reuse or logout.
    public Guid FamilyId { get; set; }

    // When the login that started this family happened. Rotation never extends a session past
    // Jwt:MaxSessionDays from this point, so a stolen but active session still ends.
    public DateTime SessionStarted { get; set; }

    [Required]
    [MaxLength(64)]
    public string TokenHash { get; set; } = null!;

    public DateTime Expires { get; set; }
    public DateTime Created { get; set; } = DateTime.UtcNow;

    // Rotated tokens are kept, not deleted: presenting one again is a reuse signal.
    public bool IsUsed { get; set; }
    public DateTime? UsedAt { get; set; }
}
