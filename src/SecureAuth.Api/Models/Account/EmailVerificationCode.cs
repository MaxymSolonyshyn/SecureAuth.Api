using System.ComponentModel.DataAnnotations;
using SecureAuth.Api.Constants;

namespace SecureAuth.Api.Models.Account;

public class EmailVerificationCode
{
    public int Id { get; set; }

    [Required]
    public Guid UserId { get; set; }
    public User User { get; set; } = null!;

    [Required]
    [MaxLength(64)]
    public string CodeHash { get; set; } = null!;

    public EmailVerificationPurpose Purpose { get; set; }

    public DateTime Expiration { get; set; }

    // Every check against this code counts, including the successful one.
    public int Attempts { get; set; }

    public DateTime Created { get; set; } = DateTime.UtcNow;
}
