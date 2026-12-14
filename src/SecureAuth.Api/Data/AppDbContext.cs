using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Models.Account;

namespace SecureAuth.Api.Data;

public class AppDbContext : IdentityDbContext<User, IdentityRole<Guid>, Guid>
{
    public AppDbContext(DbContextOptions<AppDbContext> options)
        : base(options) { }

    public DbSet<RefreshToken> RefreshTokens { get; set; } = null!;
    public DbSet<EmailVerificationCode> EmailVerificationCodes { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<User>().OwnsOne(u => u.DefaultAddress);

        // Identity only enforces unique NormalizedUserName; UserName == Email is just a convention,
        // so email uniqueness is enforced in the database too.
        builder.Entity<User>()
            .HasIndex(u => u.NormalizedEmail)
            .IsUnique();

        builder.Entity<RefreshToken>()
            .HasIndex(t => t.TokenHash)
            .IsUnique();

        builder.Entity<RefreshToken>()
            .HasIndex(t => t.FamilyId);

        builder.Entity<EmailVerificationCode>()
            .HasIndex(c => new { c.UserId, c.Purpose });
    }
}
