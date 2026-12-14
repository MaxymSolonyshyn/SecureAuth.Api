using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Data;

namespace SecureAuth.Api.Tests;

public class MigrationsTests
{
    [Fact]
    public void Model_HasNoChangesMissingAMigration()
    {
        // Compares the model with the migrations snapshot; no database connection is opened.
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseMySql("Server=localhost;Database=unused", new MySqlServerVersion(new Version(8, 0, 36)))
            .Options;
        using var context = new AppDbContext(options);

        Assert.False(context.Database.HasPendingModelChanges());
    }
}
