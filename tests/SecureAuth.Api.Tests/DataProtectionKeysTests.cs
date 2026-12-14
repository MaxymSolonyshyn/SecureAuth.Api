using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

namespace SecureAuth.Api.Tests;

// DataProtection:KeysPath must move the keys to a folder that outlives the container.
[Collection("Sequential")]
public class DataProtectionKeysTests
{
    [Fact]
    public void ConfiguredKeysPath_StoresKeysInThatFolder()
    {
        var keysPath = Path.Combine(Path.GetTempPath(), $"dp-keys-{Guid.NewGuid():N}");
        Environment.SetEnvironmentVariable("DataProtection__KeysPath", keysPath);
        try
        {
            using var factory = new CustomWebApplicationFactory();

            // The first Protect call creates the key ring.
            factory.Services.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("test")
                .Protect("payload");

            Assert.NotEmpty(Directory.GetFiles(keysPath, "key-*.xml"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("DataProtection__KeysPath", null);
            if (Directory.Exists(keysPath))
                Directory.Delete(keysPath, recursive: true);
        }
    }
}
