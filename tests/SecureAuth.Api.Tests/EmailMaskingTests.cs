using SecureAuth.Api.Extensions;

namespace SecureAuth.Api.Tests;

public class EmailMaskingTests
{
    [Theory]
    [InlineData("john@example.com", "j***@example.com")]
    [InlineData("a@example.com", "***@example.com")]
    [InlineData("not-an-email", "***")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void MaskEmail_HidesLocalPart(string? email, string expected)
    {
        Assert.Equal(expected, email.MaskEmail());
    }
}
