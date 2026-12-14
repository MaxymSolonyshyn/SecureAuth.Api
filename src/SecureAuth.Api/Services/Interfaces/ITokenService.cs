using SecureAuth.Api.Constants;
using SecureAuth.Api.Models.Account;

namespace SecureAuth.Api.Services.Interfaces;

public interface ITokenService
{
    (string token, DateTime expiration) TokenGeneration(User user, IList<string> roles);
    string GenerateRefreshToken();
    string HashToken(string token);
    string HashSecurityStamp(string securityStamp);
    string GenerateVerificationCode();
    string HashVerificationCode(Guid userId, EmailVerificationPurpose purpose, string code, string? target = null);
}
