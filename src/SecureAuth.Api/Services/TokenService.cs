using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Services;

public class TokenService : ITokenService
{
    private readonly IConfiguration _configuration;

    public TokenService(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public (string token, DateTime expiration) TokenGeneration(User user, IList<string> roles)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Name, user.UserName!),
            new(JwtRegisteredClaimNames.Email, user.Email!),
            // Lets every request detect that the token predates a password change, an email
            // change or a role change, see AccessTokenValidation.
            new(CustomClaims.SecurityStamp, HashSecurityStamp(user.SecurityStamp!))
        };

        foreach (var role in roles)
        {
            claims.Add(new Claim("role", role));
        }

        var key = _configuration["Jwt:Key"]!;
        var keyBytes = Encoding.UTF8.GetBytes(key);

        var signingCredentials = new SigningCredentials(
            new SymmetricSecurityKey(keyBytes),
            SecurityAlgorithms.HmacSha256);

        var accessTokenMinutes = _configuration.GetValue<int>("Jwt:AccessTokenMinutes");
        var expiration = DateTime.UtcNow.AddMinutes(accessTokenMinutes);

        var jwtObject = new JwtSecurityToken(
            issuer: _configuration["Jwt:Issuer"],
            audience: _configuration["Jwt:Audience"],
            claims: claims,
            expires: expiration,
            signingCredentials: signingCredentials);

        var jwtString = new JwtSecurityTokenHandler().WriteToken(jwtObject);

        return (jwtString, expiration);
    }

    public string GenerateRefreshToken()
    {
        var randomBytes = RandomNumberGenerator.GetBytes(64);
        return Convert.ToBase64String(randomBytes);
    }

    public string HashToken(string token)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToBase64String(bytes);
    }

    // Only a hash goes into the token: a JWT is readable by anyone who holds it,
    // and the stamp itself also feeds Identity's own token generation.
    public string HashSecurityStamp(string securityStamp) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(securityStamp)).AsSpan(0, 16));

    public string GenerateVerificationCode() =>
        RandomNumberGenerator.GetInt32(1_000_000).ToString("D6");

    public string HashVerificationCode(Guid userId, EmailVerificationPurpose purpose, string code, string? target = null)
    {
        // HMAC, not a plain hash: a 6-digit code would be brute-forced if the table leaked.
        // Binding user, purpose and target (e.g. new email) keeps a code from matching anywhere else.
        var key = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]!),
            outputLength: 32,
            info: Encoding.UTF8.GetBytes("email-verification-codes"));

        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"{userId:N}:{(int)purpose}:{target}:{code}"));
        return Convert.ToBase64String(mac);
    }
}
