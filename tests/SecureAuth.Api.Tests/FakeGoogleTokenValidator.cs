using System.Collections.Concurrent;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Tests;

// Stands in for Google: tests register which ID token maps to which Google account.
public class FakeGoogleTokenValidator : IGoogleTokenValidator
{
    private readonly ConcurrentDictionary<string, GoogleUserInfo> _tokens = new();

    public string IssueToken(string email, string? subject = null, bool emailVerified = true)
    {
        var token = $"google-token-{Guid.NewGuid():N}";
        _tokens[token] = new GoogleUserInfo(subject ?? $"google-sub-{Guid.NewGuid():N}", email, emailVerified, "Test", "User");
        return token;
    }

    public Task<GoogleUserInfo> ValidateAsync(string idToken) =>
        _tokens.TryGetValue(idToken, out var info)
            ? Task.FromResult(info)
            : throw new UnauthorizedAccessException("Invalid Google token.");
}
