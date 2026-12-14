using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

// Access tokens and the refresh-token families behind them.
public interface ISessionService
{
    Task<LoginResult> StartSessionAsync(User user, CancellationToken ct = default);
    Task<LoginResult> RefreshAsync(string refreshToken, CancellationToken ct = default);
    Task<MessageResponseDto> LogoutAsync(string refreshToken, CancellationToken ct = default);
    Task RevokeAllAsync(Guid userId, CancellationToken ct = default);
}
