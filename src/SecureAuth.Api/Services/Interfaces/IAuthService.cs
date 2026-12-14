using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

// Anonymous flows: signing up, signing in and getting back into an account.
public interface IAuthService
{
    Task<MessageResponseDto> Register(RegisterDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> ConfirmEmail(ConfirmEmailDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> ResendConfirmation(ResendConfirmationDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> ForgotPassword(ForgotPasswordDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> ResetPassword(ResetPasswordDto dto, CancellationToken ct = default);
    Task<LoginResult> Login(LoginDto dto, CancellationToken ct = default);
    Task<LoginResult> GoogleLogin(GoogleLoginDto dto, CancellationToken ct = default);
}
