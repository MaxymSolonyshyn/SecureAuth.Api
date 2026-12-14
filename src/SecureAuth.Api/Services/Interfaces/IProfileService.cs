using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Services.Interfaces;

// What a signed-in user can do with their own account.
public interface IProfileService
{
    Task<MyInfoResponseDto> GetMyInfo(Guid userId, CancellationToken ct = default);
    Task<MyInfoResponseDto> UpdateProfile(Guid userId, UpdateProfileDto dto, CancellationToken ct = default);
    Task<MyInfoResponseDto> UpdateAddress(Guid userId, UpdateAddressDto dto, CancellationToken ct = default);
    Task<LoginResult> ChangePassword(Guid userId, ChangePasswordDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> SetPassword(Guid userId, SetPasswordDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> RequestEmailChange(Guid userId, ChangeEmailDto dto, CancellationToken ct = default);
    Task<LoginResult> ConfirmEmailChange(Guid userId, ConfirmEmailChangeDto dto, CancellationToken ct = default);
    Task<MessageResponseDto> DeleteAccount(Guid userId, DeleteAccountDto dto, CancellationToken ct = default);
}
