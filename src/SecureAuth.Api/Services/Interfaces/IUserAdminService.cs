using SecureAuth.Api.DTOs.Admin;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Admin;

namespace SecureAuth.Api.Services.Interfaces;

public interface IUserAdminService
{
    Task<PagedResponseDto<AdminUserResponseDto>> ListUsers(UserListQuery query, CancellationToken ct = default);
    Task<AdminUserResponseDto> GetUser(Guid userId, CancellationToken ct = default);
    Task<AdminUserResponseDto> UpdateRoles(Guid actorId, Guid userId, UpdateUserRolesDto dto, CancellationToken ct = default);
    Task<AdminUserResponseDto> Ban(Guid actorId, Guid userId, BanUserDto dto, CancellationToken ct = default);
    Task<AdminUserResponseDto> Unban(Guid actorId, Guid userId, CancellationToken ct = default);
}
