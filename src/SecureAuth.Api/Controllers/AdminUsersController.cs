using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureAuth.Api.Authorization;
using SecureAuth.Api.DTOs.Admin;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Admin;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Controllers;

[ApiController]
[Route("api/admin/users")]
[Authorize(Policy = Policies.ViewUsers)]
public class AdminUsersController : ControllerBase
{
    private readonly IUserAdminService _admin;

    public AdminUsersController(IUserAdminService admin)
    {
        _admin = admin;
    }

    [HttpGet]
    public async Task<ActionResult<PagedResponseDto<AdminUserResponseDto>>> List([FromQuery] UserListQuery query, CancellationToken ct)
    {
        return Ok(await _admin.ListUsers(query, ct));
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<AdminUserResponseDto>> Get(Guid id, CancellationToken ct)
    {
        return Ok(await _admin.GetUser(id, ct));
    }

    // Both policies apply: the class-level ViewUsers and this stricter one.
    [HttpPut("{id:guid}/roles")]
    [Authorize(Policy = Policies.ManageUsers)]
    public async Task<ActionResult<AdminUserResponseDto>> UpdateRoles(Guid id, UpdateUserRolesDto dto, CancellationToken ct)
    {
        return Ok(await _admin.UpdateRoles(User.GetUserId(), id, dto, ct));
    }

    [HttpPost("{id:guid}/ban")]
    [Authorize(Policy = Policies.ManageUsers)]
    public async Task<ActionResult<AdminUserResponseDto>> Ban(Guid id, BanUserDto dto, CancellationToken ct)
    {
        return Ok(await _admin.Ban(User.GetUserId(), id, dto, ct));
    }

    [HttpDelete("{id:guid}/ban")]
    [Authorize(Policy = Policies.ManageUsers)]
    public async Task<ActionResult<AdminUserResponseDto>> Unban(Guid id, CancellationToken ct)
    {
        return Ok(await _admin.Unban(User.GetUserId(), id, ct));
    }
}
