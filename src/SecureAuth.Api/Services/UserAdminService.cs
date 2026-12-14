using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureAuth.Api.Constants;
using SecureAuth.Api.Data;
using SecureAuth.Api.DTOs.Admin;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.Models.Account;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Admin;
using SecureAuth.Api.Services.Interfaces;

namespace SecureAuth.Api.Services;

public class UserAdminService : IUserAdminService
{
    private readonly UserManager<User> _userManager;
    private readonly AppDbContext _context;
    private readonly ISessionService _sessions;
    private readonly ILogger<UserAdminService> _logger;

    public UserAdminService(
        UserManager<User> userManager,
        AppDbContext context,
        ISessionService sessions,
        ILogger<UserAdminService> logger)
    {
        _userManager = userManager;
        _context = context;
        _sessions = sessions;
        _logger = logger;
    }

    public async Task<PagedResponseDto<AdminUserResponseDto>> ListUsers(UserListQuery query, CancellationToken ct = default)
    {
        var users = _context.Users.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var search = query.Search.Trim();
            var normalized = search.ToUpperInvariant();
            users = users.Where(u =>
                u.NormalizedEmail!.Contains(normalized) ||
                (u.FirstName != null && u.FirstName.Contains(search)) ||
                (u.LastName != null && u.LastName.Contains(search)));
        }

        var totalCount = await users.CountAsync(ct);

        var page = await users
            .OrderByDescending(u => u.CreatedAt)
            .ThenBy(u => u.Id)
            .Skip((query.Page - 1) * query.PageSize)
            .Take(query.PageSize)
            .ToListAsync(ct);

        // One query for the whole page instead of GetRolesAsync per user.
        var roles = await RolesByUserAsync(page.Select(u => u.Id).ToList(), ct);

        return new PagedResponseDto<AdminUserResponseDto>
        {
            Items = page.Select(u => Map(u, roles.GetValueOrDefault(u.Id, []))).ToList(),
            Page = query.Page,
            PageSize = query.PageSize,
            TotalCount = totalCount
        };
    }

    public async Task<AdminUserResponseDto> GetUser(Guid userId, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);
        return await MapAsync(user);
    }

    public async Task<AdminUserResponseDto> UpdateRoles(Guid actorId, Guid userId, UpdateUserRolesDto dto, CancellationToken ct = default)
    {
        // Nobody edits their own roles: no self-promotion, and no admin demoting themselves by accident.
        if (actorId == userId)
            throw new ApplicationException("You cannot change your own roles.");

        var user = await FindUserAsync(userId);

        // The root keeps Admin whatever happens to the others, so an admin always exists.
        if (user.IsProtected && !dto.Roles.Contains(Role.Admin))
            throw new ApplicationException("The root administrator always keeps the Admin role.");

        var current = await _userManager.GetRolesAsync(user);
        var toAdd = dto.Roles.Except(current, StringComparer.Ordinal).ToList();
        var toRemove = current.Except(dto.Roles, StringComparer.Ordinal).ToList();

        if (toAdd.Count == 0 && toRemove.Count == 0)
            return Map(user, current.ToArray());

        await using var transaction = await _context.Database.BeginTransactionAsync(ct);
        try
        {
            if (toRemove.Count > 0)
            {
                var removeResult = await _userManager.RemoveFromRolesAsync(user, toRemove);
                if (!removeResult.Succeeded)
                    throw removeResult.ToException();
            }

            if (toAdd.Count > 0)
            {
                var addResult = await _userManager.AddToRolesAsync(user, toAdd);
                if (!addResult.Succeeded)
                    throw addResult.ToException();
            }

            // Access tokens carry roles: the new stamp rejects the old ones at once, and the
            // next refresh issues a token with the new roles. Sessions themselves stay.
            var stampResult = await _userManager.UpdateSecurityStampAsync(user);
            if (!stampResult.Succeeded)
                throw stampResult.ToException();

            await transaction.CommitAsync(ct);
        }
        catch
        {
            await transaction.RollbackAsync(ct);
            throw;
        }

        _logger.LogWarning("Roles of user {UserId} changed by {ActorId}: +[{Added}] -[{Removed}]",
            userId, actorId, string.Join(", ", toAdd), string.Join(", ", toRemove));

        return await MapAsync(user);
    }

    public async Task<AdminUserResponseDto> Ban(Guid actorId, Guid userId, BanUserDto dto, CancellationToken ct = default)
    {
        if (actorId == userId)
            throw new ApplicationException("You cannot ban yourself.");

        var user = await FindUserAsync(userId);

        if (user.IsProtected)
            throw new ApplicationException("The root administrator cannot be banned.");

        // An administrator has to be demoted first, so one admin can't silently lock out another.
        if (await _userManager.IsInRoleAsync(user, Role.Admin))
            throw new ApplicationException("Remove the Admin role before banning an administrator.");

        if (user.BannedAt != null)
            throw new ApplicationException("User is already banned.");

        user.BannedAt = DateTime.UtcNow;
        user.BanReason = string.IsNullOrWhiteSpace(dto.Reason) ? null : dto.Reason.Trim();

        // Saves the ban and rotates the stamp, so every access token dies on its next request.
        var result = await _userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        await _sessions.RevokeAllAsync(user.Id, ct);

        _logger.LogWarning("User {UserId} banned by {ActorId}", userId, actorId);

        return await MapAsync(user);
    }

    public async Task<AdminUserResponseDto> Unban(Guid actorId, Guid userId, CancellationToken ct = default)
    {
        var user = await FindUserAsync(userId);

        if (user.BannedAt == null)
            throw new ApplicationException("User is not banned.");

        user.BannedAt = null;
        user.BanReason = null;

        var result = await _userManager.UpdateAsync(user);
        if (!result.Succeeded)
            throw result.ToException();

        _logger.LogWarning("User {UserId} unbanned by {ActorId}", userId, actorId);

        return await MapAsync(user);
    }

    private async Task<User> FindUserAsync(Guid userId) =>
        await _userManager.FindByIdAsync(userId.ToString())
        ?? throw new KeyNotFoundException("User not found.");

    private async Task<Dictionary<Guid, string[]>> RolesByUserAsync(List<Guid> userIds, CancellationToken ct)
    {
        var pairs = await _context.UserRoles
            .Where(ur => userIds.Contains(ur.UserId))
            .Join(_context.Roles, ur => ur.RoleId, r => r.Id, (ur, r) => new { ur.UserId, r.Name })
            .ToListAsync(ct);

        return pairs
            .GroupBy(p => p.UserId)
            .ToDictionary(g => g.Key, g => g.Select(p => p.Name!).OrderBy(n => n).ToArray());
    }

    private async Task<AdminUserResponseDto> MapAsync(User user) =>
        Map(user, (await _userManager.GetRolesAsync(user)).OrderBy(n => n).ToArray());

    private static AdminUserResponseDto Map(User user, string[] roles) => new()
    {
        Id = user.Id,
        Email = user.Email!,
        EmailConfirmed = user.EmailConfirmed,
        HasPassword = user.PasswordHash != null,
        FirstName = user.FirstName,
        LastName = user.LastName,
        Roles = roles,
        CreatedAt = user.CreatedAt,
        IsProtected = user.IsProtected,
        LockoutEnd = user.LockoutEnd,
        BannedAt = user.BannedAt,
        BanReason = user.BanReason
    };
}
