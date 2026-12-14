namespace SecureAuth.Api.DTOs.Admin;

// The complete set of roles the user should end up with, not a delta.
public class UpdateUserRolesDto
{
    public List<string> Roles { get; set; } = [];
}
