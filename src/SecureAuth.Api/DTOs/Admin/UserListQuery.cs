namespace SecureAuth.Api.DTOs.Admin;

public class UserListQuery
{
    public int Page { get; set; } = 1;
    public int PageSize { get; set; } = 20;
    // Matched against email, first name and last name.
    public string? Search { get; set; }
}
