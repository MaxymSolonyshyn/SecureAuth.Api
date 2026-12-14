namespace SecureAuth.Api.Constants;

public static class Role
{
    public const string User = "User";
    public const string Manager = "Manager";
    public const string Admin = "Admin";

    public static readonly IReadOnlyList<string> All = [User, Manager, Admin];
}
