namespace SecureAuth.Api.DTOs.Account;

// For accounts created via Google sign-in, which have no local password yet.
public class SetPasswordDto
{
    // A fresh ID token from Google Identity Services, as re-authentication.
    public string GoogleIdToken { get; set; } = null!;
    public string NewPassword { get; set; } = null!;
    public string ConfirmNewPassword { get; set; } = null!;
}
