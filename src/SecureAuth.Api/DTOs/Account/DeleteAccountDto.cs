namespace SecureAuth.Api.DTOs.Account;

// Re-authentication before deletion: a password for password accounts,
// a fresh Google ID token for accounts that only sign in with Google.
public class DeleteAccountDto
{
    public string? Password { get; set; }
    public string? GoogleIdToken { get; set; }
}
