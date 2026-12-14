namespace SecureAuth.Api.DTOs.Account;

public class UpdateAddressDto
{
    public string Street { get; set; } = null!;
    public string City { get; set; } = null!;
    public string PostalCode { get; set; } = null!;
    public string Country { get; set; } = null!;
}
