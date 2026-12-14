namespace SecureAuth.Api.ResponseDTOs.Account;

public class AddressResponseDto
{
    public required string Street { get; set; }
    public required string City { get; set; }
    public required string PostalCode { get; set; }
    public required string Country { get; set; }
}
