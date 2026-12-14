using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureAuth.Api.Constants;
using SecureAuth.Api.DTOs.Account;
using SecureAuth.Api.Extensions;
using SecureAuth.Api.ResponseDTOs;
using SecureAuth.Api.ResponseDTOs.Account;
using SecureAuth.Api.Services.Interfaces;
using SecureAuth.Api.Services.Results;

namespace SecureAuth.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class AccountController : ControllerBase
{
    private readonly IAuthService _auth;
    private readonly IProfileService _profile;
    private readonly ISessionService _sessions;
    private readonly IHostEnvironment _environment;

    public AccountController(
        IAuthService auth,
        IProfileService profile,
        ISessionService sessions,
        IHostEnvironment environment)
    {
        _auth = auth;
        _profile = profile;
        _sessions = sessions;
        _environment = environment;
    }

    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<MessageResponseDto>> Register(RegisterDto dto, CancellationToken ct)
    {
        var result = await _auth.Register(dto, ct);
        return StatusCode(StatusCodes.Status201Created, result);
    }

    [HttpPost("confirm-email")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<MessageResponseDto>> ConfirmEmail(ConfirmEmailDto dto, CancellationToken ct)
    {
        var result = await _auth.ConfirmEmail(dto, ct);
        return Ok(result);
    }

    [HttpPost("resend-confirmation")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<MessageResponseDto>> ResendConfirmation(ResendConfirmationDto dto, CancellationToken ct)
    {
        var result = await _auth.ResendConfirmation(dto, ct);
        return Ok(result);
    }

    [HttpPost("forgot-password")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<MessageResponseDto>> ForgotPassword(ForgotPasswordDto dto, CancellationToken ct)
    {
        var result = await _auth.ForgotPassword(dto, ct);
        return Ok(result);
    }

    [HttpPost("reset-password")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<MessageResponseDto>> ResetPassword(ResetPasswordDto dto, CancellationToken ct)
    {
        var result = await _auth.ResetPassword(dto, ct);
        return Ok(result);
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<AccessTokenResponseDto>> Login(LoginDto dto, CancellationToken ct)
    {
        var loginResult = await _auth.Login(dto, ct);

        AppendRefreshTokenCookie(loginResult);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = loginResult.AccessToken,
            Expiration = loginResult.Expiration
        });
    }

    [HttpPost("google-login")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<AccessTokenResponseDto>> GoogleLogin(GoogleLoginDto dto, CancellationToken ct)
    {
        var loginResult = await _auth.GoogleLogin(dto, ct);

        AppendRefreshTokenCookie(loginResult);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = loginResult.AccessToken,
            Expiration = loginResult.Expiration
        });
    }

    [HttpPost("logout")]
    [AllowAnonymous]
    public async Task<ActionResult<MessageResponseDto>> Logout(CancellationToken ct)
    {
        var refreshToken = Request.Cookies[CookieNames.RefreshToken];

        if (refreshToken != null)
            await _sessions.LogoutAsync(refreshToken, ct);

        DeleteRefreshTokenCookie();

        return Ok(new MessageResponseDto { Message = "Logged out successfully." });
    }

    [HttpDelete("me")]
    [EnableRateLimiting("account")]
    public async Task<ActionResult<MessageResponseDto>> DeleteAccount(DeleteAccountDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.DeleteAccount(userId, dto, ct);

        DeleteRefreshTokenCookie();

        return Ok(result);
    }

    [HttpGet("me")]
    public async Task<ActionResult<MyInfoResponseDto>> GetMyInfo(CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.GetMyInfo(userId, ct);
        return Ok(result);
    }

    [HttpPut("me/profile")]
    public async Task<ActionResult<MyInfoResponseDto>> UpdateProfile(UpdateProfileDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.UpdateProfile(userId, dto, ct);
        return Ok(result);
    }

    [HttpPut("me/address")]
    public async Task<ActionResult<MyInfoResponseDto>> UpdateAddress(UpdateAddressDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.UpdateAddress(userId, dto, ct);
        return Ok(result);
    }

    [HttpPut("me/password")]
    [EnableRateLimiting("account")]
    public async Task<ActionResult<AccessTokenResponseDto>> ChangePassword(ChangePasswordDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.ChangePassword(userId, dto, ct);

        AppendRefreshTokenCookie(result);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = result.AccessToken,
            Expiration = result.Expiration
        });
    }

    [HttpPost("me/password")]
    [EnableRateLimiting("account")]
    public async Task<ActionResult<AccessTokenResponseDto>> SetPassword(SetPasswordDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.SetPassword(userId, dto, ct);

        AppendRefreshTokenCookie(result);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = result.AccessToken,
            Expiration = result.Expiration
        });
    }

    [HttpPut("me/email")]
    [EnableRateLimiting("account")]
    public async Task<ActionResult<MessageResponseDto>> RequestEmailChange(ChangeEmailDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.RequestEmailChange(userId, dto, ct);
        return Ok(result);
    }

    [HttpPost("me/email/confirm")]
    [EnableRateLimiting("account")]
    public async Task<ActionResult<AccessTokenResponseDto>> ConfirmEmailChange(ConfirmEmailChangeDto dto, CancellationToken ct)
    {
        var userId = User.GetUserId();
        var result = await _profile.ConfirmEmailChange(userId, dto, ct);

        AppendRefreshTokenCookie(result);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = result.AccessToken,
            Expiration = result.Expiration
        });
    }

    [HttpPost("refresh-token")]
    [AllowAnonymous]
    public async Task<ActionResult<AccessTokenResponseDto>> RefreshToken(CancellationToken ct)
    {
        var refreshToken = Request.Cookies[CookieNames.RefreshToken]
            ?? throw new UnauthorizedAccessException("Refresh token missing.");

        var refreshResult = await _sessions.RefreshAsync(refreshToken, ct);

        AppendRefreshTokenCookie(refreshResult);

        return Ok(new AccessTokenResponseDto
        {
            AccessToken = refreshResult.AccessToken,
            Expiration = refreshResult.Expiration
        });
    }

    // The cookie lives exactly as long as the token it carries.
    private void AppendRefreshTokenCookie(LoginResult result)
    {
        Response.Cookies.Append(CookieNames.RefreshToken, result.RefreshToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = !_environment.IsDevelopment(),
            SameSite = SameSiteMode.Strict,
            Expires = new DateTimeOffset(result.RefreshTokenExpiration, TimeSpan.Zero),
            Path = CookieNames.AccountPath
        });
    }

    private void DeleteRefreshTokenCookie()
    {
        Response.Cookies.Delete(CookieNames.RefreshToken, new CookieOptions
        {
            Path = CookieNames.AccountPath
        });
    }
}
