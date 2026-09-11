using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Filters;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Services;

namespace Mini_SSO.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController(
        AuthService service,
        IConfiguration configuration,
        ExternalProviderAvailability providerAvailability
    ) : ControllerBase
    {
        private const string ExternalCookieScheme = "ExternalCookie";
        private const string RefreshCookieName = "refresh_token";
        private const string RefreshCookiePath = "/api/auth";

        private static readonly Dictionary<string, ProviderEnums> ExternalProviders = new(
            StringComparer.OrdinalIgnoreCase
        )
        {
            ["google"] = ProviderEnums.Google,
            ["github"] = ProviderEnums.GitHub,
        };

        /// <summary>
        /// 取得 CSRF token（雙提交 cookie 模式）。前端進站時先呼叫這支，把回傳的
        /// csrfToken 放進後續 POST 請求的 X-CSRF-TOKEN header（跟 XSRF-TOKEN cookie
        /// 的值必須完全相等，驗證邏輯見 ApiAntiforgeryAttribute）。
        /// </summary>
        [HttpGet("csrf")]
        public IActionResult GetCsrfToken()
        {
            // Hex, not Base64: Base64's `/`/`+`/`=` get percent-encoded by ASP.NET Core
            // when written into the Set-Cookie header, but the JSON body below returns
            // the raw (unescaped) value. A frontend that reads document.cookie directly
            // (browsers never auto-decode it) would then send the percent-encoded form
            // as the header while the cookie compares against the decoded form — a
            // guaranteed mismatch. Hex has no characters that ever need encoding.
            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

            Response.Cookies.Append(
                ApiAntiforgeryAttribute.CookieName,
                token,
                new CookieOptions
                {
                    HttpOnly = false,
                    Secure = Request.IsHttps,
                    SameSite = SameSiteMode.Lax,
                }
            );

            return Ok(new { csrfToken = token });
        }

        [HttpPost()]
        [ApiAntiforgery]
        public async Task<IActionResult> Login([FromBody] LoginDto dto)
        {
            if (await service.LoginAsync(dto.UserName, dto.Password, GetClientIp()))
            {
                Guid userId = await service.GetIdByUserName(dto.UserName);
                var refreshDays = GetRefreshDays();
                string token = service.GenerateeToken(userId.ToString());
                string refreshToken = await service.GenerateRefreshTokenAsync(userId, refreshDays);
                AppendAuthCookie(token);
                AppendRefreshCookie(refreshToken, refreshDays);

                return Ok();
            }
            return BadRequest();
        }

        /// <summary>
        /// 用 refresh token（存在 HttpOnly cookie）換一組新的 access token + refresh
        /// token。access token 過期後前端呼叫這支，不需要使用者重新輸入帳密。
        /// </summary>
        [HttpPost("refresh")]
        [ApiAntiforgery]
        public async Task<IActionResult> Refresh()
        {
            var refreshToken = Request.Cookies[RefreshCookieName];
            if (string.IsNullOrEmpty(refreshToken))
            {
                return Unauthorized();
            }

            var refreshDays = GetRefreshDays();
            var tokens = await service.RefreshAsync(refreshToken, refreshDays);
            if (tokens is null)
            {
                Response.Cookies.Delete(
                    RefreshCookieName,
                    new CookieOptions { Path = RefreshCookiePath, Domain = GetCookieDomain() }
                );
                return Unauthorized();
            }

            AppendAuthCookie(tokens.AccessToken);
            AppendRefreshCookie(tokens.RefreshToken, refreshDays);
            return Ok();
        }

        [HttpPost("logout")]
        [Authorize]
        [ApiAntiforgery]
        public async Task<IActionResult> Logout()
        {
            var jti = User.FindFirstValue(JwtRegisteredClaimNames.Jti);
            var expClaim = User.FindFirstValue(JwtRegisteredClaimNames.Exp);

            if (!string.IsNullOrEmpty(jti) && long.TryParse(expClaim, out var expUnixSeconds))
            {
                await service.RevokeTokenAsync(
                    jti,
                    DateTimeOffset.FromUnixTimeSeconds(expUnixSeconds).UtcDateTime
                );
            }

            var refreshToken = Request.Cookies[RefreshCookieName];
            if (!string.IsNullOrEmpty(refreshToken))
            {
                await service.RevokeRefreshTokenAsync(refreshToken);
            }

            // Delete() must be called with the exact same Domain/Path the cookie was
            // set with (AppendAuthCookie/AppendRefreshCookie), or the browser treats
            // it as a different cookie and silently keeps the original one around
            // until it naturally expires — logout would look like it worked but the
            // JWT would stay valid on every *.matthewyu.uk service.
            Response.Cookies.Delete("token", new CookieOptions { Domain = GetCookieDomain() });
            Response.Cookies.Delete(
                RefreshCookieName,
                new CookieOptions { Path = RefreshCookiePath, Domain = GetCookieDomain() }
            );
            return Ok();
        }

        [HttpPost("create")]
        [ApiAntiforgery]
        public async Task<ActionResult> Create(CreateUserDto userDto)
        {
            await service.CreateUserAsync(userDto);
            return Ok();
        }

        [HttpGet("valid/username")]
        public async Task<bool> ValidUserName([FromQuery] string username)
        {
            bool isRepeat = await service.ValidUserName(username);
            return isRepeat;
        }

        /// <summary>
        /// 用信裡的 6 碼驗證碼完成信箱驗證。用碼而不是連結，是因為這個 API 同時服務
        /// 多個前端（見 Frontend:RedirectUrl 只支援單一網址的既有限制）——碼可以直接
        /// 在使用者當下所在的那個前端輸入完成驗證，不需要判斷要導回哪個網站。
        /// </summary>
        [HttpPost("confirm-email")]
        [ApiAntiforgery]
        public async Task<IActionResult> ConfirmEmail([FromBody] ConfirmEmailDto dto)
        {
            var ok = await service.ConfirmEmailAsync(dto.UserName, dto.Code);
            if (!ok)
            {
                return BadRequest(new { title = "驗證碼錯誤或已過期" });
            }
            return Ok();
        }

        /// <summary>
        /// 重新寄一次信箱驗證碼。帳號不存在、或帳號已經驗證過都一樣回 200，不透露
        /// 帳號是否存在。
        /// </summary>
        [HttpPost("resend-confirmation")]
        [ApiAntiforgery]
        [EnableRateLimiting("email")]
        public async Task<IActionResult> ResendConfirmation([FromBody] ResendConfirmationDto dto)
        {
            await service.ResendEmailConfirmationAsync(dto.UserName);
            return Ok();
        }

        /// <summary>
        /// 寄一封忘記密碼信到註冊信箱（連結，不是驗證碼）。帳號不存在、或是純 SSO
        /// 帳號（沒有密碼）都一樣回 200，不透露帳號是否存在——避免被拿來枚舉帳號。
        /// </summary>
        [HttpPost("forgot-password")]
        [ApiAntiforgery]
        [EnableRateLimiting("email")]
        public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordDto dto)
        {
            var redirectBase = ResolveRedirectBaseUrl(dto.RedirectBaseUrl);
            if (redirectBase is null)
            {
                // 網域不在白名單內——直接拒絕，不寄信。這裡不算帳號枚舉風險，因為
                // 判斷的是網域合不合法，跟帳號存不存在無關。
                return BadRequest(new { title = "Invalid redirect URL" });
            }

            await service.ForgotPasswordAsync(dto.UserName, redirectBase);
            return Ok();
        }

        // 只接受跟 Cors:AllowedOrigins 白名單裡完全相符的網域，避免忘記密碼信裡的
        // 連結被拿來做開放重導向（open redirect）攻擊——沒有這道檢查的話，任何人都
        // 能自己組一個 forgot-password 請求，叫 Mini-SSO 寄一封「看起來正常」但連結
        // 導去釣魚網站的信。
        private string? ResolveRedirectBaseUrl(string redirectBaseUrl)
        {
            var allowedOrigins = (configuration["Cors:AllowedOrigins"] ?? string.Empty).Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
            );

            if (!Uri.TryCreate(redirectBaseUrl, UriKind.Absolute, out var uri))
            {
                return null;
            }

            var origin = $"{uri.Scheme}://{uri.Authority}";
            return allowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase) ? origin : null;
        }

        /// <summary>
        /// 使用者點開忘記密碼信裡的連結時，前端載入頁面應該先呼叫這支，把 token 從
        /// 「24 小時內有效」縮短成「5 分鐘內要完成」，也用來讓前端知道要不要顯示
        /// 設定新密碼的表單。
        /// </summary>
        [HttpPost("reset-password/activate")]
        [ApiAntiforgery]
        public async Task<IActionResult> ActivateResetPassword([FromBody] ActivateResetPasswordDto dto)
        {
            var ok = await service.ActivatePasswordResetTokenAsync(dto.Token);
            if (!ok)
            {
                return BadRequest(new { title = "連結無效或已過期" });
            }
            return Ok();
        }

        /// <summary>
        /// 用忘記密碼信裡的 token 設定新密碼。
        /// </summary>
        [HttpPost("reset-password")]
        [ApiAntiforgery]
        public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordDto dto)
        {
            var ok = await service.ResetPasswordAsync(dto.Token, dto.NewPassword);
            if (!ok)
            {
                return BadRequest(new { title = "連結無效或已過期" });
            }
            return Ok();
        }

        /// <summary>
        /// 取得目前登入者的基本資料（含已綁定的第三方登入 provider）。
        /// </summary>
        [HttpGet("me")]
        [Authorize]
        public async Task<ActionResult<CurrentUserDto>> Me()
        {
            var userIdClaim =
                User.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? User.FindFirstValue(JwtRegisteredClaimNames.Sub);

            if (!Guid.TryParse(userIdClaim, out var userId))
            {
                return Unauthorized();
            }

            var currentUser = await service.GetCurrentUserAsync(userId);
            return Ok(currentUser);
        }

        /// <summary>
        /// 觸發第三方登入，導向 provider 的授權頁面。provider: google / github。
        /// </summary>
        [HttpGet("external/{provider}/login")]
        public IActionResult ExternalLogin(string provider)
        {
            if (!ExternalProviders.TryGetValue(provider, out var providerEnum))
            {
                return BadRequest($"Unsupported provider '{provider}'.");
            }

            if (!providerAvailability.IsEnabled(providerEnum.ToString()))
            {
                return StatusCode(
                    StatusCodes.Status503ServiceUnavailable,
                    $"'{provider}' login is not configured yet. Please contact the administrator."
                );
            }

            var callbackUrl = Url.Action(
                nameof(ExternalLoginCallback),
                "Auth",
                new { provider },
                Request.Scheme
            );

            var properties = new AuthenticationProperties { RedirectUri = callbackUrl };
            return Challenge(properties, providerEnum.ToString());
        }

        /// <summary>
        /// 第三方登入完成後的回呼：讀取暫存 cookie 中的 claims，找到（或建立）本地帳號，
        /// 簽發本地 JWT cookie，再導回前端頁面。
        /// </summary>
        [HttpGet("external/{provider}/callback")]
        public async Task<IActionResult> ExternalLoginCallback(string provider)
        {
            if (!ExternalProviders.TryGetValue(provider, out var providerEnum))
            {
                return BadRequest($"Unsupported provider '{provider}'.");
            }

            var result = await HttpContext.AuthenticateAsync(ExternalCookieScheme);
            await HttpContext.SignOutAsync(ExternalCookieScheme);

            if (!result.Succeeded || result.Principal is null)
            {
                return Unauthorized("External authentication failed.");
            }

            var providerKey = result.Principal.FindFirstValue(ClaimTypes.NameIdentifier);
            var email = result.Principal.FindFirstValue(ClaimTypes.Email);
            var name =
                result.Principal.FindFirstValue(ClaimTypes.Name)
                ?? result.Principal.FindFirstValue("name");

            if (string.IsNullOrEmpty(providerKey) || string.IsNullOrEmpty(email))
            {
                return BadRequest(
                    "The provider did not return the required profile information (id/email)."
                );
            }

            var userId = await service.ExternalLoginAsync(providerEnum, providerKey, email, name);
            var refreshDays = GetRefreshDays();
            var token = service.GenerateeToken(userId.ToString());
            var refreshToken = await service.GenerateRefreshTokenAsync(userId, refreshDays);
            AppendAuthCookie(token);
            AppendRefreshCookie(refreshToken, refreshDays);

            var frontendUrl = configuration["Frontend:RedirectUrl"];
            return string.IsNullOrWhiteSpace(frontendUrl) ? Ok() : Redirect(frontendUrl);
        }

        private void AppendAuthCookie(string token)
        {
            Response.Cookies.Append(
                "token",
                token,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = Request.IsHttps,
                    SameSite = SameSiteMode.Lax,
                    Domain = GetCookieDomain(),
                }
            );
        }

        // Mobile sessions get a longer runway before a full re-login is
        // needed — typing a password back in on a phone keyboard is enough
        // more annoying than on desktop that it's worth the two separate
        // config knobs rather than one value for both. Computed once per
        // request and threaded through explicitly (rather than each of
        // AppendRefreshCookie/GenerateRefreshTokenAsync re-deriving it) so
        // the cookie's expiry and the Redis TTL backing it can never drift
        // apart from each other.
        private int GetRefreshDays() =>
            IsMobileRequest()
                ? configuration.GetValue("Jwt:RefreshExpireDaysMobile", 90)
                : configuration.GetValue("Jwt:RefreshExpireDays", 30);

        private void AppendRefreshCookie(string refreshToken, int refreshDays)
        {
            Response.Cookies.Append(
                RefreshCookieName,
                refreshToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = Request.IsHttps,
                    SameSite = SameSiteMode.Lax,
                    // 限縮到 /api/auth/* 才會帶上這個 cookie，減少不必要的曝露面。
                    Path = RefreshCookiePath,
                    Expires = DateTimeOffset.UtcNow.AddDays(refreshDays),
                    Domain = GetCookieDomain(),
                }
            );
        }

        // 未設定時回傳 null（CookieOptions.Domain 預設行為，只回傳給發出 Cookie 的
        // 那個 host，本機開發不受影響）；設定後可讓同一個父網域下的其他子網域
        // （例如 Travel-Matching 的 API）收到這個 Cookie，達到跨服務共用登入狀態。
        private string? GetCookieDomain()
        {
            var domain = configuration["Cookie:Domain"];
            return string.IsNullOrWhiteSpace(domain) ? null : domain;
        }

        private string GetClientIp() =>
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        // Deliberately a plain substring sniff rather than a UA-parsing
        // library — the only thing this decides is which of two config
        // values to use for a cookie's lifetime, so a false positive/negative
        // on some obscure device just means that one login gets the other
        // tier's expiry, not a security or correctness issue worth a real
        // dependency over.
        private bool IsMobileRequest()
        {
            var ua = Request.Headers.UserAgent.ToString();
            return ua.Contains("Mobi", StringComparison.OrdinalIgnoreCase)
                || ua.Contains("Android", StringComparison.OrdinalIgnoreCase)
                || ua.Contains("iPhone", StringComparison.OrdinalIgnoreCase)
                || ua.Contains("iPad", StringComparison.OrdinalIgnoreCase);
        }
    }
}
