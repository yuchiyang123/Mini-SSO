using System.ComponentModel.DataAnnotations;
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
        ExternalProviderAvailability providerAvailability,
        IWebHostEnvironment environment
    ) : ControllerBase
    {
        public const string AccessCookieName = "token";

        private const string ExternalCookieScheme = "ExternalCookie";
        private const string RefreshCookieName = "sso_refresh";
        private const string RefreshCookiePath = "/api/auth";

        // 舊版的 refresh cookie：名稱不同，而且帶了 Cookie:Domain（整個父網域都收得到）。
        // 現在已經不會再發這顆，只剩下「看到就清掉」的收尾邏輯。
        private const string LegacyRefreshCookieName = "refresh_token";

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
                    Secure = UseSecureCookies(),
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
                AppendSessionCookies(await service.IssueSessionAsync(userId, GetRefreshDays()));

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
            var tokens = string.IsNullOrEmpty(refreshToken)
                ? null
                : await service.RefreshAsync(refreshToken, GetRefreshDays());

            if (tokens is null)
            {
                DeleteRefreshCookies();
                return Unauthorized();
            }

            AppendSessionCookies(tokens);
            return Ok();
        }

        /// <summary>
        /// 登出。刻意不加 [Authorize]：access token 過期之後使用者一樣要能登出，
        /// 這時候靠 refresh cookie 把整條登入鏈作廢。手上兩種 token 都沒有也回 200
        /// ——反正結果一樣是「已登出」。
        /// </summary>
        [HttpPost("logout")]
        [ApiAntiforgery]
        public async Task<IActionResult> Logout()
        {
            string? jti = null;
            string? sessionId = null;
            DateTime? expiresAtUtc = null;

            if (User.Identity?.IsAuthenticated == true)
            {
                jti = User.FindFirstValue(JwtRegisteredClaimNames.Jti);
                sessionId = GetSessionId(User);
                if (long.TryParse(User.FindFirstValue(JwtRegisteredClaimNames.Exp), out var exp))
                {
                    expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(exp).UtcDateTime;
                }
            }

            await service.LogoutAsync(jti, expiresAtUtc, sessionId, Request.Cookies[RefreshCookieName]);

            DeleteSessionCookies();
            return Ok();
        }

        /// <summary>
        /// 登出全部裝置：讓這個帳號目前在所有瀏覽器／裝置上的登入全部失效
        /// （包含現在這一個）。懷疑帳號被別人登入時用。
        /// </summary>
        [HttpPost("logout-all")]
        [Authorize]
        [ApiAntiforgery]
        public async Task<IActionResult> LogoutAll()
        {
            if (GetUserId(User) is not { } userId)
            {
                return Unauthorized();
            }

            await service.RevokeAllSessionsAsync(userId);

            DeleteSessionCookies();
            return Ok();
        }

        // 註冊會寄一封驗證信到「呼叫的人指定的」信箱，所以跟另外兩支寄信端點
        // 套用同一組限流，否則這支就是最方便的信件轟炸入口。
        [HttpPost("create")]
        [ApiAntiforgery]
        [EnableRateLimiting("email")]
        public async Task<ActionResult> Create(CreateUserDto userDto)
        {
            await service.CreateUserAsync(userDto);
            return Ok();
        }

        // 這支本質上就是在回答「這個帳號存不存在」（註冊表單即時檢查需要），
        // 沒辦法做成不透露，只能限制查詢速度，讓它沒辦法拿來大量枚舉帳號。
        [HttpGet("valid/username")]
        [EnableRateLimiting("lookup")]
        public async Task<bool> ValidUserName([FromQuery, StringLength(100, MinimumLength = 1)] string username)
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
            if (GetUserId(User) is not { } userId)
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
            AppendSessionCookies(await service.IssueSessionAsync(userId, GetRefreshDays()));

            var frontendUrl = configuration["Frontend:RedirectUrl"];
            return string.IsNullOrWhiteSpace(frontendUrl) ? Ok() : Redirect(frontendUrl);
        }

        public static Guid? GetUserId(ClaimsPrincipal user) =>
            Guid.TryParse(
                user.FindFirstValue(ClaimTypes.NameIdentifier)
                    ?? user.FindFirstValue(JwtRegisteredClaimNames.Sub),
                out var userId
            )
                ? userId
                : null;

        public static string? GetSessionId(ClaimsPrincipal user) =>
            user.FindFirstValue(JwtRegisteredClaimNames.Sid) ?? user.FindFirstValue(ClaimTypes.Sid);

        private void AppendSessionCookies(TokenPair tokens)
        {
            DeleteLegacyRefreshCookie();
            // 一定要排在下面真正那顆 refresh cookie「之前」：同名的 Set-Cookie，
            // 瀏覽器是照順序處理的。
            ExpireRefreshCookieVariants(includeCurrent: false);

            Response.Cookies.Append(
                AccessCookieName,
                tokens.AccessToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = UseSecureCookies(),
                    SameSite = SameSiteMode.Lax,
                    Domain = GetCookieDomain(),
                }
            );

            Response.Cookies.Append(
                RefreshCookieName,
                tokens.RefreshToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = UseSecureCookies(),
                    SameSite = SameSiteMode.Lax,
                    // 限縮到 /api/auth/* 才會帶上這個 cookie，減少不必要的曝露面。
                    Path = RefreshCookiePath,
                    Expires = tokens.RefreshExpiresAt,
                    // 預設「不」設 Domain：access token 要給父網域下的其他服務驗證
                    // 身分所以共用，但 refresh token 只有 Mini-SSO 自己的 /refresh、
                    // /logout 用得到。設了 Domain 的話，父網域下任何一個子站只要有
                    // /api/auth/* 路徑，就會收到這顆可以用幾十天的 token。
                    // 例外是「各個前端把 /api/auth 反向代理到自己網域底下」的部署：
                    // 不共用的話每個前端各有一顆，換站之後就沒辦法自動續期。那種
                    // 部署用 Cookie:RefreshDomain 明確指定要共用的父網域。
                    Domain = GetRefreshCookieDomain(),
                }
            );
        }

        private void DeleteSessionCookies()
        {
            // Delete() must be called with the exact same Domain/Path the cookie was
            // set with, or the browser treats it as a different cookie and silently
            // keeps the original one around until it naturally expires — logout
            // would look like it worked but the JWT would stay valid on every
            // service under the shared parent domain.
            Response.Cookies.Delete(AccessCookieName, new CookieOptions { Domain = GetCookieDomain() });
            DeleteRefreshCookies();
        }

        private void DeleteRefreshCookies()
        {
            ExpireRefreshCookieVariants(includeCurrent: true);
            DeleteLegacyRefreshCookie();
        }

        /// <summary>
        /// refresh cookie 可能以三種 Domain 存在瀏覽器裡：沒有 Domain（只屬於這個
        /// host）、Cookie:Domain、Cookie:RefreshDomain——設定改過之後，舊設定發出去
        /// 的那顆還會留著。同名但 Domain 不同的 cookie 瀏覽器會「兩顆都送」，後端
        /// 讀到哪顆不一定，讀到舊的那顆就會一直 401。所以發新的、或登出時，把不是
        /// 目前設定的那幾種一起清掉。
        ///
        /// 用 Append 一顆已過期的 cookie 而不是 Response.Cookies.Delete()：Delete
        /// 會順手把同名、同 Path 的其他 Set-Cookie 從回應裡拿掉，這裡要同時送出
        /// 好幾顆同名的，不能被它吃掉。
        /// </summary>
        private void ExpireRefreshCookieVariants(bool includeCurrent)
        {
            // 瀏覽器沒帶 refresh cookie 來，就沒有舊的要清。
            if (!includeCurrent && !Request.Cookies.ContainsKey(RefreshCookieName))
            {
                return;
            }

            var current = GetRefreshCookieDomain();
            var variants = new HashSet<string?>(StringComparer.OrdinalIgnoreCase)
            {
                null,
                GetCookieDomain(),
                current,
            };

            foreach (var domain in variants)
            {
                if (!includeCurrent && string.Equals(domain, current, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                Response.Cookies.Append(
                    RefreshCookieName,
                    string.Empty,
                    new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = UseSecureCookies(),
                        SameSite = SameSiteMode.Lax,
                        Path = RefreshCookiePath,
                        Domain = domain,
                        Expires = DateTimeOffset.UnixEpoch,
                    }
                );
            }
        }

        private void DeleteLegacyRefreshCookie()
        {
            if (Request.Cookies.ContainsKey(LegacyRefreshCookieName))
            {
                Response.Cookies.Delete(
                    LegacyRefreshCookieName,
                    new CookieOptions { Path = RefreshCookiePath, Domain = GetCookieDomain() }
                );
            }
        }

        // 正式環境一律加 Secure，不看這個請求本身是不是 HTTPS：原本是依
        // Request.IsHttps 動態決定，但那個值來自反向代理轉來的 X-Forwarded-Proto，
        // 只要有一個請求不小心走了 HTTP（或 header 沒轉好），登入 cookie 就會以
        // 「可以走明文傳輸」的狀態發出去。只有本機開發（Development）才跟著請求走。
        // 真的需要在正式環境走純 HTTP（例如內網測試）時，設 Cookie:AlwaysSecure=false。
        private bool UseSecureCookies()
        {
            if (Request.IsHttps)
            {
                return true;
            }

            return configuration.GetValue<bool?>("Cookie:AlwaysSecure") ?? !environment.IsDevelopment();
        }

        // Mobile sessions get a longer runway before a full re-login is
        // needed — typing a password back in on a phone keyboard is enough
        // more annoying than on desktop that it's worth the two separate
        // config knobs rather than one value for both. The cookie's expiry
        // comes back from AuthService (TokenPair.RefreshExpiresAt) rather than
        // being re-derived here, so it can never drift apart from the Redis
        // TTL backing it — including when the absolute session limit cuts it
        // shorter than this many days.
        private int GetRefreshDays() =>
            IsMobileRequest()
                ? configuration.GetValue("Jwt:RefreshExpireDaysMobile", 90)
                : configuration.GetValue("Jwt:RefreshExpireDays", 30);

        // 未設定時回傳 null（CookieOptions.Domain 預設行為，只回傳給發出 Cookie 的
        // 那個 host，本機開發不受影響）；設定後可讓同一個父網域下的其他子網域
        // （例如 Travel-Matching 的 API）收到這個 Cookie，達到跨服務共用登入狀態。
        private string? GetCookieDomain()
        {
            var domain = configuration["Cookie:Domain"];
            return string.IsNullOrWhiteSpace(domain) ? null : domain;
        }

        // 未設定（預設）= refresh cookie 只回給發出它的那個 host。
        private string? GetRefreshCookieDomain()
        {
            var domain = configuration["Cookie:RefreshDomain"];
            return string.IsNullOrWhiteSpace(domain) ? null : domain;
        }

        private string GetClientIp() =>
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        // Deliberately a plain substring sniff rather than a UA-parsing
        // library — the only thing this decides is which of two config
        // values to use for a cookie's lifetime, so a false positive/negative
        // on some obscure device just means that one login gets the other
        // tier's expiry, not a security or correctness issue worth a real
        // dependency over. (The User-Agent is client-controlled, so anyone can
        // ask for the longer tier — Jwt:RefreshAbsoluteDays is what actually
        // bounds how long a session can live.)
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
