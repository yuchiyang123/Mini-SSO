using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Model.Entities;

namespace Mini_SSO.Services
{
    /// <param name="RefreshExpiresAt">
    /// 這顆 refresh token 實際的到期時間（已經算進絕對期限），cookie 的 Expires 要用
    /// 這個值，才不會跟 Redis 裡的 TTL 兜不起來。
    /// </param>
    public record TokenPair(string AccessToken, string RefreshToken, DateTimeOffset RefreshExpiresAt);

    public class AuthService(
        AuthContext context,
        IConfiguration configuration,
        TokenStore tokenStore,
        EmailService emailService,
        JwtSigningKeys jwtKeys,
        ILogger<AuthService> logger
    )
    {
        private const string AccountScope = "acct";
        private const string IpScope = "ip";

        // 同一個 refresh token 在這段時間內被用第二次，當成「兩個分頁同時 refresh」
        // 這種正常的競爭，只回 401；超過這段時間還有人拿舊 token 來用，才當成外洩。
        private static readonly TimeSpan RefreshReuseGrace = TimeSpan.FromSeconds(30);

        // 帳號不存在時拿來比對的假雜湊。少了這個，「帳號不存在」會因為跳過雜湊
        // 運算而明顯比「密碼錯誤」快，量回應時間就能分辨帳號存不存在。
        private static readonly Lazy<string> DummyPasswordHash = new(
            () => new PasswordHasher<Users>().HashPassword(null!, Guid.NewGuid().ToString())
        );

        private int MaxFailuresPerAccount =>
            configuration.GetValue("Lockout:MaxFailedAttemptsPerAccount", 5);
        private int MaxFailuresPerIp => configuration.GetValue("Lockout:MaxFailedAttemptsPerIp", 20);
        private TimeSpan LockoutWindow =>
            TimeSpan.FromMinutes(configuration.GetValue("Lockout:WindowMinutes", 10));
        private TimeSpan LockoutDuration =>
            TimeSpan.FromMinutes(configuration.GetValue("Lockout:LockMinutes", 10));

        private int RefreshAbsoluteDays => configuration.GetValue("Jwt:RefreshAbsoluteDays", 180);

        /// <summary>
        /// 帳密登入。失敗次數分兩層計算，而且都不會因為「登入成功」而被別人歸零：
        ///
        /// - 帳號層：同一個帳號不管從哪個 IP 來，連續錯 5 次就鎖 10 分鐘。擋的是
        ///   換 IP 繼續猜同一個帳號。只有「這個帳號自己」登入成功才會清掉。
        /// - IP 層：同一個 IP 在 10 分鐘內錯 20 次就鎖。擋的是同一個來源拿少數幾個
        ///   密碼去試一大堆帳號。門檻比帳號層寬，因為學校／公司常常很多人共用
        ///   一個對外 IP。成功登入不會清掉它——否則攻擊者只要穿插登入自己的帳號，
        ///   就永遠鎖不到。
        ///
        /// 帳號層的代價是別人可以故意打錯讓你暫時登不進去；第三方登入和忘記密碼
        /// 不受影響，重設密碼成功也會解鎖。
        /// </summary>
        public async Task<bool> LoginAsync(string userName, string password, string ipAddress)
        {
            var user = await context.Users.FirstOrDefaultAsync(x => x.UserName == userName);
            var accountKey = GetAccountKey(user, userName);

            await EnsureNotLockedOutAsync(accountKey, ipAddress);

            var hasher = new PasswordHasher<Users>();
            bool success;
            if (user?.PasswordHash is null)
            {
                hasher.VerifyHashedPassword(null!, DummyPasswordHash.Value, password);
                success = false;
            }
            else
            {
                success =
                    hasher.VerifyHashedPassword(user, user.PasswordHash, password)
                    != PasswordVerificationResult.Failed;
            }

            if (!success)
            {
                var accountLocked = await tokenStore.RecordLoginFailureAsync(
                    AccountScope,
                    accountKey,
                    MaxFailuresPerAccount,
                    LockoutWindow,
                    LockoutDuration
                );
                var ipLocked = await tokenStore.RecordLoginFailureAsync(
                    IpScope,
                    ipAddress,
                    MaxFailuresPerIp,
                    LockoutWindow,
                    LockoutDuration
                );

                logger.LogWarning(
                    "Login failed: user {UserId} from {Ip} (account locked: {AccountLocked}, ip locked: {IpLocked})",
                    user?.UserId,
                    ipAddress,
                    accountLocked,
                    ipLocked
                );
                throw new DomainValidationException("使用者帳號或是密碼錯誤");
            }

            await tokenStore.ClearLoginFailuresAsync(AccountScope, accountKey);

            // Correct password but unverified email — doesn't count as a failed
            // attempt, just blocks the session.
            if (!user!.EmailConfirmed)
            {
                throw new DomainValidationException(
                    new Dictionary<string, string[]>
                    {
                        [nameof(Users.EmailConfirmed)] = ["Email not confirmed."],
                    }
                );
            }

            logger.LogInformation("Login succeeded: user {UserId} from {Ip}", user.UserId, ipAddress);
            return true;
        }

        // 帳號存在就用 UserId 當 key，而不是使用者送來的字串：SQL Server 比對字串時
        // 不分大小寫、也會忽略結尾空白，"admin"、"ADMIN"、"admin " 打到的是同一個
        // 帳號，用原始字串當 key 的話每種寫法都各有 5 次機會。
        private static string GetAccountKey(Users? user, string userName) =>
            user is not null
                ? "u" + user.UserId.ToString("N")
                : "n"
                    + Convert.ToHexStringLower(
                        SHA256.HashData(Encoding.UTF8.GetBytes(userName.Trim().ToUpperInvariant()))
                    );

        private async Task EnsureNotLockedOutAsync(string accountKey, string ipAddress)
        {
            var accountLock = await tokenStore.GetLoginLockAsync(AccountScope, accountKey);
            var ipLock = await tokenStore.GetLoginLockAsync(IpScope, ipAddress);

            var remaining = (accountLock ?? TimeSpan.Zero) > (ipLock ?? TimeSpan.Zero) ? accountLock : ipLock;
            if (remaining is { } lockedFor && lockedFor > TimeSpan.Zero)
            {
                var retryAfterSeconds = (int)Math.Ceiling(lockedFor.TotalSeconds);
                throw new TooManyRequestsException(
                    $"登入失敗次數過多，請於 {retryAfterSeconds} 秒後再試。",
                    retryAfterSeconds
                );
            }
        }

        /// <summary>
        /// 撤銷一個 JWT（依 jti），存進 Redis 並設定 TTL = 這個 token 原本的到期時間，
        /// 讓它在自然過期前就失效，而不是像單純清 Cookie 那樣、token 本身在到期前
        /// 仍然有效。TTL 到了 Redis 自己會清掉，不需要額外的清理工作。
        /// </summary>
        public Task RevokeTokenAsync(string jti, DateTime expiresAtUtc) =>
            tokenStore.RevokeAccessTokenAsync(jti, expiresAtUtc);

        public Task<bool> IsTokenRevokedAsync(string jti) =>
            tokenStore.IsAccessTokenRevokedAsync(jti);

        /// <summary>
        /// JwtBearer 驗完簽章後呼叫：這顆 token 是否已經因為登出、改密碼、登出全部
        /// 裝置、或所屬的登入鏈被作廢而失效。
        /// </summary>
        public Task<bool> IsAccessTokenRejectedAsync(
            string jti,
            Guid userId,
            string? sessionId,
            long issuedAt
        ) => tokenStore.IsAccessTokenRejectedAsync(jti, userId, sessionId, issuedAt);

        /// <summary>
        /// 登入成功後開一條新的登入鏈：簽 access token + 第一顆 refresh token。
        /// refreshDays 由呼叫端決定（AuthController 依 User-Agent 判斷桌機/手機），
        /// 但不管之後 rotate 幾次，整條鏈最長只能活 Jwt:RefreshAbsoluteDays 天——
        /// 沒有這個上限的話，被偷走的 refresh token 只要定期換新就能永遠有效。
        /// </summary>
        public Task<TokenPair> IssueSessionAsync(Guid userId, int refreshDays)
        {
            var now = tokenStore.UnixNow();
            var session = new RefreshSession(
                userId,
                Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
                now,
                now + (long)RefreshAbsoluteDays * 86400
            );
            return IssueTokensAsync(session, refreshDays);
        }

        private async Task<TokenPair> IssueTokensAsync(RefreshSession session, int refreshDays)
        {
            var remaining = session.AbsoluteExpiresAt - tokenStore.UnixNow();
            var ttl = TimeSpan.FromSeconds(Math.Min((long)refreshDays * 86400, remaining));

            var refreshToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            await tokenStore.StoreRefreshTokenAsync(refreshToken, session, ttl);

            return new TokenPair(
                GenerateeToken(session.UserId.ToString(), session.FamilyId),
                refreshToken,
                tokenStore.UtcNow.Add(ttl)
            );
        }

        /// <summary>
        /// 用 refresh token 換一組新的 access token + refresh token（rotate：舊的
        /// 用完即作廢）。回傳 null 代表不存在/已過期/已用過/已被撤銷。
        ///
        /// 已經換過的 refresh token 又被拿來用（超過短暫的寬限期）時，代表這顆 token
        /// 同時在兩個地方手上——分不出哪邊是本人，所以把整條登入鏈作廢，兩邊都要
        /// 重新登入。只回 401 而不作廢的話，先搶到的那一方（可能就是攻擊者）手上
        /// 的新 token 會繼續有效。
        /// </summary>
        public async Task<TokenPair?> RefreshAsync(string refreshToken, int refreshDays)
        {
            var session = await tokenStore.TakeRefreshTokenAsync(refreshToken);
            if (session is null)
            {
                var used = await tokenStore.GetUsedRefreshTokenAsync(refreshToken);
                if (
                    used is not null
                    && tokenStore.UnixNow() - used.UsedAt > RefreshReuseGrace.TotalSeconds
                )
                {
                    await tokenStore.RevokeFamilyAsync(used.FamilyId, used.AbsoluteExpiresAt);
                    logger.LogWarning(
                        "Refresh token reuse detected — session {SessionId} revoked",
                        used.FamilyId
                    );
                }

                return null;
            }

            if (session.AbsoluteExpiresAt <= tokenStore.UnixNow())
            {
                return null;
            }

            if (
                await tokenStore.IsFamilyRevokedAsync(session.FamilyId)
                || session.FamilyIssuedAt < await tokenStore.GetUserRevokedBeforeAsync(session.UserId)
                || !await context.Users.AnyAsync(u => u.UserId == session.UserId)
            )
            {
                return null;
            }

            // 墓碑留到這顆 token 自己本來會過期的時間就夠了：再之後拿來用，
            // 不管有沒有墓碑結果都是 401。
            await tokenStore.MarkRefreshTokenUsedAsync(
                refreshToken,
                session,
                TimeSpan.FromDays(refreshDays)
            );

            return await IssueTokensAsync(session, refreshDays);
        }

        /// <summary>作廢這顆 refresh token 所屬的整條登入鏈。</summary>
        public async Task RevokeRefreshTokenAsync(string refreshToken)
        {
            var session = await tokenStore.TakeRefreshTokenAsync(refreshToken);
            if (session is not null)
            {
                await tokenStore.RevokeFamilyAsync(session.FamilyId, session.AbsoluteExpiresAt);
            }
        }

        /// <summary>
        /// 登出：手上有什麼就撤銷什麼。access token 已經過期（所以 jti 是 null）
        /// 也沒關係，只靠 refresh token 一樣能把這條登入鏈作廢。
        /// </summary>
        public async Task LogoutAsync(
            string? jti,
            DateTime? accessTokenExpiresAtUtc,
            string? sessionId,
            string? refreshToken
        )
        {
            if (!string.IsNullOrEmpty(jti) && accessTokenExpiresAtUtc is { } expiresAt)
            {
                await tokenStore.RevokeAccessTokenAsync(jti, expiresAt);
            }

            var session = string.IsNullOrEmpty(refreshToken)
                ? null
                : await tokenStore.TakeRefreshTokenAsync(refreshToken);

            if (session is not null)
            {
                await tokenStore.RevokeFamilyAsync(session.FamilyId, session.AbsoluteExpiresAt);
            }
            else if (!string.IsNullOrEmpty(sessionId))
            {
                await tokenStore.RevokeFamilyAsync(
                    sessionId,
                    tokenStore.UnixNow() + (long)RefreshAbsoluteDays * 86400
                );
            }
        }

        /// <summary>
        /// 讓這個使用者目前所有裝置上的登入全部失效（改密碼、「登出全部裝置」）。
        /// </summary>
        public Task RevokeAllSessionsAsync(Guid userId)
        {
            logger.LogInformation("All sessions revoked for user {UserId}", userId);
            return tokenStore.RevokeAllForUserAsync(userId, TimeSpan.FromDays(RefreshAbsoluteDays + 1));
        }

        public async Task<Guid> GetIdByUserName(string userName)
        {
            return await context
                .Users.Where(x => x.UserName == userName)
                .Select(x => x.UserId)
                .FirstOrDefaultAsync();
        }

        public async Task<bool> ValidUserName(string userName)
        {
            var isRepeat = await context.Users.AnyAsync(x => x.UserName == userName);
            return !isRepeat;
        }

        public async Task<CurrentUserDto> GetCurrentUserAsync(Guid userId)
        {
            var user =
                await context
                    .Users.Include(u => u.UserLogins)
                    .FirstOrDefaultAsync(u => u.UserId == userId)
                ?? throw new DomainNotFoundException(nameof(Users), userId);

            return new CurrentUserDto
            {
                UserId = user.UserId,
                UserName = user.UserName,
                Email = user.Email,
                HasPassword = user.PasswordHash is not null,
                LinkedProviders = user.UserLogins.Select(l => l.Provider.ToString()).ToList(),
            };
        }

        /// <param name="sessionId">
        /// 這顆 access token 所屬的登入鏈（refresh token family），寫進 sid claim，
        /// 整條鏈被作廢時連帶讓它失效。
        /// </param>
        public string GenerateeToken(string userId, string? sessionId = null)
        {
            var jwtConfig = configuration.GetSection("Jwt");
            var now = tokenStore.UtcNow.UtcDateTime;

            var claims = new List<Claim>
            {
                new(JwtRegisteredClaimNames.Sub, userId),
                new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                // iat：改密碼／登出全部裝置時，靠它判斷「這顆是不是在那之前簽的」。
                new(
                    JwtRegisteredClaimNames.Iat,
                    new DateTimeOffset(now).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
                    ClaimValueTypes.Integer64
                ),
            };
            if (!string.IsNullOrEmpty(sessionId))
            {
                claims.Add(new Claim(JwtRegisteredClaimNames.Sid, sessionId));
            }

            var token = new JwtSecurityToken(
                issuer: jwtConfig["Issuer"],
                audience: jwtConfig["Audience"],
                claims: claims,
                expires: now.AddMinutes(
                    double.Parse(jwtConfig["ExpireMinutes"]!, CultureInfo.InvariantCulture)
                ),
                signingCredentials: jwtKeys.Credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        // 註冊後一直沒驗證信箱的帳號，超過這段時間就視為棄置，別人可以用同一個
        // 帳號名稱／信箱重新註冊。沒有這個期限的話，任何人都能拿別人的信箱先註冊
        // 一個永遠不會驗證的帳號，讓信箱的主人之後註冊時只會看到「信箱已被使用」。
        private static readonly TimeSpan UnverifiedAccountTtl = TimeSpan.FromHours(24);

        public async Task CreateUserAsync(CreateUserDto userDto)
        {
            PasswordPolicy.Ensure(userDto.Password, userDto.UserName);

            await RemoveAbandonedUnverifiedAccountsAsync(userDto.UserName, userDto.Email);

            var now = tokenStore.UtcNow.UtcDateTime;
            var entity = new Users
            {
                UserName = userDto.UserName,
                Email = userDto.Email,
                EmailConfirmed = false,
                // 明確寫入而不是靠資料庫的預設值，上面判斷「棄置多久」才有一致的
                // 時間基準（UTC）。
                CreateAt = now,
                UpdateAt = now,
            };
            var hasher = new PasswordHasher<Users>();
            entity.PasswordHash = hasher.HashPassword(entity, userDto.Password);
            context.Users.Add(entity);
            try
            {
                await context.SaveChangesAsync();
            }
            catch (DbUpdateException ex)
                when (ex.InnerException is SqlException { Number: 2601 or 2627 } sqlEx) // 違反唯一性
            {
                // Both UserName and Email have unique indexes, so this same catch fires
                // for either — but the two need different messages. SQL Server's error
                // text names the index (IX_Users_Email vs IX_Users_UserName); relying on
                // that instead of guessing kept this returning "Username already exists"
                // for a duplicate *email* until it was caught while testing J-learning's
                // registration flow.
                var field = sqlEx.Message.Contains("IX_Users_Email", StringComparison.OrdinalIgnoreCase)
                    ? nameof(userDto.Email)
                    : nameof(userDto.UserName);
                var message = field == nameof(userDto.Email)
                    ? "Email already in use."
                    : "Username already exists.";

                throw new DomainValidationException(
                    new Dictionary<string, string[]> { [field] = [message] }
                );
            }

            logger.LogInformation("Account registered: user {UserId}", entity.UserId);
            await SendEmailConfirmationAsync(entity.UserId, entity.Email);
        }

        private async Task RemoveAbandonedUnverifiedAccountsAsync(string userName, string email)
        {
            var cutoff = tokenStore.UtcNow.UtcDateTime - UnverifiedAccountTtl;
            var abandoned = await context
                .Users.Where(u =>
                    !u.EmailConfirmed
                    && u.CreateAt > DateTime.MinValue
                    && u.CreateAt < cutoff
                    && (u.UserName == userName || u.Email == email)
                )
                .ToListAsync();

            if (abandoned.Count == 0)
            {
                return;
            }

            foreach (var user in abandoned)
            {
                await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);
                logger.LogInformation("Removed abandoned unverified account {UserId}", user.UserId);
            }

            context.Users.RemoveRange(abandoned);
            await context.SaveChangesAsync();
        }

        private static readonly TimeSpan CodeTtl = TimeSpan.FromMinutes(30);

        // 同一個收件信箱最快 60 秒一封、一小時最多 5 封（驗證信跟重設信合併計算）。
        private static readonly TimeSpan EmailCooldown = TimeSpan.FromSeconds(60);
        private const int MaxEmailsPerHour = 5;

        // 6-digit numeric — short enough to type by hand instead of clicking a link.
        // A link only makes sense for a single frontend (it has to redirect
        // somewhere); this API serves several, and Frontend:RedirectUrl only
        // supports one hardcoded destination (see the OAuth callback's existing
        // limitation) — a code sidesteps that entirely since confirmation happens
        // on whichever frontend the user is already on, not wherever the link says.
        //
        // RandomNumberGenerator, not Random.Shared: 這組碼是用來證明「你收得到這個
        // 信箱」的憑證，Random 的輸出是可以從前幾次的結果推算出來的。
        private static string GenerateCode() =>
            RandomNumberGenerator.GetInt32(100_000, 1_000_000).ToString(CultureInfo.InvariantCulture);

        private async Task SendEmailConfirmationAsync(Guid userId, string email)
        {
            // 先確認這個信箱現在可以收信，再產生新的碼——反過來的話，被冷卻擋下來的
            // 那次請求會把使用者信箱裡那組還有效的碼蓋掉，卻沒有寄出新的。
            if (!await tokenStore.TryAcquireEmailSlotAsync(email, EmailCooldown, MaxEmailsPerHour))
            {
                logger.LogWarning("Email throttled for user {UserId} (confirmation)", userId);
                return;
            }

            var code = GenerateCode();
            await tokenStore.StoreEmailConfirmCodeAsync(userId, code, CodeTtl);
            await emailService.SendEmailConfirmationAsync(email, code);
        }

        /// <summary>
        /// 重新寄一次驗證碼（信件被略過、驗證碼過期等情況）。帳號不存在或已經驗證過
        /// 都直接回傳，不透露帳號存在與否，也不寄信。
        /// </summary>
        public async Task ResendEmailConfirmationAsync(string userName)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null || user.EmailConfirmed)
            {
                return;
            }

            await SendEmailConfirmationAsync(user.UserId, user.Email);
        }

        private const int MaxCodeAttempts = 5;

        /// <summary>
        /// 驗證信箱驗證碼；成功會把該使用者的 EmailConfirmed 設成 true 並回傳 true，
        /// 帳號不存在/驗證碼不存在或過期/兩者不相符都回傳 false。
        ///
        /// 6 碼數字只有 900,000 種組合，沒有嘗試次數限制的話用腳本硬猜幾小時內就能
        /// 猜中——跟登入的鎖定是分開的機制，這裡鎖同一個使用者最多錯 5 次，錯滿
        /// 就直接把碼作廢，逼對方回頭寄新的一組（而不是無限重試同一組碼）。
        /// </summary>
        public async Task<bool> ConfirmEmailAsync(string userName, string code)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null)
            {
                return false;
            }

            var stored = await tokenStore.GetEmailConfirmCodeAsync(user.UserId);
            if (stored is null)
            {
                return false;
            }

            var matches = CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(stored),
                Encoding.UTF8.GetBytes(code)
            );
            if (!matches)
            {
                var attempts = await tokenStore.IncrementEmailConfirmAttemptsAsync(user.UserId, CodeTtl);
                if (attempts >= MaxCodeAttempts)
                {
                    await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);
                    logger.LogWarning(
                        "Email confirmation code revoked after too many wrong attempts: user {UserId}",
                        user.UserId
                    );
                }
                return false;
            }

            await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);
            user.EmailConfirmed = true;
            await context.SaveChangesAsync();
            logger.LogInformation("Email confirmed: user {UserId}", user.UserId);
            return true;
        }

        private static readonly TimeSpan PasswordResetLinkTtl = TimeSpan.FromHours(24);
        private static readonly TimeSpan PasswordResetActiveTtl = TimeSpan.FromMinutes(5);

        /// <summary>
        /// 寄一封忘記密碼信，內含連結（不是驗證碼）——跟信箱驗證不同，這裡刻意用連結：
        /// 忘記密碼一定是從某個前端（使用者當下在的那個網站）發起的，所以知道要導回
        /// 哪裡，不像信箱驗證/OAuth callback 那樣有「同一個 API 服務多個前端、不知道
        /// 導去哪」的問題。redirectBaseUrl 由前端帶來，但只信任 CORS 白名單裡的網域，
        /// 避免被拿來做開放重導向（open redirect）攻擊。
        ///
        /// 連結 24 小時內有效，但只是「還沒開封」的效期；一旦打開（呼叫
        /// ActivatePasswordResetTokenAsync）就會縮短成 5 分鐘內要送出新密碼，逾時或
        /// 用過一次就失效。申請新連結會讓上一封信裡的連結立刻失效。
        ///
        /// 帳號不存在、或是純 SSO 帳號（沒有密碼可重設）都直接回傳，不透露帳號是否
        /// 存在，也不寄信。
        /// </summary>
        public async Task ForgotPasswordAsync(string userName, string redirectBaseUrl)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null || user.PasswordHash is null)
            {
                return;
            }

            if (!await tokenStore.TryAcquireEmailSlotAsync(user.Email, EmailCooldown, MaxEmailsPerHour))
            {
                logger.LogWarning("Email throttled for user {UserId} (password reset)", user.UserId);
                return;
            }

            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            await tokenStore.StorePasswordResetTokenAsync(token, user.UserId, PasswordResetLinkTtl);

            var resetUrl = $"{redirectBaseUrl.TrimEnd('/')}/reset-password?token={token}";
            await emailService.SendPasswordResetAsync(user.Email, resetUrl);
            logger.LogInformation("Password reset requested: user {UserId}", user.UserId);
        }

        /// <summary>
        /// 使用者點開信裡的連結時呼叫——把 token 從「24 小時內有效」縮短成「5 分鐘內
        /// 要完成」，回傳 true 代表 token 有效、前端可以顯示設定新密碼的表單。
        /// 重複呼叫不會重新計時。
        /// </summary>
        public Task<bool> ActivatePasswordResetTokenAsync(string token) =>
            tokenStore.ActivatePasswordResetTokenAsync(token, PasswordResetActiveTtl);

        /// <summary>
        /// 用忘記密碼連結裡的 token 設定新密碼。成功回傳 true；token 不存在/過期都
        /// 回傳 false。成功後 token 立刻作廢（單次使用），並把該帳號視為已驗證
        /// 信箱——連結是寄到註冊信箱的，點得到就等於信箱本來就是對的。
        ///
        /// 改完密碼會讓這個帳號所有既有的登入全部失效：會來重設密碼，很可能就是
        /// 因為懷疑帳號被別人登入了，舊的 session 留著等於沒改。
        /// </summary>
        public async Task<bool> ResetPasswordAsync(string token, string newPassword)
        {
            // 先檢查密碼政策再消耗 token：密碼太弱被擋下來時，同一個連結還能再試。
            PasswordPolicy.Ensure(newPassword);

            var userId = await tokenStore.GetUserIdForPasswordResetTokenAsync(token);
            if (userId is null)
            {
                return false;
            }

            var user = await context.Users.FindAsync(userId.Value);
            if (user is null)
            {
                return false;
            }

            PasswordPolicy.Ensure(newPassword, user.UserName);

            // 到這裡才真的消耗 token。取出並刪除是原子操作，同一個連結就算被同時
            // 送出兩次，也只有一次會成功。
            if (await tokenStore.TakePasswordResetTokenAsync(token) is null)
            {
                return false;
            }

            var hasher = new PasswordHasher<Users>();
            user.PasswordHash = hasher.HashPassword(user, newPassword);
            user.EmailConfirmed = true;
            await context.SaveChangesAsync();

            await RevokeAllSessionsAsync(user.UserId);
            await tokenStore.ClearLoginLockAsync(AccountScope, GetAccountKey(user, user.UserName));
            await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);

            logger.LogInformation("Password reset completed: user {UserId}", user.UserId);
            return true;
        }

        /// <summary>
        /// 依外部登入資訊找出（或建立）對應的本地使用者，並回傳其 UserId。
        /// 已綁定過 -> 直接回傳；Email 已存在 -> 綁定到既有帳號；否則建立新帳號（無密碼）。
        ///
        /// 呼叫端必須保證 email 是 provider 驗證過的（見 Program.cs 兩個 provider 的
        /// OnCreatingTicket）——這裡是直接拿 email 去對既有帳號的。
        /// </summary>
        public async Task<Guid> ExternalLoginAsync(
            ProviderEnums provider,
            string providerKey,
            string email,
            string? displayName
        )
        {
            var existingLogin = await context.UserLogins.FirstOrDefaultAsync(l =>
                l.Provider == provider && l.ProviderKey == providerKey
            );

            if (existingLogin is not null)
            {
                return existingLogin.UserId;
            }

            var user = await context.Users.FirstOrDefaultAsync(u => u.Email == email);

            if (user is null)
            {
                var now = tokenStore.UtcNow.UtcDateTime;
                user = new Users
                {
                    UserName = await GenerateUniqueUserNameAsync(email, displayName),
                    Email = email,
                    PasswordHash = null,
                    CreateAt = now,
                    UpdateAt = now,
                };
                context.Users.Add(user);
            }
            else if (!user.EmailConfirmed)
            {
                // 這個帳號是用帳密註冊的，但註冊的人從來沒證明過信箱是他的；現在
                // provider 證明了「正在登入的這個人」才是信箱的主人。當初設的密碼
                // 不能留著——那可能是別人搶先用這個信箱註冊時設的，留著的話對方
                // 之後就能用那組密碼登進這個帳號。
                user.PasswordHash = null;
                user.EmailConfirmed = true;
                await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);
                logger.LogWarning(
                    "External login linked to an unverified account — existing password discarded: user {UserId}",
                    user.UserId
                );
            }

            context.UserLogins.Add(
                new UserLogin
                {
                    Provider = provider,
                    ProviderKey = providerKey,
                    User = user,
                }
            );

            try
            {
                await context.SaveChangesAsync();
            }
            catch (DbUpdateException ex)
                when (ex.InnerException is SqlException { Number: 2601 or 2627 })
            {
                throw new DomainValidationException(
                    "This external account could not be linked due to a conflicting record; please try again."
                );
            }

            logger.LogInformation(
                "External login linked: {Provider} -> user {UserId}",
                provider,
                user.UserId
            );
            return user.UserId;
        }

        private async Task<string> GenerateUniqueUserNameAsync(string email, string? displayName)
        {
            var baseSource = !string.IsNullOrWhiteSpace(displayName)
                ? displayName
                : email.Split('@')[0];
            var baseName = new string(baseSource.Where(char.IsLetterOrDigit).ToArray());
            if (string.IsNullOrEmpty(baseName))
            {
                baseName = "user";
            }

            var candidate = baseName;
            var suffix = 0;
            while (await context.Users.AnyAsync(u => u.UserName == candidate))
            {
                suffix++;
                candidate = $"{baseName}{suffix}";
            }

            return candidate;
        }
    }
}
