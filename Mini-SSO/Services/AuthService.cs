using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Model.Entities;

namespace Mini_SSO.Services
{
    public record TokenPair(string AccessToken, string RefreshToken);

    public class AuthService(
        AuthContext context,
        IConfiguration configuration,
        TokenStore tokenStore,
        EmailService emailService
    )
    {
        public readonly IConfiguration _configuration = configuration;

        private const int MaxFailedAttempts = 5;
        private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(10);

        public async Task<bool> LoginAsync(string userName, string password, string ipAddress)
        {
            await EnsureNotLockedOutAsync(ipAddress);

            var user = await context.Users.FirstOrDefaultAsync(x => x.UserName == userName);
            var hasher = new PasswordHasher<Users>();
            var success =
                user?.PasswordHash is not null
                && hasher.VerifyHashedPassword(user, user.PasswordHash, password)
                    != PasswordVerificationResult.Failed;

            await RecordLoginAttemptAsync(ipAddress, success);

            if (!success)
            {
                throw new DomainValidationException("使用者帳號或是密碼錯誤");
            }

            // Correct password but unverified email — doesn't count as a failed
            // attempt above (it was recorded as success), just blocks the session.
            if (!user!.EmailConfirmed)
            {
                throw new DomainValidationException(
                    new Dictionary<string, string[]>
                    {
                        [nameof(Users.EmailConfirmed)] = ["Email not confirmed."],
                    }
                );
            }

            return true;
        }

        private async Task EnsureNotLockedOutAsync(string ipAddress)
        {
            var attempt = await context.LoginAttempts.FirstOrDefaultAsync(a =>
                a.IpAddress == ipAddress
            );

            if (attempt?.LockedUntil is { } lockedUntil && lockedUntil > DateTime.UtcNow)
            {
                var retryAfterSeconds = (int)
                    Math.Ceiling((lockedUntil - DateTime.UtcNow).TotalSeconds);
                throw new TooManyRequestsException(
                    $"登入失敗次數過多，請於 {retryAfterSeconds} 秒後再試。",
                    retryAfterSeconds
                );
            }
        }

        private async Task RecordLoginAttemptAsync(string ipAddress, bool success)
        {
            var attempt = await context.LoginAttempts.FirstOrDefaultAsync(a =>
                a.IpAddress == ipAddress
            );

            if (attempt is null)
            {
                attempt = new LoginAttempt { IpAddress = ipAddress };
                context.LoginAttempts.Add(attempt);
            }

            attempt.LastAttemptAt = DateTime.UtcNow;

            if (success)
            {
                attempt.FailedCount = 0;
                attempt.LockedUntil = null;
            }
            else
            {
                attempt.FailedCount++;
                if (attempt.FailedCount >= MaxFailedAttempts)
                {
                    attempt.LockedUntil = DateTime.UtcNow.Add(LockoutDuration);
                    attempt.FailedCount = 0;
                }
            }

            await context.SaveChangesAsync();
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
        /// 產生一個新的 refresh token（存在 Redis，值 -> UserId），存活時間由
        /// Jwt:RefreshExpireDays 決定。
        /// </summary>
        public async Task<string> GenerateRefreshTokenAsync(Guid userId)
        {
            var refreshToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            var refreshDays = _configuration.GetValue("Jwt:RefreshExpireDays", 30);
            await tokenStore.StoreRefreshTokenAsync(
                refreshToken,
                userId,
                TimeSpan.FromDays(refreshDays)
            );
            return refreshToken;
        }

        /// <summary>
        /// 用 refresh token 換一組新的 access token + refresh token（rotate：舊的
        /// refresh token 用完即撤銷，防止同一個 refresh token 被重複使用）。
        /// 回傳 null 代表 refresh token 不存在/已過期/已用過。
        /// </summary>
        public async Task<TokenPair?> RefreshAsync(string refreshToken)
        {
            var userId = await tokenStore.GetUserIdForRefreshTokenAsync(refreshToken);
            if (userId is null)
            {
                return null;
            }

            await tokenStore.RevokeRefreshTokenAsync(refreshToken);

            var newAccessToken = GenerateeToken(userId.Value.ToString());
            var newRefreshToken = await GenerateRefreshTokenAsync(userId.Value);

            return new TokenPair(newAccessToken, newRefreshToken);
        }

        public Task RevokeRefreshTokenAsync(string refreshToken) =>
            tokenStore.RevokeRefreshTokenAsync(refreshToken);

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

        public string GenerateeToken(string userId)
        {
            var jwtConfig = _configuration.GetSection("Jwt");
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtConfig["Key"]!));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, userId),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            };

            var token = new JwtSecurityToken(
                issuer: jwtConfig["Issuer"],
                audience: jwtConfig["Audience"],
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(double.Parse(jwtConfig["ExpireMinutes"]!)),
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        public async Task CreateUserAsync(CreateUserDto userDto)
        {
            var entity = new Users
            {
                UserName = userDto.UserName,
                Email = userDto.Email,
                EmailConfirmed = false,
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

            await SendEmailConfirmationAsync(entity.UserId, entity.Email);
        }

        private static readonly TimeSpan CodeTtl = TimeSpan.FromMinutes(30);

        // 6-digit numeric — short enough to type by hand instead of clicking a link.
        // A link only makes sense for a single frontend (it has to redirect
        // somewhere); this API serves several, and Frontend:RedirectUrl only
        // supports one hardcoded destination (see the OAuth callback's existing
        // limitation) — a code sidesteps that entirely since confirmation happens
        // on whichever frontend the user is already on, not wherever the link says.
        private static string GenerateCode() => Random.Shared.Next(100_000, 1_000_000).ToString();

        private async Task SendEmailConfirmationAsync(Guid userId, string email)
        {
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

        /// <summary>
        /// 驗證信箱驗證碼；成功會把該使用者的 EmailConfirmed 設成 true 並回傳 true，
        /// 帳號不存在/驗證碼不存在或過期/兩者不相符都回傳 false。
        /// </summary>
        public async Task<bool> ConfirmEmailAsync(string userName, string code)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null)
            {
                return false;
            }

            var stored = await tokenStore.GetEmailConfirmCodeAsync(user.UserId);
            if (stored is null || stored != code)
            {
                return false;
            }

            await tokenStore.RevokeEmailConfirmCodeAsync(user.UserId);
            user.EmailConfirmed = true;
            await context.SaveChangesAsync();
            return true;
        }

        /// <summary>
        /// 寄一組忘記密碼驗證碼。帳號不存在、或是純 SSO 帳號（沒有密碼可重設）都直接
        /// 回傳，不透露帳號存在與否，也不寄信。
        /// </summary>
        public async Task ForgotPasswordAsync(string userName)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null || user.PasswordHash is null)
            {
                return;
            }

            var code = GenerateCode();
            await tokenStore.StorePasswordResetCodeAsync(user.UserId, code, CodeTtl);
            await emailService.SendPasswordResetAsync(user.Email, code);
        }

        /// <summary>
        /// 用忘記密碼驗證碼設定新密碼。成功回傳 true；帳號不存在/驗證碼不存在或過期/
        /// 兩者不相符都回傳 false，不區分原因（避免帳號列舉）。成功後順便把該帳號視為
        /// 已驗證信箱——驗證碼是寄到註冊信箱的，收得到就等於信箱本來就是對的。
        /// </summary>
        public async Task<bool> ResetPasswordAsync(string userName, string code, string newPassword)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.UserName == userName);
            if (user is null)
            {
                return false;
            }

            var stored = await tokenStore.GetPasswordResetCodeAsync(user.UserId);
            if (stored is null || stored != code)
            {
                return false;
            }

            await tokenStore.RevokePasswordResetCodeAsync(user.UserId);
            var hasher = new PasswordHasher<Users>();
            user.PasswordHash = hasher.HashPassword(user, newPassword);
            user.EmailConfirmed = true;
            await context.SaveChangesAsync();
            return true;
        }

        /// <summary>
        /// 依外部登入資訊找出（或建立）對應的本地使用者，並回傳其 UserId。
        /// 已綁定過 -> 直接回傳；Email 已存在 -> 綁定到既有帳號；否則建立新帳號（無密碼）。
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
                user = new Users
                {
                    UserName = await GenerateUniqueUserNameAsync(email, displayName),
                    Email = email,
                    PasswordHash = null,
                };
                context.Users.Add(user);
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
