using Microsoft.Extensions.Caching.Distributed;

namespace Mini_SSO.Services
{
    /// <summary>
    /// 用 Redis（透過 IDistributedCache）存幾種有 TTL、用完即丟的暫存資料：
    /// 1. 已撤銷的 JWT jti 黑名單。
    /// 2. Refresh token -> UserId 的對應。
    /// 3. Email 驗證碼（UserId -> 6 碼數字）+ 失敗次數計數器，同一個使用者
    ///    同時只會有一組有效碼（重新產生會覆蓋掉舊的）。
    /// 4. 忘記密碼 token（隨機長字串 -> UserId），跟驗證碼不同，是給信件連結用的。
    /// </summary>
    public class TokenStore(IDistributedCache cache)
    {
        private const string RevokedPrefix = "mini-sso:revoked:";
        private const string RefreshPrefix = "mini-sso:refresh:";
        private const string EmailConfirmPrefix = "mini-sso:emailconfirm:";
        private const string EmailConfirmAttemptsPrefix = "mini-sso:emailconfirm:attempts:";
        private const string PasswordResetPrefix = "mini-sso:pwreset:";

        public Task RevokeAccessTokenAsync(string jti, DateTime expiresAtUtc)
        {
            var ttl = expiresAtUtc - DateTime.UtcNow;
            if (ttl <= TimeSpan.Zero)
            {
                ttl = TimeSpan.FromSeconds(1);
            }

            return cache.SetStringAsync(
                RevokedPrefix + jti,
                "1",
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );
        }

        public async Task<bool> IsAccessTokenRevokedAsync(string jti) =>
            await cache.GetStringAsync(RevokedPrefix + jti) is not null;

        public Task StoreRefreshTokenAsync(string refreshToken, Guid userId, TimeSpan ttl) =>
            cache.SetStringAsync(
                RefreshPrefix + refreshToken,
                userId.ToString(),
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );

        public async Task<Guid?> GetUserIdForRefreshTokenAsync(string refreshToken)
        {
            var value = await cache.GetStringAsync(RefreshPrefix + refreshToken);
            return Guid.TryParse(value, out var userId) ? userId : null;
        }

        public Task RevokeRefreshTokenAsync(string refreshToken) =>
            cache.RemoveAsync(RefreshPrefix + refreshToken);

        public Task StoreEmailConfirmCodeAsync(Guid userId, string code, TimeSpan ttl)
        {
            // A fresh code resets the attempt counter — otherwise a resend after
            // exhausting attempts would immediately be locked out again.
            cache.RemoveAsync(EmailConfirmAttemptsPrefix + userId);
            return cache.SetStringAsync(
                EmailConfirmPrefix + userId,
                code,
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );
        }

        public Task<string?> GetEmailConfirmCodeAsync(Guid userId) =>
            cache.GetStringAsync(EmailConfirmPrefix + userId);

        public Task RevokeEmailConfirmCodeAsync(Guid userId)
        {
            cache.RemoveAsync(EmailConfirmAttemptsPrefix + userId);
            return cache.RemoveAsync(EmailConfirmPrefix + userId);
        }

        /// <summary>
        /// 記一次失敗的驗證碼嘗試，回傳目前累積的失敗次數。用同一個 code 的 TTL，
        /// 這樣計數器跟碼一起過期，不需要額外清理。
        /// </summary>
        public async Task<int> IncrementEmailConfirmAttemptsAsync(Guid userId, TimeSpan ttl)
        {
            var key = EmailConfirmAttemptsPrefix + userId;
            var current = await cache.GetStringAsync(key);
            var count = (int.TryParse(current, out var n) ? n : 0) + 1;
            await cache.SetStringAsync(
                key,
                count.ToString(),
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );
            return count;
        }

        public Task StorePasswordResetTokenAsync(string token, Guid userId, TimeSpan ttl) =>
            cache.SetStringAsync(
                PasswordResetPrefix + token,
                userId.ToString(),
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );

        public async Task<Guid?> GetUserIdForPasswordResetTokenAsync(string token)
        {
            var value = await cache.GetStringAsync(PasswordResetPrefix + token);
            return Guid.TryParse(value, out var userId) ? userId : null;
        }

        public Task RevokePasswordResetTokenAsync(string token) =>
            cache.RemoveAsync(PasswordResetPrefix + token);
    }
}
