using Microsoft.Extensions.Caching.Distributed;

namespace Mini_SSO.Services
{
    /// <summary>
    /// 用 Redis（透過 IDistributedCache）存幾種有 TTL、用完即丟的暫存資料：
    /// 1. 已撤銷的 JWT jti 黑名單。
    /// 2. Refresh token -> UserId 的對應。
    /// 3. Email 驗證碼 / 忘記密碼驗證碼，都是 UserId -> 6 碼數字，同一個使用者
    ///    同時只會有一組有效碼（重新產生會覆蓋掉舊的）。
    /// </summary>
    public class TokenStore(IDistributedCache cache)
    {
        private const string RevokedPrefix = "mini-sso:revoked:";
        private const string RefreshPrefix = "mini-sso:refresh:";
        private const string EmailConfirmPrefix = "mini-sso:emailconfirm:";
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

        public Task StoreEmailConfirmCodeAsync(Guid userId, string code, TimeSpan ttl) =>
            cache.SetStringAsync(
                EmailConfirmPrefix + userId,
                code,
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );

        public Task<string?> GetEmailConfirmCodeAsync(Guid userId) =>
            cache.GetStringAsync(EmailConfirmPrefix + userId);

        public Task RevokeEmailConfirmCodeAsync(Guid userId) =>
            cache.RemoveAsync(EmailConfirmPrefix + userId);

        public Task StorePasswordResetCodeAsync(Guid userId, string code, TimeSpan ttl) =>
            cache.SetStringAsync(
                PasswordResetPrefix + userId,
                code,
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }
            );

        public Task<string?> GetPasswordResetCodeAsync(Guid userId) =>
            cache.GetStringAsync(PasswordResetPrefix + userId);

        public Task RevokePasswordResetCodeAsync(Guid userId) =>
            cache.RemoveAsync(PasswordResetPrefix + userId);
    }
}
